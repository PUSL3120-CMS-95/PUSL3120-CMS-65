const crypto = require("crypto");
const mongoose = require("mongoose");
const request = require("supertest");

const defaultApp = require("../../../src/app");
const OAuthState = require("../../../src/models/OAuthState");
const SocialAccount = require("../../../src/models/SocialAccount");
const oauthStateService = require("../../../src/services/oauthStateService");
const {
  createAdapterRegistry,
  createSandboxAdapter,
} = require("../../../src/services/platforms");
const {
  ERROR_CODES,
  SAFE_ERROR_MESSAGES,
} = require("../../../src/services/platforms/integrationError");
const {
  createSocialAccountService,
} = require("../../../src/services/socialAccountService");
const {
  createSocialAccountController,
} = require("../../../src/controllers/socialAccountController");
const {
  createSocialAccountRouter,
  createConnectRateLimiter,
  createCallbackRateLimiter,
} = require("../../../src/routes/socialAccountRoutes");

const TEST_ENCRYPTION_KEY = crypto.randomBytes(32).toString("hex");
const M1_VALID_ROLES = ["admin", "editor", "reviewer", "viewer"];

/**
 * In-memory Mongoose-compatible harness for SocialAccount that executes real
 * Mongoose validation, AES-256-GCM token encryption/decryption, and toJSON
 * serialization while enforcing workspace-scoped queries and the unique index.
 */
function createMockSocialAccountModel() {
  const docs = new Map();

  function matchesFilter(doc, filter) {
    return Object.entries(filter).every(([key, value]) => {
      if (value === undefined) return true;
      return String(doc[key]) === String(value);
    });
  }

  function hydrateDoc(stored, selectClause = "") {
    const data = { ...stored };
    if (!selectClause.includes("+encryptedAccessToken")) {
      delete data.encryptedAccessToken;
    }
    if (!selectClause.includes("+encryptedRefreshToken")) {
      delete data.encryptedRefreshToken;
    }

    const instance = new SocialAccount(data);
    instance.isNew = false;
    attachSave(instance);
    return instance;
  }

  function attachSave(instance) {
    instance.save = async function save() {
      await instance.validate();

      for (const [id, existing] of docs.entries()) {
        if (
          id !== instance._id.toString() &&
          String(existing.workspaceId) === String(instance.workspaceId) &&
          existing.platform === instance.platform &&
          existing.platformAccountId === instance.platformAccountId
        ) {
          const dupErr = new Error("E11000 duplicate key error");
          dupErr.code = 11000;
          throw dupErr;
        }
      }

      const nowDate = new Date();
      const existingStored = docs.get(instance._id.toString());
      const stored = {
        _id: instance._id,
        workspaceId: instance.workspaceId,
        connectedBy: instance.connectedBy,
        platform: instance.platform,
        platformAccountId: instance.platformAccountId,
        accountName: instance.accountName,
        username: instance.username,
        accountType: instance.accountType,
        avatarUrl: instance.avatarUrl,
        profileUrl: instance.profileUrl,
        encryptedAccessToken:
          instance.isModified("encryptedAccessToken") || !existingStored
            ? instance.encryptedAccessToken
            : existingStored.encryptedAccessToken,
        encryptedRefreshToken:
          instance.isModified("encryptedRefreshToken") || !existingStored
            ? instance.encryptedRefreshToken
            : existingStored.encryptedRefreshToken,
        tokenExpiresAt: instance.tokenExpiresAt,
        scopes: [...instance.scopes],
        status: instance.status,
        lastSyncedAt: instance.lastSyncedAt,
        lastHealthCheckAt: instance.lastHealthCheckAt,
        lastError: instance.lastError,
        isMock: instance.isMock,
        createdAt: existingStored?.createdAt || nowDate,
        updatedAt: nowDate,
      };

      docs.set(instance._id.toString(), stored);
      instance.isNew = false;
      return instance;
    };
  }

  function MockSocialAccountModel(data) {
    const instance = new SocialAccount(data);
    attachSave(instance);
    return instance;
  }

  MockSocialAccountModel.ACCOUNT_STATUSES = SocialAccount.ACCOUNT_STATUSES;
  MockSocialAccountModel.SUPPORTED_PLATFORMS =
    SocialAccount.SUPPORTED_PLATFORMS;

  MockSocialAccountModel.findOne = function findOne(filter) {
    let selectClause = "";
    const query = {
      select(clause) {
        selectClause = clause;
        return query;
      },
      then(resolve, reject) {
        try {
          for (const stored of docs.values()) {
            if (matchesFilter(stored, filter)) {
              return resolve(hydrateDoc(stored, selectClause));
            }
          }
          return resolve(null);
        } catch (err) {
          return reject(err);
        }
      },
    };
    return query;
  };

  MockSocialAccountModel.find = function find(filter) {
    const query = {
      sort() {
        return query;
      },
      then(resolve, reject) {
        try {
          const results = [];
          for (const stored of docs.values()) {
            if (matchesFilter(stored, filter)) {
              results.push(hydrateDoc(stored));
            }
          }
          results.sort(
            (a, b) =>
              (b.createdAt?.getTime?.() || 0) - (a.createdAt?.getTime?.() || 0)
          );
          return resolve(results);
        } catch (err) {
          return reject(err);
        }
      },
    };
    return query;
  };

  MockSocialAccountModel.updateOne = async function updateOne(filter, update) {
    for (const [id, stored] of docs.entries()) {
      if (matchesFilter(stored, filter)) {
        docs.set(id, { ...stored, ...(update.$set || {}) });
        return { matchedCount: 1, modifiedCount: 1 };
      }
    }
    return { matchedCount: 0, modifiedCount: 0 };
  };

  MockSocialAccountModel._docs = docs;
  return MockSocialAccountModel;
}

/**
 * M1-compatible authentication stub for integration testing until M1 merges.
 * Header format: `Authorization: Bearer <workspaceKey>:<role>`
 */
function createM1TestAuth(workspaces) {
  function authenticate(req, res, next) {
    const header = req.headers.authorization;
    const match =
      typeof header === "string"
        ? header.match(/^Bearer\s+(ws[AB]):([a-z]+)$/i)
        : null;

    if (!match) {
      return res.status(401).json({
        success: false,
        message: "Access token required",
      });
    }

    const wsKey = match[1];
    const role = match[2].toLowerCase();
    const ctx = workspaces[wsKey];

    if (!ctx) {
      return res.status(401).json({
        success: false,
        message: "Invalid or expired access token",
      });
    }

    req.user = {
      _id: ctx.users[role] || new mongoose.Types.ObjectId(),
      workspaceId: ctx.workspaceId,
      role,
    };
    req.workspace = {
      _id: ctx.workspaceId,
      status: "active",
    };

    return next();
  }

  function authorizeRoles(...allowedRoles) {
    if (
      allowedRoles.length === 0 ||
      allowedRoles.some((role) => !M1_VALID_ROLES.includes(role))
    ) {
      throw new Error("Invalid authorization roles");
    }

    return function roleGuard(req, res, next) {
      if (!req.user) {
        return res.status(401).json({
          success: false,
          message: "Authentication required",
        });
      }

      if (!allowedRoles.includes(req.user.role)) {
        return res.status(403).json({
          success: false,
          message: "Insufficient permissions",
        });
      }

      return next();
    };
  }

  return { authenticate, authorizeRoles };
}

describe("M2 Task 7.4 - Social Account Express Application Integration", () => {
  const originalEncryptionKey = process.env.TOKEN_ENCRYPTION_KEY;
  let stateStore;
  let createStateSpy;
  let findOneAndDeleteSpy;

  beforeAll(() => {
    process.env.TOKEN_ENCRYPTION_KEY = TEST_ENCRYPTION_KEY;
  });

  afterAll(() => {
    if (originalEncryptionKey === undefined) {
      delete process.env.TOKEN_ENCRYPTION_KEY;
    } else {
      process.env.TOKEN_ENCRYPTION_KEY = originalEncryptionKey;
    }
  });

  beforeEach(() => {
    stateStore = new Map();

    createStateSpy = jest
      .spyOn(OAuthState, "create")
      .mockImplementation(async (doc) => {
        const record = { ...doc, _id: new mongoose.Types.ObjectId() };
        stateStore.set(doc.stateHash, record);
        return record;
      });

    findOneAndDeleteSpy = jest
      .spyOn(OAuthState, "findOneAndDelete")
      .mockImplementation((query) => ({
        select: jest.fn(async () => {
          const record = stateStore.get(query.stateHash);
          if (!record) return null;
          if (query.platform && record.platform !== query.platform) {
            return null;
          }
          if (
            query.expiresAt?.$gt &&
            record.expiresAt.getTime() <= query.expiresAt.$gt.getTime()
          ) {
            return null;
          }
          stateStore.delete(query.stateHash);
          return record;
        }),
      }));
  });

  afterEach(() => {
    createStateSpy.mockRestore();
    findOneAndDeleteSpy.mockRestore();
  });

  function buildIntegratedApp({
    env = { NODE_ENV: "test" },
    connectRateLimiter,
    callbackRateLimiter,
  } = {}) {
    const workspaces = {
      wsA: {
        workspaceId: new mongoose.Types.ObjectId(),
        users: {
          admin: new mongoose.Types.ObjectId(),
          editor: new mongoose.Types.ObjectId(),
          reviewer: new mongoose.Types.ObjectId(),
          viewer: new mongoose.Types.ObjectId(),
        },
      },
      wsB: {
        workspaceId: new mongoose.Types.ObjectId(),
        users: {
          admin: new mongoose.Types.ObjectId(),
          viewer: new mongoose.Types.ObjectId(),
        },
      },
    };

    const MockSocialAccount = createMockSocialAccountModel();
    const sandboxAdapter = createSandboxAdapter();
    const registry = createAdapterRegistry();
    registry.register(sandboxAdapter);

    const service = createSocialAccountService({
      registry,
      SocialAccountModel: MockSocialAccount,
      oauthState: oauthStateService,
      env,
    });

    const controller = createSocialAccountController({
      socialAccountService: service,
    });

    const { authenticate, authorizeRoles } = createM1TestAuth(workspaces);

    const socialAccountRouter = createSocialAccountRouter({
      controller,
      authenticate,
      authorizeRoles,
      ...(connectRateLimiter !== undefined ? { connectRateLimiter } : {}),
      ...(callbackRateLimiter !== undefined ? { callbackRateLimiter } : {}),
    });

    const app = defaultApp.createApp({ socialAccountRouter });

    return {
      app,
      service,
      sandboxAdapter,
      MockSocialAccount,
      workspaces,
    };
  }

  async function connectSandboxAccountViaHttp({ app, sandboxAdapter, auth }) {
    const connectRes = await request(app)
      .post("/api/social-accounts/sandbox/connect")
      .set("Authorization", auth)
      .send({ usePkce: true });

    expect(connectRes.status).toBe(201);

    const authUrl = new URL(connectRes.body.data.authorizationUrl);
    const state = authUrl.searchParams.get("state");
    const redirectUri = authUrl.searchParams.get("redirect_uri");
    const codeChallenge = authUrl.searchParams.get("code_challenge");
    const codeChallengeMethod = authUrl.searchParams.get(
      "code_challenge_method"
    );

    const { code } = sandboxAdapter.issueAuthorizationCode({
      redirectUri,
      codeChallenge,
      codeChallengeMethod,
      scopes: ["sandbox:read", "sandbox:profile"],
    });

    const callbackRes = await request(app)
      .get(
        `/api/social-accounts/sandbox/callback?state=${state}&code=${code}&scope=sandbox:read`
      )
      .set("Sec-Fetch-Site", "cross-site")
      .set("Origin", "https://sandbox.provider.example");

    return { connectRes, callbackRes, state, code, redirectUri };
  }

  describe("1 & 11. Default Express app mounting, middleware, and fail-closed safety without M1", () => {
    test("serves /api/health, sets security headers, returns 404 for unknown routes, and rejects malformed JSON safely", async () => {
      const healthRes = await request(defaultApp).get("/api/health");
      expect(healthRes.status).toBe(200);
      expect(healthRes.body.success).toBe(true);
      expect(healthRes.headers["x-powered-by"]).toBeUndefined();
      expect(healthRes.headers["x-content-type-options"]).toBe("nosniff");

      const notFoundRes = await request(defaultApp).get("/api/nonexistent");
      expect(notFoundRes.status).toBe(404);
      expect(notFoundRes.body).toEqual({
        success: false,
        message: "API endpoint not found",
      });

      const badJsonRes = await request(defaultApp)
        .post("/api/social-accounts/sandbox/connect")
        .set("Content-Type", "application/json")
        .send("{ invalid json");
      expect(badJsonRes.status).toBe(400);
      expect(badJsonRes.body).toEqual({
        success: false,
        message: "Invalid JSON request",
      });
    });


    test("default exported app rejects forged tokens with 401 on all 7 protected routes when M1 middleware is present", async () => {
      const accountId = new mongoose.Types.ObjectId().toString();

      const protectedCalls = [
        ["get", "/api/social-accounts"],
        ["get", "/api/social-accounts/platforms"],
        ["get", `/api/social-accounts/${accountId}`],
        ["post", "/api/social-accounts/sandbox/connect"],
        ["post", `/api/social-accounts/${accountId}/refresh`],
        ["get", `/api/social-accounts/${accountId}/health`],
        ["delete", `/api/social-accounts/${accountId}`],
      ];

      for (const [method, path] of protectedCalls) {
        const res = await request(defaultApp)
        [method](path)
          .set("Authorization", "Bearer forged_token");

        expect(res.status).toBe(401);
        expect(res.body).toEqual({
          success: false,
          message: "Invalid or expired access token",
        });
      }

      // OAuth callback remains accessible without JWT authentication,
      // but still enforces its validation rules.
      const badCbRes = await request(defaultApp).get(
        "/api/social-accounts/sandbox/callback?state=invalid"
      );

      expect(badCbRes.status).toBe(400);
      expect(badCbRes.body.code).toBe(ERROR_CODES.VALIDATION_ERROR);
    });


    describe("2, 3, 4 & 5. Platforms endpoint, authentication, and RBAC through Express app", () => {
      test("serves GET /api/social-accounts/platforms with registered capabilities", async () => {
        const { app } = buildIntegratedApp();

        const res = await request(app)
          .get("/api/social-accounts/platforms")
          .set("Authorization", "Bearer wsA:viewer");

        expect(res.status).toBe(200);
        expect(res.body.success).toBe(true);
        expect(res.body.data).toHaveLength(1);
        expect(res.body.data[0]).toMatchObject({
          platform: "sandbox",
          displayName: "Sandbox",
          isSandbox: true,
          configured: true,
        });
      });

      test("rejects unauthenticated requests with 401 on all protected routes", async () => {
        const { app } = buildIntegratedApp();
        const accountId = new mongoose.Types.ObjectId().toString();

        const protectedCalls = [
          ["get", "/api/social-accounts"],
          ["get", "/api/social-accounts/platforms"],
          ["get", `/api/social-accounts/${accountId}`],
          ["post", "/api/social-accounts/sandbox/connect"],
          ["post", `/api/social-accounts/${accountId}/refresh`],
          ["get", `/api/social-accounts/${accountId}/health`],
          ["delete", `/api/social-accounts/${accountId}`],
        ];

        for (const [method, path] of protectedCalls) {
          const res = await request(app)[method](path);
          expect(res.status).toBe(401);
        }
      });

      test("enforces Admin-only write routes and allows authorized roles on read-only routes", async () => {
        const { app, sandboxAdapter } = buildIntegratedApp();

        const { callbackRes } = await connectSandboxAccountViaHttp({
          app,
          sandboxAdapter,
          auth: "Bearer wsA:admin",
        });
        expect(callbackRes.status).toBe(200);
        const accountId = callbackRes.body.data._id;

        // All 4 authorized viewing roles can read
        for (const role of ["admin", "editor", "reviewer", "viewer"]) {
          const auth = `Bearer wsA:${role}`;
          expect(
            (await request(app).get("/api/social-accounts").set("Authorization", auth))
              .status
          ).toBe(200);
          expect(
            (
              await request(app)
                .get("/api/social-accounts/platforms")
                .set("Authorization", auth)
            ).status
          ).toBe(200);
          expect(
            (
              await request(app)
                .get(`/api/social-accounts/${accountId}`)
                .set("Authorization", auth)
            ).status
          ).toBe(200);
        }

        // Non-admin roles are rejected (403) on connect, refresh, health, disconnect
        for (const role of ["editor", "reviewer", "viewer"]) {
          const auth = `Bearer wsA:${role}`;
          expect(
            (
              await request(app)
                .post("/api/social-accounts/sandbox/connect")
                .set("Authorization", auth)
            ).status
          ).toBe(403);
          expect(
            (
              await request(app)
                .post(`/api/social-accounts/${accountId}/refresh`)
                .set("Authorization", auth)
            ).status
          ).toBe(403);
          expect(
            (
              await request(app)
                .get(`/api/social-accounts/${accountId}/health`)
                .set("Authorization", auth)
            ).status
          ).toBe(403);
          expect(
            (
              await request(app)
                .delete(`/api/social-accounts/${accountId}`)
                .set("Authorization", auth)
            ).status
          ).toBe(403);
        }
      });
    });

    describe("6, 7 & 9. End-to-end OAuth callback, replay rejection, and zero token exposure", () => {
      test("completes full connect -> callback -> list -> get -> health -> refresh -> disconnect flow without JWT on callback and with zero token leakage", async () => {
        const { app, sandboxAdapter, MockSocialAccount } = buildIntegratedApp();
        const adminAuth = "Bearer wsA:admin";

        const { connectRes, callbackRes, state, code } =
          await connectSandboxAccountViaHttp({
            app,
            sandboxAdapter,
            auth: adminAuth,
          });

        // Connect response omits raw state & PKCE verifier
        expect(connectRes.body.data).not.toHaveProperty("state");
        expect(connectRes.body.data).not.toHaveProperty("codeVerifier");

        // Callback succeeded without JWT and with cross-site headers
        expect(callbackRes.status).toBe(200);
        const accountId = callbackRes.body.data._id;
        expect(callbackRes.body.data.platform).toBe("sandbox");
        expect(callbackRes.body.data.status).toBe("connected");
        expect(callbackRes.body.data.isMock).toBe(true);

        // Reusing the exact same OAuth state is rejected atomically (400 INVALID_GRANT)
        const replayRes = await request(app).get(
          `/api/social-accounts/sandbox/callback?state=${state}&code=${code}`
        );
        expect(replayRes.status).toBe(400);
        expect(replayRes.body).toEqual({
          success: false,
          code: ERROR_CODES.INVALID_GRANT,
          message: SAFE_ERROR_MESSAGES[ERROR_CODES.INVALID_GRANT],
          platform: "sandbox",
          retryable: false,
        });

        // Unknown 64-hex OAuth state is rejected
        const unknownState = crypto.randomBytes(32).toString("hex");
        const unknownStateRes = await request(app).get(
          `/api/social-accounts/sandbox/callback?state=${unknownState}&code=fake_code`
        );
        expect(unknownStateRes.status).toBe(400);
        expect(unknownStateRes.body.code).toBe(ERROR_CODES.INVALID_GRANT);

        // Stored account has encrypted tokens in DB, never plaintext
        const storedRecord = MockSocialAccount._docs.get(accountId);
        expect(storedRecord.encryptedAccessToken).toMatch(/^v1:/);
        expect(storedRecord.encryptedRefreshToken).toMatch(/^v1:/);

        // Exercise list, get, health, refresh, disconnect
        const listRes = await request(app)
          .get("/api/social-accounts")
          .set("Authorization", adminAuth);
        expect(listRes.status).toBe(200);
        expect(listRes.body.data).toHaveLength(1);

        const getRes = await request(app)
          .get(`/api/social-accounts/${accountId}`)
          .set("Authorization", adminAuth);
        expect(getRes.status).toBe(200);

        const healthRes = await request(app)
          .get(`/api/social-accounts/${accountId}/health`)
          .set("Authorization", adminAuth);
        expect(healthRes.status).toBe(200);
        expect(healthRes.body.data.health.healthy).toBe(true);

        const refreshRes = await request(app)
          .post(`/api/social-accounts/${accountId}/refresh`)
          .set("Authorization", adminAuth);
        expect(refreshRes.status).toBe(200);

        const disconnectRes = await request(app)
          .delete(`/api/social-accounts/${accountId}`)
          .set("Authorization", adminAuth);
        expect(disconnectRes.status).toBe(200);
        expect(disconnectRes.body.data.account.status).toBe("disconnected");
        expect(disconnectRes.body.data.remoteRevoked).toBe(true);

        // Verify zero tokens, encrypted blobs, or verifiers ever appeared in ANY HTTP response
        const allBodies = JSON.stringify([
          connectRes.body,
          callbackRes.body,
          listRes.body,
          getRes.body,
          healthRes.body,
          refreshRes.body,
          disconnectRes.body,
        ]);
        expect(allBodies).not.toContain("encryptedAccessToken");
        expect(allBodies).not.toContain("encryptedRefreshToken");
        expect(allBodies).not.toContain("accessToken");
        expect(allBodies).not.toContain("refreshToken");
        expect(allBodies).not.toContain("codeVerifier");
        expect(allBodies).not.toContain("sandbox_at_");
        expect(allBodies).not.toContain("sandbox_rt_");
        expect(allBodies).not.toContain("v1:");
      });

      test("handles provider-denied OAuth callback safely without JWT and consumes state once", async () => {
        const { app } = buildIntegratedApp();

        const connectRes = await request(app)
          .post("/api/social-accounts/sandbox/connect")
          .set("Authorization", "Bearer wsA:admin")
          .send({});
        const state = new URL(connectRes.body.data.authorizationUrl).searchParams.get(
          "state"
        );

        const deniedRes = await request(app).get(
          `/api/social-accounts/sandbox/callback?state=${state}&error=access_denied&error_description=Sensitive+raw+reason`
        );
        expect(deniedRes.status).toBe(401);
        expect(deniedRes.body).toEqual({
          success: false,
          code: ERROR_CODES.PROVIDER_AUTH_FAILED,
          message: SAFE_ERROR_MESSAGES[ERROR_CODES.PROVIDER_AUTH_FAILED],
          platform: "sandbox",
          retryable: false,
        });
        expect(JSON.stringify(deniedRes.body)).not.toContain("Sensitive");

        // Replaying the consumed denied state fails with INVALID_GRANT
        const replayRes = await request(app).get(
          `/api/social-accounts/sandbox/callback?state=${state}&code=any_code`
        );
        expect(replayRes.status).toBe(400);
        expect(replayRes.body.code).toBe(ERROR_CODES.INVALID_GRANT);
      });
    });

    describe("8. Callback and connect rate limiting", () => {
      test("enforces rate limiting on OAuth callback and connection initiation endpoints", async () => {
        const { app } = buildIntegratedApp({
          connectRateLimiter: createConnectRateLimiter({
            windowMs: 60 * 1000,
            limit: 2,
          }),
          callbackRateLimiter: createCallbackRateLimiter({
            windowMs: 60 * 1000,
            limit: 2,
          }),
        });

        const fakeState = crypto.randomBytes(32).toString("hex");
        const cb1 = await request(app).get(
          `/api/social-accounts/sandbox/callback?state=${fakeState}&code=c1`
        );
        const cb2 = await request(app).get(
          `/api/social-accounts/sandbox/callback?state=${fakeState}&code=c2`
        );
        const cb3 = await request(app).get(
          `/api/social-accounts/sandbox/callback?state=${fakeState}&code=c3`
        );
        expect(cb1.status).toBe(400);
        expect(cb2.status).toBe(400);
        expect(cb3.status).toBe(429);
        expect(cb3.body.code).toBe(ERROR_CODES.RATE_LIMITED);

        const c1 = await request(app)
          .post("/api/social-accounts/sandbox/connect")
          .set("Authorization", "Bearer wsA:admin");
        const c2 = await request(app)
          .post("/api/social-accounts/sandbox/connect")
          .set("Authorization", "Bearer wsA:admin");
        const c3 = await request(app)
          .post("/api/social-accounts/sandbox/connect")
          .set("Authorization", "Bearer wsA:admin");
        expect(c1.status).toBe(201);
        expect(c2.status).toBe(201);
        expect(c3.status).toBe(429);
        expect(c3.body.code).toBe(ERROR_CODES.RATE_LIMITED);
      });
    });

    describe("10. Workspace isolation", () => {
      test("prevents Workspace B from viewing, refreshing, checking health, or disconnecting Workspace A accounts", async () => {
        const { app, sandboxAdapter } = buildIntegratedApp();

        const { callbackRes } = await connectSandboxAccountViaHttp({
          app,
          sandboxAdapter,
          auth: "Bearer wsA:admin",
        });
        const wsAAccountId = callbackRes.body.data._id;

        // Workspace B list returns empty array
        const listB = await request(app)
          .get("/api/social-accounts")
          .set("Authorization", "Bearer wsB:admin");
        expect(listB.status).toBe(200);
        expect(listB.body.data).toEqual([]);

        // All direct ID accesses from Workspace B return 404 ACCOUNT_NOT_FOUND
        for (const [method, path] of [
          ["get", `/api/social-accounts/${wsAAccountId}`],
          ["post", `/api/social-accounts/${wsAAccountId}/refresh`],
          ["get", `/api/social-accounts/${wsAAccountId}/health`],
          ["delete", `/api/social-accounts/${wsAAccountId}`],
        ]) {
          const res = await request(app)
          [method](path)
            .set("Authorization", "Bearer wsB:admin");
          expect(res.status).toBe(404);
          expect(res.body.code).toBe(ERROR_CODES.ACCOUNT_NOT_FOUND);
        }

        // Workspace A account remains connected and untouched
        const getA = await request(app)
          .get(`/api/social-accounts/${wsAAccountId}`)
          .set("Authorization", "Bearer wsA:viewer");
        expect(getA.status).toBe(200);
        expect(getA.body.data.status).toBe("connected");
      });
    });

    describe("12. Server-owned callback URL generation with and without explicit env config", () => {
      test("generates /api/social-accounts/:platform/callback by default in development/test", async () => {
        const { app } = buildIntegratedApp({ env: { NODE_ENV: "development" } });

        const res = await request(app)
          .post("/api/social-accounts/sandbox/connect")
          .set("Authorization", "Bearer wsA:admin");

        expect(res.status).toBe(201);
        const parsed = new URL(res.body.data.authorizationUrl);
        expect(parsed.searchParams.get("redirect_uri")).toBe(
          "http://localhost:5000/api/social-accounts/sandbox/callback"
        );
      });

      test("uses explicit OAUTH_CALLBACK_BASE_URL in production and fails closed when missing", async () => {
        const { app: configuredProdApp } = buildIntegratedApp({
          env: {
            NODE_ENV: "production",
            OAUTH_CALLBACK_BASE_URL: "https://api.omnipost.app/api/social-accounts",
          },
        });

        const okRes = await request(configuredProdApp)
          .post("/api/social-accounts/sandbox/connect")
          .set("Authorization", "Bearer wsA:admin");

        expect(okRes.status).toBe(201);
        const parsed = new URL(okRes.body.data.authorizationUrl);
        expect(parsed.searchParams.get("redirect_uri")).toBe(
          "https://api.omnipost.app/api/social-accounts/sandbox/callback"
        );

        const { app: unconfiguredProdApp } = buildIntegratedApp({
          env: { NODE_ENV: "production" },
        });

        const failRes = await request(unconfiguredProdApp)
          .post("/api/social-accounts/sandbox/connect")
          .set("Authorization", "Bearer wsA:admin");

        expect(failRes.status).toBe(503);
        expect(failRes.body.code).toBe(ERROR_CODES.PROVIDER_NOT_CONFIGURED);
      });
    });
  });
});