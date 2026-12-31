const crypto = require("crypto");
const mongoose = require("mongoose");
const OAuthState = require("../../../src/models/OAuthState");
const SocialAccount = require("../../../src/models/SocialAccount");
const oauthStateService = require("../../../src/services/oauthStateService");
const {
  createAdapterRegistry,
  createSandboxAdapter,
} = require("../../../src/services/platforms");
const {
  BasePlatformAdapter,
  normalizeAuthorizationUrlResult,
  normalizeTokenExchangeResult,
  normalizeTokenRefreshResult,
  normalizeAccountProfileResult,
  normalizeHealthCheckResult,
} = require("../../../src/services/platforms/baseAdapter");
const {
  createPlatformCapabilities,
} = require("../../../src/services/platforms/platformCapabilities");
const {
  ERROR_CODES,
  SAFE_ERROR_MESSAGES,
  IntegrationError,
} = require("../../../src/services/platforms/integrationError");
const {
  MAX_ACCOUNT_BATCH_SIZE,
  createSocialAccountService,
  getSandboxAuthorizeContext: defaultGetSandboxAuthorizeContext,
  authorizeSandboxConnection: defaultAuthorizeSandboxConnection,
  getAccountsByIds: defaultGetAccountsByIds,
  validateTargetAccounts: defaultValidateTargetAccounts,
  getPublishingCapabilitiesForAccounts:
    defaultGetPublishingCapabilitiesForAccounts,
  publishPostToAccount: defaultPublishPostToAccount,
  deletePublishedPostFromAccount: defaultDeletePublishedPostFromAccount,
} = require("../../../src/services/socialAccountService");

/**
 * In-memory Mongoose-compatible harness for SocialAccount that uses real
 * SocialAccount validation, setTokens/getAccessToken/getRefreshToken/clearTokens,
 * and toJSON sanitization while enforcing the unique compound index.
 */
function createMockSocialAccountModel() {
  const docs = new Map();

  function matchesFilter(doc, filter) {
    return Object.entries(filter).every(([key, value]) => {
      if (value === undefined) return true;
      const docVal = doc[key];
      if (
        value &&
        typeof value === "object" &&
        !Array.isArray(value) &&
        !(value instanceof mongoose.Types.ObjectId) &&
        Array.isArray(value.$in)
      ) {
        const normalizedDocVal =
          docVal instanceof mongoose.Types.ObjectId
            ? docVal.toString().toLowerCase()
            : typeof docVal === "string"
              ? docVal.toLowerCase()
              : docVal;

        return value.$in.some((candidate) => {
          const normalizedCandidate =
            candidate instanceof mongoose.Types.ObjectId
              ? candidate.toString().toLowerCase()
              : typeof candidate === "string"
                ? candidate.toLowerCase()
                : candidate;
          return normalizedDocVal === normalizedCandidate;
        });
      }
      if (docVal instanceof mongoose.Types.ObjectId || value instanceof mongoose.Types.ObjectId) {
        return String(docVal) === String(value);
      }
      return docVal === value;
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
      if (MockSocialAccountModel._nextSaveError) {
        const err = MockSocialAccountModel._nextSaveError;
        MockSocialAccountModel._nextSaveError = null;
        throw err;
      }

      await instance.validate();

      // Enforce unique compound index { workspaceId, platform, platformAccountId }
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
        ...(existingStored || {}),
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
        encryptedAccessToken: instance.encryptedAccessToken,
        encryptedRefreshToken: instance.encryptedRefreshToken,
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
      return instance;
    };
  }

  function MockSocialAccountModel(data) {
    const instance = new SocialAccount(data);
    attachSave(instance);
    return instance;
  }

  MockSocialAccountModel.ACCOUNT_STATUSES = SocialAccount.ACCOUNT_STATUSES;
  MockSocialAccountModel.SUPPORTED_PLATFORMS = SocialAccount.SUPPORTED_PLATFORMS;
  MockSocialAccountModel._docs = docs;
  MockSocialAccountModel._nextSaveError = null;

  MockSocialAccountModel.findOne = (filter) => {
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

  MockSocialAccountModel.find = (filter) => {
    const query = {
      sort() {
        return query;
      },
      then(resolve, reject) {
        try {
          const matched = [];
          for (const stored of docs.values()) {
            if (matchesFilter(stored, filter)) {
              matched.push(hydrateDoc(stored, ""));
            }
          }
          matched.sort((a, b) => b.createdAt - a.createdAt);
          return resolve(matched);
        } catch (err) {
          return reject(err);
        }
      },
    };
    return query;
  };

  MockSocialAccountModel.updateOne = async (filter, update) => {
    for (const [id, stored] of docs.entries()) {
      if (matchesFilter(stored, filter)) {
        if (update?.$set) {
          Object.assign(stored, update.$set);
        }
        docs.set(id, stored);
        return { matchedCount: 1, modifiedCount: 1 };
      }
    }
    return { matchedCount: 0, modifiedCount: 0 };
  };

  return MockSocialAccountModel;
}

describe("Member 2 - Social Account Orchestration Service", () => {
  const ORIGINAL_KEY = process.env.TOKEN_ENCRYPTION_KEY;
  const TEST_KEY = crypto.randomBytes(32).toString("hex");

  let stateStore;
  let createStateSpy;
  let findOneStateSpy;
  let updateStateSpy;
  let deleteStateSpy;
  let currentTime;
  let registry;
  let sandboxAdapter;
  let MockSocialAccount;
  let service;

  beforeEach(() => {
    process.env.TOKEN_ENCRYPTION_KEY = TEST_KEY;
    currentTime = 1_700_000_000_000;
    stateStore = new Map();

    createStateSpy = jest
      .spyOn(OAuthState, "create")
      .mockImplementation(async (doc) => {
        const modelDoc = new OAuthState(doc);
        await modelDoc.validate();
        const saved = {
          _id: new mongoose.Types.ObjectId(),
          stateHash: modelDoc.stateHash,
          userId: modelDoc.userId,
          workspaceId: modelDoc.workspaceId,
          platform: modelDoc.platform,
          encryptedCodeVerifier: modelDoc.encryptedCodeVerifier,
          consentDecision: modelDoc.consentDecision,
          expiresAt: modelDoc.expiresAt,
        };
        stateStore.set(saved.stateHash, saved);
        return saved;
      });

    findOneStateSpy = jest
      .spyOn(OAuthState, "findOne")
      .mockImplementation(async (query) => {
        const record = stateStore.get(query.stateHash);
        if (
          !record ||
          record.platform !== query.platform ||
          (query.userId !== undefined &&
            record.userId.toString() !== query.userId.toString()) ||
          (query.workspaceId !== undefined &&
            record.workspaceId.toString() !== query.workspaceId.toString()) ||
          (Object.prototype.hasOwnProperty.call(query, "consentDecision") &&
            record.consentDecision !== query.consentDecision) ||
          !(record.expiresAt.getTime() > query.expiresAt.$gt.getTime())
        ) {
          return null;
        }
        return {
          _id: record._id,
          userId: record.userId,
          workspaceId: record.workspaceId,
          platform: record.platform,
          expiresAt: record.expiresAt,
        };
      });

    updateStateSpy = jest
      .spyOn(OAuthState, "findOneAndUpdate")
      .mockImplementation(async (query, update) => {
        const record = stateStore.get(query.stateHash);
        if (
          !record ||
          record.platform !== query.platform ||
          (query.userId !== undefined &&
            record.userId.toString() !== query.userId.toString()) ||
          (query.workspaceId !== undefined &&
            record.workspaceId.toString() !== query.workspaceId.toString()) ||
          (Object.prototype.hasOwnProperty.call(query, "consentDecision") &&
            record.consentDecision !== query.consentDecision) ||
          !(record.expiresAt.getTime() > query.expiresAt.$gt.getTime())
        ) {
          return null;
        }

        if (update?.$set) {
          Object.assign(record, update.$set);
        }

        await new Promise((resolve) => setImmediate(resolve));

        return {
          _id: record._id,
          userId: record.userId,
          workspaceId: record.workspaceId,
          platform: record.platform,
          expiresAt: record.expiresAt,
        };
      });

    deleteStateSpy = jest
      .spyOn(OAuthState, "findOneAndDelete")
      .mockImplementation((query) => ({
        select: async () => {
          const record = stateStore.get(query.stateHash);
          if (
            !record ||
            record.platform !== query.platform ||
            !(record.expiresAt.getTime() > query.expiresAt.$gt.getTime())
          ) {
            return null;
          }
          stateStore.delete(query.stateHash);
          return record;
        },
      }));

    registry = createAdapterRegistry();
    sandboxAdapter = createSandboxAdapter({
      tokenTtlMs: 60 * 60 * 1000,
      expiringWindowMs: 5 * 60 * 1000,
      now: () => currentTime,
    });
    registry.register(sandboxAdapter);

    MockSocialAccount = createMockSocialAccountModel();

    service = createSocialAccountService({
      registry,
      SocialAccountModel: MockSocialAccount,
      oauthState: oauthStateService,
      env: { NODE_ENV: "test" },
      now: () => currentTime,
    });
  });

  afterEach(() => {
    createStateSpy.mockRestore();
    findOneStateSpy.mockRestore();
    updateStateSpy.mockRestore();
    deleteStateSpy.mockRestore();

    if (ORIGINAL_KEY === undefined) {
      delete process.env.TOKEN_ENCRYPTION_KEY;
    } else {
      process.env.TOKEN_ENCRYPTION_KEY = ORIGINAL_KEY;
    }
  });

  async function connectSandboxAccount({
    userId = new mongoose.Types.ObjectId(),
    workspaceId = new mongoose.Types.ObjectId(),
    accountId = "sandbox_acc_1",
    usePkce = true,
  } = {}) {
    const init = await service.initiateConnection({
      userId,
      workspaceId,
      platform: "sandbox",
      usePkce,
    });

    const authUrl = new URL(init.authorizationUrl);
    const { code } = sandboxAdapter.issueAuthorizationCode({
      redirectUri: authUrl.searchParams.get("redirect_uri"),
      codeChallenge: authUrl.searchParams.get("code_challenge"),
      codeChallengeMethod: authUrl.searchParams.get("code_challenge_method"),
      accountId,
    });

    const connected = await service.completeOAuthCallback({
      platform: "sandbox",
      code,
      state: init.state,
    });

    return { userId, workspaceId, init, code, connected };
  }

  describe("Redirect URI security & production fail-closed configuration", () => {
    test("should allow localhost callback fallback in development and test environments", () => {
      const devService = createSocialAccountService({
        registry,
        SocialAccountModel: MockSocialAccount,
        env: { NODE_ENV: "development" },
      });
      const testService = createSocialAccountService({
        registry,
        SocialAccountModel: MockSocialAccount,
        env: { NODE_ENV: "test" },
      });

      expect(devService.resolveRedirectUri("sandbox")).toBe(
        "http://localhost:5000/api/social-accounts/sandbox/callback"
      );
      expect(testService.resolveRedirectUri("facebook")).toBe(
        "http://localhost:5000/api/social-accounts/facebook/callback"
      );
    });

    test("should fail closed with PROVIDER_NOT_CONFIGURED when OAUTH_CALLBACK_BASE_URL is missing in production or staging", async () => {
      const prodService = createSocialAccountService({
        registry,
        SocialAccountModel: MockSocialAccount,
        oauthState: oauthStateService,
        env: { NODE_ENV: "production" },
      });
      const stagingService = createSocialAccountService({
        registry,
        SocialAccountModel: MockSocialAccount,
        oauthState: oauthStateService,
        env: { NODE_ENV: "staging" },
      });

      expect(() => prodService.resolveRedirectUri("sandbox")).toThrow(
        IntegrationError
      );
      try {
        prodService.resolveRedirectUri("sandbox");
      } catch (err) {
        expect(err.code).toBe(ERROR_CODES.PROVIDER_NOT_CONFIGURED);
        expect(err.statusCode).toBe(503);
        expect(err.toSafeJSON().message).toBe(
          SAFE_ERROR_MESSAGES[ERROR_CODES.PROVIDER_NOT_CONFIGURED]
        );
      }

      expect(() => stagingService.resolveRedirectUri("sandbox")).toThrow(
        IntegrationError
      );

      await expect(
        prodService.initiateConnection({
          userId: new mongoose.Types.ObjectId(),
          workspaceId: new mongoose.Types.ObjectId(),
          platform: "sandbox",
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.PROVIDER_NOT_CONFIGURED,
        statusCode: 503,
      });
    });

    test("should succeed in production when valid OAUTH_CALLBACK_BASE_URL is configured and reject unsafe URLs", () => {
      const prodService = createSocialAccountService({
        registry,
        SocialAccountModel: MockSocialAccount,
        env: {
          NODE_ENV: "production",
          OAUTH_CALLBACK_BASE_URL: "https://api.omnipost.app/api/integrations/",
        },
      });

      expect(prodService.resolveRedirectUri("sandbox")).toBe(
        "https://api.omnipost.app/api/integrations/sandbox/callback"
      );

      const unsafeBases = [
        "javascript:alert(1)",
        "https://user:pass@api.omnipost.app/api/integrations",
        "https://api.omnipost.app/api/integrations?foo=bar",
        "https://api.omnipost.app/api/integrations#frag",
        "not-a-valid-url",
      ];

      for (const badBase of unsafeBases) {
        const badService = createSocialAccountService({
          registry,
          SocialAccountModel: MockSocialAccount,
          env: {
            NODE_ENV: "production",
            OAUTH_CALLBACK_BASE_URL: badBase,
          },
        });

        expect(() => badService.resolveRedirectUri("sandbox")).toThrow(
          IntegrationError
        );
      }
    });
  });

  describe("listAvailablePlatforms() & initiateConnection()", () => {
    test("should list registered platforms with capabilities and configured status", () => {
      const platforms = service.listAvailablePlatforms();

      expect(platforms).toHaveLength(1);
      expect(platforms[0]).toMatchObject({
        platform: "sandbox",
        displayName: "Sandbox",
        isSandbox: true,
        configured: true,
      });
    });

    test("should initiate OAuth with PKCE, store encrypted verifier in state, and never return codeVerifier", async () => {
      const userId = new mongoose.Types.ObjectId();
      const workspaceId = new mongoose.Types.ObjectId();

      const result = await service.initiateConnection({
        userId,
        workspaceId,
        platform: "sandbox",
        usePkce: true,
      });

      expect(result.platform).toBe("sandbox");
      expect(result.state).toMatch(/^[0-9a-f]{64}$/);
      expect(result.usesPkce).toBe(true);
      expect(result).not.toHaveProperty("codeVerifier");

      const parsedUrl = new URL(result.authorizationUrl);
      expect(parsedUrl.searchParams.get("redirect_uri")).toBe(
        "http://localhost:5000/api/social-accounts/sandbox/callback"
      );
      expect(parsedUrl.searchParams.get("code_challenge")).toBeTruthy();
      expect(parsedUrl.searchParams.get("code_challenge_method")).toBe("S256");
      expect(stateStore.size).toBe(1);
    });

    test("should reject invalid identifiers and unconfigured platforms during initiation", async () => {
      await expect(
        service.initiateConnection({
          userId: "bad-id",
          workspaceId: new mongoose.Types.ObjectId(),
          platform: "sandbox",
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.VALIDATION_ERROR });

      class UnconfiguredAdapter extends BasePlatformAdapter {
        constructor() {
          super({ platform: "facebook", requiredEnvVars: ["FB_APP_SECRET"] });
        }
        async getAuthorizationUrl() {
          return normalizeAuthorizationUrlResult({
            authorizationUrl: "https://fb.example.com/oauth",
          });
        }
        async exchangeCodeForTokens() {
          return normalizeTokenExchangeResult({ accessToken: "t" });
        }
        async fetchAccountProfile() {
          return normalizeAccountProfileResult({
            platformAccountId: "fb_1",
            accountName: "FB",
          });
        }
        async checkHealth() {
          return normalizeHealthCheckResult({
            healthy: true,
            status: "connected",
          });
        }
        getCapabilities() {
          return createPlatformCapabilities({
            platform: "facebook",
            displayName: "Facebook",
            isSandbox: false,
            oauth: {
              requiresPkce: false,
              supportsRefreshToken: false,
              supportsTokenRevocation: false,
              supportsMultipleAccounts: true,
            },
            health: { supportsHealthCheck: true },
          });
        }
      }

      registry.register(new UnconfiguredAdapter());

      await expect(
        service.initiateConnection({
          userId: new mongoose.Types.ObjectId(),
          workspaceId: new mongoose.Types.ObjectId(),
          platform: "facebook",
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.PROVIDER_NOT_CONFIGURED });
    });
  });

  describe("completeOAuthCallback() — success, denied, replay, and upsert", () => {
    test("should complete OAuth callback, encrypt tokens, derive identity from authenticated profile, and hide tokens", async () => {
      const { connected, workspaceId, userId, code, init } =
        await connectSandboxAccount({
          accountId: "sandbox_acc_2",
          usePkce: true,
        });

      expect(connected.workspaceId.toString()).toBe(workspaceId.toString());
      expect(connected.connectedBy.toString()).toBe(userId.toString());
      expect(connected.platform).toBe("sandbox");
      expect(connected.platformAccountId).toBe("sandbox_acc_2");
      expect(connected.accountName).toBe("OmniPost Sandbox Brand");
      expect(connected.status).toBe("connected");
      expect(connected.isMock).toBe(true);

      // Client-facing response must never expose tokens
      expect(connected).not.toHaveProperty("encryptedAccessToken");
      expect(connected).not.toHaveProperty("encryptedRefreshToken");
      expect(connected).not.toHaveProperty("accessToken");
      expect(connected).not.toHaveProperty("refreshToken");

      // Stored document must contain AES-256-GCM encrypted tokens
      const stored = MockSocialAccount._docs.get(connected._id.toString());
      expect(stored.encryptedAccessToken.startsWith("v1:")).toBe(true);
      expect(stored.encryptedRefreshToken.startsWith("v1:")).toBe(true);

      // Replaying consumed state fails
      await expect(
        service.completeOAuthCallback({
          platform: "sandbox",
          code,
          state: init.state,
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.INVALID_GRANT });
    });

    test("should handle provider-denied OAuth callback (access_denied) accurately without token exchange or secret leakage", async () => {
      const exchangeSpy = jest.spyOn(sandboxAdapter, "exchangeCodeForTokens");
      const profileSpy = jest.spyOn(sandboxAdapter, "fetchAccountProfile");

      const init = await service.initiateConnection({
        userId: new mongoose.Types.ObjectId(),
        workspaceId: new mongoose.Types.ObjectId(),
        platform: "sandbox",
      });

      expect(stateStore.size).toBe(1);

      let thrown;
      try {
        await service.completeOAuthCallback({
          platform: "sandbox",
          state: init.state,
          error: "access_denied",
        });
      } catch (err) {
        thrown = err;
      }

      // access_denied must map to PROVIDER_AUTH_FAILED (not INSUFFICIENT_SCOPES)
      expect(thrown).toBeInstanceOf(IntegrationError);
      expect(thrown.code).toBe(ERROR_CODES.PROVIDER_AUTH_FAILED);
      expect(thrown.statusCode).toBe(401);
      expect(thrown.toSafeJSON().message).toBe(
        SAFE_ERROR_MESSAGES[ERROR_CODES.PROVIDER_AUTH_FAILED]
      );

      // Must NOT attempt token exchange or profile fetch, and no account persisted
      expect(exchangeSpy).not.toHaveBeenCalled();
      expect(profileSpy).not.toHaveBeenCalled();
      expect(MockSocialAccount._docs.size).toBe(0);

      // State must have been consumed safely (replay rejected)
      expect(stateStore.size).toBe(0);
      await expect(
        service.completeOAuthCallback({
          platform: "sandbox",
          state: init.state,
          error: "access_denied",
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.INVALID_GRANT });
    });

    test("should map insufficient_scope to INSUFFICIENT_SCOPES and sanitize unknown provider errors without leaking raw input", async () => {
      const init1 = await service.initiateConnection({
        userId: new mongoose.Types.ObjectId(),
        workspaceId: new mongoose.Types.ObjectId(),
        platform: "sandbox",
      });

      await expect(
        service.completeOAuthCallback({
          platform: "sandbox",
          state: init1.state,
          error: "insufficient_scope",
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.INSUFFICIENT_SCOPES,
        statusCode: 403,
      });

      const init2 = await service.initiateConnection({
        userId: new mongoose.Types.ObjectId(),
        workspaceId: new mongoose.Types.ObjectId(),
        platform: "sandbox",
      });

      const rawSecretError = "custom_error_leaking_ya29.SECRET_TOKEN_123";
      let thrown;
      try {
        await service.completeOAuthCallback({
          platform: "sandbox",
          state: init2.state,
          error: rawSecretError,
        });
      } catch (err) {
        thrown = err;
      }

      expect(thrown.code).toBe(ERROR_CODES.PROVIDER_AUTH_FAILED);
      expect(JSON.stringify(thrown.toSafeJSON())).not.toContain(
        "SECRET_TOKEN_123"
      );
      expect(thrown.message).not.toContain("SECRET_TOKEN_123");
    });

    test("should NOT consume valid OAuth state when redirect URI configuration or callback parameters fail validation", async () => {
      const userId = new mongoose.Types.ObjectId();
      const workspaceId = new mongoose.Types.ObjectId();

      const init = await service.initiateConnection({
        userId,
        workspaceId,
        platform: "sandbox",
      });

      expect(stateStore.size).toBe(1);

      // 1. Production config failure must fail BEFORE consuming valid state
      const prodService = createSocialAccountService({
        registry,
        SocialAccountModel: MockSocialAccount,
        oauthState: oauthStateService,
        env: { NODE_ENV: "production" },
        now: () => currentTime,
      });

      await expect(
        prodService.completeOAuthCallback({
          platform: "sandbox",
          code: "some_code",
          state: init.state,
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.PROVIDER_NOT_CONFIGURED });
      expect(stateStore.size).toBe(1);

      // 2. Malformed callback missing both code and error must fail BEFORE consuming valid state
      await expect(
        service.completeOAuthCallback({
          platform: "sandbox",
          state: init.state,
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.VALIDATION_ERROR });
      expect(stateStore.size).toBe(1);
    });

    test("should reconnect an existing workspace account in place and isolate identical external accounts across workspaces", async () => {
      const workspaceA = new mongoose.Types.ObjectId();
      const workspaceB = new mongoose.Types.ObjectId();

      const first = await connectSandboxAccount({
        workspaceId: workspaceA,
        accountId: "sandbox_acc_1",
      });
      await service.disconnectAccount({
        workspaceId: workspaceA,
        accountId: first.connected._id,
      });

      // Reconnecting same account in Workspace A reuses same record ID
      const reconnected = await connectSandboxAccount({
        workspaceId: workspaceA,
        accountId: "sandbox_acc_1",
      });
      expect(reconnected.connected._id.toString()).toBe(
        first.connected._id.toString()
      );
      expect(reconnected.connected.status).toBe("connected");

      // Connecting same external sandbox_acc_1 in Workspace B creates a separate record
      const wsBConnect = await connectSandboxAccount({
        workspaceId: workspaceB,
        accountId: "sandbox_acc_1",
      });
      expect(wsBConnect.connected._id.toString()).not.toBe(
        first.connected._id.toString()
      );
      expect(MockSocialAccount._docs.size).toBe(2);
    });

    test("should recover cleanly from E11000 duplicate-key race during OAuth account creation", async () => {
      const userId = new mongoose.Types.ObjectId();
      const workspaceId = new mongoose.Types.ObjectId();

      // Pre-seed the racing record as if another concurrent callback inserted it
      const existing = await connectSandboxAccount({
        userId,
        workspaceId,
        accountId: "sandbox_acc_1",
      });
      const existingId = existing.connected._id.toString();

      // Initiate a second connection for the same workspace + account
      const init = await service.initiateConnection({
        userId,
        workspaceId,
        platform: "sandbox",
        usePkce: true,
      });
      const authUrl = new URL(init.authorizationUrl);
      const { code } = sandboxAdapter.issueAuthorizationCode({
        redirectUri: authUrl.searchParams.get("redirect_uri"),
        codeChallenge: authUrl.searchParams.get("code_challenge"),
        codeChallengeMethod: authUrl.searchParams.get("code_challenge_method"),
        accountId: "sandbox_acc_1",
      });

      // Simulate race: initial findOne misses the concurrently inserted doc, so new save() hits E11000
      const originalFindOne = MockSocialAccount.findOne;
      let findOneCalls = 0;
      MockSocialAccount.findOne = (filter) => {
        findOneCalls += 1;
        if (findOneCalls === 1) {
          return {
            select() {
              return this;
            },
            then(resolve) {
              return resolve(null);
            },
          };
        }
        return originalFindOne(filter);
      };

      try {
        const recovered = await service.completeOAuthCallback({
          platform: "sandbox",
          code,
          state: init.state,
        });

        expect(recovered._id.toString()).toBe(existingId);
        expect(recovered.status).toBe("connected");
        expect(recovered).not.toHaveProperty("encryptedAccessToken");
        expect(MockSocialAccount._docs.size).toBe(1);
      } finally {
        MockSocialAccount.findOne = originalFindOne;
      }
    });
  });

  describe("Workspace isolation (list, get, refresh, health, disconnect)", () => {
    test("should strictly isolate accounts by workspace and prevent cross-workspace IDOR", async () => {
      const workspaceA = new mongoose.Types.ObjectId();
      const workspaceB = new mongoose.Types.ObjectId();

      const connA = await connectSandboxAccount({
        workspaceId: workspaceA,
        accountId: "sandbox_acc_1",
      });
      const connB = await connectSandboxAccount({
        workspaceId: workspaceB,
        accountId: "sandbox_acc_2",
      });

      const listA = await service.listWorkspaceAccounts({
        workspaceId: workspaceA,
      });
      expect(listA).toHaveLength(1);
      expect(listA[0]._id.toString()).toBe(connA.connected._id.toString());
      expect(listA[0]).not.toHaveProperty("encryptedAccessToken");

      const listAFiltered = await service.listWorkspaceAccounts({
        workspaceId: workspaceA,
        platform: "sandbox",
        status: "connected",
      });
      expect(listAFiltered).toHaveLength(1);

      const fetchedA = await service.getWorkspaceAccount({
        workspaceId: workspaceA,
        accountId: connA.connected._id,
      });
      expect(fetchedA._id.toString()).toBe(connA.connected._id.toString());

      // Workspace B cannot view, refresh, health-check, disconnect, or read token for Workspace A's account
      await expect(
        service.getWorkspaceAccount({
          workspaceId: workspaceB,
          accountId: connA.connected._id,
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.ACCOUNT_NOT_FOUND,
        statusCode: 404,
      });

      await expect(
        service.refreshAccountToken({
          workspaceId: workspaceB,
          accountId: connA.connected._id,
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.ACCOUNT_NOT_FOUND });

      await expect(
        service.checkAccountHealth({
          workspaceId: workspaceB,
          accountId: connA.connected._id,
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.ACCOUNT_NOT_FOUND });

      await expect(
        service.disconnectAccount({
          workspaceId: workspaceB,
          accountId: connA.connected._id,
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.ACCOUNT_NOT_FOUND });

      await expect(
        service.getValidAccessToken({
          workspaceId: workspaceB,
          accountId: connA.connected._id,
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.ACCOUNT_NOT_FOUND });

      // Workspace B's own account remains intact
      const fetchedB = await service.getWorkspaceAccount({
        workspaceId: workspaceB,
        accountId: connB.connected._id,
      });
      expect(fetchedB.platformAccountId).toBe("sandbox_acc_2");
    });
  });

  describe("refreshAccountToken() — rotation, single-flight concurrency, and persistence failure", () => {
    test("should refresh tokens, persist newly encrypted credentials, and coalesce concurrent refreshes", async () => {
      const { workspaceId, connected } = await connectSandboxAccount();
      const storedBefore = MockSocialAccount._docs.get(connected._id.toString());
      const oldAccessCipher = storedBefore.encryptedAccessToken;
      const oldRefreshCipher = storedBefore.encryptedRefreshToken;

      const refreshSpy = jest.spyOn(sandboxAdapter, "refreshAccessToken");

      currentTime += 30 * 60 * 1000;

      // Fire 3 concurrent refreshes for the same account
      const [r1, r2, r3] = await Promise.all([
        service.refreshAccountToken({
          workspaceId,
          accountId: connected._id,
        }),
        service.refreshAccountToken({
          workspaceId,
          accountId: connected._id,
        }),
        service.refreshAccountToken({
          workspaceId,
          accountId: connected._id,
        }),
      ]);

      // Single-flight coalescing ensures adapter.refreshAccessToken was called ONCE
      expect(refreshSpy).toHaveBeenCalledTimes(1);
      expect(r1.status).toBe("connected");
      expect(r2._id.toString()).toBe(r1._id.toString());
      expect(r3._id.toString()).toBe(r1._id.toString());
      expect(r1).not.toHaveProperty("encryptedAccessToken");

      const storedAfter = MockSocialAccount._docs.get(connected._id.toString());
      expect(storedAfter.encryptedAccessToken).not.toBe(oldAccessCipher);
      expect(storedAfter.encryptedRefreshToken).not.toBe(oldRefreshCipher);

      // Rotated token is healthy (replay protection was NOT triggered)
      const { health } = await service.checkAccountHealth({
        workspaceId,
        accountId: connected._id,
      });
      expect(health.healthy).toBe(true);
      expect(health.status).toBe("connected");
    });

    test("should safely handle post-rotation DB persistence failure, clear stale tokens, and prevent reuse of old refresh token", async () => {
      const { workspaceId, connected } = await connectSandboxAccount();
      const refreshSpy = jest.spyOn(sandboxAdapter, "refreshAccessToken");

      // Simulate MongoDB failing on account.save() AFTER provider rotated tokens
      MockSocialAccount._nextSaveError = new Error("MongoDB write failure");

      await expect(
        service.refreshAccountToken({
          workspaceId,
          accountId: connected._id,
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.TOKEN_PERSISTENCE_FAILED,
        statusCode: 500,
        retryable: false,
      });

      // Must NOT retry the old refresh token
      expect(refreshSpy).toHaveBeenCalledTimes(1);

      // Best-effort updateOne flagged account as error AND cleared stale tokens/expiry
      const stored = MockSocialAccount._docs.get(connected._id.toString());
      expect(stored.status).toBe("error");
      expect(stored.lastError).toBe(
        SAFE_ERROR_MESSAGES[ERROR_CODES.TOKEN_PERSISTENCE_FAILED]
      );
      expect(stored.encryptedAccessToken).toBeNull();
      expect(stored.encryptedRefreshToken).toBeNull();
      expect(stored.tokenExpiresAt).toBeNull();

      // A second refresh attempt must fail safely WITHOUT reusing the old refresh token
      await expect(
        service.refreshAccountToken({
          workspaceId,
          accountId: connected._id,
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.TOKEN_PERSISTENCE_FAILED,
        statusCode: 500,
        retryable: false,
      });
      expect(refreshSpy).toHaveBeenCalledTimes(1);

      // getValidAccessToken must also reject cleanly without returning stale credentials
      await expect(
        service.getValidAccessToken({
          workspaceId,
          accountId: connected._id,
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.TOKEN_PERSISTENCE_FAILED,
        statusCode: 500,
        retryable: false,
      });
      expect(refreshSpy).toHaveBeenCalledTimes(1);
    });

    test("should preserve existing refresh token when provider refresh omits a new refresh token", async () => {
      class NonRotatingAdapter extends BasePlatformAdapter {
        constructor() {
          super({ platform: "x", requiredEnvVars: [] });
        }
        async getAuthorizationUrl({ state, redirectUri }) {
          return normalizeAuthorizationUrlResult({
            authorizationUrl: `https://x.example.com/oauth?state=${state}&redirect_uri=${encodeURIComponent(redirectUri)}`,
            scopes: ["tweet.read"],
            usesPkce: false,
          });
        }
        async exchangeCodeForTokens() {
          return normalizeTokenExchangeResult({
            accessToken: "x_initial_access_token",
            refreshToken: "x_persistent_refresh_token",
            expiresAt: new Date(currentTime + 3600 * 1000),
            scopes: ["tweet.read"],
          });
        }
        async fetchAccountProfile() {
          return normalizeAccountProfileResult({
            platformAccountId: "x_acc_99",
            accountName: "OmniPost X",
            accountType: "personal",
            isMock: false,
          });
        }
        async refreshAccessToken() {
          // Omit refreshToken intentionally (non-rotating provider)
          return normalizeTokenRefreshResult({
            accessToken: "x_rotated_access_token_only",
            expiresAt: new Date(currentTime + 7200 * 1000),
          });
        }
        async checkHealth() {
          return normalizeHealthCheckResult({
            healthy: true,
            status: "connected",
          });
        }
        getCapabilities() {
          return createPlatformCapabilities({
            platform: "x",
            displayName: "X",
            isSandbox: false,
            oauth: {
              requiresPkce: false,
              supportsRefreshToken: true,
              supportsTokenRevocation: false,
              supportsMultipleAccounts: false,
            },
            health: { supportsHealthCheck: true },
          });
        }
      }

      registry.register(new NonRotatingAdapter());

      const userId = new mongoose.Types.ObjectId();
      const workspaceId = new mongoose.Types.ObjectId();
      const init = await service.initiateConnection({
        userId,
        workspaceId,
        platform: "x",
      });
      const connected = await service.completeOAuthCallback({
        platform: "x",
        code: "x_auth_code",
        state: init.state,
      });

      const storedBefore = MockSocialAccount._docs.get(connected._id.toString());
      const originalAccessCipher = storedBefore.encryptedAccessToken;
      const originalRefreshCipher = storedBefore.encryptedRefreshToken;

      const refreshed = await service.refreshAccountToken({
        workspaceId,
        accountId: connected._id,
      });

      expect(refreshed.status).toBe("connected");
      const storedAfter = MockSocialAccount._docs.get(connected._id.toString());
      expect(storedAfter.encryptedAccessToken).not.toBe(originalAccessCipher);
      expect(storedAfter.encryptedRefreshToken).toBe(originalRefreshCipher);

      const { accessToken } = await service.getValidAccessToken({
        workspaceId,
        accountId: connected._id,
      });
      expect(accessToken).toBe("x_rotated_access_token_only");
    });

    test("should transition account to error with safe lastError on PROVIDER_AUTH_FAILED and INSUFFICIENT_SCOPES refresh failures", async () => {
      const { workspaceId, connected } = await connectSandboxAccount();

      // 1. HTTP 401 -> PROVIDER_AUTH_FAILED -> status: "error"
      jest
        .spyOn(sandboxAdapter, "refreshAccessToken")
        .mockRejectedValueOnce({
          response: {
            status: 401,
            data: { message: "Unauthorized Bearer ya29.RAW_SECRET_401" },
          },
        });

      await expect(
        service.refreshAccountToken({
          workspaceId,
          accountId: connected._id,
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.PROVIDER_AUTH_FAILED,
        statusCode: 401,
      });

      let stored = MockSocialAccount._docs.get(connected._id.toString());
      expect(stored.status).toBe("error");
      expect(stored.lastError).toBe(
        SAFE_ERROR_MESSAGES[ERROR_CODES.PROVIDER_AUTH_FAILED]
      );
      expect(stored.lastError).not.toContain("RAW_SECRET_401");

      // 2. insufficient_scope -> INSUFFICIENT_SCOPES -> status: "error"
      stored.status = "connected";
      stored.lastError = null;

      jest
        .spyOn(sandboxAdapter, "refreshAccessToken")
        .mockRejectedValueOnce({
          response: {
            status: 403,
            data: {
              error: "insufficient_scope",
              message: "Raw scope leak SECRET_403",
            },
          },
        });

      await expect(
        service.refreshAccountToken({
          workspaceId,
          accountId: connected._id,
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.INSUFFICIENT_SCOPES,
        statusCode: 403,
      });

      stored = MockSocialAccount._docs.get(connected._id.toString());
      expect(stored.status).toBe("error");
      expect(stored.lastError).toBe(
        SAFE_ERROR_MESSAGES[ERROR_CODES.INSUFFICIENT_SCOPES]
      );
      expect(stored.lastError).not.toContain("SECRET_403");
    });

    test("should mark account expired with safe lastError when token decryption fails inside refreshAccountToken", async () => {
      const { workspaceId, connected } = await connectSandboxAccount();

      // Simulate corrupted ciphertext stored in DB
      const stored = MockSocialAccount._docs.get(connected._id.toString());
      stored.encryptedRefreshToken =
        "v1:00112233445566778899aabb:00112233445566778899aabbccddeeff:deadbeef";

      await expect(
        service.refreshAccountToken({
          workspaceId,
          accountId: connected._id,
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.TOKEN_EXPIRED });

      const updated = MockSocialAccount._docs.get(connected._id.toString());
      expect(updated.status).toBe("expired");
      expect(updated.lastError).toBe(
        SAFE_ERROR_MESSAGES[ERROR_CODES.TOKEN_EXPIRED]
      );
    });

    test("should preserve existing valid tokens on transient refresh error and mark revoked on fatal refresh error", async () => {
      const { workspaceId, connected } = await connectSandboxAccount();
      const storedBefore = MockSocialAccount._docs.get(connected._id.toString());
      const originalAccessCipher = storedBefore.encryptedAccessToken;

      // Transient 429 rate limit must NOT corrupt status or tokens
      const transientSpy = jest
        .spyOn(sandboxAdapter, "refreshAccessToken")
        .mockRejectedValueOnce({
          response: {
            status: 429,
            data: { message: "rate limit with secret_token_xyz" },
          },
        });

      await expect(
        service.refreshAccountToken({
          workspaceId,
          accountId: connected._id,
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.RATE_LIMITED,
        retryable: true,
      });

      const storedAfterTransient = MockSocialAccount._docs.get(
        connected._id.toString()
      );
      expect(storedAfterTransient.status).toBe("connected");
      expect(storedAfterTransient.encryptedAccessToken).toBe(
        originalAccessCipher
      );

      transientSpy.mockRestore();

      // Fatal revocation transitions status to "revoked" with safe lastError
      jest
        .spyOn(sandboxAdapter, "refreshAccessToken")
        .mockRejectedValueOnce({ oauthError: "revoked_token" });

      await expect(
        service.refreshAccountToken({
          workspaceId,
          accountId: connected._id,
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.TOKEN_REVOKED });

      const storedAfterRevoked = MockSocialAccount._docs.get(
        connected._id.toString()
      );
      expect(storedAfterRevoked.status).toBe("revoked");
      expect(storedAfterRevoked.lastError).toBe(
        SAFE_ERROR_MESSAGES[ERROR_CODES.TOKEN_REVOKED]
      );
    });
  });

  describe("checkAccountHealth(), disconnectAccount(), and getValidAccessToken()", () => {
    test("should persist safe predefined health errors and never store raw provider messages in lastError", async () => {
      const { workspaceId, connected } = await connectSandboxAccount();

      // Advance past expiry
      currentTime += 61 * 60 * 1000;
      const expiredRes = await service.checkAccountHealth({
        workspaceId,
        accountId: connected._id,
      });

      expect(expiredRes.health.healthy).toBe(false);
      expect(expiredRes.health.status).toBe("expired");
      expect(expiredRes.account.status).toBe("expired");
      expect(expiredRes.account.lastError).toBe(
        SAFE_ERROR_MESSAGES[ERROR_CODES.TOKEN_EXPIRED]
      );

      // Even if a provider throws a raw error containing secrets, lastError must only store safe message
      jest.spyOn(sandboxAdapter, "checkHealth").mockRejectedValueOnce(
        Object.assign(
          new Error("Upstream failure Bearer ya29.LEAKED_HEALTH_SECRET"),
          { status: 502 }
        )
      );

      const errorRes = await service.checkAccountHealth({
        workspaceId,
        accountId: connected._id,
      });

      expect(errorRes.health.healthy).toBe(false);
      expect(errorRes.health.status).toBe("error");
      expect(errorRes.account.lastError).toBe(
        SAFE_ERROR_MESSAGES[ERROR_CODES.PROVIDER_UNAVAILABLE]
      );
      expect(errorRes.account.lastError).not.toContain("LEAKED_HEALTH_SECRET");
    });

    test("should revoke remote tokens, clear encrypted credentials, and soft-disconnect cleanly", async () => {
      const { workspaceId, connected } = await connectSandboxAccount();

      const res = await service.disconnectAccount({
        workspaceId,
        accountId: connected._id,
      });

      expect(res.remoteRevoked).toBe(true);
      expect(res.account.status).toBe("disconnected");
      expect(res.account).not.toHaveProperty("encryptedAccessToken");

      const stored = MockSocialAccount._docs.get(connected._id.toString());
      expect(stored.encryptedAccessToken).toBeNull();
      expect(stored.encryptedRefreshToken).toBeNull();
      expect(stored.tokenExpiresAt).toBeNull();
      expect(stored.status).toBe("disconnected");

      // Refresh and getValidAccessToken must reject disconnected account with ACCOUNT_DISCONNECTED (409)
      await expect(
        service.refreshAccountToken({
          workspaceId,
          accountId: connected._id,
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.ACCOUNT_DISCONNECTED,
        statusCode: 409,
      });

      await expect(
        service.getValidAccessToken({
          workspaceId,
          accountId: connected._id,
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.ACCOUNT_DISCONNECTED,
        statusCode: 409,
      });

      // Health check on disconnected account succeeds safely without provider call
      const disconnectedHealth = await service.checkAccountHealth({
        workspaceId,
        accountId: connected._id,
      });
      expect(disconnectedHealth.health.status).toBe("disconnected");
      expect(disconnectedHealth.health.errorCode).toBe(
        ERROR_CODES.ACCOUNT_DISCONNECTED
      );
    });

    test("should still complete local soft-disconnect even if remote token revocation fails", async () => {
      const { workspaceId, connected } = await connectSandboxAccount();

      jest
        .spyOn(sandboxAdapter, "revokeToken")
        .mockRejectedValueOnce(new Error("Provider timeout"));

      const res = await service.disconnectAccount({
        workspaceId,
        accountId: connected._id,
      });

      expect(res.remoteRevoked).toBe(false);
      expect(res.account.status).toBe("disconnected");

      const stored = MockSocialAccount._docs.get(connected._id.toString());
      expect(stored.encryptedAccessToken).toBeNull();
      expect(stored.encryptedRefreshToken).toBeNull();
    });

    test("should return valid decrypted access token internally and auto-refresh when within buffer", async () => {
      const { workspaceId, connected } = await connectSandboxAccount();

      const first = await service.getValidAccessToken({
        workspaceId,
        accountId: connected._id,
      });
      expect(first.accessToken).toMatch(/^sbx_at_[0-9a-f]{64}$/);
      expect(first.platform).toBe("sandbox");
      expect(first.platformAccountId).toBe("sandbox_acc_1");

      // Advance into the 5-minute refresh buffer (57 min elapsed of 60 min TTL)
      currentTime += 57 * 60 * 1000;

      const refreshed = await service.getValidAccessToken({
        workspaceId,
        accountId: connected._id,
      });
      expect(refreshed.accessToken).toMatch(/^sbx_at_[0-9a-f]{64}$/);
      expect(refreshed.accessToken).not.toBe(first.accessToken);
    });

    test("should handle expired accounts when tokenExpiresAt is null (refresh if supported, reject with TOKEN_EXPIRED otherwise)", async () => {
      // Case A: Account marked expired with tokenExpiresAt: null and supported refresh -> must refresh, never return old token
      const { workspaceId, connected } = await connectSandboxAccount();
      const initial = await service.getValidAccessToken({
        workspaceId,
        accountId: connected._id,
      });

      const stored = MockSocialAccount._docs.get(connected._id.toString());
      stored.status = "expired";
      stored.tokenExpiresAt = null;

      const refreshed = await service.getValidAccessToken({
        workspaceId,
        accountId: connected._id,
      });
      expect(refreshed.accessToken).toMatch(/^sbx_at_[0-9a-f]{64}$/);
      expect(refreshed.accessToken).not.toBe(initial.accessToken);

      // Case B: Account marked expired with tokenExpiresAt: null and NO refresh token -> must reject with TOKEN_EXPIRED
      const storedAfter = MockSocialAccount._docs.get(connected._id.toString());
      storedAfter.status = "expired";
      storedAfter.tokenExpiresAt = null;
      storedAfter.encryptedRefreshToken = null;

      await expect(
        service.getValidAccessToken({
          workspaceId,
          accountId: connected._id,
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.TOKEN_EXPIRED,
        statusCode: 401,
      });
    });

    test("should wrap MongoDB/Mongoose persistence failures into safe IntegrationError on reconnect, health-check, and disconnect", async () => {
      const { workspaceId, connected } = await connectSandboxAccount();

      // Health check save failure must not expose raw DB message
      MockSocialAccount._nextSaveError = new Error(
        "MongoServerError: internal topology secret_db_host"
      );
      let thrownHealth;
      try {
        await service.checkAccountHealth({
          workspaceId,
          accountId: connected._id,
        });
      } catch (err) {
        thrownHealth = err;
      }
      expect(thrownHealth).toBeInstanceOf(IntegrationError);
      expect(thrownHealth.code).toBe(ERROR_CODES.PROVIDER_ERROR);
      expect(JSON.stringify(thrownHealth.toSafeJSON())).not.toContain(
        "secret_db_host"
      );

      // Disconnect save failure must not expose raw DB message
      MockSocialAccount._nextSaveError = new Error(
        "MongoServerError: internal secret_disconnect_err"
      );
      let thrownDisconnect;
      try {
        await service.disconnectAccount({
          workspaceId,
          accountId: connected._id,
        });
      } catch (err) {
        thrownDisconnect = err;
      }
      expect(thrownDisconnect).toBeInstanceOf(IntegrationError);
      expect(thrownDisconnect.code).toBe(ERROR_CODES.PROVIDER_ERROR);
      expect(JSON.stringify(thrownDisconnect.toSafeJSON())).not.toContain(
        "secret_disconnect_err"
      );
    });
  });

  describe("getAccountsByIds()", () => {
    test("should export MAX_ACCOUNT_BATCH_SIZE = 100 and expose getAccountsByIds on factory and default exports", () => {
      expect(MAX_ACCOUNT_BATCH_SIZE).toBe(100);
      expect(typeof service.getAccountsByIds).toBe("function");
      expect(typeof defaultGetAccountsByIds).toBe("function");
    });

    test("should retrieve multiple workspace-owned accounts in first-seen request order across statuses", async () => {
      const workspaceId = new mongoose.Types.ObjectId();

      const { connected: acc1 } = await connectSandboxAccount({
        workspaceId,
        accountId: "sandbox_acc_1",
      });
      currentTime += 1000;
      const { connected: acc2 } = await connectSandboxAccount({
        workspaceId,
        accountId: "sandbox_acc_2",
      });

      // Disconnect acc1 to confirm accounts of all workspace statuses are retrievable
      await service.disconnectAccount({
        workspaceId,
        accountId: acc1._id,
      });

      // Request in reverse order with mixed ObjectId and string inputs
      const results = await service.getAccountsByIds({
        workspaceId,
        accountIds: [acc2._id.toString(), new mongoose.Types.ObjectId(acc1._id)],
      });

      expect(results).toHaveLength(2);
      expect(results[0]._id.toString()).toBe(acc2._id.toString());
      expect(results[0].status).toBe("connected");
      expect(results[1]._id.toString()).toBe(acc1._id.toString());
      expect(results[1].status).toBe("disconnected");
    });

    test("should deduplicate repeated IDs (exact, mixed-case hex, and ObjectId/string) while preserving first-seen order", async () => {
      const workspaceId = new mongoose.Types.ObjectId();

      const { connected: acc1 } = await connectSandboxAccount({
        workspaceId,
        accountId: "sandbox_acc_1",
      });
      const { connected: acc2 } = await connectSandboxAccount({
        workspaceId,
        accountId: "sandbox_acc_2",
      });

      const id1 = acc1._id.toString();
      const id2 = acc2._id.toString();
      const findSpy = jest.spyOn(MockSocialAccount, "find");

      const results = await service.getAccountsByIds({
        workspaceId,
        accountIds: [
          id2,
          id1.toUpperCase(),
          new mongoose.Types.ObjectId(id2),
          id1,
          id2.toUpperCase(),
        ],
      });

      expect(findSpy).toHaveBeenCalledTimes(1);
      expect(findSpy).toHaveBeenCalledWith({
        _id: { $in: [id2.toLowerCase(), id1.toLowerCase()] },
        workspaceId,
      });
      expect(results).toHaveLength(2);
      expect(results[0]._id.toString()).toBe(id2);
      expect(results[1]._id.toString()).toBe(id1);
    });

    test("should return [] for an empty accountIds array without querying the database", async () => {
      const workspaceId = new mongoose.Types.ObjectId();
      const findSpy = jest.spyOn(MockSocialAccount, "find");

      const results = await service.getAccountsByIds({
        workspaceId,
        accountIds: [],
      });

      expect(results).toEqual([]);
      expect(findSpy).not.toHaveBeenCalled();
    });

    test("should strictly enforce workspace isolation and omit other-workspace and nonexistent IDs", async () => {
      const workspaceA = new mongoose.Types.ObjectId();
      const workspaceB = new mongoose.Types.ObjectId();
      const nonExistentId = new mongoose.Types.ObjectId().toString();

      const { connected: accA } = await connectSandboxAccount({
        workspaceId: workspaceA,
        accountId: "sandbox_acc_1",
      });
      const { connected: accB } = await connectSandboxAccount({
        workspaceId: workspaceB,
        accountId: "sandbox_acc_1",
      });

      // Mixed query from Workspace A must return only accA
      const mixedResults = await service.getAccountsByIds({
        workspaceId: workspaceA,
        accountIds: [nonExistentId, accB._id.toString(), accA._id.toString()],
      });

      expect(mixedResults).toHaveLength(1);
      expect(mixedResults[0]._id.toString()).toBe(accA._id.toString());
      expect(mixedResults[0].workspaceId.toString()).toBe(workspaceA.toString());

      // Querying only Workspace B's account from Workspace A returns []
      const foreignOnlyResults = await service.getAccountsByIds({
        workspaceId: workspaceA,
        accountIds: [accB._id.toString()],
      });

      expect(foreignOnlyResults).toEqual([]);
    });

    test("should reject malformed workspaceId and invalid accountIds before querying the database", async () => {
      const validWorkspaceId = new mongoose.Types.ObjectId();
      const validAccountId = new mongoose.Types.ObjectId().toString();
      const findSpy = jest.spyOn(MockSocialAccount, "find");

      // Invalid workspaceId values
      for (const badWorkspaceId of [
        undefined,
        null,
        "",
        "not-an-objectid",
        { $ne: null },
      ]) {
        await expect(
          service.getAccountsByIds({
            workspaceId: badWorkspaceId,
            accountIds: [validAccountId],
          })
        ).rejects.toMatchObject({
          code: ERROR_CODES.VALIDATION_ERROR,
          statusCode: 400,
        });
      }

      // Non-array accountIds values
      for (const badContainer of [
        undefined,
        null,
        validAccountId,
        { $ne: null },
        123,
      ]) {
        await expect(
          service.getAccountsByIds({
            workspaceId: validWorkspaceId,
            accountIds: badContainer,
          })
        ).rejects.toMatchObject({
          code: ERROR_CODES.VALIDATION_ERROR,
          statusCode: 400,
        });
      }

      // Invalid elements inside accountIds array
      for (const badElement of [
        "",
        "invalid-id",
        ` ${validAccountId} `,
        null,
        undefined,
        [validAccountId],
        { $ne: null },
      ]) {
        await expect(
          service.getAccountsByIds({
            workspaceId: validWorkspaceId,
            accountIds: [validAccountId, badElement],
          })
        ).rejects.toMatchObject({
          code: ERROR_CODES.VALIDATION_ERROR,
          statusCode: 400,
        });
      }

      expect(findSpy).not.toHaveBeenCalled();
    });

    test("should reject oversized batches exceeding MAX_ACCOUNT_BATCH_SIZE before querying the database and allow exact limit", async () => {
      const workspaceId = new mongoose.Types.ObjectId();
      const findSpy = jest.spyOn(MockSocialAccount, "find");

      const oversized = Array.from(
        { length: MAX_ACCOUNT_BATCH_SIZE + 1 },
        () => new mongoose.Types.ObjectId().toString()
      );

      await expect(
        service.getAccountsByIds({
          workspaceId,
          accountIds: oversized,
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.VALIDATION_ERROR,
        statusCode: 400,
      });

      expect(findSpy).not.toHaveBeenCalled();

      // Exact limit (100) is permitted
      const exactBatch = oversized.slice(0, MAX_ACCOUNT_BATCH_SIZE);
      const result = await service.getAccountsByIds({
        workspaceId,
        accountIds: exactBatch,
      });

      expect(result).toEqual([]);
      expect(findSpy).toHaveBeenCalledTimes(1);
    });

    test("should never expose encrypted tokens, plaintext tokens, or __v in returned accounts", async () => {
      const workspaceId = new mongoose.Types.ObjectId();
      const { connected } = await connectSandboxAccount({
        workspaceId,
        accountId: "sandbox_acc_1",
      });

      // Confirm underlying DB record genuinely stores encrypted tokens
      const stored = MockSocialAccount._docs.get(connected._id.toString());
      expect(stored.encryptedAccessToken).toMatch(/^v1:/);
      expect(stored.encryptedRefreshToken).toMatch(/^v1:/);

      const results = await service.getAccountsByIds({
        workspaceId,
        accountIds: [connected._id.toString()],
      });

      expect(results).toHaveLength(1);
      const account = results[0];
      expect(account).not.toHaveProperty("encryptedAccessToken");
      expect(account).not.toHaveProperty("encryptedRefreshToken");
      expect(account).not.toHaveProperty("accessToken");
      expect(account).not.toHaveProperty("refreshToken");
      expect(account).not.toHaveProperty("__v");

      const serialized = JSON.stringify(results);
      expect(serialized).not.toContain("v1:");
      expect(serialized).not.toContain("sbx_at_");
      expect(serialized).not.toContain("sbx_rt_");
    });
  });

  describe("validateTargetAccounts()", () => {
    async function seedWorkspaceAccount({
      workspaceId,
      userId = new mongoose.Types.ObjectId(),
      platform = "sandbox",
      platformAccountId = `acc_${crypto.randomBytes(6).toString("hex")}`,
      accountName = "Test Social Account",
      status = "connected",
      tokenExpiresAt = new Date(currentTime + 60 * 60 * 1000),
      lastError = null,
      withTokens = true,
    }) {
      const doc = new MockSocialAccount({
        workspaceId,
        connectedBy: userId,
        platform,
        platformAccountId,
        accountName,
        accountType: platform === "sandbox" ? "sandbox" : "page",
        status,
        tokenExpiresAt,
        lastError,
        isMock: platform === "sandbox",
      });

      if (withTokens) {
        doc.setTokens({
          accessToken: `sbx_at_${crypto.randomBytes(16).toString("hex")}`,
          refreshToken: `sbx_rt_${crypto.randomBytes(16).toString("hex")}`,
        });
      }

      await doc.save();
      return doc.toJSON();
    }

    function createCustomTestAdapter({
      platform,
      requiredEnvVars = [],
      supportsRefreshToken = false,
      supportsPublishing = undefined,
    }) {
      const baseCaps = createPlatformCapabilities({
        platform,
        displayName: platform.toUpperCase(),
        isSandbox: false,
        oauth: {
          requiresPkce: false,
          supportsRefreshToken,
          supportsTokenRevocation: false,
          supportsMultipleAccounts: false,
        },
        health: {
          supportsHealthCheck: true,
        },
      });

      const capabilities =
        supportsPublishing === undefined
          ? baseCaps
          : Object.freeze({
              ...baseCaps,
              publishing: Object.freeze({
                ...baseCaps.publishing,
                supportsPublishing,
              }),
            });

      class CustomAdapter extends BasePlatformAdapter {
        constructor() {
          super({ platform, requiredEnvVars });
        }
        async getAuthorizationUrl() {
          return normalizeAuthorizationUrlResult({
            authorizationUrl: `https://${platform}.example.com/oauth`,
          });
        }
        async exchangeCodeForTokens() {
          return normalizeTokenExchangeResult({ accessToken: "tok" });
        }
        async fetchAccountProfile() {
          return normalizeAccountProfileResult({
            platformAccountId: "ext_1",
            accountName: "Ext",
          });
        }
        async checkHealth() {
          return normalizeHealthCheckResult({
            healthy: true,
            status: "connected",
          });
        }
        getCapabilities() {
          return capabilities;
        }
      }

      if (supportsRefreshToken) {
        CustomAdapter.prototype.refreshAccessToken = async function () {
          return normalizeTokenRefreshResult({ accessToken: "tok2" });
        };
      }

      return new CustomAdapter();
    }

    test("should expose validateTargetAccounts on factory instances and default module exports", () => {
      expect(typeof service.validateTargetAccounts).toBe("function");
      expect(typeof defaultValidateTargetAccounts).toBe("function");
    });

    test("should validate connected and expiring Sandbox accounts in first-seen order", async () => {
      const workspaceId = new mongoose.Types.ObjectId();

      const { connected: acc1 } = await connectSandboxAccount({
        workspaceId,
        accountId: "sandbox_acc_1",
      });
      const { connected: acc2 } = await connectSandboxAccount({
        workspaceId,
        accountId: "sandbox_acc_2",
      });

      // Mark acc2 as expiring (still publishable)
      MockSocialAccount._docs.get(acc2._id.toString()).status = "expiring";

      const result = await service.validateTargetAccounts({
        workspaceId,
        accountIds: [acc2._id.toString(), acc1._id.toString()],
      });

      expect(result.valid).toBe(true);
      expect(result.requestedCount).toBe(2);
      expect(result.invalidAccounts).toEqual([]);
      expect(result.validAccounts).toHaveLength(2);
      expect(result.validAccounts[0]._id.toString()).toBe(acc2._id.toString());
      expect(result.validAccounts[0].status).toBe("expiring");
      expect(result.validAccounts[1]._id.toString()).toBe(acc1._id.toString());
      expect(result.validAccounts[1].status).toBe("connected");
    });

    test("should classify mixed valid and invalid batches with exact safe error codes and never infer TOKEN_PERSISTENCE_FAILED from lastError text", async () => {
      const workspaceA = new mongoose.Types.ObjectId();
      const workspaceB = new mongoose.Types.ObjectId();
      const missingId = new mongoose.Types.ObjectId().toString();

      const validConnected = await seedWorkspaceAccount({
        workspaceId: workspaceA,
        status: "connected",
      });
      const disconnected = await seedWorkspaceAccount({
        workspaceId: workspaceA,
        status: "disconnected",
        withTokens: false,
      });
      const revoked = await seedWorkspaceAccount({
        workspaceId: workspaceA,
        status: "revoked",
      });
      const expired = await seedWorkspaceAccount({
        workspaceId: workspaceA,
        status: "expired",
      });
      const errorWithPersistenceText = await seedWorkspaceAccount({
        workspaceId: workspaceA,
        status: "error",
        // Even if lastError matches TOKEN_PERSISTENCE_FAILED text, must default to PROVIDER_ERROR
        lastError: SAFE_ERROR_MESSAGES[ERROR_CODES.TOKEN_PERSISTENCE_FAILED],
      });
      const foreignAccount = await seedWorkspaceAccount({
        workspaceId: workspaceB,
        platform: "facebook",
        status: "connected",
      });

      const result = await service.validateTargetAccounts({
        workspaceId: workspaceA,
        accountIds: [
          disconnected._id.toString(),
          validConnected._id.toString(),
          revoked._id.toString(),
          missingId,
          expired._id.toString(),
          foreignAccount._id.toString(),
          errorWithPersistenceText._id.toString(),
        ],
      });

      expect(result.valid).toBe(false);
      expect(result.requestedCount).toBe(7);
      expect(result.validAccounts).toHaveLength(1);
      expect(result.validAccounts[0]._id.toString()).toBe(
        validConnected._id.toString()
      );

      expect(result.invalidAccounts).toEqual([
        {
          accountId: disconnected._id.toString(),
          reason: ERROR_CODES.ACCOUNT_DISCONNECTED,
          message: SAFE_ERROR_MESSAGES[ERROR_CODES.ACCOUNT_DISCONNECTED],
          status: "disconnected",
          platform: "sandbox",
        },
        {
          accountId: revoked._id.toString(),
          reason: ERROR_CODES.TOKEN_REVOKED,
          message: SAFE_ERROR_MESSAGES[ERROR_CODES.TOKEN_REVOKED],
          status: "revoked",
          platform: "sandbox",
        },
        {
          accountId: missingId,
          reason: ERROR_CODES.ACCOUNT_NOT_FOUND,
          message: SAFE_ERROR_MESSAGES[ERROR_CODES.ACCOUNT_NOT_FOUND],
          status: null,
          platform: null,
        },
        {
          accountId: expired._id.toString(),
          reason: ERROR_CODES.TOKEN_EXPIRED,
          message: SAFE_ERROR_MESSAGES[ERROR_CODES.TOKEN_EXPIRED],
          status: "expired",
          platform: "sandbox",
        },
        {
          accountId: foreignAccount._id.toString(),
          reason: ERROR_CODES.ACCOUNT_NOT_FOUND,
          message: SAFE_ERROR_MESSAGES[ERROR_CODES.ACCOUNT_NOT_FOUND],
          status: null,
          platform: null,
        },
        {
          accountId: errorWithPersistenceText._id.toString(),
          reason: ERROR_CODES.PROVIDER_ERROR,
          message: SAFE_ERROR_MESSAGES[ERROR_CODES.PROVIDER_ERROR],
          status: "error",
          platform: "sandbox",
        },
      ]);
    });

    test("should produce identical ACCOUNT_NOT_FOUND responses with null status and platform for missing and foreign-workspace accounts", async () => {
      const workspaceA = new mongoose.Types.ObjectId();
      const workspaceB = new mongoose.Types.ObjectId();
      const missingId = new mongoose.Types.ObjectId().toString();

      const foreign = await seedWorkspaceAccount({
        workspaceId: workspaceB,
        platform: "linkedin",
        status: "revoked",
      });

      const result = await service.validateTargetAccounts({
        workspaceId: workspaceA,
        accountIds: [missingId, foreign._id.toString()],
      });

      expect(result.valid).toBe(false);
      expect(result.validAccounts).toEqual([]);
      expect(result.invalidAccounts).toHaveLength(2);

      const [missingEntry, foreignEntry] = result.invalidAccounts;
      expect(missingEntry).toEqual({
        accountId: missingId,
        reason: ERROR_CODES.ACCOUNT_NOT_FOUND,
        message: SAFE_ERROR_MESSAGES[ERROR_CODES.ACCOUNT_NOT_FOUND],
        status: null,
        platform: null,
      });
      expect(foreignEntry).toEqual({
        accountId: foreign._id.toString(),
        reason: ERROR_CODES.ACCOUNT_NOT_FOUND,
        message: SAFE_ERROR_MESSAGES[ERROR_CODES.ACCOUNT_NOT_FOUND],
        status: null,
        platform: null,
      });
    });

    test("should accept all existing workspace-owned accounts regardless of status when requirePublishable is false", async () => {
      const workspaceA = new mongoose.Types.ObjectId();
      const workspaceB = new mongoose.Types.ObjectId();
      const missingId = new mongoose.Types.ObjectId().toString();

      const disconnected = await seedWorkspaceAccount({
        workspaceId: workspaceA,
        status: "disconnected",
        withTokens: false,
      });
      const revoked = await seedWorkspaceAccount({
        workspaceId: workspaceA,
        status: "revoked",
      });
      const expired = await seedWorkspaceAccount({
        workspaceId: workspaceA,
        status: "expired",
      });
      const errored = await seedWorkspaceAccount({
        workspaceId: workspaceA,
        status: "error",
      });
      const foreign = await seedWorkspaceAccount({
        workspaceId: workspaceB,
        status: "connected",
      });

      const okResult = await service.validateTargetAccounts({
        workspaceId: workspaceA,
        accountIds: [
          disconnected._id.toString(),
          revoked._id.toString(),
          expired._id.toString(),
          errored._id.toString(),
        ],
        requirePublishable: false,
      });

      expect(okResult.valid).toBe(true);
      expect(okResult.requestedCount).toBe(4);
      expect(okResult.validAccounts).toHaveLength(4);
      expect(okResult.invalidAccounts).toEqual([]);

      // Still rejects missing and foreign-workspace IDs when requirePublishable is false
      const mixedResult = await service.validateTargetAccounts({
        workspaceId: workspaceA,
        accountIds: [
          disconnected._id.toString(),
          missingId,
          foreign._id.toString(),
        ],
        requirePublishable: false,
      });

      expect(mixedResult.valid).toBe(false);
      expect(mixedResult.requestedCount).toBe(3);
      expect(mixedResult.validAccounts).toHaveLength(1);
      expect(mixedResult.invalidAccounts).toEqual([
        {
          accountId: missingId,
          reason: ERROR_CODES.ACCOUNT_NOT_FOUND,
          message: SAFE_ERROR_MESSAGES[ERROR_CODES.ACCOUNT_NOT_FOUND],
          status: null,
          platform: null,
        },
        {
          accountId: foreign._id.toString(),
          reason: ERROR_CODES.ACCOUNT_NOT_FOUND,
          message: SAFE_ERROR_MESSAGES[ERROR_CODES.ACCOUNT_NOT_FOUND],
          status: null,
          platform: null,
        },
      ]);
    });

    test("should deduplicate repeated IDs while preserving first-seen order and counting unique requested IDs", async () => {
      const workspaceId = new mongoose.Types.ObjectId();
      const missingId = new mongoose.Types.ObjectId().toString();

      const acc1 = await seedWorkspaceAccount({
        workspaceId,
        status: "connected",
      });
      const acc2 = await seedWorkspaceAccount({
        workspaceId,
        status: "disconnected",
        withTokens: false,
      });

      const id1 = acc1._id.toString();
      const id2 = acc2._id.toString();

      const result = await service.validateTargetAccounts({
        workspaceId,
        accountIds: [
          id2,
          id1.toUpperCase(),
          missingId.toUpperCase(),
          new mongoose.Types.ObjectId(id2),
          id1,
          missingId,
        ],
      });

      expect(result.valid).toBe(false);
      expect(result.requestedCount).toBe(3);
      expect(result.validAccounts.map((a) => a._id.toString())).toEqual([id1]);
      expect(result.invalidAccounts.map((a) => a.accountId)).toEqual([
        id2.toLowerCase(),
        missingId.toLowerCase(),
      ]);
    });

    test("should reject unregistered adapters, unconfigured adapters, and publishing capability opt-outs", async () => {
      const workspaceId = new mongoose.Types.ObjectId();

      // Register: facebook (unconfigured), instagram (configured, supportsPublishing: false)
      // Leave: x (unregistered)
      registry.register(
        createCustomTestAdapter({
          platform: "facebook",
          requiredEnvVars: ["META_APP_ID", "META_APP_SECRET"],
        })
      );
      registry.register(
        createCustomTestAdapter({
          platform: "instagram",
          requiredEnvVars: [],
          supportsPublishing: false,
        })
      );

      const unregisteredAcc = await seedWorkspaceAccount({
        workspaceId,
        platform: "x",
        status: "connected",
      });
      const unconfiguredAcc = await seedWorkspaceAccount({
        workspaceId,
        platform: "facebook",
        status: "connected",
      });
      const nonPublishableAcc = await seedWorkspaceAccount({
        workspaceId,
        platform: "instagram",
        status: "connected",
      });

      const result = await service.validateTargetAccounts({
        workspaceId,
        accountIds: [
          unregisteredAcc._id.toString(),
          unconfiguredAcc._id.toString(),
          nonPublishableAcc._id.toString(),
        ],
      });

      expect(result.valid).toBe(false);
      expect(result.validAccounts).toEqual([]);
      expect(result.invalidAccounts).toEqual([
        {
          accountId: unregisteredAcc._id.toString(),
          reason: ERROR_CODES.ADAPTER_NOT_REGISTERED,
          message: SAFE_ERROR_MESSAGES[ERROR_CODES.ADAPTER_NOT_REGISTERED],
          status: "connected",
          platform: "x",
        },
        {
          accountId: unconfiguredAcc._id.toString(),
          reason: ERROR_CODES.PROVIDER_NOT_CONFIGURED,
          message: SAFE_ERROR_MESSAGES[ERROR_CODES.PROVIDER_NOT_CONFIGURED],
          status: "connected",
          platform: "facebook",
        },
        {
          accountId: nonPublishableAcc._id.toString(),
          reason: ERROR_CODES.CAPABILITY_NOT_SUPPORTED,
          message: SAFE_ERROR_MESSAGES[ERROR_CODES.CAPABILITY_NOT_SUPPORTED],
          status: "connected",
          platform: "instagram",
        },
      ]);
    });

    test("should reject past tokenExpiresAt only when the adapter does not support refresh tokens", async () => {
      const workspaceId = new mongoose.Types.ObjectId();

      // linkedin: configured, supportsRefreshToken: false
      registry.register(
        createCustomTestAdapter({
          platform: "linkedin",
          requiredEnvVars: [],
          supportsRefreshToken: false,
        })
      );

      const pastDate = new Date(currentTime - 60 * 1000);
      const futureDate = new Date(currentTime + 60 * 60 * 1000);

      // Sandbox supportsRefreshToken: true -> past tokenExpiresAt with status "connected" remains publishable
      const refreshablePast = await seedWorkspaceAccount({
        workspaceId,
        platform: "sandbox",
        status: "connected",
        tokenExpiresAt: pastDate,
      });

      // LinkedIn supportsRefreshToken: false -> past tokenExpiresAt must be rejected with TOKEN_EXPIRED
      const nonRefreshablePast = await seedWorkspaceAccount({
        workspaceId,
        platform: "linkedin",
        status: "connected",
        tokenExpiresAt: pastDate,
      });

      // LinkedIn with future tokenExpiresAt remains valid
      const nonRefreshableFuture = await seedWorkspaceAccount({
        workspaceId,
        platform: "linkedin",
        status: "connected",
        tokenExpiresAt: futureDate,
      });

      const result = await service.validateTargetAccounts({
        workspaceId,
        accountIds: [
          refreshablePast._id.toString(),
          nonRefreshablePast._id.toString(),
          nonRefreshableFuture._id.toString(),
        ],
      });

      expect(result.valid).toBe(false);
      expect(result.requestedCount).toBe(3);
      expect(result.validAccounts.map((a) => a._id.toString())).toEqual([
        refreshablePast._id.toString(),
        nonRefreshableFuture._id.toString(),
      ]);
      expect(result.invalidAccounts).toEqual([
        {
          accountId: nonRefreshablePast._id.toString(),
          reason: ERROR_CODES.TOKEN_EXPIRED,
          message: SAFE_ERROR_MESSAGES[ERROR_CODES.TOKEN_EXPIRED],
          status: "connected",
          platform: "linkedin",
        },
      ]);
    });

    test("should reject empty accountIds, invalid arguments, non-boolean requirePublishable, and oversized batches before querying the database", async () => {
      const validWorkspaceId = new mongoose.Types.ObjectId();
      const validAccountId = new mongoose.Types.ObjectId().toString();
      const findSpy = jest.spyOn(MockSocialAccount, "find");

      // Non-boolean requirePublishable
      for (const badFlag of ["true", "false", 1, 0, null, {}]) {
        await expect(
          service.validateTargetAccounts({
            workspaceId: validWorkspaceId,
            accountIds: [validAccountId],
            requirePublishable: badFlag,
          })
        ).rejects.toMatchObject({
          code: ERROR_CODES.VALIDATION_ERROR,
          statusCode: 400,
        });
      }

      // Empty array and non-arrays
      for (const badAccountIds of [
        [],
        undefined,
        null,
        validAccountId,
        { $ne: null },
      ]) {
        await expect(
          service.validateTargetAccounts({
            workspaceId: validWorkspaceId,
            accountIds: badAccountIds,
          })
        ).rejects.toMatchObject({
          code: ERROR_CODES.VALIDATION_ERROR,
          statusCode: 400,
        });
      }

      // Invalid workspaceId
      for (const badWorkspaceId of [undefined, null, "bad-id", { $ne: null }]) {
        await expect(
          service.validateTargetAccounts({
            workspaceId: badWorkspaceId,
            accountIds: [validAccountId],
          })
        ).rejects.toMatchObject({
          code: ERROR_CODES.VALIDATION_ERROR,
          statusCode: 400,
        });
      }

      // Invalid element in accountIds
      await expect(
        service.validateTargetAccounts({
          workspaceId: validWorkspaceId,
          accountIds: [validAccountId, { $ne: null }],
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.VALIDATION_ERROR,
        statusCode: 400,
      });

      // Oversized batch (> MAX_ACCOUNT_BATCH_SIZE)
      const oversized = Array.from(
        { length: MAX_ACCOUNT_BATCH_SIZE + 1 },
        () => new mongoose.Types.ObjectId().toString()
      );
      await expect(
        service.validateTargetAccounts({
          workspaceId: validWorkspaceId,
          accountIds: oversized,
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.VALIDATION_ERROR,
        statusCode: 400,
      });

      expect(findSpy).not.toHaveBeenCalled();

      // Exact limit (100) is accepted
      const exactResult = await service.validateTargetAccounts({
        workspaceId: validWorkspaceId,
        accountIds: oversized.slice(0, MAX_ACCOUNT_BATCH_SIZE),
      });
      expect(exactResult.valid).toBe(false);
      expect(exactResult.requestedCount).toBe(MAX_ACCOUNT_BATCH_SIZE);
      expect(exactResult.invalidAccounts).toHaveLength(MAX_ACCOUNT_BATCH_SIZE);
      expect(findSpy).toHaveBeenCalledTimes(1);
    });

    test("should never expose tokens, encrypted credentials, raw errors, or __v in validation results", async () => {
      const workspaceId = new mongoose.Types.ObjectId();

      const validAcc = await seedWorkspaceAccount({
        workspaceId,
        status: "connected",
      });
      const errorAcc = await seedWorkspaceAccount({
        workspaceId,
        status: "error",
        lastError: "Raw sensitive provider secret_xyz_token_leak",
      });

      const result = await service.validateTargetAccounts({
        workspaceId,
        accountIds: [validAcc._id.toString(), errorAcc._id.toString()],
      });

      expect(result.valid).toBe(false);
      expect(result.validAccounts).toHaveLength(1);
      expect(result.validAccounts[0]).not.toHaveProperty("encryptedAccessToken");
      expect(result.validAccounts[0]).not.toHaveProperty("encryptedRefreshToken");
      expect(result.validAccounts[0]).not.toHaveProperty("accessToken");
      expect(result.validAccounts[0]).not.toHaveProperty("refreshToken");
      expect(result.validAccounts[0]).not.toHaveProperty("__v");

      const serialized = JSON.stringify(result);
      expect(serialized).not.toContain("v1:");
      expect(serialized).not.toContain("sbx_at_");
      expect(serialized).not.toContain("sbx_rt_");
      expect(serialized).not.toContain("secret_xyz_token_leak");
    });

    test("should never return lastError in validAccounts regardless of requirePublishable while preserving legitimate fields", async () => {
      const workspaceId = new mongoose.Types.ObjectId();

      const connectedWithLastError = await seedWorkspaceAccount({
        workspaceId,
        accountName: "Connected Account",
        status: "connected",
        lastError: "Raw connected diagnostic secret_connected_leak_456",
      });
      const erroredWithLastError = await seedWorkspaceAccount({
        workspaceId,
        accountName: "Errored Account",
        status: "error",
        lastError: "Raw provider failure secret_errored_leak_789",
      });

      // Case A: requirePublishable: true -> connected account accepted, lastError stripped; errored account in invalidAccounts with safe keys only
      const publishableRes = await service.validateTargetAccounts({
        workspaceId,
        accountIds: [
          connectedWithLastError._id.toString(),
          erroredWithLastError._id.toString(),
        ],
        requirePublishable: true,
      });

      expect(publishableRes.valid).toBe(false);
      expect(publishableRes.validAccounts).toHaveLength(1);
      expect(publishableRes.validAccounts[0]).not.toHaveProperty("lastError");
      expect(publishableRes.validAccounts[0].accountName).toBe(
        "Connected Account"
      );
      expect(publishableRes.validAccounts[0].status).toBe("connected");
      expect(publishableRes.validAccounts[0].platform).toBe("sandbox");
      expect(Object.keys(publishableRes.invalidAccounts[0]).sort()).toEqual([
        "accountId",
        "message",
        "platform",
        "reason",
        "status",
      ]);

      const publishableJson = JSON.stringify(publishableRes);
      expect(publishableJson).not.toContain("secret_connected_leak_456");
      expect(publishableJson).not.toContain("secret_errored_leak_789");
      expect(publishableJson).not.toContain("lastError");

      // Case B: requirePublishable: false -> both accounts accepted, neither exposes lastError
      const nonPublishableRes = await service.validateTargetAccounts({
        workspaceId,
        accountIds: [
          connectedWithLastError._id.toString(),
          erroredWithLastError._id.toString(),
        ],
        requirePublishable: false,
      });

      expect(nonPublishableRes.valid).toBe(true);
      expect(nonPublishableRes.invalidAccounts).toEqual([]);
      expect(nonPublishableRes.validAccounts).toHaveLength(2);

      for (const account of nonPublishableRes.validAccounts) {
        expect(account).not.toHaveProperty("lastError");
        expect(account).not.toHaveProperty("encryptedAccessToken");
        expect(account).not.toHaveProperty("encryptedRefreshToken");
        expect(account).not.toHaveProperty("__v");
      }

      expect(nonPublishableRes.validAccounts[0].accountName).toBe(
        "Connected Account"
      );
      expect(nonPublishableRes.validAccounts[1].accountName).toBe(
        "Errored Account"
      );
      expect(nonPublishableRes.validAccounts[1].status).toBe("error");

      const nonPublishableJson = JSON.stringify(nonPublishableRes);
      expect(nonPublishableJson).not.toContain("secret_connected_leak_456");
      expect(nonPublishableJson).not.toContain("secret_errored_leak_789");
      expect(nonPublishableJson).not.toContain("lastError");
    });
  });

  describe("Task A3.3 - Publishing capability lookup and publishing/deletion orchestration", () => {
    function createUnverifiedPublishingAdapter(platform) {
      const capabilities = createPlatformCapabilities({
        platform,
        displayName: platform.toUpperCase(),
        isSandbox: false,
        oauth: {
          requiresPkce: false,
          supportsRefreshToken: false,
          supportsTokenRevocation: false,
          supportsMultipleAccounts: false,
        },
        health: { supportsHealthCheck: true },
        // publishing left at unverified defaults (supportsPublishing: null, supportsDeletePost: null)
      });

      class UnverifiedAdapter extends BasePlatformAdapter {
        constructor() {
          super({ platform, requiredEnvVars: [] });
        }
        async getAuthorizationUrl() {
          return normalizeAuthorizationUrlResult({
            authorizationUrl: `https://${platform}.example.com/oauth`,
          });
        }
        async exchangeCodeForTokens() {
          return normalizeTokenExchangeResult({ accessToken: "tok" });
        }
        async fetchAccountProfile() {
          return normalizeAccountProfileResult({
            platformAccountId: `${platform}_1`,
            accountName: `${platform} Account`,
          });
        }
        async checkHealth() {
          return normalizeHealthCheckResult({
            healthy: true,
            status: "connected",
          });
        }
        getCapabilities() {
          return capabilities;
        }
      }

      return new UnverifiedAdapter();
    }

    test("should expose A3.3 publishing orchestration methods on factory instances and default exports", () => {
      expect(typeof service.getPublishingCapabilitiesForAccounts).toBe(
        "function"
      );
      expect(typeof service.publishPostToAccount).toBe("function");
      expect(typeof service.deletePublishedPostFromAccount).toBe("function");
      expect(typeof defaultGetPublishingCapabilitiesForAccounts).toBe(
        "function"
      );
      expect(typeof defaultPublishPostToAccount).toBe("function");
      expect(typeof defaultDeletePublishedPostFromAccount).toBe("function");
    });

    test("should return workspace-scoped frozen publishing capabilities alongside validation results", async () => {
      const workspaceA = new mongoose.Types.ObjectId();
      const workspaceB = new mongoose.Types.ObjectId();

      const { connected: accA } = await connectSandboxAccount({
        workspaceId: workspaceA,
        accountId: "sandbox_acc_1",
      });
      const { connected: accB } = await connectSandboxAccount({
        workspaceId: workspaceB,
        accountId: "sandbox_acc_1",
      });

      const result = await service.getPublishingCapabilitiesForAccounts({
        workspaceId: workspaceA,
        accountIds: [accA._id.toString(), accB._id.toString()],
      });

      expect(result.valid).toBe(false);
      expect(result.requestedCount).toBe(2);
      expect(result.validAccounts).toHaveLength(1);
      expect(result.invalidAccounts).toHaveLength(1);
      expect(result.invalidAccounts[0].reason).toBe(
        ERROR_CODES.ACCOUNT_NOT_FOUND
      );

      const caps = result.capabilitiesByAccountId[accA._id.toString()];
      expect(caps).toEqual({
        supportsPublishing: true,
        supportsTextOnly: true,
        maxTextLength: 2000,
        supportedMediaTypes: [
          "image/jpeg",
          "image/png",
          "image/webp",
          "image/gif",
          "video/mp4",
          "video/webm",
          "video/quicktime",
        ],
        maxMediaCount: 4,
        supportsScheduling: true,
        supportsDeletePost: true,
      });
      expect(Object.isFrozen(caps)).toBe(true);
      expect(
        result.capabilitiesByAccountId[accB._id.toString()]
      ).toBeUndefined();
      expect(JSON.stringify(result)).not.toContain("v1:");
      expect(JSON.stringify(result)).not.toContain("lastError");
    });

    test("should publish, auto-refresh expiring token, and delete posts end-to-end without leaking tokens or signed URLs", async () => {
      const workspaceId = new mongoose.Types.ObjectId();
      const { connected } = await connectSandboxAccount({
        workspaceId,
        accountId: "sandbox_acc_1",
      });

      // Advance clock into refresh buffer (2 min left on 1h token) to trigger auto-refresh
      currentTime += 58 * 60 * 1000;
      const refreshSpy = jest.spyOn(sandboxAdapter, "refreshAccessToken");

      const signedUrl =
        "http://localhost:5000/public/media/507f1f77bcf86cd799439011?expires=1700009999&sig=secret_m4_sig";

      const published = await service.publishPostToAccount({
        workspaceId,
        accountId: connected._id,
        payload: {
          text: "Auto-refreshed multi-platform post",
          media: [{ url: signedUrl, mimeType: "image/jpeg", size: 4096 }],
        },
      });

      expect(refreshSpy).toHaveBeenCalledTimes(1);
      expect(published).toMatchObject({
        platform: "sandbox",
        platformAccountId: "sandbox_acc_1",
        status: "published",
        isMock: true,
      });
      expect(published.platformPostId).toMatch(/^sbx_post_/);
      expect(JSON.stringify(published)).not.toContain("sbx_at_");
      expect(JSON.stringify(published)).not.toContain("sbx_rt_");
      expect(JSON.stringify(published)).not.toContain("secret_m4_sig");

      const deleted = await service.deletePublishedPostFromAccount({
        workspaceId,
        accountId: connected._id,
        platformPostId: published.platformPostId,
      });
      expect(deleted).toEqual({ deleted: true, supported: true });
    });

    test("should validate publish payload BEFORE decrypting or refreshing access tokens", async () => {
      const workspaceId = new mongoose.Types.ObjectId();
      const { connected } = await connectSandboxAccount({
        workspaceId,
        accountId: "sandbox_acc_1",
      });

      // Advance clock into expiry buffer so getValidAccessToken would refresh if called
      currentTime += 59 * 60 * 1000;
      const refreshSpy = jest.spyOn(sandboxAdapter, "refreshAccessToken");
      const publishSpy = jest.spyOn(sandboxAdapter, "publishPost");
      const findOneSpy = jest.spyOn(MockSocialAccount, "findOne");

      await expect(
        service.publishPostToAccount({
          workspaceId,
          accountId: connected._id,
          payload: { text: "x".repeat(2001) },
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.VALIDATION_ERROR,
        statusCode: 400,
      });

      // Neither getValidAccessToken (findOne) nor refresh nor adapter.publishPost was invoked
      expect(findOneSpy).not.toHaveBeenCalled();
      expect(refreshSpy).not.toHaveBeenCalled();
      expect(publishSpy).not.toHaveBeenCalled();
    });

    test("should require supportsPublishing === true and supportsDeletePost === true (rejecting null/unverified adapters before touching tokens)", async () => {
      const workspaceId = new mongoose.Types.ObjectId();
      registry.register(createUnverifiedPublishingAdapter("facebook"));

      const doc = new MockSocialAccount({
        workspaceId,
        connectedBy: new mongoose.Types.ObjectId(),
        platform: "facebook",
        platformAccountId: "facebook_1",
        accountName: "FB Page",
        accountType: "page",
        status: "connected",
        tokenExpiresAt: new Date(currentTime + 3600 * 1000),
      });
      doc.setTokens({ accessToken: "fb_secret_tok" });
      await doc.save();

      // validateTargetAccounts remains backward-compatible for supportsPublishing: null
      const validation = await service.validateTargetAccounts({
        workspaceId,
        accountIds: [doc._id.toString()],
      });
      expect(validation.valid).toBe(true);

      const findOneSpy = jest.spyOn(MockSocialAccount, "findOne");

      // publishPostToAccount strictly requires supportsPublishing === true
      await expect(
        service.publishPostToAccount({
          workspaceId,
          accountId: doc._id,
          payload: { text: "Should fail capability check" },
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.CAPABILITY_NOT_SUPPORTED,
        statusCode: 501,
      });

      // deletePublishedPostFromAccount strictly requires supportsDeletePost === true
      await expect(
        service.deletePublishedPostFromAccount({
          workspaceId,
          accountId: doc._id,
          platformPostId: "fb_post_1",
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.CAPABILITY_NOT_SUPPORTED,
        statusCode: 501,
      });

      // Never decrypted tokens
      expect(findOneSpy).not.toHaveBeenCalled();
    });

    test("should enforce workspace isolation, reject disconnected accounts, and sanitize provider publish errors", async () => {
      const workspaceA = new mongoose.Types.ObjectId();
      const workspaceB = new mongoose.Types.ObjectId();

      const { connected: accA } = await connectSandboxAccount({
        workspaceId: workspaceA,
        accountId: "sandbox_acc_1",
      });

      // Cross-workspace publish & delete must fail with ACCOUNT_NOT_FOUND
      await expect(
        service.publishPostToAccount({
          workspaceId: workspaceB,
          accountId: accA._id,
          payload: { text: "Cross-workspace publish" },
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.ACCOUNT_NOT_FOUND,
        statusCode: 404,
      });

      await expect(
        service.deletePublishedPostFromAccount({
          workspaceId: workspaceB,
          accountId: accA._id,
          platformPostId: "sbx_post_1",
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.ACCOUNT_NOT_FOUND,
        statusCode: 404,
      });

      // Provider error sanitization
      let thrown;
      try {
        await service.publishPostToAccount({
          workspaceId: workspaceA,
          accountId: accA._id,
          payload: { text: "Simulate [sandbox:rate_limit]" },
        });
      } catch (err) {
        thrown = err;
      }
      expect(thrown).toBeInstanceOf(IntegrationError);
      expect(thrown.code).toBe(ERROR_CODES.RATE_LIMITED);
      expect(thrown.statusCode).toBe(429);
      expect(thrown.toSafeJSON().message).toBe(
        SAFE_ERROR_MESSAGES[ERROR_CODES.RATE_LIMITED]
      );

      // Disconnected account rejected with ACCOUNT_DISCONNECTED
      await service.disconnectAccount({
        workspaceId: workspaceA,
        accountId: accA._id,
      });
      await expect(
        service.publishPostToAccount({
          workspaceId: workspaceA,
          accountId: accA._id,
          payload: { text: "After disconnect" },
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.ACCOUNT_DISCONNECTED,
        statusCode: 409,
      });
    });

    test("should enforce media-only (supportsTextOnly: false) and non-scheduling (supportsScheduling: false) platform constraints separately", async () => {
      const workspaceId = new mongoose.Types.ObjectId();
      const mediaOnlyCaps = createPlatformCapabilities({
        platform: "instagram",
        displayName: "Instagram",
        isSandbox: false,
        oauth: {
          requiresPkce: false,
          supportsRefreshToken: false,
          supportsTokenRevocation: false,
          supportsMultipleAccounts: false,
        },
        health: { supportsHealthCheck: true },
        publishing: {
          supportsPublishing: true,
          supportsTextOnly: false,
          maxTextLength: 2200,
          supportedMediaTypes: ["image/jpeg"],
          maxMediaCount: 1,
          supportsScheduling: false,
          supportsDeletePost: false,
        },
      });

      const publishPostMock = jest.fn(async ({ platformAccountId }) => ({
        platform: "instagram",
        platformAccountId,
        platformPostId: "ig_post_001",
        postUrl: "https://instagram.example.com/p/ig_post_001",
        status: "published",
        publishedAt: new Date(currentTime),
        isMock: false,
      }));

      class MediaOnlyAdapter extends BasePlatformAdapter {
        constructor() {
          super({ platform: "instagram", requiredEnvVars: [] });
        }
        async getAuthorizationUrl() {
          return normalizeAuthorizationUrlResult({
            authorizationUrl: "https://instagram.example.com/oauth",
          });
        }
        async exchangeCodeForTokens() {
          return normalizeTokenExchangeResult({ accessToken: "ig_tok" });
        }
        async fetchAccountProfile() {
          return normalizeAccountProfileResult({
            platformAccountId: "ig_acc_1",
            accountName: "IG Brand",
            accountType: "business",
          });
        }
        async checkHealth() {
          return normalizeHealthCheckResult({
            healthy: true,
            status: "connected",
          });
        }
        getCapabilities() {
          return mediaOnlyCaps;
        }
      }
      MediaOnlyAdapter.prototype.publishPost = publishPostMock;

      registry.register(new MediaOnlyAdapter());

      const doc = new MockSocialAccount({
        workspaceId,
        connectedBy: new mongoose.Types.ObjectId(),
        platform: "instagram",
        platformAccountId: "ig_acc_1",
        accountName: "IG Brand",
        accountType: "business",
        status: "connected",
        tokenExpiresAt: new Date(currentTime + 60 * 60 * 1000),
      });
      doc.setTokens({ accessToken: "ig_access_secret" });
      await doc.save();

      const signedImageUrl =
        "http://localhost:5000/public/media/507f1f77bcf86cd799439011?expires=1700009999&sig=valid_sig";

      // 1. Text-only publishing is rejected when supportsTextOnly is false
      await expect(
        service.publishPostToAccount({
          workspaceId,
          accountId: doc._id,
          payload: { text: "Text-only post without media" },
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.VALIDATION_ERROR,
        statusCode: 400,
      });
      expect(publishPostMock).not.toHaveBeenCalled();

      // 2. Valid image post without scheduledAt is accepted and published
      const published = await service.publishPostToAccount({
        workspaceId,
        accountId: doc._id,
        payload: {
          text: "Image post caption",
          media: [{ url: signedImageUrl, mimeType: "image/jpeg", size: 2048 }],
        },
      });
      expect(publishPostMock).toHaveBeenCalledTimes(1);
      expect(published).toMatchObject({
        platform: "instagram",
        platformAccountId: "ig_acc_1",
        platformPostId: "ig_post_001",
        status: "published",
        isMock: false,
      });

      // 3. Valid image post WITH scheduledAt is rejected when supportsScheduling is false
      await expect(
        service.publishPostToAccount({
          workspaceId,
          accountId: doc._id,
          payload: {
            text: "Scheduled image post",
            media: [{ url: signedImageUrl, mimeType: "image/jpeg", size: 2048 }],
            scheduledAt: new Date(currentTime + 30 * 60 * 1000),
          },
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.CAPABILITY_NOT_SUPPORTED,
        statusCode: 501,
      });
      expect(publishPostMock).toHaveBeenCalledTimes(1);
    });
  });

  describe("F5 Stage 1 — Sandbox browser OAuth consent service helpers", () => {
    test("exports getSandboxAuthorizeContext and authorizeSandboxConnection on default module exports", () => {
      expect(typeof defaultGetSandboxAuthorizeContext).toBe("function");
      expect(typeof defaultAuthorizeSandboxConnection).toBe("function");
    });

    test("getSandboxAuthorizeContext returns safe mock accounts without consuming OAuthState", async () => {
      const userId = new mongoose.Types.ObjectId();
      const workspaceId = new mongoose.Types.ObjectId();

      const init = await service.initiateConnection({
        userId,
        workspaceId,
        platform: "sandbox",
        usePkce: true,
      });

      const authUrl = new URL(init.authorizationUrl);
      const redirectUri = authUrl.searchParams.get("redirect_uri");

      const ctx = await service.getSandboxAuthorizeContext({
        userId,
        workspaceId,
        state: init.state,
        redirectUri,
      });

      expect(ctx).toEqual({
        platform: "sandbox",
        displayName: "Sandbox",
        isSandbox: true,
        expiresAt: expect.any(Date),
        redirectUri: "http://localhost:5000/api/social-accounts/sandbox/callback",
        accounts: [
          expect.objectContaining({
            platformAccountId: "sandbox_acc_1",
            accountName: "OmniPost Sandbox Main",
            username: "@omnipost_sandbox",
            accountType: "sandbox",
            isMock: true,
          }),
          expect.objectContaining({
            platformAccountId: "sandbox_acc_2",
            accountName: "OmniPost Sandbox Brand",
            username: "@omnipost_sandbox_brand",
            accountType: "sandbox",
            isMock: true,
          }),
        ],
      });

      // Sensitive fields must never appear
      const serialized = JSON.stringify(ctx);
      expect(serialized).not.toContain("encryptedCodeVerifier");
      expect(serialized).not.toContain("codeVerifier");
      expect(serialized).not.toContain("encryptedAccessToken");
      expect(serialized).not.toContain("accessToken");
      expect(serialized).not.toContain("refreshToken");

      // OAuthState must still be present (not consumed)
      expect(stateStore.size).toBe(1);
    });

    test("getSandboxAuthorizeContext rejects wrong state, wrong user, wrong workspace, and mismatched redirectUri", async () => {
      const userId = new mongoose.Types.ObjectId();
      const otherUserId = new mongoose.Types.ObjectId();
      const workspaceId = new mongoose.Types.ObjectId();
      const otherWorkspaceId = new mongoose.Types.ObjectId();

      const init = await service.initiateConnection({
        userId,
        workspaceId,
        platform: "sandbox",
      });
      const redirectUri = new URL(init.authorizationUrl).searchParams.get(
        "redirect_uri"
      );

      // Unknown state
      await expect(
        service.getSandboxAuthorizeContext({
          userId,
          workspaceId,
          state: crypto.randomBytes(32).toString("hex"),
          redirectUri,
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.INVALID_GRANT,
        platform: "sandbox",
      });

      // Wrong user
      await expect(
        service.getSandboxAuthorizeContext({
          userId: otherUserId,
          workspaceId,
          state: init.state,
          redirectUri,
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.INVALID_GRANT,
        platform: "sandbox",
      });

      // Wrong workspace
      await expect(
        service.getSandboxAuthorizeContext({
          userId,
          workspaceId: otherWorkspaceId,
          state: init.state,
          redirectUri,
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.INVALID_GRANT,
        platform: "sandbox",
      });

      // Mismatched / untrusted redirect URI
      await expect(
        service.getSandboxAuthorizeContext({
          userId,
          workspaceId,
          state: init.state,
          redirectUri: "https://evil.example/steal-code",
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.VALIDATION_ERROR,
        platform: "sandbox",
      });

      expect(stateStore.size).toBe(1);
    });

    test("authorizeSandboxConnection approve issues code via registered adapter for both mock accounts and forwards PKCE cleanly", async () => {
      const workspaceId = new mongoose.Types.ObjectId();
      const userId = new mongoose.Types.ObjectId();
      const issueSpy = jest.spyOn(sandboxAdapter, "issueAuthorizationCode");

      for (const accountId of ["sandbox_acc_1", "sandbox_acc_2"]) {
        const init = await service.initiateConnection({
          userId,
          workspaceId,
          platform: "sandbox",
          usePkce: true,
        });

        const authUrl = new URL(init.authorizationUrl);
        const redirectUri = authUrl.searchParams.get("redirect_uri");
        const codeChallenge = authUrl.searchParams.get("code_challenge");
        const codeChallengeMethod = authUrl.searchParams.get(
          "code_challenge_method"
        );

        const decisionResult = await service.authorizeSandboxConnection({
          userId,
          workspaceId,
          state: init.state,
          redirectUri,
          decision: "approve",
          accountId,
          scopes: ["sandbox:read", "sandbox:profile"],
          codeChallenge,
          codeChallengeMethod,
        });

        expect(decisionResult.platform).toBe("sandbox");
        expect(decisionResult.decision).toBe("approve");
        expect(decisionResult.accountId).toBe(accountId);
        expect(decisionResult).not.toHaveProperty("code");
        expect(decisionResult).not.toHaveProperty("accessToken");
        expect(decisionResult).not.toHaveProperty("refreshToken");
        expect(decisionResult).not.toHaveProperty("codeVerifier");

        // OAuthState must remain unconsumed until callback executes
        expect(stateStore.size).toBe(1);

        const callbackUrl = new URL(decisionResult.callbackUrl);
        expect(`${callbackUrl.origin}${callbackUrl.pathname}`).toBe(
          "http://localhost:5000/api/social-accounts/sandbox/callback"
        );
        expect(callbackUrl.searchParams.get("state")).toBe(init.state);
        const issuedCode = callbackUrl.searchParams.get("code");
        expect(issuedCode).toMatch(/^sbx_code_/);

        // Complete full OAuth callback using the issued code (verifies PKCE & atomic consumption)
        const connected = await service.completeOAuthCallback({
          platform: "sandbox",
          state: callbackUrl.searchParams.get("state"),
          code: issuedCode,
        });

        expect(connected.platform).toBe("sandbox");
        expect(connected.platformAccountId).toBe(accountId);
        expect(connected.status).toBe("connected");
        expect(stateStore.size).toBe(0);
      }

      expect(issueSpy).toHaveBeenCalledTimes(2);
      issueSpy.mockRestore();
    });

    test("authorizeSandboxConnection rejects tampered PKCE challenge during callback verification", async () => {
      const userId = new mongoose.Types.ObjectId();
      const workspaceId = new mongoose.Types.ObjectId();

      const init = await service.initiateConnection({
        userId,
        workspaceId,
        platform: "sandbox",
        usePkce: true,
      });

      const authUrl = new URL(init.authorizationUrl);
      const redirectUri = authUrl.searchParams.get("redirect_uri");
      const wrongChallenge = crypto
        .createHash("sha256")
        .update("wrong_verifier_value_that_does_not_match", "utf8")
        .digest("base64url");

      const approved = await service.authorizeSandboxConnection({
        userId,
        workspaceId,
        state: init.state,
        redirectUri,
        decision: "approve",
        accountId: "sandbox_acc_1",
        codeChallenge: wrongChallenge,
        codeChallengeMethod: "S256",
      });

      const callbackUrl = new URL(approved.callbackUrl);

      await expect(
        service.completeOAuthCallback({
          platform: "sandbox",
          state: callbackUrl.searchParams.get("state"),
          code: callbackUrl.searchParams.get("code"),
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.INVALID_GRANT,
        platform: "sandbox",
      });
    });

    test("authorizeSandboxConnection deny returns access_denied callback URL without issuing a code or consuming state", async () => {
      const userId = new mongoose.Types.ObjectId();
      const workspaceId = new mongoose.Types.ObjectId();
      const issueSpy = jest.spyOn(sandboxAdapter, "issueAuthorizationCode");

      const init = await service.initiateConnection({
        userId,
        workspaceId,
        platform: "sandbox",
        usePkce: true,
      });

      const redirectUri = new URL(init.authorizationUrl).searchParams.get(
        "redirect_uri"
      );

      const denied = await service.authorizeSandboxConnection({
        userId,
        workspaceId,
        state: init.state,
        redirectUri,
        decision: "deny",
      });

      expect(issueSpy).not.toHaveBeenCalled();
      expect(denied.platform).toBe("sandbox");
      expect(denied.decision).toBe("deny");
      expect(stateStore.size).toBe(1);

      const callbackUrl = new URL(denied.callbackUrl);
      expect(`${callbackUrl.origin}${callbackUrl.pathname}`).toBe(
        "http://localhost:5000/api/social-accounts/sandbox/callback"
      );
      expect(callbackUrl.searchParams.get("state")).toBe(init.state);
      expect(callbackUrl.searchParams.get("error")).toBe("access_denied");
      expect(callbackUrl.searchParams.has("code")).toBe(false);

      // Existing callback flow consumes the state and maps access_denied safely
      await expect(
        service.completeOAuthCallback({
          platform: "sandbox",
          state: callbackUrl.searchParams.get("state"),
          error: callbackUrl.searchParams.get("error"),
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.PROVIDER_AUTH_FAILED,
        platform: "sandbox",
      });
      expect(stateStore.size).toBe(0);

      issueSpy.mockRestore();
    });

    test("authorizeSandboxConnection rejects invalid decisions, invalid account IDs, mismatched redirectUri, and cross-workspace state", async () => {
      const userId = new mongoose.Types.ObjectId();
      const workspaceId = new mongoose.Types.ObjectId();
      const otherWorkspaceId = new mongoose.Types.ObjectId();

      const init = await service.initiateConnection({
        userId,
        workspaceId,
        platform: "sandbox",
      });
      const redirectUri = new URL(init.authorizationUrl).searchParams.get(
        "redirect_uri"
      );

      // Invalid decisions
      for (const badDecision of ["", "allow", "grant", null, undefined, 123]) {
        await expect(
          service.authorizeSandboxConnection({
            userId,
            workspaceId,
            state: init.state,
            redirectUri,
            decision: badDecision,
          })
        ).rejects.toMatchObject({
          code: ERROR_CODES.VALIDATION_ERROR,
          platform: "sandbox",
        });
      }

      // Invalid account IDs
      for (const badAccountId of ["unknown_acc", "", "   ", 42]) {
        await expect(
          service.authorizeSandboxConnection({
            userId,
            workspaceId,
            state: init.state,
            redirectUri,
            decision: "approve",
            accountId: badAccountId,
          })
        ).rejects.toMatchObject({
          code: ERROR_CODES.VALIDATION_ERROR,
          platform: "sandbox",
        });
      }

      // Untrusted redirectUri
      await expect(
        service.authorizeSandboxConnection({
          userId,
          workspaceId,
          state: init.state,
          redirectUri: "https://attacker.example/callback",
          decision: "approve",
          accountId: "sandbox_acc_1",
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.VALIDATION_ERROR,
        platform: "sandbox",
      });

      // Wrong workspace
      await expect(
        service.authorizeSandboxConnection({
          userId,
          workspaceId: otherWorkspaceId,
          state: init.state,
          redirectUri,
          decision: "approve",
          accountId: "sandbox_acc_1",
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.INVALID_GRANT,
        platform: "sandbox",
      });

      expect(stateStore.size).toBe(1);
    });

    test("authorizeSandboxConnection strictly validates scopes, deduplicates valid scopes, and preserves default scopes when omitted", async () => {
      const userId = new mongoose.Types.ObjectId();
      const workspaceId = new mongoose.Types.ObjectId();
      const issueSpy = jest.spyOn(sandboxAdapter, "issueAuthorizationCode");

      const init = await service.initiateConnection({
        userId,
        workspaceId,
        platform: "sandbox",
      });
      const redirectUri = new URL(init.authorizationUrl).searchParams.get(
        "redirect_uri"
      );

      for (const badScopes of [
        null,
        "sandbox:read",
        123,
        [],
        [""],
        ["   "],
        ["sandbox:read", 123],
        ["sandbox:read", "   "],
        ["sandbox:read", null],
        ["sandbox read"],
        ['sandbox:"read"'],
        ["sandbox:read\\profile"],
      ]) {
        await expect(
          service.authorizeSandboxConnection({
            userId,
            workspaceId,
            state: init.state,
            redirectUri,
            decision: "approve",
            scopes: badScopes,
          })
        ).rejects.toMatchObject({
          code: ERROR_CODES.VALIDATION_ERROR,
          platform: "sandbox",
        });
      }

      // Invalid scope attempts must not issue a code or burn the pending state
      expect(issueSpy).not.toHaveBeenCalled();

      // Duplicate valid scopes are trimmed and deduplicated without broadening
      const deduped = await service.authorizeSandboxConnection({
        userId,
        workspaceId,
        state: init.state,
        redirectUri,
        decision: "approve",
        scopes: [" sandbox:read ", "sandbox:read"],
      });
      expect(deduped.scopes).toEqual(["sandbox:read"]);
      expect(issueSpy).toHaveBeenCalledTimes(1);

      // Omitted scopes use default Sandbox scopes
      const init2 = await service.initiateConnection({
        userId,
        workspaceId,
        platform: "sandbox",
      });
      const omitted = await service.authorizeSandboxConnection({
        userId,
        workspaceId,
        state: init2.state,
        redirectUri,
        decision: "approve",
      });
      expect(omitted.scopes).toEqual(["sandbox:read", "sandbox:profile"]);

      issueSpy.mockRestore();
    });

    test("handles empty or invalid mock account lists safely and selects the first account only when non-empty", async () => {
      const userId = new mongoose.Types.ObjectId();
      const workspaceId = new mongoose.Types.ObjectId();
      const issueSpy = jest.spyOn(sandboxAdapter, "issueAuthorizationCode");

      const init = await service.initiateConnection({
        userId,
        workspaceId,
        platform: "sandbox",
      });
      const redirectUri = new URL(init.authorizationUrl).searchParams.get(
        "redirect_uri"
      );

      // Empty account list rejected in both context and approve without issuing code
      const emptySpy = jest
        .spyOn(sandboxAdapter, "listMockAccounts")
        .mockReturnValueOnce([])
        .mockReturnValueOnce([]);

      await expect(
        service.getSandboxAuthorizeContext({
          userId,
          workspaceId,
          state: init.state,
          redirectUri,
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.PROVIDER_ERROR,
        platform: "sandbox",
      });

      await expect(
        service.authorizeSandboxConnection({
          userId,
          workspaceId,
          state: init.state,
          redirectUri,
          decision: "approve",
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.PROVIDER_ERROR,
        platform: "sandbox",
      });

      expect(issueSpy).not.toHaveBeenCalled();
      emptySpy.mockRestore();

      // Unavailable explicit accountId rejected without issuing code or locking state
      await expect(
        service.authorizeSandboxConnection({
          userId,
          workspaceId,
          state: init.state,
          redirectUri,
          decision: "approve",
          accountId: "sandbox_acc_999",
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.VALIDATION_ERROR,
        platform: "sandbox",
      });
      expect(issueSpy).not.toHaveBeenCalled();

      // Omitted accountId with a non-empty list selects the first mock account
      const approved = await service.authorizeSandboxConnection({
        userId,
        workspaceId,
        state: init.state,
        redirectUri,
        decision: "approve",
      });
      expect(approved.accountId).toBe("sandbox_acc_1");
      expect(issueSpy).toHaveBeenCalledTimes(1);

      issueSpy.mockRestore();
    });

    test("prevents duplicate approval (sequential & concurrent), repeated denial, and denial followed by approval", async () => {
      const userId = new mongoose.Types.ObjectId();
      const workspaceId = new mongoose.Types.ObjectId();
      const issueSpy = jest.spyOn(sandboxAdapter, "issueAuthorizationCode");

      // 1. Duplicate sequential & concurrent approval issues at most one code
      const initApprove = await service.initiateConnection({
        userId,
        workspaceId,
        platform: "sandbox",
        usePkce: true,
      });
      const authUrl1 = new URL(initApprove.authorizationUrl);
      const redirectUri = authUrl1.searchParams.get("redirect_uri");
      const codeChallenge = authUrl1.searchParams.get("code_challenge");
      const codeChallengeMethod = authUrl1.searchParams.get(
        "code_challenge_method"
      );

      const concurrentApprovals = await Promise.allSettled([
        service.authorizeSandboxConnection({
          userId,
          workspaceId,
          state: initApprove.state,
          redirectUri,
          decision: "approve",
          accountId: "sandbox_acc_1",
          codeChallenge,
          codeChallengeMethod,
        }),
        service.authorizeSandboxConnection({
          userId,
          workspaceId,
          state: initApprove.state,
          redirectUri,
          decision: "approve",
          accountId: "sandbox_acc_2",
          codeChallenge,
          codeChallengeMethod,
        }),
      ]);

      const succeeded = concurrentApprovals.filter(
        (r) => r.status === "fulfilled"
      );
      const failed = concurrentApprovals.filter(
        (r) => r.status === "rejected"
      );
      expect(succeeded).toHaveLength(1);
      expect(failed).toHaveLength(1);
      expect(failed[0].reason).toMatchObject({
        code: ERROR_CODES.INVALID_GRANT,
        platform: "sandbox",
      });
      expect(issueSpy).toHaveBeenCalledTimes(1);

      // Re-fetching context or approving again after approval is rejected
      await expect(
        service.getSandboxAuthorizeContext({
          userId,
          workspaceId,
          state: initApprove.state,
          redirectUri,
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.INVALID_GRANT,
        platform: "sandbox",
      });

      await expect(
        service.authorizeSandboxConnection({
          userId,
          workspaceId,
          state: initApprove.state,
          redirectUri,
          decision: "approve",
          accountId: "sandbox_acc_1",
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.INVALID_GRANT,
        platform: "sandbox",
      });
      expect(issueSpy).toHaveBeenCalledTimes(1);

      // Callback still consumes the single-use state and completes PKCE exchange
      const approvedCallbackUrl = new URL(succeeded[0].value.callbackUrl);
      const connected = await service.completeOAuthCallback({
        platform: "sandbox",
        state: approvedCallbackUrl.searchParams.get("state"),
        code: approvedCallbackUrl.searchParams.get("code"),
      });
      expect(connected.status).toBe("connected");

      // 2. Repeated denial and denial followed by approval are rejected without issuing a code
      issueSpy.mockClear();
      const initDeny = await service.initiateConnection({
        userId,
        workspaceId,
        platform: "sandbox",
      });

      const firstDeny = await service.authorizeSandboxConnection({
        userId,
        workspaceId,
        state: initDeny.state,
        redirectUri,
        decision: "deny",
      });
      expect(firstDeny.decision).toBe("deny");

      await expect(
        service.authorizeSandboxConnection({
          userId,
          workspaceId,
          state: initDeny.state,
          redirectUri,
          decision: "deny",
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.INVALID_GRANT,
        platform: "sandbox",
      });

      await expect(
        service.authorizeSandboxConnection({
          userId,
          workspaceId,
          state: initDeny.state,
          redirectUri,
          decision: "approve",
          accountId: "sandbox_acc_1",
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.INVALID_GRANT,
        platform: "sandbox",
      });

      expect(issueSpy).not.toHaveBeenCalled();

      // Callback still consumes the denied state atomically
      const deniedCallbackUrl = new URL(firstDeny.callbackUrl);
      await expect(
        service.completeOAuthCallback({
          platform: "sandbox",
          state: deniedCallbackUrl.searchParams.get("state"),
          error: deniedCallbackUrl.searchParams.get("error"),
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.PROVIDER_AUTH_FAILED,
        platform: "sandbox",
      });

      issueSpy.mockRestore();
    });
  });
});
