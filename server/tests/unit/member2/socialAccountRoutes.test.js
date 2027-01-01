const crypto = require("crypto");
const express = require("express");
const request = require("supertest");
const {
  AUTHORIZED_VIEW_ROLES,
  ADMIN_ONLY_ROLES,
  REQUIRED_CONTROLLER_HANDLERS,
  REQUIRED_VALIDATORS,
  createConnectRateLimiter,
  createCallbackRateLimiter,
  createSandboxAuthorizeRateLimiter,
  createSocialAccountRouter,
  defaultSocialAccountRouter,
} = require("../../../src/routes/socialAccountRoutes");
const {
  createSocialAccountController,
} = require("../../../src/controllers/socialAccountController");
const {
  ERROR_CODES,
  SAFE_ERROR_MESSAGES,
  IntegrationError,
} = require("../../../src/services/platforms/integrationError");

const ADMIN_USER_ID = "507f1f77bcf86cd799439011";
const WORKSPACE_ID = "507f1f77bcf86cd799439022";
const ACCOUNT_ID = "507f1f77bcf86cd799439033";
const VALID_STATE = crypto.randomBytes(32).toString("hex");
const SANDBOX_CALLBACK_URI =
  "http://localhost:5000/api/social-accounts/sandbox/callback";
const SANDBOX_AUTHORIZE_GET_PATH = `/api/social-accounts/sandbox/authorize?state=${VALID_STATE}&redirectUri=${encodeURIComponent(SANDBOX_CALLBACK_URI)}`;

const M1_VALID_ROLES = ["admin", "editor", "reviewer", "viewer"];

/**
 * M1-compatible test authentication stub mirroring authMiddleware.js behavior:
 * expects `Authorization: Bearer role:<role>` and attaches req.user & req.workspace.
 */
function createTestAuthenticate() {
  return jest.fn((req, res, next) => {
    const authHeader = req.headers.authorization;
    const match =
      typeof authHeader === "string"
        ? authHeader.match(/^Bearer\s+role:([a-z]+)$/i)
        : null;

    if (!match) {
      return res.status(401).json({
        success: false,
        message: "Access token required",
      });
    }

    const role = match[1].toLowerCase();
    req.user = {
      _id: ADMIN_USER_ID,
      workspaceId: WORKSPACE_ID,
      role,
    };
    req.workspace = {
      _id: WORKSPACE_ID,
      status: "active",
    };

    return next();
  });
}

/**
 * M1-compatible test role guard mirroring roleMiddleware.js behavior.
 */
function createTestAuthorizeRoles() {
  return jest.fn((...allowedRoles) => {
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
  });
}

function createMockService(overrides = {}) {
  const sampleAccount = {
    _id: ACCOUNT_ID,
    workspaceId: WORKSPACE_ID,
    connectedBy: ADMIN_USER_ID,
    platform: "sandbox",
    platformAccountId: "sandbox_acc_1",
    accountName: "OmniPost Sandbox Main",
    username: "@omnipost_sandbox",
    accountType: "sandbox",
    scopes: ["sandbox:read", "sandbox:profile"],
    status: "connected",
    isMock: true,
    lastError: null,
  };

  return {
    listAvailablePlatforms: jest.fn().mockReturnValue([
      {
        platform: "sandbox",
        displayName: "Sandbox",
        isSandbox: true,
        configured: true,
      },
    ]),
    listWorkspaceAccounts: jest.fn().mockResolvedValue([sampleAccount]),
    getWorkspaceAccount: jest.fn().mockResolvedValue(sampleAccount),
    initiateConnection: jest.fn().mockResolvedValue({
      platform: "sandbox",
      authorizationUrl: `http://localhost:5173/sandbox/authorize?state=${VALID_STATE}`,
      state: VALID_STATE,
      expiresAt: new Date("2026-12-29T12:00:00.000Z"),
      scopes: ["sandbox:read", "sandbox:profile"],
      usesPkce: true,
    }),
    getSandboxAuthorizeContext: jest.fn().mockResolvedValue({
      platform: "sandbox",
      displayName: "Sandbox",
      isSandbox: true,
      expiresAt: new Date("2026-12-29T12:00:00.000Z"),
      redirectUri: SANDBOX_CALLBACK_URI,
      accounts: [
        {
          platformAccountId: "sandbox_acc_1",
          accountName: "OmniPost Sandbox Main",
          username: "@omnipost_sandbox",
          accountType: "sandbox",
          avatarUrl: "https://sandbox.omnipost.local/avatars/sandbox-main.png",
          profileUrl: "https://sandbox.omnipost.local/accounts/sandbox_acc_1",
          isMock: true,
        },
      ],
    }),
    authorizeSandboxConnection: jest.fn().mockResolvedValue({
      platform: "sandbox",
      decision: "approve",
      accountId: "sandbox_acc_1",
      scopes: ["sandbox:read", "sandbox:profile"],
      expiresAt: new Date("2026-12-29T12:00:00.000Z"),
      callbackUrl: `${SANDBOX_CALLBACK_URI}?state=${VALID_STATE}&code=sbx_code_route_123`,
    }),
    completeOAuthCallback: jest.fn().mockResolvedValue(sampleAccount),
    refreshAccountToken: jest.fn().mockResolvedValue(sampleAccount),
    checkAccountHealth: jest.fn().mockResolvedValue({
      account: sampleAccount,
      health: {
        healthy: true,
        status: "connected",
        checkedAt: new Date("2026-12-29T11:30:00.000Z"),
        errorCode: null,
        message: null,
      },
    }),
    disconnectAccount: jest.fn().mockResolvedValue({
      account: { ...sampleAccount, status: "disconnected" },
      remoteRevoked: true,
    }),
    ...overrides,
  };
}

function createTestApp(routerOptions = {}) {
  const service = routerOptions.service || createMockService();
  const controller =
    routerOptions.controller !== undefined
      ? routerOptions.controller
      : createSocialAccountController({ socialAccountService: service });
  const authenticate =
    routerOptions.authenticate !== undefined
      ? routerOptions.authenticate
      : createTestAuthenticate();
  const authorizeRoles =
    routerOptions.authorizeRoles !== undefined
      ? routerOptions.authorizeRoles
      : createTestAuthorizeRoles();

  const router = createSocialAccountRouter({
    controller,
    authenticate,
    authorizeRoles,
    ...(Object.prototype.hasOwnProperty.call(routerOptions, "validators")
      ? { validators: routerOptions.validators }
      : {}),
    ...(Object.prototype.hasOwnProperty.call(
      routerOptions,
      "connectRateLimiter"
    )
      ? { connectRateLimiter: routerOptions.connectRateLimiter }
      : {}),
    ...(Object.prototype.hasOwnProperty.call(
      routerOptions,
      "callbackRateLimiter"
    )
      ? { callbackRateLimiter: routerOptions.callbackRateLimiter }
      : {}),
    ...(Object.prototype.hasOwnProperty.call(
      routerOptions,
      "sandboxAuthorizeRateLimiter"
    )
      ? {
          sandboxAuthorizeRateLimiter:
            routerOptions.sandboxAuthorizeRateLimiter,
        }
      : {}),
  });

  const app = express();
  app.use(express.json());
  app.use("/api/social-accounts", router);

  return { app, service, controller, authenticate, authorizeRoles };
}

describe("socialAccountRoutes", () => {
  describe("role constants and dependency registries", () => {
    test("matches exact M1 role values and exposes all 10 controller handlers and 7 validators", () => {
      expect(AUTHORIZED_VIEW_ROLES).toEqual([
        "admin",
        "editor",
        "reviewer",
        "viewer",
      ]);
      expect(ADMIN_ONLY_ROLES).toEqual(["admin"]);
      expect(REQUIRED_CONTROLLER_HANDLERS).toContain(
        "getSandboxAuthorizeContext"
      );
      expect(REQUIRED_CONTROLLER_HANDLERS).toContain(
        "authorizeSandboxConnection"
      );
      expect(REQUIRED_CONTROLLER_HANDLERS).toHaveLength(10);
      expect(REQUIRED_VALIDATORS).toContain(
        "validateSandboxAuthorizeContextQuery"
      );
      expect(REQUIRED_VALIDATORS).toContain("validateSandboxAuthorizeBody");
      expect(REQUIRED_VALIDATORS).toHaveLength(7);
    });
  });

  describe("1. All 10 required endpoints registered and functional for Admin", () => {
    test("routes every endpoint to its expected handler with correct HTTP status", async () => {
      const { app, service } = createTestApp();
      const adminAuth = { Authorization: "Bearer role:admin" };

      const platformsRes = await request(app)
        .get("/api/social-accounts/platforms")
        .set(adminAuth);
      expect(platformsRes.status).toBe(200);
      expect(service.listAvailablePlatforms).toHaveBeenCalledTimes(1);

      const listRes = await request(app)
        .get("/api/social-accounts?platform=sandbox&status=connected")
        .set(adminAuth);
      expect(listRes.status).toBe(200);
      expect(service.listWorkspaceAccounts).toHaveBeenCalledTimes(1);

      const sandboxCtxRes = await request(app)
        .get(SANDBOX_AUTHORIZE_GET_PATH)
        .set(adminAuth);
      expect(sandboxCtxRes.status).toBe(200);
      expect(sandboxCtxRes.body.success).toBe(true);
      expect(service.getSandboxAuthorizeContext).toHaveBeenCalledTimes(1);

      const sandboxAuthRes = await request(app)
        .post("/api/social-accounts/sandbox/authorize")
        .set(adminAuth)
        .send({
          state: VALID_STATE,
          redirectUri: SANDBOX_CALLBACK_URI,
          decision: "approve",
          accountId: "sandbox_acc_1",
        });
      expect(sandboxAuthRes.status).toBe(200);
      expect(sandboxAuthRes.body.success).toBe(true);
      expect(JSON.stringify(sandboxAuthRes.body)).not.toContain("sbx_code_");
      expect(service.authorizeSandboxConnection).toHaveBeenCalledTimes(1);

      const getRes = await request(app)
        .get(`/api/social-accounts/${ACCOUNT_ID}`)
        .set(adminAuth);
      expect(getRes.status).toBe(200);
      expect(service.getWorkspaceAccount).toHaveBeenCalledTimes(1);

      const connectRes = await request(app)
        .post("/api/social-accounts/sandbox/connect")
        .set(adminAuth)
        .send({ scopes: ["sandbox:read"], usePkce: true });
      expect(connectRes.status).toBe(201);
      expect(connectRes.body.data).not.toHaveProperty("state");
      expect(service.initiateConnection).toHaveBeenCalledTimes(1);

      const callbackRes = await request(app).get(
        `/api/social-accounts/sandbox/callback?state=${VALID_STATE}&code=sandbox_code_123`
      );
      expect(callbackRes.status).toBe(200);
      expect(service.completeOAuthCallback).toHaveBeenCalledTimes(2);

      const refreshRes = await request(app)
        .post(`/api/social-accounts/${ACCOUNT_ID}/refresh`)
        .set(adminAuth);
      expect(refreshRes.status).toBe(200);
      expect(service.refreshAccountToken).toHaveBeenCalledTimes(1);

      const healthRes = await request(app)
        .get(`/api/social-accounts/${ACCOUNT_ID}/health`)
        .set(adminAuth);
      expect(healthRes.status).toBe(200);
      expect(service.checkAccountHealth).toHaveBeenCalledTimes(1);

      const disconnectRes = await request(app)
        .delete(`/api/social-accounts/${ACCOUNT_ID}`)
        .set(adminAuth);
      expect(disconnectRes.status).toBe(200);
      expect(service.disconnectAccount).toHaveBeenCalledTimes(1);
    });
  });

  describe("2. Authentication enforcement & ordering", () => {
    const protectedEndpoints = [
      { method: "get", path: "/api/social-accounts" },
      { method: "get", path: "/api/social-accounts/platforms" },
      { method: "get", path: SANDBOX_AUTHORIZE_GET_PATH },
      { method: "post", path: "/api/social-accounts/sandbox/authorize" },
      { method: "get", path: `/api/social-accounts/${ACCOUNT_ID}` },
      { method: "post", path: "/api/social-accounts/sandbox/connect" },
      { method: "post", path: `/api/social-accounts/${ACCOUNT_ID}/refresh` },
      { method: "get", path: `/api/social-accounts/${ACCOUNT_ID}/health` },
      { method: "delete", path: `/api/social-accounts/${ACCOUNT_ID}` },
    ];

    test.each(protectedEndpoints)(
      "requires authentication on $method $path and rejects unauthenticated requests with 401",
      async ({ method, path }) => {
        const { app, service, authenticate } = createTestApp();

        const res = await request(app)[method](path);

        expect(res.status).toBe(401);
        expect(authenticate).toHaveBeenCalledTimes(1);
        expect(service.listAvailablePlatforms).not.toHaveBeenCalled();
        expect(service.listWorkspaceAccounts).not.toHaveBeenCalled();
        expect(service.getSandboxAuthorizeContext).not.toHaveBeenCalled();
        expect(service.authorizeSandboxConnection).not.toHaveBeenCalled();
        expect(service.getWorkspaceAccount).not.toHaveBeenCalled();
        expect(service.initiateConnection).not.toHaveBeenCalled();
        expect(service.refreshAccountToken).not.toHaveBeenCalled();
        expect(service.checkAccountHealth).not.toHaveBeenCalled();
        expect(service.disconnectAccount).not.toHaveBeenCalled();
      }
    );

    test("runs authenticate BEFORE role authorization, rate limiting, and validation on protected routes", async () => {
      const spyLimiter = jest.fn((req, res, next) => next());
      const { app } = createTestApp({
        sandboxAuthorizeRateLimiter: spyLimiter,
      });

      // Invalid accountId & invalid platform without JWT must return 401, not 400
      const res1 = await request(app).get("/api/social-accounts/not-an-id");
      expect(res1.status).toBe(401);

      const res2 = await request(app)
        .post("/api/social-accounts/unsupported/connect")
        .send({ redirectUri: "https://evil.example.com" });
      expect(res2.status).toBe(401);

      // Sandbox authorize GET/POST without JWT must return 401 before limiter & validator
      const res3 = await request(app).get(
        "/api/social-accounts/sandbox/authorize?state=bad"
      );
      expect(res3.status).toBe(401);

      const res4 = await request(app)
        .post("/api/social-accounts/sandbox/authorize")
        .send({ decision: "invalid" });
      expect(res4.status).toBe(401);
      expect(spyLimiter).not.toHaveBeenCalled();

      // Non-admin on Sandbox authorize must return 403 before limiter & validator
      const res5 = await request(app)
        .post("/api/social-accounts/sandbox/authorize")
        .set("Authorization", "Bearer role:viewer")
        .send({ decision: "invalid" });
      expect(res5.status).toBe(403);
      expect(spyLimiter).not.toHaveBeenCalled();
    });
  });

  describe("3. OAuth callback does not require JWT authentication", () => {
    test("allows unauthenticated provider callback and delegates to validation & service", async () => {
      const { app, service, authenticate } = createTestApp();

      const res = await request(app).get(
        `/api/social-accounts/SANDBOX/callback?state=${VALID_STATE}&code=auth_code_1&scope=sandbox:read`
      );

      expect(res.status).toBe(200);
      expect(authenticate).not.toHaveBeenCalled();
      expect(service.completeOAuthCallback).toHaveBeenCalledWith({
        platform: "sandbox",
        state: VALID_STATE,
        code: "auth_code_1",
      });
    });

    test("handles provider-denied callback without JWT and returns safe error", async () => {
      const { app, service, authenticate } = createTestApp({
        service: createMockService({
          completeOAuthCallback: jest.fn().mockRejectedValue(
            new IntegrationError({
              code: ERROR_CODES.PROVIDER_AUTH_FAILED,
              platform: "sandbox",
            })
          ),
        }),
      });

      const res = await request(app).get(
        `/api/social-accounts/sandbox/callback?state=${VALID_STATE}&error=access_denied&error_description=Raw+secret`
      );

      expect(authenticate).not.toHaveBeenCalled();
      expect(service.completeOAuthCallback).toHaveBeenCalledWith({
        platform: "sandbox",
        state: VALID_STATE,
        error: "access_denied",
      });
      expect(res.status).toBe(401);
      expect(res.body).toEqual({
        success: false,
        code: ERROR_CODES.PROVIDER_AUTH_FAILED,
        message: SAFE_ERROR_MESSAGES[ERROR_CODES.PROVIDER_AUTH_FAILED],
        platform: "sandbox",
        retryable: false,
      });
      expect(JSON.stringify(res.body)).not.toContain("Raw");
    });
  });

  describe("4 & 5. Role-based authorization policy", () => {
    const adminOnlyEndpoints = [
      { method: "get", path: SANDBOX_AUTHORIZE_GET_PATH },
      { method: "post", path: "/api/social-accounts/sandbox/authorize" },
      { method: "post", path: "/api/social-accounts/sandbox/connect" },
      { method: "post", path: `/api/social-accounts/${ACCOUNT_ID}/refresh` },
      { method: "get", path: `/api/social-accounts/${ACCOUNT_ID}/health` },
      { method: "delete", path: `/api/social-accounts/${ACCOUNT_ID}` },
    ];

    const nonAdminRoles = ["editor", "reviewer", "viewer"];

    for (const role of nonAdminRoles) {
      test.each(adminOnlyEndpoints)(
        "rejects non-admin role '" + role + "' with 403 on $method $path",
        async ({ method, path }) => {
          const { app, service } = createTestApp();

          const res = await request(app)
          [method](path)
            .set("Authorization", `Bearer role:${role}`);

          expect(res.status).toBe(403);
          expect(res.body).toEqual({
            success: false,
            message: "Insufficient permissions",
          });
          expect(service.getSandboxAuthorizeContext).not.toHaveBeenCalled();
          expect(service.authorizeSandboxConnection).not.toHaveBeenCalled();
          expect(service.initiateConnection).not.toHaveBeenCalled();
          expect(service.refreshAccountToken).not.toHaveBeenCalled();
          expect(service.checkAccountHealth).not.toHaveBeenCalled();
          expect(service.disconnectAccount).not.toHaveBeenCalled();
        }
      );
    }

    const readOnlyEndpoints = [
      { method: "get", path: "/api/social-accounts" },
      { method: "get", path: "/api/social-accounts/platforms" },
      { method: "get", path: `/api/social-accounts/${ACCOUNT_ID}` },
    ];

    for (const role of AUTHORIZED_VIEW_ROLES) {
      test.each(readOnlyEndpoints)(
        "allows authorized viewing role '" + role + "' on $method $path",
        async ({ method, path }) => {
          const { app } = createTestApp();

          const res = await request(app)
          [method](path)
            .set("Authorization", `Bearer role:${role}`);

          expect(res.status).toBe(200);
          expect(res.body.success).toBe(true);
        }
      );
    }

    test("rejects unrecognized roles on read-only routes with 403", async () => {
      const { app, service } = createTestApp();

      const res = await request(app)
        .get("/api/social-accounts")
        .set("Authorization", "Bearer role:guest");

      expect(res.status).toBe(403);
      expect(service.listWorkspaceAccounts).not.toHaveBeenCalled();
    });
  });

  describe("6, 7, 8 & 13. Fail-closed behavior on missing security or validation dependencies", () => {
    const protectedEndpoints = [
      { method: "get", path: "/api/social-accounts" },
      { method: "get", path: "/api/social-accounts/platforms" },
      { method: "get", path: SANDBOX_AUTHORIZE_GET_PATH },
      { method: "post", path: "/api/social-accounts/sandbox/authorize" },
      { method: "get", path: `/api/social-accounts/${ACCOUNT_ID}` },
      { method: "post", path: "/api/social-accounts/sandbox/connect" },
      { method: "post", path: `/api/social-accounts/${ACCOUNT_ID}/refresh` },
      { method: "get", path: `/api/social-accounts/${ACCOUNT_ID}/health` },
      { method: "delete", path: `/api/social-accounts/${ACCOUNT_ID}` },
    ];

    test.each(protectedEndpoints)(
      "fails closed with 503 on $method $path when authenticate middleware is missing",
      async ({ method, path }) => {
        const { app, service } = createTestApp({ authenticate: null });

        const res = await request(app)
        [method](path)
          .set("Authorization", "Bearer role:admin");

        expect(res.status).toBe(503);
        expect(res.body).toEqual({
          success: false,
          code: "SERVICE_UNAVAILABLE",
          message: "Authentication middleware is not configured",
        });
        expect(service.listWorkspaceAccounts).not.toHaveBeenCalled();
        expect(service.initiateConnection).not.toHaveBeenCalled();
      }
    );

    test.each(protectedEndpoints)(
      "fails closed with 503 on $method $path when authorizeRoles middleware is missing",
      async ({ method, path }) => {
        const { app, service } = createTestApp({ authorizeRoles: null });

        const res = await request(app)
        [method](path)
          .set("Authorization", "Bearer role:admin");

        expect(res.status).toBe(503);
        expect(res.body).toEqual({
          success: false,
          code: "SERVICE_UNAVAILABLE",
          message: "Authorization middleware is not configured",
        });
        expect(service.listWorkspaceAccounts).not.toHaveBeenCalled();
        expect(service.initiateConnection).not.toHaveBeenCalled();
      }
    );

    test("fails closed with 503 when authorizeRoles returns non-function or throws", async () => {
      const badAuthorize1 = jest.fn().mockReturnValue(null);
      const { app: app1 } = createTestApp({ authorizeRoles: badAuthorize1 });
      const res1 = await request(app1)
        .get("/api/social-accounts")
        .set("Authorization", "Bearer role:admin");
      expect(res1.status).toBe(503);

      const badAuthorize2 = jest.fn(() => {
        throw new Error("misconfigured roles");
      });
      const { app: app2 } = createTestApp({ authorizeRoles: badAuthorize2 });
      const res2 = await request(app2)
        .post("/api/social-accounts/sandbox/connect")
        .set("Authorization", "Bearer role:admin");
      expect(res2.status).toBe(503);
    });

    test("fails closed with 503 on all validated endpoints (including callback) when validators are missing", async () => {
      const { app, service } = createTestApp({ validators: null });
      const adminAuth = { Authorization: "Bearer role:admin" };

      const listRes = await request(app)
        .get("/api/social-accounts")
        .set(adminAuth);
      expect(listRes.status).toBe(503);

      const getRes = await request(app)
        .get(`/api/social-accounts/${ACCOUNT_ID}`)
        .set(adminAuth);
      expect(getRes.status).toBe(503);

      const connectRes = await request(app)
        .post("/api/social-accounts/sandbox/connect")
        .set(adminAuth);
      expect(connectRes.status).toBe(503);

      const callbackRes = await request(app).get(
        `/api/social-accounts/sandbox/callback?state=${VALID_STATE}&code=abc`
      );
      expect(callbackRes.status).toBe(503);

      const refreshRes = await request(app)
        .post(`/api/social-accounts/${ACCOUNT_ID}/refresh`)
        .set(adminAuth);
      expect(refreshRes.status).toBe(503);

      const healthRes = await request(app)
        .get(`/api/social-accounts/${ACCOUNT_ID}/health`)
        .set(adminAuth);
      expect(healthRes.status).toBe(503);

      const disconnectRes = await request(app)
        .delete(`/api/social-accounts/${ACCOUNT_ID}`)
        .set(adminAuth);
      expect(disconnectRes.status).toBe(503);

      const sandboxCtxRes = await request(app)
        .get(SANDBOX_AUTHORIZE_GET_PATH)
        .set(adminAuth);
      expect(sandboxCtxRes.status).toBe(503);

      const sandboxAuthRes = await request(app)
        .post("/api/social-accounts/sandbox/authorize")
        .set(adminAuth)
        .send({
          state: VALID_STATE,
          redirectUri: SANDBOX_CALLBACK_URI,
          decision: "approve",
        });
      expect(sandboxAuthRes.status).toBe(503);

      expect(service.listWorkspaceAccounts).not.toHaveBeenCalled();
      expect(service.completeOAuthCallback).not.toHaveBeenCalled();
      expect(service.initiateConnection).not.toHaveBeenCalled();
      expect(service.getSandboxAuthorizeContext).not.toHaveBeenCalled();
      expect(service.authorizeSandboxConnection).not.toHaveBeenCalled();
    });


    test("fails closed with 503 when authentication and authorization middleware are explicitly absent", async () => {
      const router = createSocialAccountRouter({
        authenticate: null,
        authorizeRoles: null,
      });

      const app = express();
      app.use(express.json());
      app.use("/api/social-accounts", router);

      const res = await request(app).get("/api/social-accounts");

      expect(res.status).toBe(503);
      expect(res.body).toEqual({
        success: false,
        code: "SERVICE_UNAVAILABLE",
        message: "Authentication middleware is not configured",
      });

      const connectRes = await request(app).post(
        "/api/social-accounts/sandbox/connect"
      );

      expect(connectRes.status).toBe(503);
      expect(connectRes.body).toEqual({
        success: false,
        code: "SERVICE_UNAVAILABLE",
        message: "Authentication middleware is not configured",
      });
    });


    test("fails closed with 503 if rate limiter or controller handler is explicitly null or invalid", async () => {
      const { app } = createTestApp({
        connectRateLimiter: null,
        callbackRateLimiter: null,
        sandboxAuthorizeRateLimiter: null,
      });

      const connectRes = await request(app)
        .post("/api/social-accounts/sandbox/connect")
        .set("Authorization", "Bearer role:admin");
      expect(connectRes.status).toBe(503);

      const cbRes = await request(app).get(
        `/api/social-accounts/sandbox/callback?state=${VALID_STATE}&code=abc`
      );
      expect(cbRes.status).toBe(503);

      const sandboxGetRes = await request(app)
        .get(SANDBOX_AUTHORIZE_GET_PATH)
        .set("Authorization", "Bearer role:admin");
      expect(sandboxGetRes.status).toBe(503);
      expect(sandboxGetRes.body).toEqual({
        success: false,
        code: "SERVICE_UNAVAILABLE",
        message: "Rate limiting middleware is not configured",
      });

      const sandboxPostRes = await request(app)
        .post("/api/social-accounts/sandbox/authorize")
        .set("Authorization", "Bearer role:admin")
        .send({
          state: VALID_STATE,
          redirectUri: SANDBOX_CALLBACK_URI,
          decision: "approve",
        });
      expect(sandboxPostRes.status).toBe(503);

      // Invalid non-function sandboxAuthorizeRateLimiter fails closed
      const { app: appBadLimiter } = createTestApp({
        sandboxAuthorizeRateLimiter: "not-a-middleware",
      });
      const badLimiterRes = await request(appBadLimiter)
        .get(SANDBOX_AUTHORIZE_GET_PATH)
        .set("Authorization", "Bearer role:admin");
      expect(badLimiterRes.status).toBe(503);

      const { app: appNoController } = createTestApp({ controller: {} });
      const platformsRes = await request(appNoController)
        .get("/api/social-accounts/platforms")
        .set("Authorization", "Bearer role:admin");
      expect(platformsRes.status).toBe(503);

      const noCtrlSandboxGet = await request(appNoController)
        .get(SANDBOX_AUTHORIZE_GET_PATH)
        .set("Authorization", "Bearer role:admin");
      expect(noCtrlSandboxGet.status).toBe(503);

      const noCtrlSandboxPost = await request(appNoController)
        .post("/api/social-accounts/sandbox/authorize")
        .set("Authorization", "Bearer role:admin")
        .send({
          state: VALID_STATE,
          redirectUri: SANDBOX_CALLBACK_URI,
          decision: "approve",
        });
      expect(noCtrlSandboxPost.status).toBe(503);
    });
  });

  describe("9. Validation middleware enforcement per endpoint", () => {
    test("rejects invalid inputs across all validated endpoints with safe 400 errors", async () => {
      const { app, service } = createTestApp();
      const adminAuth = { Authorization: "Bearer role:admin" };

      // Invalid list query status
      const badList = await request(app)
        .get("/api/social-accounts?status=invalid_status")
        .set(adminAuth);
      expect(badList.status).toBe(400);
      expect(badList.body.code).toBe(ERROR_CODES.VALIDATION_ERROR);

      // Invalid accountId on get, refresh, health, disconnect
      for (const reqSpec of [
        { method: "get", path: "/api/social-accounts/not-an-objectid" },
        {
          method: "post",
          path: "/api/social-accounts/not-an-objectid/refresh",
        },
        { method: "get", path: "/api/social-accounts/not-an-objectid/health" },
        { method: "delete", path: "/api/social-accounts/not-an-objectid" },
      ]) {
        const res = await request(app)[reqSpec.method](reqSpec.path).set(
          adminAuth
        );
        expect(res.status).toBe(400);
        expect(res.body.code).toBe(ERROR_CODES.VALIDATION_ERROR);
      }

      // Unsupported platform on connect
      const badPlatform = await request(app)
        .post("/api/social-accounts/unsupported/connect")
        .set(adminAuth)
        .send({});
      expect(badPlatform.status).toBe(400);
      expect(badPlatform.body.code).toBe(ERROR_CODES.UNSUPPORTED_PLATFORM);

      // Forbidden redirectUri in connect body
      const badConnectBody = await request(app)
        .post("/api/social-accounts/sandbox/connect")
        .set(adminAuth)
        .send({ redirectUri: "https://evil.example.com/callback" });
      expect(badConnectBody.status).toBe(400);
      expect(badConnectBody.body.code).toBe(ERROR_CODES.VALIDATION_ERROR);

      // Forbidden redirectUri or missing code/error on callback
      const badCallbackRedirect = await request(app).get(
        `/api/social-accounts/sandbox/callback?state=${VALID_STATE}&code=abc&redirectUri=https://evil.example.com`
      );
      expect(badCallbackRedirect.status).toBe(400);
      expect(badCallbackRedirect.body.code).toBe(ERROR_CODES.VALIDATION_ERROR);

      const badCallbackBoth = await request(app).get(
        `/api/social-accounts/sandbox/callback?state=${VALID_STATE}&code=abc&error=access_denied`
      );
      expect(badCallbackBoth.status).toBe(400);
      expect(badCallbackBoth.body.code).toBe(ERROR_CODES.VALIDATION_ERROR);

      // Invalid Sandbox authorize context query (missing/bad redirectUri or extra key)
      const badSandboxGet = await request(app)
        .get(
          `/api/social-accounts/sandbox/authorize?state=${VALID_STATE}&redirectUri=${encodeURIComponent(`${SANDBOX_CALLBACK_URI}?extra=1`)}`
        )
        .set(adminAuth);
      expect(badSandboxGet.status).toBe(400);
      expect(badSandboxGet.body.code).toBe(ERROR_CODES.VALIDATION_ERROR);

      // Invalid Sandbox authorize body (forbidden quote in scope, bad decision, sensitive field)
      const badSandboxPostScope = await request(app)
        .post("/api/social-accounts/sandbox/authorize")
        .set(adminAuth)
        .send({
          state: VALID_STATE,
          redirectUri: SANDBOX_CALLBACK_URI,
          decision: "approve",
          scopes: ['sandbox:"bad"'],
        });
      expect(badSandboxPostScope.status).toBe(400);
      expect(badSandboxPostScope.body.code).toBe(ERROR_CODES.VALIDATION_ERROR);

      const badSandboxPostField = await request(app)
        .post("/api/social-accounts/sandbox/authorize")
        .set(adminAuth)
        .send({
          state: VALID_STATE,
          redirectUri: SANDBOX_CALLBACK_URI,
          decision: "approve",
          workspaceId: WORKSPACE_ID,
        });
      expect(badSandboxPostField.status).toBe(400);
      expect(badSandboxPostField.body.code).toBe(ERROR_CODES.VALIDATION_ERROR);

      expect(service.listWorkspaceAccounts).not.toHaveBeenCalled();
      expect(service.getWorkspaceAccount).not.toHaveBeenCalled();
      expect(service.getSandboxAuthorizeContext).not.toHaveBeenCalled();
      expect(service.authorizeSandboxConnection).not.toHaveBeenCalled();
      expect(service.initiateConnection).not.toHaveBeenCalled();
      expect(service.completeOAuthCallback).not.toHaveBeenCalled();
      expect(service.refreshAccountToken).not.toHaveBeenCalled();
      expect(service.checkAccountHealth).not.toHaveBeenCalled();
      expect(service.disconnectAccount).not.toHaveBeenCalled();
    });
  });

  describe("10. Rate limiting on connect and callback endpoints", () => {
    test("enforces connectRateLimiter on POST /:platform/connect and returns 429 when exceeded", async () => {
      const { app, service } = createTestApp({
        connectRateLimiter: createConnectRateLimiter({
          windowMs: 60 * 1000,
          limit: 2,
        }),
      });
      const adminAuth = { Authorization: "Bearer role:admin" };

      const r1 = await request(app)
        .post("/api/social-accounts/sandbox/connect")
        .set(adminAuth);
      const r2 = await request(app)
        .post("/api/social-accounts/sandbox/connect")
        .set(adminAuth);
      const r3 = await request(app)
        .post("/api/social-accounts/sandbox/connect")
        .set(adminAuth);

      expect(r1.status).toBe(201);
      expect(r2.status).toBe(201);
      expect(r3.status).toBe(429);
      expect(r3.body).toEqual({
        success: false,
        code: ERROR_CODES.RATE_LIMITED,
        message: "Too many OAuth connection requests. Please try again later.",
      });
      expect(service.initiateConnection).toHaveBeenCalledTimes(2);
    });

    test("enforces callbackRateLimiter on GET /:platform/callback and returns 429 when exceeded", async () => {
      const { app, service } = createTestApp({
        callbackRateLimiter: createCallbackRateLimiter({
          windowMs: 60 * 1000,
          limit: 2,
        }),
      });

      const url = `/api/social-accounts/sandbox/callback?state=${VALID_STATE}&code=code_1`;
      const r1 = await request(app).get(url);
      const r2 = await request(app).get(url);
      const r3 = await request(app).get(url);

      expect(r1.status).toBe(200);
      expect(r2.status).toBe(200);
      expect(r3.status).toBe(429);
      expect(r3.body).toEqual({
        success: false,
        code: ERROR_CODES.RATE_LIMITED,
        message: "Too many OAuth callback requests. Please try again later.",
      });
      expect(service.completeOAuthCallback).toHaveBeenCalledTimes(2);
    });

    test("enforces shared sandboxAuthorizeRateLimiter across GET and POST /sandbox/authorize and returns 429 when exceeded", async () => {
      const { app, service } = createTestApp({
        sandboxAuthorizeRateLimiter: createSandboxAuthorizeRateLimiter({
          windowMs: 60 * 1000,
          limit: 2,
        }),
      });
      const adminAuth = { Authorization: "Bearer role:admin" };

      const r1 = await request(app)
        .get(SANDBOX_AUTHORIZE_GET_PATH)
        .set(adminAuth);
      const r2 = await request(app)
        .post("/api/social-accounts/sandbox/authorize")
        .set(adminAuth)
        .send({
          state: VALID_STATE,
          redirectUri: SANDBOX_CALLBACK_URI,
          decision: "approve",
        });
      const r3 = await request(app)
        .post("/api/social-accounts/sandbox/authorize")
        .set(adminAuth)
        .send({
          state: VALID_STATE,
          redirectUri: SANDBOX_CALLBACK_URI,
          decision: "approve",
        });

      expect(r1.status).toBe(200);
      expect(r2.status).toBe(200);
      expect(r3.status).toBe(429);
      expect(r3.body).toEqual({
        success: false,
        code: ERROR_CODES.RATE_LIMITED,
        message:
          "Too many Sandbox authorization requests. Please try again later.",
      });
      expect(service.getSandboxAuthorizeContext).toHaveBeenCalledTimes(1);
      expect(service.authorizeSandboxConnection).toHaveBeenCalledTimes(1);
    });
  });

  describe("11 & 12. Route ordering and validated value propagation to controllers", () => {
    test("GET /platforms and GET /sandbox/authorize are never treated as GET /:accountId", async () => {
      const { app, service } = createTestApp();

      const res = await request(app)
        .get("/api/social-accounts/platforms")
        .set("Authorization", "Bearer role:viewer");

      expect(res.status).toBe(200);
      expect(service.listAvailablePlatforms).toHaveBeenCalledTimes(1);
      expect(service.getWorkspaceAccount).not.toHaveBeenCalled();

      const sandboxRes = await request(app)
        .get(SANDBOX_AUTHORIZE_GET_PATH)
        .set("Authorization", "Bearer role:admin");

      expect(sandboxRes.status).toBe(200);
      expect(service.getSandboxAuthorizeContext).toHaveBeenCalledTimes(1);
      expect(service.getWorkspaceAccount).not.toHaveBeenCalled();
    });

    test("passes normalized validated params, query, and body into controllers with authenticated workspace", async () => {
      const { app, service } = createTestApp();
      const adminAuth = { Authorization: "Bearer role:admin" };

      await request(app)
        .get("/api/social-accounts?platform=LinkedIn&status=EXPIRING")
        .set(adminAuth);

      expect(service.listWorkspaceAccounts).toHaveBeenCalledWith({
        workspaceId: WORKSPACE_ID,
        platform: "linkedin",
        status: "expiring",
      });

      await request(app)
        .post("/api/social-accounts/SANDBOX/connect")
        .set(adminAuth)
        .send({
          scopes: ["sandbox:read", " sandbox:profile ", "sandbox:read"],
          usePkce: true,
        });

      expect(service.initiateConnection).toHaveBeenCalledWith({
        userId: ADMIN_USER_ID,
        workspaceId: WORKSPACE_ID,
        platform: "sandbox",
        scopes: ["sandbox:read", "sandbox:profile"],
        usePkce: true,
      });

      await request(app)
        .get(
          `/api/social-accounts/sandbox/authorize?state=${VALID_STATE}&redirectUri=${encodeURIComponent(`  ${SANDBOX_CALLBACK_URI}  `)}`
        )
        .set(adminAuth);

      expect(service.getSandboxAuthorizeContext).toHaveBeenCalledWith({
        userId: ADMIN_USER_ID,
        workspaceId: WORKSPACE_ID,
        state: VALID_STATE,
        redirectUri: SANDBOX_CALLBACK_URI,
      });

      await request(app)
        .post("/api/social-accounts/sandbox/authorize")
        .set(adminAuth)
        .send({
          state: VALID_STATE,
          redirectUri: `  ${SANDBOX_CALLBACK_URI}  `,
          decision: "  APPROVE  ",
          accountId: "  sandbox_acc_1  ",
          scopes: ["sandbox:read", "sandbox:profile"],
        });

      expect(service.authorizeSandboxConnection).toHaveBeenCalledWith({
        userId: ADMIN_USER_ID,
        workspaceId: WORKSPACE_ID,
        state: VALID_STATE,
        redirectUri: SANDBOX_CALLBACK_URI,
        decision: "approve",
        accountId: "sandbox_acc_1",
        scopes: ["sandbox:read", "sandbox:profile"],
      });
    });
  });
});
