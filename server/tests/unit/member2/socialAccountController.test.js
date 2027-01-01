const mongoose = require("mongoose");
const socialAccountControllerModule = require("../../../src/controllers/socialAccountController");
const {
  createSocialAccountController,
} = socialAccountControllerModule;
const {
  ERROR_CODES,
  SAFE_ERROR_MESSAGES,
  IntegrationError,
} = require("../../../src/services/platforms/integrationError");

const USER_ID = "507f1f77bcf86cd799439011";
const WORKSPACE_ID = "507f1f77bcf86cd799439022";
const OTHER_WORKSPACE_ID = "507f1f77bcf86cd799439099";
const ACCOUNT_ID = "507f1f77bcf86cd799439033";
const VALID_STATE = "a".repeat(64);

function createMockRes() {
  const res = {
    statusCode: null,
    body: null,
    redirectedTo: null,
    status: jest.fn(function status(code) {
      res.statusCode = code;
      return res;
    }),
    json: jest.fn(function json(payload) {
      res.body = payload;
      return res;
    }),
    redirect: jest.fn(function redirect(url) {
      res.redirectedTo = url;
      return res;
    }),
  };
  return res;
}

function createMockService(overrides = {}) {
  return {
    listAvailablePlatforms: jest.fn(),
    listWorkspaceAccounts: jest.fn(),
    getWorkspaceAccount: jest.fn(),
    initiateConnection: jest.fn(),
    getSandboxAuthorizeContext: jest.fn(),
    authorizeSandboxConnection: jest.fn(),
    completeOAuthCallback: jest.fn(),
    refreshAccountToken: jest.fn(),
    checkAccountHealth: jest.fn(),
    disconnectAccount: jest.fn(),
    getValidAccessToken: jest.fn(),
    ...overrides,
  };
}

function createSafeAccount(overrides = {}) {
  return {
    _id: ACCOUNT_ID,
    workspaceId: WORKSPACE_ID,
    connectedBy: USER_ID,
    platform: "sandbox",
    platformAccountId: "sandbox_acc_1",
    accountName: "OmniPost Sandbox Main",
    username: "@omnipost_sandbox",
    accountType: "sandbox",
    avatarUrl: "https://sandbox.omnipost.local/avatars/sandbox-main.png",
    profileUrl: "https://sandbox.omnipost.local/accounts/sandbox_acc_1",
    scopes: ["sandbox:read", "sandbox:profile"],
    status: "connected",
    isMock: true,
    lastError: null,
    ...overrides,
  };
}

describe("socialAccountController", () => {
  describe("factory & API surface", () => {
    test("exposes all 10 required handlers and never exposes getValidAccessToken", () => {
      const service = createMockService();
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      expect(Object.keys(controller).sort()).toEqual([
        "authorizeSandboxConnection",
        "checkAccountHealth",
        "disconnectAccount",
        "getAccount",
        "getSandboxAuthorizeContext",
        "handleOAuthCallback",
        "initiateConnection",
        "listAccounts",
        "listAvailablePlatforms",
        "refreshAccountToken",
      ]);

      expect(controller.getValidAccessToken).toBeUndefined();
      expect(socialAccountControllerModule.getValidAccessToken).toBeUndefined();
    });

    test("throws when instantiated with an invalid service dependency", () => {
      expect(() =>
        createSocialAccountController({ socialAccountService: null })
      ).toThrow("socialAccountService dependency is required");
    });
  });

  describe("1. listAvailablePlatforms", () => {
    test("returns HTTP 200 with available platforms for authenticated user", async () => {
      const platforms = [
        {
          platform: "sandbox",
          displayName: "Sandbox",
          isSandbox: true,
          configured: true,
        },
      ];
      const service = createMockService({
        listAvailablePlatforms: jest.fn().mockReturnValue(platforms),
      });
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      const req = {
        user: { _id: USER_ID, workspaceId: WORKSPACE_ID, role: "viewer" },
      };
      const res = createMockRes();

      await controller.listAvailablePlatforms(req, res);

      expect(service.listAvailablePlatforms).toHaveBeenCalledTimes(1);
      expect(res.statusCode).toBe(200);
      expect(res.body).toEqual({
        success: true,
        data: platforms,
      });
    });

    test("rejects missing authentication context with HTTP 401 without calling service", async () => {
      const service = createMockService();
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      const res = createMockRes();
      await controller.listAvailablePlatforms({}, res);

      expect(service.listAvailablePlatforms).not.toHaveBeenCalled();
      expect(res.statusCode).toBe(401);
      expect(res.body).toEqual({
        success: false,
        message: "Authentication required",
      });
    });
  });

  describe("2. listAccounts", () => {
    test("lists workspace accounts using req.user.workspaceId (including ObjectId) and req.validated.query only", async () => {
      const account = createSafeAccount();
      const service = createMockService({
        listWorkspaceAccounts: jest.fn().mockResolvedValue([account]),
      });
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      const req = {
        user: {
          _id: new mongoose.Types.ObjectId(USER_ID),
          workspaceId: new mongoose.Types.ObjectId(WORKSPACE_ID),
          role: "editor",
        },
        query: {
          workspaceId: OTHER_WORKSPACE_ID,
          platform: "facebook",
          status: "revoked",
        },
        validated: {
          query: {
            platform: "sandbox",
            status: "connected",
          },
        },
      };
      const res = createMockRes();

      await controller.listAccounts(req, res);

      expect(service.listWorkspaceAccounts).toHaveBeenCalledTimes(1);
      expect(service.listWorkspaceAccounts).toHaveBeenCalledWith({
        workspaceId: WORKSPACE_ID,
        platform: "sandbox",
        status: "connected",
      });
      expect(res.statusCode).toBe(200);
      expect(res.body).toEqual({
        success: true,
        data: [account],
      });
    });

    test("rejects missing req.validated.query with HTTP 400 and never falls back to raw req.query", async () => {
      const service = createMockService();
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      const req = {
        user: { _id: USER_ID, workspaceId: WORKSPACE_ID },
        query: { platform: "sandbox" },
      };
      const res = createMockRes();

      await controller.listAccounts(req, res);

      expect(service.listWorkspaceAccounts).not.toHaveBeenCalled();
      expect(res.statusCode).toBe(400);
      expect(res.body).toEqual({
        success: false,
        code: ERROR_CODES.VALIDATION_ERROR,
        message: SAFE_ERROR_MESSAGES[ERROR_CODES.VALIDATION_ERROR],
        platform: null,
        retryable: false,
      });
    });

    test("rejects missing authentication context with HTTP 401", async () => {
      const service = createMockService();
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      const req = {
        validated: { query: {} },
      };
      const res = createMockRes();

      await controller.listAccounts(req, res);

      expect(service.listWorkspaceAccounts).not.toHaveBeenCalled();
      expect(res.statusCode).toBe(401);
    });
  });

  describe("3. getAccount", () => {
    test("fetches account using req.user.workspaceId and req.validated.params.accountId", async () => {
      const account = createSafeAccount();
      const service = createMockService({
        getWorkspaceAccount: jest.fn().mockResolvedValue(account),
      });
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      const req = {
        user: { _id: USER_ID, workspaceId: WORKSPACE_ID, role: "reviewer" },
        params: {
          accountId: "507f1f77bcf86cd799439088",
          workspaceId: OTHER_WORKSPACE_ID,
        },
        validated: {
          params: { accountId: ACCOUNT_ID },
        },
      };
      const res = createMockRes();

      await controller.getAccount(req, res);

      expect(service.getWorkspaceAccount).toHaveBeenCalledTimes(1);
      expect(service.getWorkspaceAccount).toHaveBeenCalledWith({
        workspaceId: WORKSPACE_ID,
        accountId: ACCOUNT_ID,
      });
      expect(res.statusCode).toBe(200);
      expect(res.body).toEqual({
        success: true,
        data: account,
      });
    });

    test("returns 404 safe IntegrationError when account is not in authenticated workspace", async () => {
      const service = createMockService({
        getWorkspaceAccount: jest.fn().mockRejectedValue(
          new IntegrationError({ code: ERROR_CODES.ACCOUNT_NOT_FOUND })
        ),
      });
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      const req = {
        user: { _id: USER_ID, workspaceId: WORKSPACE_ID },
        validated: { params: { accountId: ACCOUNT_ID } },
      };
      const res = createMockRes();

      await controller.getAccount(req, res);

      expect(res.statusCode).toBe(404);
      expect(res.body).toEqual({
        success: false,
        code: ERROR_CODES.ACCOUNT_NOT_FOUND,
        message: SAFE_ERROR_MESSAGES[ERROR_CODES.ACCOUNT_NOT_FOUND],
        platform: null,
        retryable: false,
      });
    });

    test("rejects missing validated params without falling back to raw req.params", async () => {
      const service = createMockService();
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      const req = {
        user: { _id: USER_ID, workspaceId: WORKSPACE_ID },
        params: { accountId: ACCOUNT_ID },
      };
      const res = createMockRes();

      await controller.getAccount(req, res);

      expect(service.getWorkspaceAccount).not.toHaveBeenCalled();
      expect(res.statusCode).toBe(400);
      expect(res.body.code).toBe(ERROR_CODES.VALIDATION_ERROR);
    });
  });

  describe("4. initiateConnection", () => {
    test("returns HTTP 201, derives user/workspace from req.user, uses validated inputs, and omits raw state", async () => {
      const expiresAt = new Date("2026-12-29T12:00:00.000Z");
      const service = createMockService({
        initiateConnection: jest.fn().mockResolvedValue({
          platform: "sandbox",
          authorizationUrl:
            "http://localhost:5000/api/integrations/sandbox/authorize?state=abc",
          state: VALID_STATE,
          expiresAt,
          scopes: ["sandbox:read", "sandbox:profile"],
          usesPkce: true,
        }),
      });
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      const req = {
        user: { _id: USER_ID, workspaceId: WORKSPACE_ID, role: "admin" },
        params: { platform: "facebook" },
        body: {
          userId: "507f1f77bcf86cd799439077",
          workspaceId: OTHER_WORKSPACE_ID,
          redirectUri: "https://evil.example.com/callback",
        },
        validated: {
          params: { platform: "sandbox" },
          body: { scopes: ["sandbox:read"], usePkce: true },
        },
      };
      const res = createMockRes();

      await controller.initiateConnection(req, res);

      expect(service.initiateConnection).toHaveBeenCalledTimes(1);
      expect(service.initiateConnection).toHaveBeenCalledWith({
        userId: USER_ID,
        workspaceId: WORKSPACE_ID,
        platform: "sandbox",
        scopes: ["sandbox:read"],
        usePkce: true,
      });
      expect(res.statusCode).toBe(201);
      expect(res.body).toEqual({
        success: true,
        message: "OAuth connection initiated",
        data: {
          platform: "sandbox",
          authorizationUrl:
            "http://localhost:5000/api/integrations/sandbox/authorize?state=abc",
          expiresAt,
          scopes: ["sandbox:read", "sandbox:profile"],
          usesPkce: true,
        },
      });
      expect(res.body.data).not.toHaveProperty("state");
    });

    test("rejects missing req.validated.body or req.validated.params with HTTP 400", async () => {
      const service = createMockService();
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      const reqMissingBody = {
        user: { _id: USER_ID, workspaceId: WORKSPACE_ID },
        validated: { params: { platform: "sandbox" } },
      };
      const res1 = createMockRes();
      await controller.initiateConnection(reqMissingBody, res1);
      expect(res1.statusCode).toBe(400);
      expect(service.initiateConnection).not.toHaveBeenCalled();

      const reqMissingParams = {
        user: { _id: USER_ID, workspaceId: WORKSPACE_ID },
        validated: { body: {} },
      };
      const res2 = createMockRes();
      await controller.initiateConnection(reqMissingParams, res2);
      expect(res2.statusCode).toBe(400);
      expect(service.initiateConnection).not.toHaveBeenCalled();
    });

    test("rejects missing userId or workspaceId in req.user with HTTP 401", async () => {
      const service = createMockService();
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      for (const badUser of [
        undefined,
        null,
        {},
        { _id: USER_ID },
        { workspaceId: WORKSPACE_ID },
        { _id: "   ", workspaceId: WORKSPACE_ID },
      ]) {
        const req = {
          user: badUser,
          validated: { params: { platform: "sandbox" }, body: {} },
        };
        const res = createMockRes();
        await controller.initiateConnection(req, res);
        expect(res.statusCode).toBe(401);
      }

      expect(service.initiateConnection).not.toHaveBeenCalled();
    });
  });

  describe("5. handleOAuthCallback", () => {
    test("completes OAuth callback with validated code & state, returns safe JSON (no redirect), without requiring req.user", async () => {
      const account = createSafeAccount();
      const service = createMockService({
        completeOAuthCallback: jest.fn().mockResolvedValue(account),
      });
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      const req = {
        headers: { authorization: "Bearer should_never_be_logged" },
        query: {
          state: VALID_STATE,
          code: "raw_unvalidated_code",
          redirectUri: "https://evil.example.com/cb",
          accountId: "sandbox_acc_2",
          workspaceId: OTHER_WORKSPACE_ID,
        },
        validated: {
          params: { platform: "sandbox" },
          query: {
            state: VALID_STATE,
            code: "sandbox_code_valid_123",
          },
        },
      };
      const res = createMockRes();

      await controller.handleOAuthCallback(req, res);

      expect(service.completeOAuthCallback).toHaveBeenCalledTimes(1);
      expect(service.completeOAuthCallback).toHaveBeenCalledWith({
        platform: "sandbox",
        state: VALID_STATE,
        code: "sandbox_code_valid_123",
      });
      expect(res.redirect).not.toHaveBeenCalled();
      expect(res.statusCode).toBe(200);
      expect(res.body).toEqual({
        success: true,
        message: "Social account connected successfully",
        data: account,
      });
    });

    test("forwards provider-denied callback error/state and returns safe PROVIDER_AUTH_FAILED response without logging", async () => {
      const consoleErrorSpy = jest
        .spyOn(console, "error")
        .mockImplementation(() => {});
      const consoleLogSpy = jest
        .spyOn(console, "log")
        .mockImplementation(() => {});

      try {
        const service = createMockService({
          completeOAuthCallback: jest.fn().mockRejectedValue(
            new IntegrationError({
              code: ERROR_CODES.PROVIDER_AUTH_FAILED,
              message: "Raw secret access_token=tok_leak_123",
              platform: "sandbox",
            })
          ),
        });
        const controller = createSocialAccountController({
          socialAccountService: service,
        });

        const req = {
          validated: {
            params: { platform: "sandbox" },
            query: {
              state: VALID_STATE,
              error: "access_denied",
            },
          },
        };
        const res = createMockRes();

        await controller.handleOAuthCallback(req, res);

        expect(service.completeOAuthCallback).toHaveBeenCalledWith({
          platform: "sandbox",
          state: VALID_STATE,
          error: "access_denied",
        });
        expect(res.statusCode).toBe(401);
        expect(res.body).toEqual({
          success: false,
          code: ERROR_CODES.PROVIDER_AUTH_FAILED,
          message: SAFE_ERROR_MESSAGES[ERROR_CODES.PROVIDER_AUTH_FAILED],
          platform: "sandbox",
          retryable: false,
        });
        expect(JSON.stringify(res.body)).not.toContain("tok_leak_123");
        expect(consoleErrorSpy).not.toHaveBeenCalled();
        expect(consoleLogSpy).not.toHaveBeenCalled();
      } finally {
        consoleErrorSpy.mockRestore();
        consoleLogSpy.mockRestore();
      }
    });

    test("rejects missing or invalid req.validated.query without falling back to raw req.query", async () => {
      const service = createMockService();
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      const invalidReqs = [
        // Missing req.validated entirely (raw query present)
        {
          params: { platform: "sandbox" },
          query: { state: VALID_STATE, code: "abc" },
        },
        // Both code and error present
        {
          validated: {
            params: { platform: "sandbox" },
            query: { state: VALID_STATE, code: "abc", error: "access_denied" },
          },
        },
        // Neither code nor error present
        {
          validated: {
            params: { platform: "sandbox" },
            query: { state: VALID_STATE },
          },
        },
        // Missing state
        {
          validated: {
            params: { platform: "sandbox" },
            query: { code: "abc" },
          },
        },
      ];

      for (const req of invalidReqs) {
        const res = createMockRes();
        await controller.handleOAuthCallback(req, res);
        expect(res.statusCode).toBe(400);
        expect(res.body.code).toBe(ERROR_CODES.VALIDATION_ERROR);
      }

      expect(service.completeOAuthCallback).not.toHaveBeenCalled();
    });
  });

  describe("6. refreshAccountToken", () => {
    test("refreshes token within authenticated workspace and returns HTTP 200", async () => {
      const refreshed = createSafeAccount({
        lastSyncedAt: new Date("2026-12-29T11:30:00.000Z"),
      });
      const service = createMockService({
        refreshAccountToken: jest.fn().mockResolvedValue(refreshed),
      });
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      const req = {
        user: { _id: USER_ID, workspaceId: WORKSPACE_ID, role: "admin" },
        validated: { params: { accountId: ACCOUNT_ID } },
      };
      const res = createMockRes();

      await controller.refreshAccountToken(req, res);

      expect(service.refreshAccountToken).toHaveBeenCalledWith({
        workspaceId: WORKSPACE_ID,
        accountId: ACCOUNT_ID,
      });
      expect(res.statusCode).toBe(200);
      expect(res.body).toEqual({
        success: true,
        message: "Social account token refreshed",
        data: refreshed,
      });
    });

    test("preserves IntegrationError status codes (e.g. 409 ACCOUNT_DISCONNECTED, 401 TOKEN_REVOKED)", async () => {
      const service = createMockService({
        refreshAccountToken: jest.fn().mockRejectedValue(
          new IntegrationError({
            code: ERROR_CODES.ACCOUNT_DISCONNECTED,
            platform: "sandbox",
          })
        ),
      });
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      const req = {
        user: { _id: USER_ID, workspaceId: WORKSPACE_ID },
        validated: { params: { accountId: ACCOUNT_ID } },
      };
      const res = createMockRes();

      await controller.refreshAccountToken(req, res);

      expect(res.statusCode).toBe(409);
      expect(res.body).toEqual({
        success: false,
        code: ERROR_CODES.ACCOUNT_DISCONNECTED,
        message: SAFE_ERROR_MESSAGES[ERROR_CODES.ACCOUNT_DISCONNECTED],
        platform: "sandbox",
        retryable: false,
      });
    });

    test("rejects missing auth (401) and missing validated params (400)", async () => {
      const service = createMockService();
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      const res401 = createMockRes();
      await controller.refreshAccountToken(
        { validated: { params: { accountId: ACCOUNT_ID } } },
        res401
      );
      expect(res401.statusCode).toBe(401);

      const res400 = createMockRes();
      await controller.refreshAccountToken(
        {
          user: { _id: USER_ID, workspaceId: WORKSPACE_ID },
          params: { accountId: ACCOUNT_ID },
        },
        res400
      );
      expect(res400.statusCode).toBe(400);
      expect(service.refreshAccountToken).not.toHaveBeenCalled();
    });
  });

  describe("7. checkAccountHealth", () => {
    test("checks health within authenticated workspace and returns HTTP 200", async () => {
      const account = createSafeAccount();
      const health = {
        healthy: true,
        status: "connected",
        checkedAt: new Date("2026-12-29T11:30:00.000Z"),
        errorCode: null,
        message: null,
      };
      const service = createMockService({
        checkAccountHealth: jest.fn().mockResolvedValue({ account, health }),
      });
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      const req = {
        user: { _id: USER_ID, workspaceId: WORKSPACE_ID },
        validated: { params: { accountId: ACCOUNT_ID } },
      };
      const res = createMockRes();

      await controller.checkAccountHealth(req, res);

      expect(service.checkAccountHealth).toHaveBeenCalledWith({
        workspaceId: WORKSPACE_ID,
        accountId: ACCOUNT_ID,
      });
      expect(res.statusCode).toBe(200);
      expect(res.body).toEqual({
        success: true,
        data: { account, health },
      });
    });

    test("rejects missing auth (401) and missing validated params (400)", async () => {
      const service = createMockService();
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      const res401 = createMockRes();
      await controller.checkAccountHealth(
        { validated: { params: { accountId: ACCOUNT_ID } } },
        res401
      );
      expect(res401.statusCode).toBe(401);

      const res400 = createMockRes();
      await controller.checkAccountHealth(
        { user: { _id: USER_ID, workspaceId: WORKSPACE_ID } },
        res400
      );
      expect(res400.statusCode).toBe(400);
      expect(service.checkAccountHealth).not.toHaveBeenCalled();
    });
  });

  describe("8. disconnectAccount", () => {
    test("disconnects account within authenticated workspace and returns HTTP 200", async () => {
      const disconnected = createSafeAccount({ status: "disconnected" });
      const service = createMockService({
        disconnectAccount: jest.fn().mockResolvedValue({
          account: disconnected,
          remoteRevoked: true,
        }),
      });
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      const req = {
        user: { _id: USER_ID, workspaceId: WORKSPACE_ID, role: "admin" },
        validated: { params: { accountId: ACCOUNT_ID } },
      };
      const res = createMockRes();

      await controller.disconnectAccount(req, res);

      expect(service.disconnectAccount).toHaveBeenCalledWith({
        workspaceId: WORKSPACE_ID,
        accountId: ACCOUNT_ID,
      });
      expect(res.statusCode).toBe(200);
      expect(res.body).toEqual({
        success: true,
        message: "Social account disconnected",
        data: {
          account: disconnected,
          remoteRevoked: true,
        },
      });
    });

    test("rejects missing auth (401) and missing validated params (400)", async () => {
      const service = createMockService();
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      const res401 = createMockRes();
      await controller.disconnectAccount(
        { validated: { params: { accountId: ACCOUNT_ID } } },
        res401
      );
      expect(res401.statusCode).toBe(401);

      const res400 = createMockRes();
      await controller.disconnectAccount(
        { user: { _id: USER_ID, workspaceId: WORKSPACE_ID } },
        res400
      );
      expect(res400.statusCode).toBe(400);
      expect(service.disconnectAccount).not.toHaveBeenCalled();
    });
  });

  describe("security: token stripping and unexpected error sanitization", () => {
    test("defensively strips any access/refresh/encrypted tokens, verifiers, or client secrets from service responses", async () => {
      const leakyAccount = {
        ...createSafeAccount(),
        accessToken: "plain_access_secret",
        refreshToken: "plain_refresh_secret",
        encryptedAccessToken: "v1:00112233445566778899aabb:00112233445566778899aabbccddeeff:aa",
        encryptedRefreshToken: "v1:00112233445566778899aabb:00112233445566778899aabbccddeeff:bb",
        codeVerifier: "pkce_secret_verifier",
        clientSecret: "provider_client_secret",
      };

      const service = createMockService({
        getWorkspaceAccount: jest.fn().mockResolvedValue(leakyAccount),
      });
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      const req = {
        user: { _id: USER_ID, workspaceId: WORKSPACE_ID },
        validated: { params: { accountId: ACCOUNT_ID } },
      };
      const res = createMockRes();

      await controller.getAccount(req, res);

      expect(res.statusCode).toBe(200);
      const serialized = JSON.stringify(res.body);
      expect(serialized).not.toContain("plain_access_secret");
      expect(serialized).not.toContain("plain_refresh_secret");
      expect(serialized).not.toContain("encryptedAccessToken");
      expect(serialized).not.toContain("encryptedRefreshToken");
      expect(serialized).not.toContain("pkce_secret_verifier");
      expect(serialized).not.toContain("provider_client_secret");
      expect(res.body.data.accountName).toBe("OmniPost Sandbox Main");
    });

    test("returns generic HTTP 500 without stack traces, raw DB errors, or sensitive strings on unexpected errors", async () => {
      const consoleErrorSpy = jest
        .spyOn(console, "error")
        .mockImplementation(() => {});

      try {
        const sensitiveErr = new Error(
          "MongoServerError: mongodb://admin:SuperSecretPass@db.internal/omnipost client_secret=xyz"
        );
        const service = createMockService({
          listWorkspaceAccounts: jest.fn().mockRejectedValue(sensitiveErr),
        });
        const controller = createSocialAccountController({
          socialAccountService: service,
        });

        const req = {
          user: { _id: USER_ID, workspaceId: WORKSPACE_ID },
          validated: { query: {} },
        };
        const res = createMockRes();

        await controller.listAccounts(req, res);

        expect(res.statusCode).toBe(500);
        expect(res.body).toEqual({
          success: false,
          code: "INTERNAL_ERROR",
          message: "An unexpected error occurred",
        });

        const serialized = JSON.stringify(res.body);
        expect(serialized).not.toContain("SuperSecretPass");
        expect(serialized).not.toContain("MongoServerError");
        expect(serialized).not.toContain("client_secret");
        expect(serialized).not.toContain("stack");
        expect(consoleErrorSpy).not.toHaveBeenCalled();
      } finally {
        consoleErrorSpy.mockRestore();
      }
    });

    test("preserves retryable IntegrationError metadata (e.g. 429 RATE_LIMITED)", async () => {
      const service = createMockService({
        checkAccountHealth: jest.fn().mockRejectedValue(
          new IntegrationError({
            code: ERROR_CODES.RATE_LIMITED,
            message: "Raw provider 429 body with Bearer secret_token",
            platform: "x",
          })
        ),
      });
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      const req = {
        user: { _id: USER_ID, workspaceId: WORKSPACE_ID },
        validated: { params: { accountId: ACCOUNT_ID } },
      };
      const res = createMockRes();

      await controller.checkAccountHealth(req, res);

      expect(res.statusCode).toBe(429);
      expect(res.body).toEqual({
        success: false,
        code: ERROR_CODES.RATE_LIMITED,
        message: SAFE_ERROR_MESSAGES[ERROR_CODES.RATE_LIMITED],
        platform: "x",
        retryable: true,
      });
      expect(JSON.stringify(res.body)).not.toContain("secret_token");
    });
  });

  describe("10. getSandboxAuthorizeContext", () => {
    const TRUSTED_REDIRECT_URI =
      "http://localhost:5000/api/social-accounts/sandbox/callback";

    test("calls service with authenticated user/workspace and validated query only, ignoring raw query & client identity", async () => {
      const expiresAt = new Date("2027-01-01T12:10:00.000Z");
      const mockContext = {
        platform: "sandbox",
        displayName: "Sandbox",
        isSandbox: true,
        expiresAt,
        redirectUri: TRUSTED_REDIRECT_URI,
        accounts: [
          {
            platformAccountId: "sandbox_acc_1",
            accountName: "OmniPost Sandbox Main",
            username: "@omnipost_sandbox",
            accountType: "sandbox",
            avatarUrl: "https://sandbox.omnipost.local/avatars/sandbox-main.png",
            profileUrl: "https://sandbox.omnipost.local/accounts/sandbox_acc_1",
            isMock: true,
            accessToken: "should_be_stripped_nested",
          },
        ],
        // Simulated sensitive fields that must never be returned
        stateHash: "b".repeat(64),
        codeVerifier: "pkce_verifier_secret",
        encryptedCodeVerifier: "v1:aa:bb:cc",
        accessToken: "sbx_at_secret",
        refreshToken: "sbx_rt_secret",
        consentDecision: null,
      };

      const service = createMockService({
        getSandboxAuthorizeContext: jest.fn().mockResolvedValue(mockContext),
      });
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      const req = {
        user: {
          _id: new mongoose.Types.ObjectId(USER_ID),
          workspaceId: new mongoose.Types.ObjectId(WORKSPACE_ID),
          role: "admin",
        },
        query: {
          userId: OTHER_WORKSPACE_ID,
          workspaceId: OTHER_WORKSPACE_ID,
          state: "f".repeat(64),
          redirectUri: "https://evil.example/cb",
          extra: "ignored",
        },
        validated: {
          query: {
            state: VALID_STATE,
            redirectUri: TRUSTED_REDIRECT_URI,
            userId: OTHER_WORKSPACE_ID,
            workspaceId: OTHER_WORKSPACE_ID,
          },
        },
      };
      const res = createMockRes();

      await controller.getSandboxAuthorizeContext(req, res);

      expect(service.getSandboxAuthorizeContext).toHaveBeenCalledTimes(1);
      expect(service.getSandboxAuthorizeContext).toHaveBeenCalledWith({
        userId: USER_ID,
        workspaceId: WORKSPACE_ID,
        state: VALID_STATE,
        redirectUri: TRUSTED_REDIRECT_URI,
      });

      expect(res.statusCode).toBe(200);
      expect(res.body).toEqual({
        success: true,
        data: {
          platform: "sandbox",
          displayName: "Sandbox",
          isSandbox: true,
          expiresAt,
          redirectUri: TRUSTED_REDIRECT_URI,
          accounts: [
            {
              platformAccountId: "sandbox_acc_1",
              accountName: "OmniPost Sandbox Main",
              username: "@omnipost_sandbox",
              accountType: "sandbox",
              avatarUrl:
                "https://sandbox.omnipost.local/avatars/sandbox-main.png",
              profileUrl:
                "https://sandbox.omnipost.local/accounts/sandbox_acc_1",
              isMock: true,
            },
          ],
        },
      });

      const serialized = JSON.stringify(res.body);
      expect(serialized).not.toContain("stateHash");
      expect(serialized).not.toContain("pkce_verifier_secret");
      expect(serialized).not.toContain("encryptedCodeVerifier");
      expect(serialized).not.toContain("sbx_at_secret");
      expect(serialized).not.toContain("sbx_rt_secret");
      expect(serialized).not.toContain("should_be_stripped_nested");
      expect(serialized).not.toContain("consentDecision");
    });

    test("rejects missing req.user with 401 and missing/incomplete req.validated.query with 400 without calling service", async () => {
      const service = createMockService();
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      const resUnauth = createMockRes();
      await controller.getSandboxAuthorizeContext(
        {
          validated: {
            query: { state: VALID_STATE, redirectUri: TRUSTED_REDIRECT_URI },
          },
        },
        resUnauth
      );
      expect(resUnauth.statusCode).toBe(401);

      // Raw req.query must never be used as fallback
      const resNoValidated = createMockRes();
      await controller.getSandboxAuthorizeContext(
        {
          user: { _id: USER_ID, workspaceId: WORKSPACE_ID },
          query: { state: VALID_STATE, redirectUri: TRUSTED_REDIRECT_URI },
        },
        resNoValidated
      );
      expect(resNoValidated.statusCode).toBe(400);
      expect(resNoValidated.body.code).toBe(ERROR_CODES.VALIDATION_ERROR);

      const resMissingRedirect = createMockRes();
      await controller.getSandboxAuthorizeContext(
        {
          user: { _id: USER_ID, workspaceId: WORKSPACE_ID },
          validated: { query: { state: VALID_STATE } },
        },
        resMissingRedirect
      );
      expect(resMissingRedirect.statusCode).toBe(400);

      expect(service.getSandboxAuthorizeContext).not.toHaveBeenCalled();
    });

    test("handles IntegrationError and unexpected errors safely without exposing internals", async () => {
      const integrationErrService = createMockService({
        getSandboxAuthorizeContext: jest.fn().mockRejectedValue(
          new IntegrationError({
            code: ERROR_CODES.INVALID_GRANT,
            message: "Internal stateHash=secret_hash_leak",
            platform: "sandbox",
          })
        ),
      });
      const controller1 = createSocialAccountController({
        socialAccountService: integrationErrService,
      });

      const req = {
        user: { _id: USER_ID, workspaceId: WORKSPACE_ID },
        validated: {
          query: { state: VALID_STATE, redirectUri: TRUSTED_REDIRECT_URI },
        },
      };
      const res1 = createMockRes();
      await controller1.getSandboxAuthorizeContext(req, res1);

      expect(res1.statusCode).toBe(400);
      expect(res1.body).toEqual({
        success: false,
        code: ERROR_CODES.INVALID_GRANT,
        message: SAFE_ERROR_MESSAGES[ERROR_CODES.INVALID_GRANT],
        platform: "sandbox",
        retryable: false,
      });
      expect(JSON.stringify(res1.body)).not.toContain("secret_hash_leak");

      const unexpectedService = createMockService({
        getSandboxAuthorizeContext: jest
          .fn()
          .mockRejectedValue(new Error("MongoError: internal_db_secret")),
      });
      const controller2 = createSocialAccountController({
        socialAccountService: unexpectedService,
      });
      const res2 = createMockRes();
      await controller2.getSandboxAuthorizeContext(req, res2);

      expect(res2.statusCode).toBe(500);
      expect(res2.body).toEqual({
        success: false,
        code: "INTERNAL_ERROR",
        message: "An unexpected error occurred",
      });
      expect(JSON.stringify(res2.body)).not.toContain("internal_db_secret");
    });
  });

  describe("11. authorizeSandboxConnection", () => {
    const TRUSTED_REDIRECT_URI =
      "http://localhost:5000/api/social-accounts/sandbox/callback";
    const VALID_PKCE_CHALLENGE = "a".repeat(43);

    test("handles approve via server-side callback handoff without exposing raw authorization code, callbackUrl, or tokens in JSON", async () => {
      const expiresAt = new Date("2027-01-01T12:05:00.000Z");
      const issuedCode = "sbx_code_issued_secret_123456";
      const callbackUrl = `${TRUSTED_REDIRECT_URI}?state=${VALID_STATE}&code=${issuedCode}`;
      const connectedAccount = createSafeAccount({
        platformAccountId: "sandbox_acc_2",
        accountName: "OmniPost Sandbox Brand",
        username: "@omnipost_sandbox_brand",
      });

      const service = createMockService({
        authorizeSandboxConnection: jest.fn().mockResolvedValue({
          platform: "sandbox",
          decision: "approve",
          accountId: "sandbox_acc_2",
          scopes: ["sandbox:read", "sandbox:profile"],
          expiresAt,
          callbackUrl,
          // Simulated extra sensitive fields that must never be serialized
          code: "sbx_code_raw_leak",
          accessToken: "sbx_at_secret",
          refreshToken: "sbx_rt_secret",
          codeVerifier: "pkce_verifier_secret",
          stateHash: "c".repeat(64),
        }),
        completeOAuthCallback: jest.fn().mockResolvedValue({
          ...connectedAccount,
          accessToken: "nested_at_leak",
          refreshToken: "nested_rt_leak",
          encryptedAccessToken: "v1:aa:bb:cc",
          codeVerifier: "nested_pkce_leak",
        }),
      });
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      const req = {
        user: {
          _id: new mongoose.Types.ObjectId(USER_ID),
          workspaceId: new mongoose.Types.ObjectId(WORKSPACE_ID),
          role: "admin",
        },
        body: {
          userId: OTHER_WORKSPACE_ID,
          workspaceId: OTHER_WORKSPACE_ID,
          platform: "linkedin",
          decision: "deny",
        },
        validated: {
          body: {
            state: VALID_STATE,
            redirectUri: TRUSTED_REDIRECT_URI,
            decision: "approve",
            accountId: "sandbox_acc_2",
            scopes: ["sandbox:read", "sandbox:profile"],
            codeChallenge: VALID_PKCE_CHALLENGE,
            codeChallengeMethod: "S256",
            userId: OTHER_WORKSPACE_ID,
            workspaceId: OTHER_WORKSPACE_ID,
            platform: "linkedin",
          },
        },
      };
      const res = createMockRes();

      await controller.authorizeSandboxConnection(req, res);

      expect(service.authorizeSandboxConnection).toHaveBeenCalledTimes(1);
      expect(service.authorizeSandboxConnection).toHaveBeenCalledWith({
        userId: USER_ID,
        workspaceId: WORKSPACE_ID,
        state: VALID_STATE,
        redirectUri: TRUSTED_REDIRECT_URI,
        decision: "approve",
        accountId: "sandbox_acc_2",
        scopes: ["sandbox:read", "sandbox:profile"],
        codeChallenge: VALID_PKCE_CHALLENGE,
        codeChallengeMethod: "S256",
      });

      // Controller completes callback server-side using trusted callbackUrl params
      expect(service.completeOAuthCallback).toHaveBeenCalledTimes(1);
      expect(service.completeOAuthCallback).toHaveBeenCalledWith({
        platform: "sandbox",
        state: VALID_STATE,
        code: issuedCode,
      });

      expect(res.redirect).not.toHaveBeenCalled();
      expect(res.statusCode).toBe(200);
      expect(res.body).toEqual({
        success: true,
        message: "Social account connected successfully",
        data: {
          platform: "sandbox",
          decision: "approve",
          redirectPath: "/social-accounts?oauth=success",
          account: connectedAccount,
        },
      });

      // Verify zero raw authorization code, callbackUrl, state, tokens, or verifier appear in JSON
      expect(res.body.data).not.toHaveProperty("code");
      expect(res.body.data).not.toHaveProperty("callbackUrl");
      expect(res.body.data).not.toHaveProperty("accessToken");
      expect(res.body.data).not.toHaveProperty("refreshToken");
      expect(res.body.data).not.toHaveProperty("codeVerifier");
      expect(res.body.data).not.toHaveProperty("stateHash");

      const serialized = JSON.stringify(res.body);
      expect(serialized).not.toContain(issuedCode);
      expect(serialized).not.toContain("sbx_code_");
      expect(serialized).not.toContain("callbackUrl");
      expect(serialized).not.toContain(VALID_STATE);
      expect(serialized).not.toContain("sbx_at_secret");
      expect(serialized).not.toContain("sbx_rt_secret");
      expect(serialized).not.toContain("nested_at_leak");
      expect(serialized).not.toContain("nested_rt_leak");
      expect(serialized).not.toContain("encryptedAccessToken");
      expect(serialized).not.toContain("pkce_verifier_secret");
      expect(serialized).not.toContain("nested_pkce_leak");
    });

    test("handles deny via server-side callback consumption without exposing callbackUrl, state, or code", async () => {
      const callbackUrl = `${TRUSTED_REDIRECT_URI}?state=${VALID_STATE}&error=access_denied`;
      const service = createMockService({
        authorizeSandboxConnection: jest.fn().mockResolvedValue({
          platform: "sandbox",
          decision: "deny",
          callbackUrl,
          stateHash: "d".repeat(64),
          codeVerifier: "should_not_leak",
        }),
        completeOAuthCallback: jest.fn().mockRejectedValue(
          new IntegrationError({
            code: ERROR_CODES.PROVIDER_AUTH_FAILED,
            platform: "sandbox",
          })
        ),
      });
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      const req = {
        user: { _id: USER_ID, workspaceId: WORKSPACE_ID, role: "admin" },
        validated: {
          body: {
            state: VALID_STATE,
            redirectUri: TRUSTED_REDIRECT_URI,
            decision: "deny",
          },
        },
      };
      const res = createMockRes();

      await controller.authorizeSandboxConnection(req, res);

      expect(service.authorizeSandboxConnection).toHaveBeenCalledTimes(1);
      expect(service.authorizeSandboxConnection).toHaveBeenCalledWith({
        userId: USER_ID,
        workspaceId: WORKSPACE_ID,
        state: VALID_STATE,
        redirectUri: TRUSTED_REDIRECT_URI,
        decision: "deny",
      });
      expect(service.completeOAuthCallback).toHaveBeenCalledTimes(1);
      expect(service.completeOAuthCallback).toHaveBeenCalledWith({
        platform: "sandbox",
        state: VALID_STATE,
        error: "access_denied",
      });

      expect(res.statusCode).toBe(200);
      expect(res.body).toEqual({
        success: true,
        message: "Sandbox authorization denied",
        data: {
          platform: "sandbox",
          decision: "deny",
          errorCode: ERROR_CODES.PROVIDER_AUTH_FAILED,
          redirectPath: "/social-accounts?oauth=error&code=PROVIDER_AUTH_FAILED",
        },
      });
      const serialized = JSON.stringify(res.body);
      expect(serialized).not.toContain("callbackUrl");
      expect(serialized).not.toContain(VALID_STATE);
      expect(serialized).not.toContain("should_not_leak");
      expect(serialized).not.toContain("stateHash");
    });

    test("propagates callback completion errors (e.g. PKCE INVALID_GRANT on approve or expired state on deny) safely without returning 200", async () => {
      const issuedCode = "sbx_code_pkce_fail_999";
      const pkceFailService = createMockService({
        authorizeSandboxConnection: jest.fn().mockResolvedValue({
          platform: "sandbox",
          decision: "approve",
          accountId: "sandbox_acc_1",
          scopes: ["sandbox:read"],
          expiresAt: new Date(),
          callbackUrl: `${TRUSTED_REDIRECT_URI}?state=${VALID_STATE}&code=${issuedCode}`,
        }),
        completeOAuthCallback: jest.fn().mockRejectedValue(
          new IntegrationError({
            code: ERROR_CODES.INVALID_GRANT,
            message: `PKCE mismatch for ${issuedCode}`,
            platform: "sandbox",
          })
        ),
      });

      const controller1 = createSocialAccountController({
        socialAccountService: pkceFailService,
      });
      const res1 = createMockRes();
      await controller1.authorizeSandboxConnection(
        {
          user: { _id: USER_ID, workspaceId: WORKSPACE_ID },
          validated: {
            body: {
              state: VALID_STATE,
              redirectUri: TRUSTED_REDIRECT_URI,
              decision: "approve",
            },
          },
        },
        res1
      );

      expect(res1.statusCode).toBe(400);
      expect(res1.body).toEqual({
        success: false,
        code: ERROR_CODES.INVALID_GRANT,
        message: SAFE_ERROR_MESSAGES[ERROR_CODES.INVALID_GRANT],
        platform: "sandbox",
        retryable: false,
      });
      expect(JSON.stringify(res1.body)).not.toContain(issuedCode);

      // Unexpected error during deny callback consumption must not become 200
      const denyExpiredService = createMockService({
        authorizeSandboxConnection: jest.fn().mockResolvedValue({
          platform: "sandbox",
          decision: "deny",
          callbackUrl: `${TRUSTED_REDIRECT_URI}?state=${VALID_STATE}&error=access_denied`,
        }),
        completeOAuthCallback: jest.fn().mockRejectedValue(
          new IntegrationError({
            code: ERROR_CODES.INVALID_GRANT,
            platform: "sandbox",
          })
        ),
      });

      const controller2 = createSocialAccountController({
        socialAccountService: denyExpiredService,
      });
      const res2 = createMockRes();
      await controller2.authorizeSandboxConnection(
        {
          user: { _id: USER_ID, workspaceId: WORKSPACE_ID },
          validated: {
            body: {
              state: VALID_STATE,
              redirectUri: TRUSTED_REDIRECT_URI,
              decision: "deny",
            },
          },
        },
        res2
      );

      expect(res2.statusCode).toBe(400);
      expect(res2.body.code).toBe(ERROR_CODES.INVALID_GRANT);
    });

    test("rejects missing req.user with 401 and missing/invalid req.validated.body with 400 without calling service", async () => {
      const service = createMockService();
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      const resUnauth = createMockRes();
      await controller.authorizeSandboxConnection(
        {
          validated: {
            body: {
              state: VALID_STATE,
              redirectUri: TRUSTED_REDIRECT_URI,
              decision: "approve",
            },
          },
        },
        resUnauth
      );
      expect(resUnauth.statusCode).toBe(401);

      // Raw req.body must never be used as fallback
      const resRawOnly = createMockRes();
      await controller.authorizeSandboxConnection(
        {
          user: { _id: USER_ID, workspaceId: WORKSPACE_ID },
          body: {
            state: VALID_STATE,
            redirectUri: TRUSTED_REDIRECT_URI,
            decision: "approve",
          },
        },
        resRawOnly
      );
      expect(resRawOnly.statusCode).toBe(400);

      const resBadDecision = createMockRes();
      await controller.authorizeSandboxConnection(
        {
          user: { _id: USER_ID, workspaceId: WORKSPACE_ID },
          validated: {
            body: {
              state: VALID_STATE,
              redirectUri: TRUSTED_REDIRECT_URI,
              decision: "allow",
            },
          },
        },
        resBadDecision
      );
      expect(resBadDecision.statusCode).toBe(400);

      expect(service.authorizeSandboxConnection).not.toHaveBeenCalled();
      expect(service.completeOAuthCallback).not.toHaveBeenCalled();
    });

    test("handles IntegrationError (e.g. duplicate approval INVALID_GRANT) and unexpected errors safely without turning failures into 200", async () => {
      const dupService = createMockService({
        authorizeSandboxConnection: jest.fn().mockRejectedValue(
          new IntegrationError({
            code: ERROR_CODES.INVALID_GRANT,
            message: "Duplicate consent decision with secret_code_123",
            platform: "sandbox",
          })
        ),
      });
      const controller1 = createSocialAccountController({
        socialAccountService: dupService,
      });

      const req = {
        user: { _id: USER_ID, workspaceId: WORKSPACE_ID },
        validated: {
          body: {
            state: VALID_STATE,
            redirectUri: TRUSTED_REDIRECT_URI,
            decision: "approve",
          },
        },
      };
      const res1 = createMockRes();
      await controller1.authorizeSandboxConnection(req, res1);

      expect(res1.statusCode).toBe(400);
      expect(res1.body).toEqual({
        success: false,
        code: ERROR_CODES.INVALID_GRANT,
        message: SAFE_ERROR_MESSAGES[ERROR_CODES.INVALID_GRANT],
        platform: "sandbox",
        retryable: false,
      });
      expect(JSON.stringify(res1.body)).not.toContain("secret_code_123");
      expect(dupService.completeOAuthCallback).not.toHaveBeenCalled();

      const boomService = createMockService({
        authorizeSandboxConnection: jest
          .fn()
          .mockRejectedValue(new Error("ECONNREFUSED mongodb://secret")),
      });
      const controller2 = createSocialAccountController({
        socialAccountService: boomService,
      });
      const res2 = createMockRes();
      await controller2.authorizeSandboxConnection(req, res2);

      expect(res2.statusCode).toBe(500);
      expect(res2.body).toEqual({
        success: false,
        code: "INTERNAL_ERROR",
        message: "An unexpected error occurred",
      });
      expect(JSON.stringify(res2.body)).not.toContain("mongodb://secret");
    });

    test.each([
      {
        label: "callback origin mismatch",
        decision: "approve",
        serviceResult: {
          platform: "sandbox",
          decision: "approve",
          callbackUrl: `https://evil.example/api/social-accounts/sandbox/callback?state=${VALID_STATE}&code=sbx_code_leak_1`,
        },
      },
      {
        label: "callback pathname mismatch",
        decision: "approve",
        serviceResult: {
          platform: "sandbox",
          decision: "approve",
          callbackUrl: `http://localhost:5000/api/social-accounts/facebook/callback?state=${VALID_STATE}&code=sbx_code_leak_2`,
        },
      },
      {
        label: "duplicate state parameter",
        decision: "approve",
        serviceResult: {
          platform: "sandbox",
          decision: "approve",
          callbackUrl: `${TRUSTED_REDIRECT_URI}?state=${VALID_STATE}&state=${VALID_STATE}&code=sbx_code_leak_3`,
        },
      },
      {
        label: "duplicate code parameter",
        decision: "approve",
        serviceResult: {
          platform: "sandbox",
          decision: "approve",
          callbackUrl: `${TRUSTED_REDIRECT_URI}?state=${VALID_STATE}&code=sbx_code_leak_4a&code=sbx_code_leak_4b`,
        },
      },
      {
        label: "unexpected non-empty fragment",
        decision: "approve",
        serviceResult: {
          platform: "sandbox",
          decision: "approve",
          callbackUrl: `${TRUSTED_REDIRECT_URI}?state=${VALID_STATE}&code=sbx_code_leak_5#frag`,
        },
      },
      {
        label: "unexpected empty trailing fragment",
        decision: "approve",
        serviceResult: {
          platform: "sandbox",
          decision: "approve",
          callbackUrl: `${TRUSTED_REDIRECT_URI}?state=${VALID_STATE}&code=sbx_code_leak_6#`,
        },
      },
      {
        label: "approval callback with unexpected error parameter",
        decision: "approve",
        serviceResult: {
          platform: "sandbox",
          decision: "approve",
          callbackUrl: `${TRUSTED_REDIRECT_URI}?state=${VALID_STATE}&code=sbx_code_leak_7&error=access_denied`,
        },
      },
      {
        label: "invalid denial error value",
        decision: "deny",
        serviceResult: {
          platform: "sandbox",
          decision: "deny",
          callbackUrl: `${TRUSTED_REDIRECT_URI}?state=${VALID_STATE}&error=server_error`,
        },
      },
      {
        label: "duplicate denial error parameter",
        decision: "deny",
        serviceResult: {
          platform: "sandbox",
          decision: "deny",
          callbackUrl: `${TRUSTED_REDIRECT_URI}?state=${VALID_STATE}&error=access_denied&error=access_denied`,
        },
      },
      {
        label: "denial callback containing unexpected code parameter",
        decision: "deny",
        serviceResult: {
          platform: "sandbox",
          decision: "deny",
          callbackUrl: `${TRUSTED_REDIRECT_URI}?state=${VALID_STATE}&error=access_denied&code=sbx_code_leak_8`,
        },
      },
      {
        label: "service decision mismatch (requested approve, returned deny)",
        decision: "approve",
        serviceResult: {
          platform: "sandbox",
          decision: "deny",
          callbackUrl: `${TRUSTED_REDIRECT_URI}?state=${VALID_STATE}&error=access_denied`,
        },
      },
      {
        label: "service decision mismatch (requested deny, returned approve)",
        decision: "deny",
        serviceResult: {
          platform: "sandbox",
          decision: "approve",
          callbackUrl: `${TRUSTED_REDIRECT_URI}?state=${VALID_STATE}&code=sbx_code_leak_9`,
        },
      },
    ])(
      "rejects untrusted or mismatched sandbox callback safely ($label) without invoking completeOAuthCallback or leaking codes",
      async ({ decision, serviceResult }) => {
        const service = createMockService({
          authorizeSandboxConnection: jest
            .fn()
            .mockResolvedValue(serviceResult),
        });
        const controller = createSocialAccountController({
          socialAccountService: service,
        });

        const res = createMockRes();
        await controller.authorizeSandboxConnection(
          {
            user: { _id: USER_ID, workspaceId: WORKSPACE_ID },
            validated: {
              body: {
                state: VALID_STATE,
                redirectUri: TRUSTED_REDIRECT_URI,
                decision,
              },
            },
          },
          res
        );

        expect(service.completeOAuthCallback).not.toHaveBeenCalled();
        expect(res.redirect).not.toHaveBeenCalled();
        expect(res.statusCode).toBe(500);
        expect(res.body).toEqual({
          success: false,
          code: "INTERNAL_ERROR",
          message: "An unexpected error occurred",
        });
        expect(JSON.stringify(res.body)).not.toContain("sbx_code_");
      }
    );
  });
});
