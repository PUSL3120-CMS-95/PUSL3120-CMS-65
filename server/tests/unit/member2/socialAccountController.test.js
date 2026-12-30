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
    test("exposes all 8 required handlers and never exposes getValidAccessToken", () => {
      const service = createMockService();
      const controller = createSocialAccountController({
        socialAccountService: service,
      });

      expect(Object.keys(controller).sort()).toEqual([
        "checkAccountHealth",
        "disconnectAccount",
        "getAccount",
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
});
