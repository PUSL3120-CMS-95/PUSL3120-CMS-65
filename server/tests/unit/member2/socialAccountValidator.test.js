const crypto = require("crypto");
const express = require("express");
const request = require("supertest");
const SocialAccount = require("../../../src/models/SocialAccount");
const {
  SUPPORTED_PLATFORMS,
} = require("../../../src/services/platforms/platformCapabilities");
const {
  ERROR_CODES,
  SAFE_ERROR_MESSAGES,
} = require("../../../src/services/platforms/integrationError");
const {
  ACCOUNT_STATUSES,
  SANDBOX_CONSENT_DECISIONS,
  MAX_SCOPES_COUNT,
  MAX_SCOPE_LENGTH,
  MAX_ACCOUNT_ID_LENGTH,
  MAX_OAUTH_CODE_LENGTH,
  MAX_OAUTH_ERROR_LENGTH,
  platformParamSchema,
  accountIdParamSchema,
  listAccountsQuerySchema,
  connectBodySchema,
  oauthCallbackQuerySchema,
  sandboxAuthorizeContextQuerySchema,
  sandboxAuthorizeBodySchema,
  createValidationMiddleware,
  validatePlatformParam,
  validateAccountIdParam,
  validateListAccountsQuery,
  validateConnectBody,
  validateOAuthCallbackQuery,
  validateSandboxAuthorizeContextQuery,
  validateSandboxAuthorizeBody,
} = require("../../../src/validators/socialAccountValidator");

const VALID_OBJECT_ID = "507f1f77bcf86cd799439011";
const VALID_STATE = crypto.randomBytes(32).toString("hex");

function createMockRes() {
  const res = {
    statusCode: null,
    body: null,
    status: jest.fn(function status(code) {
      res.statusCode = code;
      return res;
    }),
    json: jest.fn(function json(payload) {
      res.body = payload;
      return res;
    }),
  };
  return res;
}

describe("socialAccountValidator", () => {
  describe("reused M2 constants", () => {
    test("reuses exact SUPPORTED_PLATFORMS and ACCOUNT_STATUSES without divergence", () => {
      expect(SUPPORTED_PLATFORMS).toEqual([
        "facebook",
        "instagram",
        "tiktok",
        "x",
        "linkedin",
        "sandbox",
      ]);
      expect(ACCOUNT_STATUSES).toBe(SocialAccount.ACCOUNT_STATUSES);
      expect(ACCOUNT_STATUSES).toEqual([
        "connected",
        "expiring",
        "expired",
        "revoked",
        "error",
        "disconnected",
      ]);
    });
  });

  describe("A. platformParamSchema & validatePlatformParam", () => {
    test.each(SUPPORTED_PLATFORMS)(
      "accepts supported platform %s",
      (platform) => {
        const result = platformParamSchema.safeParse({ platform });
        expect(result.success).toBe(true);
        expect(result.data).toEqual({ platform });
      }
    );

    test("normalizes whitespace and uppercase for supported platforms", () => {
      const result = platformParamSchema.safeParse({
        platform: "  LinkedIn  ",
      });
      expect(result.success).toBe(true);
      expect(result.data).toEqual({ platform: "linkedin" });
    });

    test.each([
      "twitter",
      "youtube",
      "threads",
      "",
      "   ",
      "<script>alert(1)</script>",
      "sandbox; DROP TABLE users",
    ])("rejects unsupported platform string %p", (platform) => {
      const result = platformParamSchema.safeParse({ platform });
      expect(result.success).toBe(false);
    });

    test.each([null, undefined, 123, true, ["sandbox"], { $ne: "sandbox" }])(
      "rejects non-string platform input %p without coercion",
      (platform) => {
        const result = platformParamSchema.safeParse({ platform });
        expect(result.success).toBe(false);
      }
    );

    test("middleware rejects unsupported platform with safe UNSUPPORTED_PLATFORM error and never reflects input", () => {
      const malicious = "<script>evil_platform_secret</script>";
      const req = { params: { platform: malicious } };
      const res = createMockRes();
      const next = jest.fn();

      validatePlatformParam(req, res, next);

      expect(next).not.toHaveBeenCalled();
      expect(res.statusCode).toBe(400);
      expect(res.body).toEqual({
        success: false,
        code: ERROR_CODES.UNSUPPORTED_PLATFORM,
        message: SAFE_ERROR_MESSAGES[ERROR_CODES.UNSUPPORTED_PLATFORM],
        platform: null,
        retryable: false,
      });
      expect(JSON.stringify(res.body)).not.toContain(malicious);
      expect(JSON.stringify(res.body)).not.toContain("Zod");
    });

    test("middleware attaches normalized platform and calls next()", () => {
      const req = { params: { platform: "SANDBOX" } };
      const res = createMockRes();
      const next = jest.fn();

      validatePlatformParam(req, res, next);

      expect(next).toHaveBeenCalledTimes(1);
      expect(next).toHaveBeenCalledWith();
      expect(req.validated.params).toEqual({ platform: "sandbox" });
      expect(req.params.platform).toBe("sandbox");
    });
  });

  describe("B. accountIdParamSchema & validateAccountIdParam", () => {
    test("accepts valid 24-character hex MongoDB ObjectIds (lower & mixed case)", () => {
      expect(
        accountIdParamSchema.safeParse({ accountId: VALID_OBJECT_ID }).success
      ).toBe(true);
      expect(
        accountIdParamSchema.safeParse({
          accountId: "507F1f77BCF86cd799439011",
        }).success
      ).toBe(true);
    });

    test.each([
      "",
      "12345",
      "507f1f77bcf86cd79943901", // 23 chars
      "507f1f77bcf86cd799439011a", // 25 chars
      "507f1f77bcf86cd79943901g", // non-hex
      ` ${VALID_OBJECT_ID} `, // no permissive trimming of IDs
      `${VALID_OBJECT_ID}\n`,
      "invalid-object-id",
      null,
      undefined,
      123456789012345678901234,
      [VALID_OBJECT_ID],
      { $ne: null },
      { $gt: "" },
    ])("rejects malformed or injection-style accountId %p", (accountId) => {
      const result = accountIdParamSchema.safeParse({ accountId });
      expect(result.success).toBe(false);
    });

    test("middleware blocks invalid accountId without calling next()", () => {
      const req = { params: { accountId: { $ne: null } } };
      const res = createMockRes();
      const next = jest.fn();

      validateAccountIdParam(req, res, next);

      expect(next).not.toHaveBeenCalled();
      expect(res.statusCode).toBe(400);
      expect(res.body).toEqual({
        success: false,
        code: ERROR_CODES.VALIDATION_ERROR,
        message: SAFE_ERROR_MESSAGES[ERROR_CODES.VALIDATION_ERROR],
        platform: null,
        retryable: false,
      });
    });

    test("middleware passes valid accountId to next()", () => {
      const req = { params: { accountId: VALID_OBJECT_ID } };
      const res = createMockRes();
      const next = jest.fn();

      validateAccountIdParam(req, res, next);

      expect(next).toHaveBeenCalledTimes(1);
      expect(req.validated.params).toEqual({ accountId: VALID_OBJECT_ID });
    });
  });

  describe("C. listAccountsQuerySchema & validateListAccountsQuery", () => {
    test("accepts empty query", () => {
      const result = listAccountsQuerySchema.safeParse({});
      expect(result.success).toBe(true);
      expect(result.data).toEqual({});
    });

    test.each(ACCOUNT_STATUSES)(
      "accepts valid account status filter %s",
      (status) => {
        const result = listAccountsQuerySchema.safeParse({ status });
        expect(result.success).toBe(true);
        expect(result.data).toEqual({ status });
      }
    );

    test("accepts combined valid platform and status filters and normalizes case", () => {
      const result = listAccountsQuerySchema.safeParse({
        platform: "Facebook",
        status: "EXPIRING",
      });
      expect(result.success).toBe(true);
      expect(result.data).toEqual({
        platform: "facebook",
        status: "expiring",
      });
    });

    test.each([
      { status: "active" },
      { status: "pending" },
      { status: "" },
      { status: ["connected", "expired"] },
      { status: { $ne: "disconnected" } },
      { platform: "unsupported" },
      { platform: "" },
      { platform: ["sandbox", "facebook"] },
      { platform: { $in: ["sandbox"] } },
      { workspaceId: VALID_OBJECT_ID },
      { userId: VALID_OBJECT_ID },
      { unknownFilter: "value" },
    ])("rejects invalid or unexpected list query %p", (query) => {
      const result = listAccountsQuerySchema.safeParse(query);
      expect(result.success).toBe(false);
    });

    test("middleware stores validated query on req.validated.query and calls next()", () => {
      const req = { query: { platform: "SANDBOX", status: "Connected" } };
      const res = createMockRes();
      const next = jest.fn();

      validateListAccountsQuery(req, res, next);

      expect(next).toHaveBeenCalledTimes(1);
      expect(req.validated.query).toEqual({
        platform: "sandbox",
        status: "connected",
      });
    });

    test("middleware returns UNSUPPORTED_PLATFORM when only platform filter is unsupported", () => {
      const req = { query: { platform: "myspace" } };
      const res = createMockRes();
      const next = jest.fn();

      validateListAccountsQuery(req, res, next);

      expect(next).not.toHaveBeenCalled();
      expect(res.statusCode).toBe(400);
      expect(res.body.code).toBe(ERROR_CODES.UNSUPPORTED_PLATFORM);
    });

    test("middleware returns VALIDATION_ERROR for invalid status or extra fields", () => {
      const req = { query: { status: "not_a_real_status" } };
      const res = createMockRes();
      const next = jest.fn();

      validateListAccountsQuery(req, res, next);

      expect(next).not.toHaveBeenCalled();
      expect(res.statusCode).toBe(400);
      expect(res.body.code).toBe(ERROR_CODES.VALIDATION_ERROR);
    });
  });

  describe("D. connectBodySchema & validateConnectBody", () => {
    test("accepts empty object, valid scopes, and boolean usePkce", () => {
      expect(connectBodySchema.safeParse({}).success).toBe(true);

      const parsed = connectBodySchema.safeParse({
        scopes: ["sandbox:read", " sandbox:profile ", "sandbox:read"],
        usePkce: true,
      });
      expect(parsed.success).toBe(true);
      expect(parsed.data).toEqual({
        scopes: ["sandbox:read", "sandbox:profile"],
        usePkce: true,
      });
    });

    test("rejects non-boolean usePkce without permissive coercion", () => {
      for (const badValue of ["true", "false", 1, 0, null, {}, []]) {
        const result = connectBodySchema.safeParse({ usePkce: badValue });
        expect(result.success).toBe(false);
      }
    });

    test("rejects invalid scopes arrays", () => {
      const tooManyScopes = Array.from(
        { length: MAX_SCOPES_COUNT + 1 },
        (_, idx) => `scope:${idx}`
      );
      const tooLongScope = "a".repeat(MAX_SCOPE_LENGTH + 1);

      const invalidBodies = [
        { scopes: [] },
        { scopes: "sandbox:read" },
        { scopes: [""] },
        { scopes: ["   "] },
        { scopes: ["scope with space"] },
        { scopes: ["scope\nnewline"] },
        { scopes: [123] },
        { scopes: [null] },
        { scopes: [{ scope: "read" }] },
        { scopes: tooManyScopes },
        { scopes: [tooLongScope] },
      ];

      for (const body of invalidBodies) {
        expect(connectBodySchema.safeParse(body).success).toBe(false);
      }
    });

    test.each([
      { workspaceId: VALID_OBJECT_ID },
      { userId: VALID_OBJECT_ID },
      { redirectUri: "https://evil.example.com/callback" },
      { state: VALID_STATE },
      { accountId: VALID_OBJECT_ID },
      { codeVerifier: "verifier_secret_value" },
      { usePkce: true, workspaceId: VALID_OBJECT_ID },
      { scopes: ["sandbox:read"], redirectUri: "https://evil.example.com" },
    ])("rejects unexpected sensitive client field in body %p", (body) => {
      const result = connectBodySchema.safeParse(body);
      expect(result.success).toBe(false);
    });

    test("middleware defaults undefined body to {} and passes validated body to next()", () => {
      const req = { body: undefined };
      const res = createMockRes();
      const next = jest.fn();

      validateConnectBody(req, res, next);

      expect(next).toHaveBeenCalledTimes(1);
      expect(req.validated.body).toEqual({});
      expect(req.body).toEqual({});
    });

    test("middleware rejects null, array, primitive, and prototype-pollution bodies", () => {
      const protoPayload = JSON.parse('{"__proto__":{"isAdmin":true}}');

      for (const badBody of [null, [], "raw", 42, protoPayload]) {
        const req = { body: badBody };
        const res = createMockRes();
        const next = jest.fn();

        validateConnectBody(req, res, next);

        expect(next).not.toHaveBeenCalled();
        expect(res.statusCode).toBe(400);
        expect(res.body.code).toBe(ERROR_CODES.VALIDATION_ERROR);
      }
    });
  });

  describe("E. oauthCallbackQuerySchema & validateOAuthCallbackQuery", () => {
    test("accepts valid OAuth callback with code and state", () => {
      const result = oauthCallbackQuerySchema.safeParse({
        state: VALID_STATE,
        code: "sandbox_code_abc123",
      });
      expect(result.success).toBe(true);
      expect(result.data).toEqual({
        state: VALID_STATE,
        code: "sandbox_code_abc123",
      });
    });

    test("accepts valid provider-denied callback with error and state", () => {
      const result = oauthCallbackQuerySchema.safeParse({
        state: VALID_STATE,
        error: "access_denied",
      });
      expect(result.success).toBe(true);
      expect(result.data).toEqual({
        state: VALID_STATE,
        error: "access_denied",
      });
    });

    test("strips harmless provider metadata (e.g. error_description, scope) without forwarding", () => {
      const result = oauthCallbackQuerySchema.safeParse({
        state: VALID_STATE,
        error: "access_denied",
        error_description: "Sensitive provider details should never be forwarded",
        scope: "sandbox:read",
        iss: "https://provider.example.com",
      });
      expect(result.success).toBe(true);
      expect(result.data).toEqual({
        state: VALID_STATE,
        error: "access_denied",
      });
      expect(result.data).not.toHaveProperty("error_description");
      expect(result.data).not.toHaveProperty("scope");
    });

    test("rejects missing or malformed state", () => {
      const invalidStates = [
        undefined,
        null,
        "",
        "short_state",
        "g".repeat(64), // non-hex
        VALID_STATE.toUpperCase(), // uppercase hex rejected
        `${VALID_STATE}a`, // 65 chars
        ` ${VALID_STATE} `,
        [VALID_STATE, VALID_STATE],
        { $ne: null },
      ];

      for (const state of invalidStates) {
        const result = oauthCallbackQuerySchema.safeParse({
          state,
          code: "sandbox_code_abc123",
        });
        expect(result.success).toBe(false);
      }
    });

    test("rejects when BOTH code and error are supplied", () => {
      const result = oauthCallbackQuerySchema.safeParse({
        state: VALID_STATE,
        code: "sandbox_code_abc123",
        error: "access_denied",
      });
      expect(result.success).toBe(false);
    });

    test("rejects when NEITHER code nor error is supplied", () => {
      const result = oauthCallbackQuerySchema.safeParse({
        state: VALID_STATE,
      });
      expect(result.success).toBe(false);
    });

    test("rejects empty or oversized code and error values", () => {
      expect(
        oauthCallbackQuerySchema.safeParse({
          state: VALID_STATE,
          code: "",
        }).success
      ).toBe(false);

      expect(
        oauthCallbackQuerySchema.safeParse({
          state: VALID_STATE,
          code: "   ",
        }).success
      ).toBe(false);

      expect(
        oauthCallbackQuerySchema.safeParse({
          state: VALID_STATE,
          code: "a".repeat(MAX_OAUTH_CODE_LENGTH + 1),
        }).success
      ).toBe(false);

      expect(
        oauthCallbackQuerySchema.safeParse({
          state: VALID_STATE,
          error: "",
        }).success
      ).toBe(false);

      expect(
        oauthCallbackQuerySchema.safeParse({
          state: VALID_STATE,
          error: "e".repeat(MAX_OAUTH_ERROR_LENGTH + 1),
        }).success
      ).toBe(false);
    });

    test.each([
      { redirectUri: "https://evil.example.com/cb" },
      { redirect_uri: "https://evil.example.com/cb" },
      { RedirectURI: "https://evil.example.com/cb" },
      { accountId: "sandbox_acc_2" },
      { account_id: "sandbox_acc_2" },
      { workspaceId: VALID_OBJECT_ID },
      { workspace_id: VALID_OBJECT_ID },
      { userId: VALID_OBJECT_ID },
      { user_id: VALID_OBJECT_ID },
      { codeVerifier: "pkce_verifier_secret" },
      { code_verifier: "pkce_verifier_secret" },
      { accessToken: "secret_access_token" },
      { refreshToken: "secret_refresh_token" },
      { client_secret: "secret_client" },
    ])(
      "rejects forbidden sensitive callback query parameter %p",
      (forbiddenField) => {
        const result = oauthCallbackQuerySchema.safeParse({
          state: VALID_STATE,
          code: "sandbox_code_abc123",
          ...forbiddenField,
        });
        expect(result.success).toBe(false);
      }
    );

    test("rejects array and object-shaped query pollution on state, code, and error", () => {
      const pollutedQueries = [
        { state: [VALID_STATE, VALID_STATE], code: "code_1" },
        { state: { $regex: ".*" }, code: "code_1" },
        { state: VALID_STATE, code: ["code_1", "code_2"] },
        { state: VALID_STATE, code: { $ne: "" } },
        { state: VALID_STATE, error: ["access_denied", "server_error"] },
        { state: VALID_STATE, error: { nested: "access_denied" } },
      ];

      for (const query of pollutedQueries) {
        expect(oauthCallbackQuerySchema.safeParse(query).success).toBe(false);
      }
    });

    test("middleware blocks invalid callback query with safe response and never logs secrets", () => {
      const consoleErrorSpy = jest
        .spyOn(console, "error")
        .mockImplementation(() => {});
      const consoleLogSpy = jest
        .spyOn(console, "log")
        .mockImplementation(() => {});

      try {
        const req = {
          query: {
            state: VALID_STATE,
            code: "secret_auth_code_999",
            redirectUri: "https://evil.example.com/steal",
          },
        };
        const res = createMockRes();
        const next = jest.fn();

        validateOAuthCallbackQuery(req, res, next);

        expect(next).not.toHaveBeenCalled();
        expect(res.statusCode).toBe(400);
        expect(res.body).toEqual({
          success: false,
          code: ERROR_CODES.VALIDATION_ERROR,
          message: SAFE_ERROR_MESSAGES[ERROR_CODES.VALIDATION_ERROR],
          platform: null,
          retryable: false,
        });
        expect(JSON.stringify(res.body)).not.toContain("secret_auth_code_999");
        expect(JSON.stringify(res.body)).not.toContain("evil.example.com");
        expect(consoleErrorSpy).not.toHaveBeenCalled();
        expect(consoleLogSpy).not.toHaveBeenCalled();
      } finally {
        consoleErrorSpy.mockRestore();
        consoleLogSpy.mockRestore();
      }
    });

    test("middleware passes sanitized callback query to next()", () => {
      const req = {
        query: {
          state: VALID_STATE,
          code: "sandbox_code_xyz",
          scope: "sandbox:read",
        },
      };
      const res = createMockRes();
      const next = jest.fn();

      validateOAuthCallbackQuery(req, res, next);

      expect(next).toHaveBeenCalledTimes(1);
      expect(req.validated.query).toEqual({
        state: VALID_STATE,
        code: "sandbox_code_xyz",
      });
    });
  });

  describe("F. Express 5 compatibility and middleware factory", () => {
    test("createValidationMiddleware rejects invalid source configuration", () => {
      expect(() =>
        createValidationMiddleware(connectBodySchema, { source: "headers" })
      ).toThrow("Unsupported validation source");
    });

    test("works seamlessly with Express 5 read-only req.query and query pollution", async () => {
      const app = express();
      app.use(express.json());

      app.get(
        "/test/accounts",
        validateListAccountsQuery,
        (req, res) => {
          return res.status(200).json({
            success: true,
            data: req.validated.query,
          });
        }
      );

      app.get(
        "/test/:platform/callback",
        validatePlatformParam,
        validateOAuthCallbackQuery,
        (req, res) => {
          return res.status(200).json({
            success: true,
            params: req.validated.params,
            query: req.validated.query,
          });
        }
      );

      app.post(
        "/test/:platform/connect",
        validatePlatformParam,
        validateConnectBody,
        (req, res) => {
          return res.status(200).json({
            success: true,
            params: req.validated.params,
            body: req.validated.body,
          });
        }
      );

      // Valid query through Express 5 getter-only req.query
      const listRes = await request(app).get(
        "/test/accounts?platform=SANDBOX&status=Connected"
      );
      expect(listRes.status).toBe(200);
      expect(listRes.body.data).toEqual({
        platform: "sandbox",
        status: "connected",
      });

      // Duplicate query parameter (HTTP parameter pollution -> array)
      const hppRes = await request(app).get(
        `/test/sandbox/callback?state=${VALID_STATE}&state=${VALID_STATE}&code=abc`
      );
      expect(hppRes.status).toBe(400);
      expect(hppRes.body.code).toBe(ERROR_CODES.VALIDATION_ERROR);

      // Nested object query pollution (e.g. status[$ne]=disconnected)
      const objQueryRes = await request(app).get(
        "/test/accounts?status[$ne]=disconnected"
      );
      expect(objQueryRes.status).toBe(400);
      expect(objQueryRes.body.code).toBe(ERROR_CODES.VALIDATION_ERROR);

      // Valid callback with extra harmless provider param stripped
      const cbRes = await request(app).get(
        `/test/SANDBOX/callback?state=${VALID_STATE}&code=sandbox_code_1&iss=provider`
      );
      expect(cbRes.status).toBe(200);
      expect(cbRes.body).toEqual({
        success: true,
        params: { platform: "sandbox" },
        query: { state: VALID_STATE, code: "sandbox_code_1" },
      });

      // Valid connect with empty POST body
      const connectRes = await request(app).post("/test/sandbox/connect");
      expect(connectRes.status).toBe(200);
      expect(connectRes.body).toEqual({
        success: true,
        params: { platform: "sandbox" },
        body: {},
      });

      // Connect with forbidden sensitive field rejected
      const badConnectRes = await request(app)
        .post("/test/sandbox/connect")
        .send({ redirectUri: "https://evil.example.com" });
      expect(badConnectRes.status).toBe(400);
      expect(badConnectRes.body).toEqual({
        success: false,
        code: ERROR_CODES.VALIDATION_ERROR,
        message: SAFE_ERROR_MESSAGES[ERROR_CODES.VALIDATION_ERROR],
        platform: null,
        retryable: false,
      });
    });
  });

  describe("F. Sandbox Authorization Context Query (GET /sandbox/authorize/context)", () => {
    const VALID_REDIRECT_URI =
      "http://localhost:5000/api/social-accounts/sandbox/callback";

    test("accepts valid 64-hex state and strict http/https redirectUri", () => {
      const httpResult = sandboxAuthorizeContextQuerySchema.safeParse({
        state: VALID_STATE,
        redirectUri: `  ${VALID_REDIRECT_URI}  `,
      });
      expect(httpResult.success).toBe(true);
      expect(httpResult.data).toEqual({
        state: VALID_STATE,
        redirectUri: VALID_REDIRECT_URI,
      });

      const httpsResult = sandboxAuthorizeContextQuerySchema.safeParse({
        state: VALID_STATE,
        redirectUri: "https://api.omnipost.app/api/social-accounts/sandbox/callback",
      });
      expect(httpsResult.success).toBe(true);
      expect(httpsResult.data).toEqual({
        state: VALID_STATE,
        redirectUri: "https://api.omnipost.app/api/social-accounts/sandbox/callback",
      });
    });

    test.each([
      { redirectUri: VALID_REDIRECT_URI }, // missing state
      { state: VALID_STATE }, // missing redirectUri
      { state: "", redirectUri: VALID_REDIRECT_URI },
      { state: "a".repeat(63), redirectUri: VALID_REDIRECT_URI },
      { state: "a".repeat(65), redirectUri: VALID_REDIRECT_URI },
      { state: "A".repeat(64), redirectUri: VALID_REDIRECT_URI },
      { state: "g".repeat(64), redirectUri: VALID_REDIRECT_URI },
      { state: [VALID_STATE], redirectUri: VALID_REDIRECT_URI },
      { state: VALID_STATE, redirectUri: "" },
      { state: VALID_STATE, redirectUri: "   " },
      { state: VALID_STATE, redirectUri: "not-a-url" },
      { state: VALID_STATE, redirectUri: "javascript:alert(1)" },
      { state: VALID_STATE, redirectUri: "ftp://localhost/callback" },
      { state: VALID_STATE, redirectUri: "https://user:pass@localhost/callback" },
      { state: VALID_STATE, redirectUri: "https://user@localhost/callback" },
      {
        state: VALID_STATE,
        redirectUri: `${VALID_REDIRECT_URI}?`,
      },
      {
        state: VALID_STATE,
        redirectUri: `${VALID_REDIRECT_URI}?extra=1`,
      },
      {
        state: VALID_STATE,
        redirectUri: `${VALID_REDIRECT_URI}#`,
      },
      {
        state: VALID_STATE,
        redirectUri: `${VALID_REDIRECT_URI}#fragment`,
      },
      {
        state: VALID_STATE,
        redirectUri: "http://localhost:5000\\api\\social-accounts\\sandbox\\callback",
      },
      {
        state: VALID_STATE,
        redirectUri: `${VALID_REDIRECT_URI}\\extra`,
      },
      {
        state: VALID_STATE,
        redirectUri: "http://localhost:5000/api/social accounts/sandbox/callback",
      },
      {
        state: VALID_STATE,
        redirectUri: `${VALID_REDIRECT_URI}\n`,
      },
      {
        state: VALID_STATE,
        redirectUri: `${VALID_REDIRECT_URI}\tbad`,
      },
      { state: VALID_STATE, redirectUri: [VALID_REDIRECT_URI] },
    ])("rejects malformed context query payload: %p", (payload) => {
      const result = sandboxAuthorizeContextQuerySchema.safeParse(payload);
      expect(result.success).toBe(false);
    });

    test.each([
      { state: VALID_STATE, redirectUri: VALID_REDIRECT_URI, extra: "nope" },
      { state: VALID_STATE, redirectUri: VALID_REDIRECT_URI, userId: VALID_OBJECT_ID },
      { state: VALID_STATE, redirectUri: VALID_REDIRECT_URI, workspaceId: VALID_OBJECT_ID },
      { state: VALID_STATE, redirectUri: VALID_REDIRECT_URI, accessToken: "secret" },
      { state: VALID_STATE, redirectUri: VALID_REDIRECT_URI, codeVerifier: "secret" },
    ])("rejects unknown and sensitive fields in context query: %p", (payload) => {
      const result = sandboxAuthorizeContextQuerySchema.safeParse(payload);
      expect(result.success).toBe(false);
    });

    test("middleware attaches validated query to req.validated.query without mutating Express 5 read-only req.query and blocks prototype pollution", async () => {
      // Prototype-pollution keys rejected cleanly
      const protoPayload = JSON.parse(
        `{"state":"${VALID_STATE}","redirectUri":"${VALID_REDIRECT_URI}","__proto__":{"polluted":true}}`
      );
      const resProto = createMockRes();
      const nextProto = jest.fn();
      validateSandboxAuthorizeContextQuery(
        { query: protoPayload },
        resProto,
        nextProto
      );
      expect(nextProto).not.toHaveBeenCalled();
      expect(resProto.statusCode).toBe(400);
      expect(resProto.body.code).toBe(ERROR_CODES.VALIDATION_ERROR);
      expect(({}).polluted).toBeUndefined();

      const ctorRes = createMockRes();
      const ctorNext = jest.fn();
      validateSandboxAuthorizeContextQuery(
        {
          query: {
            state: VALID_STATE,
            redirectUri: VALID_REDIRECT_URI,
            constructor: {},
          },
        },
        ctorRes,
        ctorNext
      );
      expect(ctorNext).not.toHaveBeenCalled();
      expect(ctorRes.statusCode).toBe(400);

      // Express 5 integration with getter-only req.query
      const app = express();
      app.get(
        "/test/sandbox/authorize/context",
        validateSandboxAuthorizeContextQuery,
        (req, res) => {
          return res.status(200).json({
            success: true,
            query: req.validated.query,
          });
        }
      );

      const okRes = await request(app).get(
        `/test/sandbox/authorize/context?state=${VALID_STATE}&redirectUri=${encodeURIComponent(VALID_REDIRECT_URI)}`
      );
      expect(okRes.status).toBe(200);
      expect(okRes.body).toEqual({
        success: true,
        query: {
          state: VALID_STATE,
          redirectUri: VALID_REDIRECT_URI,
        },
      });

      // Duplicate query param (HTTP parameter pollution) rejected
      const hppRes = await request(app).get(
        `/test/sandbox/authorize/context?state=${VALID_STATE}&state=${VALID_STATE}&redirectUri=${encodeURIComponent(VALID_REDIRECT_URI)}`
      );
      expect(hppRes.status).toBe(400);
      expect(hppRes.body.code).toBe(ERROR_CODES.VALIDATION_ERROR);
    });
  });

  describe("G. Sandbox Authorization Decision Body (POST /sandbox/authorize)", () => {
    const VALID_REDIRECT_URI =
      "http://localhost:5000/api/social-accounts/sandbox/callback";
    const VALID_PKCE_CHALLENGE = crypto
      .createHash("sha256")
      .update("valid_pkce_verifier_value_for_testing_1234567890", "utf8")
      .digest("base64url");

    test("accepts valid approve and deny bodies, normalizing decision and accountId while preserving valid scope arrays unchanged", () => {
      expect(SANDBOX_CONSENT_DECISIONS).toEqual(["approve", "deny"]);

      const approveResult = sandboxAuthorizeBodySchema.safeParse({
        state: VALID_STATE,
        redirectUri: VALID_REDIRECT_URI,
        decision: "  APPROVE  ",
        accountId: "  sandbox_acc_2  ",
        scopes: ["sandbox:read", "sandbox:profile"],
        codeChallenge: VALID_PKCE_CHALLENGE,
        codeChallengeMethod: "S256",
      });
      expect(approveResult.success).toBe(true);
      expect(approveResult.data).toEqual({
        state: VALID_STATE,
        redirectUri: VALID_REDIRECT_URI,
        decision: "approve",
        accountId: "sandbox_acc_2",
        scopes: ["sandbox:read", "sandbox:profile"],
        codeChallenge: VALID_PKCE_CHALLENGE,
        codeChallengeMethod: "S256",
      });

      // Minimal deny body
      const denyResult = sandboxAuthorizeBodySchema.safeParse({
        state: VALID_STATE,
        redirectUri: VALID_REDIRECT_URI,
        decision: "DENY",
      });
      expect(denyResult.success).toBe(true);
      expect(denyResult.data).toEqual({
        state: VALID_STATE,
        redirectUri: VALID_REDIRECT_URI,
        decision: "deny",
      });

      // PKCE codeChallenge without explicit codeChallengeMethod is valid
      const pkceChallengeOnly = sandboxAuthorizeBodySchema.safeParse({
        state: VALID_STATE,
        redirectUri: VALID_REDIRECT_URI,
        decision: "approve",
        codeChallenge: VALID_PKCE_CHALLENGE,
      });
      expect(pkceChallengeOnly.success).toBe(true);
      expect(pkceChallengeOnly.data.codeChallenge).toBe(VALID_PKCE_CHALLENGE);
      expect(pkceChallengeOnly.data.codeChallengeMethod).toBeUndefined();
    });

    test.each([
      // Missing required fields
      {},
      { redirectUri: VALID_REDIRECT_URI, decision: "approve" },
      { state: VALID_STATE, decision: "approve" },
      { state: VALID_STATE, redirectUri: VALID_REDIRECT_URI },
      // Malformed state
      { state: "short", redirectUri: VALID_REDIRECT_URI, decision: "approve" },
      { state: "A".repeat(64), redirectUri: VALID_REDIRECT_URI, decision: "approve" },
      // Invalid redirectUri (scheme, credentials, query, hash, backslash, whitespace)
      { state: VALID_STATE, redirectUri: "javascript:alert(1)", decision: "approve" },
      { state: VALID_STATE, redirectUri: "https://user:secret@localhost/cb", decision: "approve" },
      { state: VALID_STATE, redirectUri: `${VALID_REDIRECT_URI}?`, decision: "approve" },
      { state: VALID_STATE, redirectUri: `${VALID_REDIRECT_URI}?a=1`, decision: "approve" },
      { state: VALID_STATE, redirectUri: `${VALID_REDIRECT_URI}#`, decision: "approve" },
      { state: VALID_STATE, redirectUri: `${VALID_REDIRECT_URI}#frag`, decision: "approve" },
      { state: VALID_STATE, redirectUri: "http://localhost:5000\\api\\social-accounts\\sandbox\\callback", decision: "approve" },
      { state: VALID_STATE, redirectUri: "http://localhost:5000/api/social accounts/sandbox/callback", decision: "approve" },
      // Invalid decision
      { state: VALID_STATE, redirectUri: VALID_REDIRECT_URI, decision: "" },
      { state: VALID_STATE, redirectUri: VALID_REDIRECT_URI, decision: "allow" },
      { state: VALID_STATE, redirectUri: VALID_REDIRECT_URI, decision: "grant" },
      { state: VALID_STATE, redirectUri: VALID_REDIRECT_URI, decision: true },
      // Invalid accountId
      { state: VALID_STATE, redirectUri: VALID_REDIRECT_URI, decision: "approve", accountId: "" },
      { state: VALID_STATE, redirectUri: VALID_REDIRECT_URI, decision: "approve", accountId: "   " },
      { state: VALID_STATE, redirectUri: VALID_REDIRECT_URI, decision: "approve", accountId: "a".repeat(MAX_ACCOUNT_ID_LENGTH + 1) },
      { state: VALID_STATE, redirectUri: VALID_REDIRECT_URI, decision: "approve", accountId: "acc\nid" },
      { state: VALID_STATE, redirectUri: VALID_REDIRECT_URI, decision: "approve", accountId: 123 },
      // Invalid PKCE combinations
      { state: VALID_STATE, redirectUri: VALID_REDIRECT_URI, decision: "approve", codeChallengeMethod: "S256" },
      { state: VALID_STATE, redirectUri: VALID_REDIRECT_URI, decision: "approve", codeChallenge: VALID_PKCE_CHALLENGE, codeChallengeMethod: "plain" },
      { state: VALID_STATE, redirectUri: VALID_REDIRECT_URI, decision: "approve", codeChallenge: "too_short", codeChallengeMethod: "S256" },
      { state: VALID_STATE, redirectUri: VALID_REDIRECT_URI, decision: "approve", codeChallenge: "a".repeat(129), codeChallengeMethod: "S256" },
      { state: VALID_STATE, redirectUri: VALID_REDIRECT_URI, decision: "approve", codeChallenge: `${"a".repeat(42)}+`, codeChallengeMethod: "S256" },
    ])("rejects invalid decision body: %p", (payload) => {
      const result = sandboxAuthorizeBodySchema.safeParse(payload);
      expect(result.success).toBe(false);
    });

    test.each([
      [],
      null,
      "sandbox:read",
      [""],
      ["   "],
      ["sandbox:read", ""],
      ["sandbox:read", 123],
      ["sandbox:read", null],
      ["sandbox read"],
      [" sandbox:read"],
      ["sandbox:read "],
      [" sandbox:read "],
      ["sandbox:read", "sandbox:read"],
      ["sandbox:read", "sandbox:profile", "sandbox:read"],
      ["sandbox:read\nprofile"],
      ['sandbox:"read"'],
      ["sandbox:read\\profile"],
      ['"quoted"'],
      ["back\\slash"],
      Array.from({ length: MAX_SCOPES_COUNT + 1 }, (_, i) => `scope:${i}`),
      ["a".repeat(MAX_SCOPE_LENGTH + 1)],
    ])(
      "rejects invalid scopes (including RFC 6749 forbidden quotes and backslashes): %p",
      (badScopes) => {
        const result = sandboxAuthorizeBodySchema.safeParse({
          state: VALID_STATE,
          redirectUri: VALID_REDIRECT_URI,
          decision: "approve",
          scopes: badScopes,
        });
        expect(result.success).toBe(false);
      }
    );

    test.each([
      { userId: VALID_OBJECT_ID },
      { workspaceId: VALID_OBJECT_ID },
      { accessToken: "sbx_at_secret" },
      { refreshToken: "sbx_rt_secret" },
      { codeVerifier: "pkce_secret_verifier" },
      { platform: "linkedin" },
      { unknownField: "value" },
    ])(
      "rejects unknown and server-owned sensitive fields in decision body: %p",
      (extraFields) => {
        const result = sandboxAuthorizeBodySchema.safeParse({
          state: VALID_STATE,
          redirectUri: VALID_REDIRECT_URI,
          decision: "approve",
          ...extraFields,
        });
        expect(result.success).toBe(false);
      }
    );

    test("middleware attaches validated body, blocks prototype pollution, and rejects missing body with safe VALIDATION_ERROR", async () => {
      // Prototype pollution via JSON.parse __proto__
      const protoBody = JSON.parse(
        `{"state":"${VALID_STATE}","redirectUri":"${VALID_REDIRECT_URI}","decision":"approve","__proto__":{"isAdmin":true}}`
      );
      const resProto = createMockRes();
      const nextProto = jest.fn();
      validateSandboxAuthorizeBody({ body: protoBody }, resProto, nextProto);
      expect(nextProto).not.toHaveBeenCalled();
      expect(resProto.statusCode).toBe(400);
      expect(resProto.body).toEqual({
        success: false,
        code: ERROR_CODES.VALIDATION_ERROR,
        message: SAFE_ERROR_MESSAGES[ERROR_CODES.VALIDATION_ERROR],
        platform: null,
        retryable: false,
      });
      expect(({}).isAdmin).toBeUndefined();

      // Missing body rejected cleanly
      const resEmpty = createMockRes();
      const nextEmpty = jest.fn();
      validateSandboxAuthorizeBody({}, resEmpty, nextEmpty);
      expect(nextEmpty).not.toHaveBeenCalled();
      expect(resEmpty.statusCode).toBe(400);
      expect(resEmpty.body.code).toBe(ERROR_CODES.VALIDATION_ERROR);

      // Express 5 POST route integration
      const app = express();
      app.use(express.json());
      app.post(
        "/test/sandbox/authorize",
        validateSandboxAuthorizeBody,
        (req, res) => {
          return res.status(200).json({
            success: true,
            body: req.validated.body,
          });
        }
      );

      const okRes = await request(app)
        .post("/test/sandbox/authorize")
        .send({
          state: VALID_STATE,
          redirectUri: VALID_REDIRECT_URI,
          decision: "approve",
          accountId: "sandbox_acc_1",
          scopes: ["sandbox:read", "sandbox:profile"],
          codeChallenge: VALID_PKCE_CHALLENGE,
          codeChallengeMethod: "S256",
        });

      expect(okRes.status).toBe(200);
      expect(okRes.body).toEqual({
        success: true,
        body: {
          state: VALID_STATE,
          redirectUri: VALID_REDIRECT_URI,
          decision: "approve",
          accountId: "sandbox_acc_1",
          scopes: ["sandbox:read", "sandbox:profile"],
          codeChallenge: VALID_PKCE_CHALLENGE,
          codeChallengeMethod: "S256",
        },
      });

      // Quotes/backslash scope rejected with safe error without echoing input
      const badScopeRes = await request(app)
        .post("/test/sandbox/authorize")
        .send({
          state: VALID_STATE,
          redirectUri: VALID_REDIRECT_URI,
          decision: "approve",
          scopes: ['sandbox:"secret_quote"'],
        });
      expect(badScopeRes.status).toBe(400);
      expect(badScopeRes.body.code).toBe(ERROR_CODES.VALIDATION_ERROR);
      expect(JSON.stringify(badScopeRes.body)).not.toContain("secret_quote");
    });
  });
});
