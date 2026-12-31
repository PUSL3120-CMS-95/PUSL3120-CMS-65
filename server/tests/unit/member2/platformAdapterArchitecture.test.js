const crypto = require("crypto");
const mongoose = require("mongoose");
const OAuthState = require("../../../src/models/OAuthState");
const SocialAccount = require("../../../src/models/SocialAccount");
const {
  ERROR_CODES,
  SAFE_ERROR_MESSAGES,
  IntegrationError,
  normalizeProviderError,
} = require("../../../src/services/platforms/integrationError");
const {
  SUPPORTED_PLATFORMS,
  createPlatformCapabilities,
  validatePlatformCapabilities,
} = require("../../../src/services/platforms/platformCapabilities");
const {
  BasePlatformAdapter,
  validateAdapterContract,
  validatePublishPayload,
  normalizeAuthorizationUrlResult,
  normalizeTokenExchangeResult,
  normalizeTokenRefreshResult,
  normalizeAccountProfileResult,
  normalizeHealthCheckResult,
  normalizeRevokeResult,
  normalizePublishResult,
  normalizeDeletePostResult,
} = require("../../../src/services/platforms/baseAdapter");
const {
  createAdapterRegistry,
  defaultAdapterRegistry,
} = require("../../../src/services/platforms/adapterRegistry");

function createStubCapabilities(platform, overrides = {}) {
  return createPlatformCapabilities({
    platform,
    displayName: `${platform.toUpperCase()} Test`,
    isSandbox: platform === "sandbox",
    oauth: {
      requiresPkce: false,
      supportsRefreshToken: false,
      supportsTokenRevocation: false,
      supportsMultipleAccounts: false,
      ...(overrides.oauth || {}),
    },
    health: {
      supportsHealthCheck: true,
      ...(overrides.health || {}),
    },
    ...(overrides.publishing !== undefined
      ? { publishing: overrides.publishing }
      : {}),
    ...(overrides.displayName !== undefined
      ? { displayName: overrides.displayName }
      : {}),
    ...(overrides.isSandbox !== undefined
      ? { isSandbox: overrides.isSandbox }
      : {}),
  });
}

function createValidAdapter(platform, options = {}) {
  const {
    capabilityOverrides = {},
    implementRefresh = false,
    implementRevoke = false,
    requiredEnvVars = [],
  } = options;

  const capabilities = createStubCapabilities(platform, capabilityOverrides);

  class ValidTestAdapter extends BasePlatformAdapter {
    constructor() {
      super({ platform, requiredEnvVars });
    }

    async getAuthorizationUrl({ state, redirectUri }) {
      return normalizeAuthorizationUrlResult(
        {
          authorizationUrl: `https://auth.example.com/oauth?state=${state}&redirect_uri=${encodeURIComponent(redirectUri)}`,
          scopes: ["read"],
          usesPkce: capabilities.oauth.requiresPkce,
        },
        { platform: this.platform }
      );
    }

    async exchangeCodeForTokens() {
      return normalizeTokenExchangeResult(
        {
          accessToken: "internal_access_token",
          refreshToken: null,
          expiresAt: new Date(Date.now() + 3600000),
          scopes: ["read"],
        },
        { platform: this.platform }
      );
    }

    async fetchAccountProfile() {
      return normalizeAccountProfileResult(
        {
          platformAccountId: `${this.platform}_123`,
          accountName: "OmniPost Account",
          accountType: this.platform === "sandbox" ? "sandbox" : "personal",
          isMock: this.platform === "sandbox",
        },
        { platform: this.platform }
      );
    }

    async checkHealth() {
      return normalizeHealthCheckResult(
        {
          healthy: true,
          status: "connected",
        },
        { platform: this.platform }
      );
    }

    getCapabilities() {
      return capabilities;
    }
  }

  if (implementRefresh) {
    ValidTestAdapter.prototype.refreshAccessToken = async function () {
      return normalizeTokenRefreshResult(
        {
          accessToken: "rotated_internal_access_token",
          expiresAt: new Date(Date.now() + 3600000),
        },
        { platform: this.platform }
      );
    };
  }

  if (implementRevoke) {
    ValidTestAdapter.prototype.revokeToken = async function () {
      return normalizeRevokeResult({ revoked: true, supported: true });
    };
  }

  return new ValidTestAdapter();
}

describe("Member 2 - Platform Adapter Architecture", () => {
  describe("Platform identifier parity", () => {
    test("should match exact six platform identifiers across OAuthState, SocialAccount, and adapter architecture", () => {
      const expected = [
        "facebook",
        "instagram",
        "tiktok",
        "x",
        "linkedin",
        "sandbox",
      ];

      expect(SUPPORTED_PLATFORMS).toEqual(expected);
      expect(OAuthState.SUPPORTED_PLATFORMS).toEqual(expected);
      expect(SocialAccount.SUPPORTED_PLATFORMS).toEqual(expected);
      expect(defaultAdapterRegistry.SUPPORTED_PLATFORMS).toEqual(expected);
    });
  });

  describe("Platform capabilities & deep freezing", () => {
    test("should create deeply frozen capabilities with unverified publishing slots defaulting to null/empty", () => {
      const input = {
        platform: "Facebook",
        displayName: "Facebook",
        isSandbox: false,
        oauth: {
          requiresPkce: false,
          supportsRefreshToken: false,
          supportsTokenRevocation: true,
          supportsMultipleAccounts: true,
        },
        health: {
          supportsHealthCheck: true,
        },
      };

      const capabilities = createPlatformCapabilities(input);

      expect(capabilities).toEqual({
        platform: "facebook",
        displayName: "Facebook",
        isSandbox: false,
        oauth: {
          requiresPkce: false,
          supportsRefreshToken: false,
          supportsTokenRevocation: true,
          supportsMultipleAccounts: true,
        },
        health: {
          supportsHealthCheck: true,
        },
        publishing: {
          supportsPublishing: null,
          supportsTextOnly: null,
          maxTextLength: null,
          supportedMediaTypes: [],
          maxMediaCount: null,
          supportsScheduling: null,
          supportsDeletePost: null,
        },
      });

      // Verify deep freeze on every nested level
      expect(Object.isFrozen(capabilities)).toBe(true);
      expect(Object.isFrozen(capabilities.oauth)).toBe(true);
      expect(Object.isFrozen(capabilities.health)).toBe(true);
      expect(Object.isFrozen(capabilities.publishing)).toBe(true);
      expect(Object.isFrozen(capabilities.publishing.supportedMediaTypes)).toBe(
        true
      );

      // Mutating original input must not mutate frozen capabilities
      input.oauth.requiresPkce = true;
      expect(capabilities.oauth.requiresPkce).toBe(false);

      // Attempting to mutate nested properties or arrays must fail
      expect(() => {
        "use strict";
        capabilities.oauth.supportsRefreshToken = true;
      }).toThrow(TypeError);
      expect(() => {
        "use strict";
        capabilities.publishing.supportedMediaTypes.push("image/png");
      }).toThrow(TypeError);
    });

    test("should allow explicitly configured publishing constraints and deep-freeze them", () => {
      const capabilities = createPlatformCapabilities({
        platform: "sandbox",
        displayName: "Sandbox",
        isSandbox: true,
        oauth: {
          requiresPkce: true,
          supportsRefreshToken: true,
          supportsTokenRevocation: true,
          supportsMultipleAccounts: false,
        },
        health: {
          supportsHealthCheck: true,
        },
        publishing: {
          maxTextLength: 500,
          supportedMediaTypes: [" IMAGE/PNG ", "image/png", "video/mp4"],
          supportsScheduling: true,
        },
      });

      expect(capabilities.publishing).toEqual({
        supportsPublishing: null,
        supportsTextOnly: null,
        maxTextLength: 500,
        supportedMediaTypes: ["image/png", "video/mp4"],
        maxMediaCount: null,
        supportsScheduling: true,
        supportsDeletePost: null,
      });
      expect(Object.isFrozen(capabilities.publishing.supportedMediaTypes)).toBe(
        true
      );
    });

    test("should reject malformed capability definitions and platform mismatches", () => {
      expect(() => createPlatformCapabilities(null)).toThrow(IntegrationError);

      expect(() =>
        createPlatformCapabilities({
          platform: "youtube",
          displayName: "YouTube",
          isSandbox: false,
          oauth: {
            requiresPkce: false,
            supportsRefreshToken: true,
            supportsTokenRevocation: true,
            supportsMultipleAccounts: false,
          },
          health: { supportsHealthCheck: true },
        })
      ).toThrow(IntegrationError);

      expect(() =>
        createPlatformCapabilities({
          platform: "x",
          displayName: "",
          isSandbox: false,
          oauth: {
            requiresPkce: true,
            supportsRefreshToken: true,
            supportsTokenRevocation: true,
            supportsMultipleAccounts: false,
          },
          health: { supportsHealthCheck: true },
        })
      ).toThrow(IntegrationError);

      expect(() =>
        createPlatformCapabilities({
          platform: "x",
          displayName: "X",
          isSandbox: false,
          oauth: {
            requiresPkce: "yes",
            supportsRefreshToken: true,
            supportsTokenRevocation: true,
            supportsMultipleAccounts: false,
          },
          health: { supportsHealthCheck: true },
        })
      ).toThrow(IntegrationError);

      expect(() =>
        createPlatformCapabilities({
          platform: "x",
          displayName: "X",
          isSandbox: false,
          oauth: {
            requiresPkce: true,
            supportsRefreshToken: true,
            supportsTokenRevocation: true,
            supportsMultipleAccounts: false,
          },
          health: { supportsHealthCheck: true },
          publishing: {
            maxTextLength: -10,
            supportedMediaTypes: [],
            supportsScheduling: null,
          },
        })
      ).toThrow(IntegrationError);

      const fbCaps = createStubCapabilities("facebook");
      expect(() => validatePlatformCapabilities(fbCaps, "instagram")).toThrow(
        IntegrationError
      );
    });
  });

  describe("Standardized IntegrationError & conservative error sanitization", () => {
    test("should build IntegrationError with safe defaults and API-safe JSON format", () => {
      const err = new IntegrationError({
        code: ERROR_CODES.RATE_LIMITED,
        platform: "X",
      });

      expect(err).toBeInstanceOf(Error);
      expect(err).toBeInstanceOf(IntegrationError);
      expect(err.name).toBe("IntegrationError");
      expect(err.code).toBe(ERROR_CODES.RATE_LIMITED);
      expect(err.statusCode).toBe(429);
      expect(err.platform).toBe("x");
      expect(err.retryable).toBe(true);
      expect(err.message).toBe(SAFE_ERROR_MESSAGES[ERROR_CODES.RATE_LIMITED]);

      expect(err.toSafeJSON()).toEqual({
        success: false,
        code: ERROR_CODES.RATE_LIMITED,
        message: SAFE_ERROR_MESSAGES[ERROR_CODES.RATE_LIMITED],
        platform: "x",
        retryable: true,
      });
    });

    test("should never leak tokens, auth codes, client secrets, or raw provider messages", () => {
      const secretAccessToken = "ya29.TOP_SECRET_ACCESS_TOKEN_VALUE";
      const secretRefreshToken = "1//TOP_SECRET_REFRESH_TOKEN_VALUE";
      const secretClientSecret = "SUPER_SECRET_CLIENT_KEY_999";
      const secretAuthCode = "AUTH_CODE_SECRET_XYZ";

      const rawProviderErrors = [
        Object.assign(
          new Error(
            `HTTP 401 failed for Bearer ${secretAccessToken} with client_secret=${secretClientSecret}`
          ),
          { status: 401 }
        ),
        {
          response: {
            status: 400,
            data: {
              error: "invalid_grant",
              error_description: `Code ${secretAuthCode} expired; refresh_token=${secretRefreshToken}`,
            },
          },
        },
        {
          response: {
            status: 403,
            data: {
              error: "insufficient_scope",
              message: `Missing scope for ${secretAccessToken}`,
            },
          },
        },
        {
          response: {
            status: 429,
            headers: { authorization: `Bearer ${secretAccessToken}` },
            data: { message: `Rate limit hit for ${secretClientSecret}` },
          },
        },
        Object.assign(
          new Error(`connect ETIMEDOUT token=${secretAccessToken}`),
          { code: "ETIMEDOUT" }
        ),
        {
          response: {
            status: 502,
            data: { message: `Upstream error with ${secretRefreshToken}` },
          },
        },
      ];

      const expectedCodes = [
        ERROR_CODES.PROVIDER_AUTH_FAILED,
        ERROR_CODES.INVALID_GRANT,
        ERROR_CODES.INSUFFICIENT_SCOPES,
        ERROR_CODES.RATE_LIMITED,
        ERROR_CODES.PROVIDER_UNAVAILABLE,
        ERROR_CODES.PROVIDER_UNAVAILABLE,
      ];

      rawProviderErrors.forEach((rawErr, index) => {
        const normalized = normalizeProviderError(rawErr, {
          platform: "facebook",
        });
        const safeJson = normalized.toSafeJSON();
        const serialized = JSON.stringify(safeJson);

        expect(normalized).toBeInstanceOf(IntegrationError);
        expect(normalized.code).toBe(expectedCodes[index]);
        expect(normalized.message).toBe(
          SAFE_ERROR_MESSAGES[expectedCodes[index]]
        );
        expect(serialized).not.toContain(secretAccessToken);
        expect(serialized).not.toContain(secretRefreshToken);
        expect(serialized).not.toContain(secretClientSecret);
        expect(serialized).not.toContain(secretAuthCode);
        expect(normalized.message).not.toContain(secretAccessToken);
        expect(normalized.message).not.toContain(secretClientSecret);
      });
    });

    test("should map token expiry/revocation OAuth error codes conservatively", () => {
      const expired = normalizeProviderError(
        { response: { data: { error: "invalid_token" } } },
        { platform: "instagram" }
      );
      expect(expired.code).toBe(ERROR_CODES.TOKEN_EXPIRED);
      expect(expired.statusCode).toBe(401);

      const revoked = normalizeProviderError(
        { oauthError: "revoked_token" },
        { platform: "tiktok" }
      );
      expect(revoked.code).toBe(ERROR_CODES.TOKEN_REVOKED);
      expect(revoked.statusCode).toBe(401);
    });

    test("should replace custom IntegrationError messages with predefined safe messages on provider normalization", () => {
      const customErr = new IntegrationError({
        code: ERROR_CODES.PROVIDER_ERROR,
        message: "Internal detail leaking secret_12345",
        platform: "linkedin",
      });

      const sanitized = normalizeProviderError(customErr, {
        platform: "linkedin",
      });

      expect(sanitized.code).toBe(ERROR_CODES.PROVIDER_ERROR);
      expect(sanitized.message).toBe(
        SAFE_ERROR_MESSAGES[ERROR_CODES.PROVIDER_ERROR]
      );
      expect(sanitized.message).not.toContain("secret_12345");
    });

    test.each([null, undefined, "raw_secret_token_string", 500, true])(
      "should handle null, undefined, and primitive provider errors safely without leaking input: %p",
      (rawInput) => {
        const normalized = normalizeProviderError(rawInput, {
          platform: "facebook",
        });

        expect(normalized).toBeInstanceOf(IntegrationError);
        expect(normalized.code).toBe(ERROR_CODES.PROVIDER_ERROR);
        expect(normalized.message).toBe(
          SAFE_ERROR_MESSAGES[ERROR_CODES.PROVIDER_ERROR]
        );
        expect(JSON.stringify(normalized.toSafeJSON())).not.toContain(
          "raw_secret_token_string"
        );
      }
    );

    test("should map AbortError, TimeoutError, and Node fetch-style error.cause.code to PROVIDER_UNAVAILABLE", () => {
      const abortErr = Object.assign(new Error("aborted with secret_tok"), {
        name: "AbortError",
      });
      const timeoutErr = Object.assign(new Error("timed out secret_tok"), {
        name: "TimeoutError",
      });
      const fetchRefusedErr = new TypeError("fetch failed");
      fetchRefusedErr.cause = { code: "ECONNREFUSED" };
      const fetchTimeoutErr = new TypeError("fetch failed");
      fetchTimeoutErr.cause = { code: "UND_ERR_CONNECT_TIMEOUT" };

      for (const rawErr of [
        abortErr,
        timeoutErr,
        fetchRefusedErr,
        fetchTimeoutErr,
      ]) {
        const normalized = normalizeProviderError(rawErr, { platform: "x" });
        expect(normalized.code).toBe(ERROR_CODES.PROVIDER_UNAVAILABLE);
        expect(normalized.statusCode).toBe(503);
        expect(normalized.retryable).toBe(true);
        expect(normalized.message).toBe(
          SAFE_ERROR_MESSAGES[ERROR_CODES.PROVIDER_UNAVAILABLE]
        );
      }
    });

    test("should never expose custom messages containing access tokens or client secrets through toSafeJSON() or JSON.stringify()", () => {
      const leakedAccessToken = "ya29.CUSTOM_MESSAGE_ACCESS_TOKEN_SECRET";
      const leakedClientSecret = "CUSTOM_MESSAGE_CLIENT_SECRET_98765";

      const tokenErr = new IntegrationError({
        code: ERROR_CODES.TOKEN_EXPIRED,
        message: `Token validation failed for access_token=${leakedAccessToken}`,
        platform: "facebook",
      });

      const secretErr = new IntegrationError({
        code: ERROR_CODES.PROVIDER_AUTH_FAILED,
        message: `OAuth failed using client_secret=${leakedClientSecret}`,
        platform: "linkedin",
      });

      const tokenSafe = tokenErr.toSafeJSON();
      const secretSafe = secretErr.toSafeJSON();

      expect(tokenSafe).toEqual({
        success: false,
        code: ERROR_CODES.TOKEN_EXPIRED,
        message: SAFE_ERROR_MESSAGES[ERROR_CODES.TOKEN_EXPIRED],
        platform: "facebook",
        retryable: false,
      });
      expect(secretSafe).toEqual({
        success: false,
        code: ERROR_CODES.PROVIDER_AUTH_FAILED,
        message: SAFE_ERROR_MESSAGES[ERROR_CODES.PROVIDER_AUTH_FAILED],
        platform: "linkedin",
        retryable: false,
      });

      expect(JSON.stringify(tokenSafe)).not.toContain(leakedAccessToken);
      expect(JSON.stringify(tokenErr)).not.toContain(leakedAccessToken);
      expect(JSON.stringify(secretSafe)).not.toContain(leakedClientSecret);
      expect(JSON.stringify(secretErr)).not.toContain(leakedClientSecret);
    });

    test.each([
      "twitter",
      "youtube",
      "<script>alert(1)</script>",
      "facebook?access_token=secret",
      "../etc/passwd",
      "   ",
    ])(
      "should never reflect unsupported or malicious platform strings in IntegrationError or serialized output: %p",
      (untrustedPlatform) => {
        const err = new IntegrationError({
          code: ERROR_CODES.UNSUPPORTED_PLATFORM,
          platform: untrustedPlatform,
        });

        expect(err.platform).toBeNull();
        expect(err.toSafeJSON().platform).toBeNull();
        expect(JSON.stringify(err.toSafeJSON())).not.toContain(
          untrustedPlatform.trim() || "__empty__"
        );
        expect(JSON.stringify(err)).not.toContain("<script>");
        expect(JSON.stringify(err)).not.toContain("access_token=secret");
      }
    );

    test("should retain predefined safe error messages for every ERROR_CODES entry and accept all six valid platforms", () => {
      for (const code of Object.values(ERROR_CODES)) {
        const err = new IntegrationError({
          code,
          message: "custom diagnostic should never be serialized",
          platform: "sandbox",
        });

        expect(SAFE_ERROR_MESSAGES[code]).toBeTruthy();
        expect(err.toSafeJSON()).toEqual({
          success: false,
          code,
          message: SAFE_ERROR_MESSAGES[code],
          platform: "sandbox",
          retryable: err.retryable,
        });
      }

      for (const platform of SUPPORTED_PLATFORMS) {
        const err = new IntegrationError({
          code: ERROR_CODES.PROVIDER_ERROR,
          platform: ` ${platform.toUpperCase()} `,
        });
        expect(err.platform).toBe(platform);
        expect(err.toSafeJSON().platform).toBe(platform);
      }
    });
  });

  describe("BasePlatformAdapter contract & response normalizers", () => {
    test("should reject a bare BasePlatformAdapter instance (inherited placeholder methods must fail validation)", () => {
      const bare = new BasePlatformAdapter({ platform: "facebook" });

      expect(() => validateAdapterContract(bare)).toThrow(IntegrationError);
      try {
        validateAdapterContract(bare);
      } catch (err) {
        expect(err.code).toBe(ERROR_CODES.INVALID_ADAPTER);
      }
    });

    test.each([
      "getAuthorizationUrl",
      "exchangeCodeForTokens",
      "fetchAccountProfile",
      "checkHealth",
      "getCapabilities",
    ])(
      "should reject a subclass leaving mandatory inherited method %s unimplemented",
      (omittedMethod) => {
        const capabilities = createStubCapabilities("linkedin");

        class PartialAdapter extends BasePlatformAdapter {
          constructor() {
            super({ platform: "linkedin" });
          }
        }

        const implementations = {
          getAuthorizationUrl: async () => ({
            authorizationUrl: "https://auth.example.com",
            scopes: [],
            usesPkce: false,
          }),
          exchangeCodeForTokens: async () => ({
            accessToken: "tok",
            refreshToken: null,
            expiresAt: null,
            tokenType: "Bearer",
            scopes: [],
          }),
          fetchAccountProfile: async () => ({
            platformAccountId: "li_1",
            accountName: "Test",
            username: null,
            accountType: "personal",
            avatarUrl: null,
            profileUrl: null,
            isMock: false,
          }),
          checkHealth: async () => ({
            healthy: true,
            status: "connected",
            checkedAt: new Date(),
            errorCode: null,
            message: null,
          }),
          getCapabilities: () => capabilities,
        };

        Object.entries(implementations).forEach(([name, fn]) => {
          if (name !== omittedMethod) {
            PartialAdapter.prototype[name] = fn;
          }
        });

        const partial = new PartialAdapter();

        expect(() => validateAdapterContract(partial)).toThrow(
          IntegrationError
        );
      }
    );

    test("should reject an adapter advertising supportsRefreshToken without concrete refreshAccessToken", () => {
      const adapter = createValidAdapter("x", {
        capabilityOverrides: { oauth: { supportsRefreshToken: true } },
        implementRefresh: false,
      });

      expect(() => validateAdapterContract(adapter)).toThrow(IntegrationError);
    });

    test("should reject an adapter advertising supportsTokenRevocation without concrete revokeToken", () => {
      const adapter = createValidAdapter("tiktok", {
        capabilityOverrides: { oauth: { supportsTokenRevocation: true } },
        implementRevoke: false,
      });

      expect(() => validateAdapterContract(adapter)).toThrow(IntegrationError);
    });

    test("should allow omitting refreshAccessToken and revokeToken when advertised as unsupported, and throw CAPABILITY_NOT_SUPPORTED if invoked", async () => {
      const adapter = createValidAdapter("facebook", {
        capabilityOverrides: {
          oauth: {
            supportsRefreshToken: false,
            supportsTokenRevocation: false,
          },
        },
      });

      expect(() => validateAdapterContract(adapter)).not.toThrow();

      await expect(adapter.refreshAccessToken()).rejects.toMatchObject({
        code: ERROR_CODES.CAPABILITY_NOT_SUPPORTED,
        statusCode: 501,
      });
      await expect(adapter.revokeToken()).rejects.toMatchObject({
        code: ERROR_CODES.CAPABILITY_NOT_SUPPORTED,
        statusCode: 501,
      });
    });

    test("should check required environment variables via isConfigured without exposing secrets", () => {
      const adapter = createValidAdapter("instagram", {
        requiredEnvVars: ["TEST_M2_CLIENT_ID", "TEST_M2_CLIENT_SECRET"],
      });

      expect(adapter.isConfigured({})).toBe(false);
      expect(
        adapter.isConfigured({
          TEST_M2_CLIENT_ID: "id_val",
          TEST_M2_CLIENT_SECRET: "   ",
        })
      ).toBe(false);
      expect(
        adapter.isConfigured({
          TEST_M2_CLIENT_ID: "id_val",
          TEST_M2_CLIENT_SECRET: "secret_val",
        })
      ).toBe(true);
    });

    test("should keep client-safe response normalizers free of leaked tokens or extra fields", () => {
      const profile = normalizeAccountProfileResult(
        {
          platformAccountId: "ig_999",
          accountName: "OmniPost IG",
          username: "@omnipost",
          accountType: "Business",
          avatarUrl: "https://cdn.example.com/ig.png",
          profileUrl: "https://instagram.com/omnipost",
          isMock: false,
          accessToken: "LEAKED_ACCESS_TOKEN",
          refreshToken: "LEAKED_REFRESH_TOKEN",
          clientSecret: "LEAKED_SECRET",
        },
        { platform: "instagram" }
      );

      expect(profile).toEqual({
        platformAccountId: "ig_999",
        accountName: "OmniPost IG",
        username: "@omnipost",
        accountType: "business",
        avatarUrl: "https://cdn.example.com/ig.png",
        profileUrl: "https://instagram.com/omnipost",
        isMock: false,
      });
      expect(profile).not.toHaveProperty("accessToken");
      expect(profile).not.toHaveProperty("refreshToken");
      expect(profile).not.toHaveProperty("clientSecret");

      expect(() =>
        normalizeAuthorizationUrlResult(
          {
            authorizationUrl:
              "https://auth.example.com/oauth?client_id=123&client_secret=leaked",
          },
          { platform: "facebook" }
        )
      ).toThrow(IntegrationError);
    });

    test.each([
      "https://auth.example.com/oauth?CLIENT_SECRET=secret",
      "https://auth.example.com/oauth?access_token=secret_tok",
      "https://auth.example.com/oauth?ACCESS_TOKEN=secret_tok",
      "https://auth.example.com/oauth?refresh_token=secret_ref",
      "https://auth.example.com/oauth?code_verifier=pkce_secret",
      "https://auth.example.com/oauth?CODE_VERIFIER=pkce_secret",
      "https://user:pass@auth.example.com/oauth?client_id=123",
      "https://user@auth.example.com/oauth?client_id=123",
      "https://auth.example.com/oauth#access_token=leaked_fragment",
    ])(
      "should reject authorization URLs containing secret parameters or credentials: %s",
      (unsafeUrl) => {
        expect(() =>
          normalizeAuthorizationUrlResult(
            { authorizationUrl: unsafeUrl },
            { platform: "x" }
          )
        ).toThrow(IntegrationError);
      }
    );

    test("should harden normalizeHealthCheckResult against invalid error codes, inconsistent statuses, and raw provider messages", () => {
      const healthyConnected = normalizeHealthCheckResult(
        {
          healthy: true,
          status: "connected",
          message: "raw message should be ignored",
        },
        { platform: "facebook" }
      );
      expect(healthyConnected.healthy).toBe(true);
      expect(healthyConnected.status).toBe("connected");
      expect(healthyConnected.errorCode).toBeNull();
      expect(healthyConnected.message).toBeNull();

      const healthyExpiring = normalizeHealthCheckResult(
        { healthy: true, status: "expiring" },
        { platform: "facebook" }
      );
      expect(healthyExpiring.message).toBe(
        "Connected social account token is expiring soon"
      );
      expect(healthyExpiring.message.length).toBeLessThanOrEqual(500);

      const unhealthyWithCode = normalizeHealthCheckResult(
        {
          healthy: false,
          status: "expired",
          errorCode: ERROR_CODES.TOKEN_EXPIRED,
          message: "RAW_PROVIDER_SECRET_TOKEN_XYZ_LEAK",
        },
        { platform: "instagram" }
      );
      expect(unhealthyWithCode.errorCode).toBe(ERROR_CODES.TOKEN_EXPIRED);
      expect(unhealthyWithCode.message).toBe(
        SAFE_ERROR_MESSAGES[ERROR_CODES.TOKEN_EXPIRED]
      );
      expect(unhealthyWithCode.message).not.toContain("RAW_PROVIDER_SECRET");
      expect(unhealthyWithCode.message.length).toBeLessThanOrEqual(500);

      const unhealthyDefaultMsg = normalizeHealthCheckResult(
        {
          healthy: false,
          status: "revoked",
          message: "leaked upstream body",
        },
        { platform: "tiktok" }
      );
      expect(unhealthyDefaultMsg.message).toBe(
        SAFE_ERROR_MESSAGES[ERROR_CODES.TOKEN_REVOKED]
      );
      expect(unhealthyDefaultMsg.message).not.toContain("leaked upstream");

      // Invalid error code
      expect(() =>
        normalizeHealthCheckResult(
          { healthy: false, status: "error", errorCode: "CUSTOM_BAD_CODE" },
          { platform: "x" }
        )
      ).toThrow(IntegrationError);

      // Inconsistent healthy/status combinations
      expect(() =>
        normalizeHealthCheckResult(
          { healthy: true, status: "expired" },
          { platform: "x" }
        )
      ).toThrow(IntegrationError);
      expect(() =>
        normalizeHealthCheckResult(
          { healthy: false, status: "connected" },
          { platform: "x" }
        )
      ).toThrow(IntegrationError);
      expect(() =>
        normalizeHealthCheckResult(
          {
            healthy: true,
            status: "connected",
            errorCode: ERROR_CODES.TOKEN_EXPIRED,
          },
          { platform: "x" }
        )
      ).toThrow(IntegrationError);
      expect(() =>
        normalizeHealthCheckResult(
          { healthy: true, status: "connected", checkedAt: "not-a-date" },
          { platform: "x" }
        )
      ).toThrow(IntegrationError);
    });

    test.each([null, undefined, [], "string", 123, true])(
      "should throw IntegrationError (not TypeError) when any response normalizer receives invalid payload: %p",
      (badPayload) => {
        const normalizers = [
          normalizeAuthorizationUrlResult,
          normalizeTokenExchangeResult,
          normalizeTokenRefreshResult,
          normalizeAccountProfileResult,
          normalizeHealthCheckResult,
          normalizeRevokeResult,
        ];

        for (const normalizer of normalizers) {
          expect(() => normalizer(badPayload, { platform: "facebook" })).toThrow(
            IntegrationError
          );
        }
      }
    );

    test("should reject invalid token exchange and profile payloads with IntegrationError", () => {
      expect(() =>
        normalizeTokenExchangeResult({ accessToken: "" }, { platform: "x" })
      ).toThrow(IntegrationError);
      expect(() =>
        normalizeTokenExchangeResult(
          { accessToken: "ok", refreshToken: "   " },
          { platform: "x" }
        )
      ).toThrow(IntegrationError);
      expect(() =>
        normalizeTokenExchangeResult(
          { accessToken: "ok", expiresAt: "invalid-date" },
          { platform: "x" }
        )
      ).toThrow(IntegrationError);

      expect(() =>
        normalizeAccountProfileResult(
          { platformAccountId: "", accountName: "Name" },
          { platform: "facebook" }
        )
      ).toThrow(IntegrationError);
      expect(() =>
        normalizeAccountProfileResult(
          { platformAccountId: "id_1", accountName: "" },
          { platform: "facebook" }
        )
      ).toThrow(IntegrationError);
      expect(() =>
        normalizeAccountProfileResult(
          {
            platformAccountId: "id_1",
            accountName: "Name",
            accountType: "invalid_type",
          },
          { platform: "facebook" }
        )
      ).toThrow(IntegrationError);
      expect(() =>
        normalizeAccountProfileResult(
          {
            platformAccountId: "id_1",
            accountName: "Name",
            avatarUrl: "javascript:alert(1)",
          },
          { platform: "facebook" }
        )
      ).toThrow(IntegrationError);
      expect(() =>
        normalizeAccountProfileResult(
          {
            platformAccountId: "id_1",
            accountName: "Name",
            profileUrl: "ftp://example.com/user",
          },
          { platform: "facebook" }
        )
      ).toThrow(IntegrationError);
    });

    test("should reject invalid platform identifiers in BasePlatformAdapter constructor and non-function optional members", () => {
      expect(
        () => new BasePlatformAdapter({ platform: "youtube" })
      ).toThrow(IntegrationError);
      expect(() => new BasePlatformAdapter({ platform: "" })).toThrow(
        IntegrationError
      );
      expect(() => new BasePlatformAdapter({})).toThrow(IntegrationError);

      const adapter = createValidAdapter("linkedin");
      adapter.refreshAccessToken = "not-a-function";
      expect(() => validateAdapterContract(adapter)).toThrow(IntegrationError);

      const adapter2 = createValidAdapter("linkedin");
      adapter2.revokeToken = 123;
      expect(() => validateAdapterContract(adapter2)).toThrow(IntegrationError);
    });

    test("should interoperate cleanly with a real SocialAccount instance and setTokens()", async () => {
      const originalKey = process.env.TOKEN_ENCRYPTION_KEY;
      process.env.TOKEN_ENCRYPTION_KEY = crypto.randomBytes(32).toString("hex");

      try {
        const exchangePayload = normalizeTokenExchangeResult(
          {
            accessToken: "initial_exchange_access_token",
            refreshToken: "initial_exchange_refresh_token",
            expiresAt: new Date(Date.now() + 3600000),
            scopes: ["read", "write"],
          },
          { platform: "x" }
        );

        const account = new SocialAccount({
          workspaceId: new mongoose.Types.ObjectId(),
          connectedBy: new mongoose.Types.ObjectId(),
          platform: "x",
          platformAccountId: "x_user_42",
          accountName: "OmniPost X",
          scopes: exchangePayload.scopes,
          tokenExpiresAt: exchangePayload.expiresAt,
        });

        account.setTokens(exchangePayload);
        await expect(account.validate()).resolves.toBeUndefined();
        expect(account.getAccessToken()).toBe("initial_exchange_access_token");
        expect(account.getRefreshToken()).toBe("initial_exchange_refresh_token");

        // Non-rotating refresh (refreshToken omitted) must preserve existing refresh token
        const nonRotatingRefresh = normalizeTokenRefreshResult(
          {
            accessToken: "rotated_access_token_1",
            expiresAt: new Date(Date.now() + 7200000),
          },
          { platform: "x" }
        );

        account.setTokens(nonRotatingRefresh);
        await expect(account.validate()).resolves.toBeUndefined();
        expect(account.getAccessToken()).toBe("rotated_access_token_1");
        expect(account.getRefreshToken()).toBe("initial_exchange_refresh_token");

        // Rotating refresh replaces both tokens
        const rotatingRefresh = normalizeTokenRefreshResult(
          {
            accessToken: "rotated_access_token_2",
            refreshToken: "rotated_refresh_token_2",
          },
          { platform: "x" }
        );

        account.setTokens(rotatingRefresh);
        await expect(account.validate()).resolves.toBeUndefined();
        expect(account.getAccessToken()).toBe("rotated_access_token_2");
        expect(account.getRefreshToken()).toBe("rotated_refresh_token_2");
      } finally {
        if (originalKey === undefined) {
          delete process.env.TOKEN_ENCRYPTION_KEY;
        } else {
          process.env.TOKEN_ENCRYPTION_KEY = originalKey;
        }
      }
    });

    test("should preserve omitted refreshToken in normalizeTokenRefreshResult for SocialAccount.setTokens compatibility", () => {
      const withoutRefresh = normalizeTokenRefreshResult(
        {
          accessToken: "new_internal_access_token",
          expiresAt: new Date(Date.now() + 3600000),
        },
        { platform: "x" }
      );

      expect(withoutRefresh.accessToken).toBe("new_internal_access_token");
      expect(
        Object.prototype.hasOwnProperty.call(withoutRefresh, "refreshToken")
      ).toBe(false);

      const withRotatedRefresh = normalizeTokenRefreshResult(
        {
          accessToken: "new_internal_access_token_2",
          refreshToken: "rotated_internal_refresh_token",
        },
        { platform: "x" }
      );

      expect(withRotatedRefresh.refreshToken).toBe(
        "rotated_internal_refresh_token"
      );
    });
  });

  describe("AdapterRegistry", () => {
    let registry;

    beforeEach(() => {
      registry = createAdapterRegistry();
    });

    test("should register and retrieve adapters for all six supported platforms", () => {
      for (const platform of SUPPORTED_PLATFORMS) {
        const adapter = createValidAdapter(platform, {
          capabilityOverrides: {
            oauth: {
              supportsRefreshToken: true,
              supportsTokenRevocation: true,
            },
          },
          implementRefresh: true,
          implementRevoke: true,
        });

        registry.register(adapter);
        expect(registry.has(platform)).toBe(true);
        expect(registry.get(platform)).toBe(adapter);
        expect(registry.get(` ${platform.toUpperCase()} `)).toBe(adapter);
      }

      expect(registry.listRegisteredPlatforms()).toEqual(SUPPORTED_PLATFORMS);
      expect(registry.listCapabilities()).toHaveLength(6);
    });

    test("should prevent accidental duplicate registration unless replace: true is explicitly passed", () => {
      const first = createValidAdapter("facebook");
      const second = createValidAdapter("facebook");

      registry.register(first);

      expect(() => registry.register(second)).toThrow(IntegrationError);
      try {
        registry.register(second);
      } catch (err) {
        expect(err.code).toBe(ERROR_CODES.DUPLICATE_ADAPTER_REGISTRATION);
        expect(err.statusCode).toBe(409);
      }
      expect(registry.get("facebook")).toBe(first);

      registry.register(second, { replace: true });
      expect(registry.get("facebook")).toBe(second);
    });

    test("should reject unsupported platform identifiers on register and lookup", () => {
      expect(() => registry.get("twitter")).toThrow(IntegrationError);
      expect(() => registry.get("youtube")).toThrow(IntegrationError);
      expect(() => registry.get("")).toThrow(IntegrationError);
      expect(() => registry.get(null)).toThrow(IntegrationError);
      expect(registry.has("twitter")).toBe(false);

      try {
        registry.get("<script>untrusted</script>");
      } catch (err) {
        expect(err.code).toBe(ERROR_CODES.UNSUPPORTED_PLATFORM);
        expect(err.statusCode).toBe(400);
        expect(err.platform).toBeNull();
        expect(err.toSafeJSON().platform).toBeNull();
        expect(JSON.stringify(err.toSafeJSON())).not.toContain("untrusted");
      }

      expect(() =>
        registry.register({
          platform: "twitter",
          getAuthorizationUrl: async () => ({}),
          exchangeCodeForTokens: async () => ({}),
          fetchAccountProfile: async () => ({}),
          checkHealth: async () => ({}),
          getCapabilities: () => ({}),
        })
      ).toThrow(IntegrationError);
    });

    test("should reject lookup for a supported platform that is not yet registered", () => {
      expect(registry.has("tiktok")).toBe(false);
      expect(() => registry.get("tiktok")).toThrow(IntegrationError);

      try {
        registry.get("tiktok");
      } catch (err) {
        expect(err.code).toBe(ERROR_CODES.ADAPTER_NOT_REGISTERED);
        expect(err.statusCode).toBe(503);
      }
    });

    test("should reject invalid adapter objects during registration", () => {
      expect(() => registry.register(null)).toThrow(IntegrationError);
      expect(() => registry.register("facebook")).toThrow(IntegrationError);
      expect(() => registry.register({})).toThrow(IntegrationError);
      expect(() =>
        registry.register({
          platform: "sandbox",
          getAuthorizationUrl: "not-a-function",
        })
      ).toThrow(IntegrationError);
    });

    test("should support unregistering, rejecting unsupported unregister, and clearing adapters cleanly", () => {
      const adapter = createValidAdapter("sandbox");
      registry.register(adapter);
      expect(registry.has("sandbox")).toBe(true);

      expect(registry.unregister("sandbox")).toBe(true);
      expect(registry.has("sandbox")).toBe(false);
      expect(() => registry.unregister("youtube")).toThrow(IntegrationError);
      expect(() => registry.unregister("")).toThrow(IntegrationError);

      registry.register(adapter);
      registry.clear();
      expect(registry.listRegisteredPlatforms()).toEqual([]);
    });

    test("should return deeply frozen capability objects from listCapabilities even if an adapter bypasses createPlatformCapabilities", () => {
      const mutableAdapter = {
        platform: "tiktok",
        getAuthorizationUrl: async () => ({}),
        exchangeCodeForTokens: async () => ({}),
        fetchAccountProfile: async () => ({}),
        checkHealth: async () => ({}),
        getCapabilities: () => ({
          platform: "tiktok",
          displayName: "TikTok",
          isSandbox: false,
          oauth: {
            requiresPkce: true,
            supportsRefreshToken: false,
            supportsTokenRevocation: false,
            supportsMultipleAccounts: false,
          },
          health: {
            supportsHealthCheck: true,
          },
          publishing: {
            maxTextLength: null,
            supportedMediaTypes: ["video/mp4"],
            supportsScheduling: null,
          },
        }),
      };

      registry.register(mutableAdapter);
      const [caps] = registry.listCapabilities();

      expect(Object.isFrozen(caps)).toBe(true);
      expect(Object.isFrozen(caps.oauth)).toBe(true);
      expect(Object.isFrozen(caps.health)).toBe(true);
      expect(Object.isFrozen(caps.publishing)).toBe(true);
      expect(Object.isFrozen(caps.publishing.supportedMediaTypes)).toBe(true);
    });
  });

  describe("Task A3.1 - Publishing adapter contract, payload validation, and normalizers", () => {
    const publishingCaps = createStubCapabilities("sandbox", {
      publishing: {
        supportsPublishing: true,
        supportsTextOnly: true,
        maxTextLength: 200,
        supportedMediaTypes: ["image/jpeg", "image/png", "video/mp4"],
        maxMediaCount: 2,
        supportsScheduling: true,
        supportsDeletePost: true,
      },
    });

    test("should enforce concrete publishPost() and deletePublishedPost() when advertised in capabilities", async () => {
      const adapterWithoutPublish = createValidAdapter("facebook", {
        capabilityOverrides: {
          publishing: { supportsPublishing: true },
        },
      });
      expect(() => validateAdapterContract(adapterWithoutPublish)).toThrow(
        IntegrationError
      );

      const adapterWithoutDelete = createValidAdapter("facebook", {
        capabilityOverrides: {
          publishing: { supportsDeletePost: true },
        },
      });
      expect(() => validateAdapterContract(adapterWithoutDelete)).toThrow(
        IntegrationError
      );

      // Inherited placeholder methods throw CAPABILITY_NOT_SUPPORTED
      await expect(adapterWithoutPublish.publishPost()).rejects.toMatchObject({
        code: ERROR_CODES.CAPABILITY_NOT_SUPPORTED,
        statusCode: 501,
      });
      await expect(
        adapterWithoutDelete.deletePublishedPost()
      ).rejects.toMatchObject({
        code: ERROR_CODES.CAPABILITY_NOT_SUPPORTED,
        statusCode: 501,
      });

      // Concrete implementations pass contract validation & expose getPublishingCapabilities()
      const validPubAdapter = createValidAdapter("sandbox", {
        capabilityOverrides: {
          publishing: {
            supportsPublishing: true,
            supportsDeletePost: true,
            maxTextLength: 500,
          },
        },
      });
      validPubAdapter.publishPost = async () => ({
        platform: "sandbox",
        platformAccountId: "sandbox_123",
        platformPostId: "post_1",
        status: "published",
        isMock: true,
      });
      validPubAdapter.deletePublishedPost = async () => ({
        deleted: true,
        supported: true,
      });

      expect(() => validateAdapterContract(validPubAdapter)).not.toThrow();
      expect(validPubAdapter.getPublishingCapabilities()).toEqual(
        validPubAdapter.getCapabilities().publishing
      );
    });

    test("should reject invalid new publishing capability types", () => {
      for (const badPublishing of [
        { supportsPublishing: "yes" },
        { supportsTextOnly: 1 },
        { maxMediaCount: 0 },
        { maxMediaCount: -2 },
        { supportsDeletePost: "true" },
      ]) {
        expect(() =>
          createStubCapabilities("facebook", { publishing: badPublishing })
        ).toThrow(IntegrationError);
      }
    });

    test("should validate text, M4 signed media URLs, links, and future scheduledAt while rejecting unsafe URLs and violations", () => {
      const nowMs = 1_700_000_000_000;
      const futureDate = new Date(nowMs + 60 * 60 * 1000);
      const signedMediaUrl =
        "http://localhost:5000/public/media/507f1f77bcf86cd799439011?expires=1700003600&sig=abc123def456";

      const valid = validatePublishPayload(
        {
          text: "  Hello OmniPost  ",
          media: [
            {
              url: signedMediaUrl,
              mimeType: "IMAGE/PNG",
              size: 1024,
              altText: "Launch graphic",
              width: 1080,
              height: 1080,
            },
          ],
          linkUrl: "https://omnipost.example.com/launch",
          scheduledAt: futureDate,
        },
        publishingCaps,
        { now: () => nowMs }
      );

      expect(valid).toEqual({
        text: "Hello OmniPost",
        media: [
          {
            url: signedMediaUrl,
            mimeType: "image/png",
            size: 1024,
            altText: "Launch graphic",
            width: 1080,
            height: 1080,
            durationSec: null,
          },
        ],
        linkUrl: "https://omnipost.example.com/launch",
        scheduledAt: futureDate,
      });

      // Rejects embedded credentials and OAuth secret params in media URLs
      for (const badMediaUrl of [
        "https://user:pass@cdn.example.com/img.png",
        "https://cdn.example.com/img.png?access_token=secret_tok",
        "https://cdn.example.com/img.png?client_secret=secret_key",
        "https://cdn.example.com/img.png#refresh_token=secret_rt",
        "javascript:alert(1)",
      ]) {
        expect(() =>
          validatePublishPayload(
            {
              text: "Hi",
              media: [{ url: badMediaUrl, mimeType: "image/png" }],
            },
            publishingCaps,
            { now: () => nowMs }
          )
        ).toThrow(IntegrationError);
      }

      // Rejects unsafe linkUrl values (javascript:, embedded credentials, OAuth secrets)
      for (const badLinkUrl of [
        "javascript:alert(1)",
        "https://user:pass@omnipost.example.com/launch",
        "https://user@omnipost.example.com/launch",
        "https://omnipost.example.com/launch?access_token=secret_tok",
        "https://omnipost.example.com/launch?client_secret=secret_key",
        "https://omnipost.example.com/launch#refresh_token=secret_rt",
      ]) {
        expect(() =>
          validatePublishPayload(
            {
              text: "Unsafe link",
              linkUrl: badLinkUrl,
            },
            publishingCaps,
            { now: () => nowMs }
          )
        ).toThrow(IntegrationError);
      }

      // Rejects empty payload, over-length text, unsupported MIME, excess media count, past scheduledAt, prototype pollution
      expect(() =>
        validatePublishPayload({ text: "   " }, publishingCaps, {
          now: () => nowMs,
        })
      ).toThrow(IntegrationError);

      expect(() =>
        validatePublishPayload(
          { text: "a".repeat(201) },
          publishingCaps,
          { now: () => nowMs }
        )
      ).toThrow(IntegrationError);

      expect(() =>
        validatePublishPayload(
          {
            text: "Unsupported video",
            media: [{ url: signedMediaUrl, mimeType: "application/pdf" }],
          },
          publishingCaps,
          { now: () => nowMs }
        )
      ).toThrow(IntegrationError);

      expect(() =>
        validatePublishPayload(
          {
            text: "Too many attachments",
            media: [
              { url: signedMediaUrl, mimeType: "image/png" },
              { url: signedMediaUrl, mimeType: "image/jpeg" },
              { url: signedMediaUrl, mimeType: "video/mp4" },
            ],
          },
          publishingCaps,
          { now: () => nowMs }
        )
      ).toThrow(IntegrationError);

      expect(() =>
        validatePublishPayload(
          { text: "Past schedule", scheduledAt: new Date(nowMs - 1000) },
          publishingCaps,
          { now: () => nowMs }
        )
      ).toThrow(IntegrationError);

      expect(() =>
        validatePublishPayload(
          JSON.parse('{"text":"hi","__proto__":{"polluted":true}}'),
          publishingCaps,
          { now: () => nowMs }
        )
      ).toThrow(IntegrationError);

      // Media-only platform rejects text-only posts
      const mediaOnlyCaps = createStubCapabilities("instagram", {
        publishing: {
          supportsPublishing: true,
          supportsTextOnly: false,
          supportedMediaTypes: ["image/jpeg"],
          supportsScheduling: false,
        },
      });
      expect(() =>
        validatePublishPayload({ text: "Text only" }, mediaOnlyCaps, {
          now: () => nowMs,
        })
      ).toThrow(IntegrationError);
      expect(() =>
        validatePublishPayload(
          {
            text: "With image",
            media: [{ url: signedMediaUrl, mimeType: "image/jpeg" }],
            scheduledAt: futureDate,
          },
          mediaOnlyCaps,
          { now: () => nowMs }
        )
      ).toThrow(IntegrationError);
    });

    test("should strictly validate and allowlist normalizePublishResult and normalizeDeletePostResult", () => {
      const publishedAt = new Date("2026-12-30T10:00:00.000Z");
      const normalized = normalizePublishResult(
        {
          platform: "sandbox",
          platformAccountId: "sandbox_acc_1",
          platformPostId: "sbx_post_abc123",
          postUrl: "https://sandbox.omnipost.local/posts/sbx_post_abc123",
          status: "published",
          publishedAt,
          isMock: true,
          accessToken: "leaked_access_token",
          rawSignedUrl: "http://localhost:5000/public/media/1?sig=secret",
          providerDebug: { internal: true },
        },
        { platform: "sandbox" }
      );

      expect(normalized).toEqual({
        platform: "sandbox",
        platformAccountId: "sandbox_acc_1",
        platformPostId: "sbx_post_abc123",
        postUrl: "https://sandbox.omnipost.local/posts/sbx_post_abc123",
        status: "published",
        publishedAt,
        scheduledAt: null,
        isMock: true,
      });
      expect(Object.keys(normalized).sort()).toEqual([
        "isMock",
        "platform",
        "platformAccountId",
        "platformPostId",
        "postUrl",
        "publishedAt",
        "scheduledAt",
        "status",
      ]);

      // Rejects invalid publish results
      expect(() =>
        normalizePublishResult(null, { platform: "sandbox" })
      ).toThrow(IntegrationError);
      expect(() =>
        normalizePublishResult(
          {
            platform: "facebook",
            platformAccountId: "acc_1",
            platformPostId: "post_1",
            status: "published",
            isMock: false,
          },
          { platform: "sandbox" }
        )
      ).toThrow(IntegrationError);
      expect(() =>
        normalizePublishResult(
          {
            platform: "sandbox",
            platformAccountId: "acc_1",
            platformPostId: "post_1",
            status: "scheduled",
            scheduledAt: null,
            isMock: true,
          },
          { platform: "sandbox" }
        )
      ).toThrow(IntegrationError);

      // Strictly validates delete result
      const del = normalizeDeletePostResult(
        { deleted: true, supported: true, accessToken: "secret" },
        { platform: "sandbox" }
      );
      expect(del).toEqual({ deleted: true, supported: true });
      expect(() =>
        normalizeDeletePostResult({ deleted: "yes", supported: true })
      ).toThrow(IntegrationError);
    });
  });
});
