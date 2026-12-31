const crypto = require("crypto");
const mongoose = require("mongoose");
const OAuthState = require("../../../src/models/OAuthState");
const SocialAccount = require("../../../src/models/SocialAccount");
const {
  createOAuthState,
  consumeOAuthState,
} = require("../../../src/services/oauthStateService");
const {
  ERROR_CODES,
  SAFE_ERROR_MESSAGES,
  IntegrationError,
} = require("../../../src/services/platforms/integrationError");
const {
  validateAdapterContract,
} = require("../../../src/services/platforms/baseAdapter");
const {
  createAdapterRegistry,
  defaultAdapterRegistry,
  registerDefaultAdapters,
  SandboxAdapter,
  createSandboxAdapter,
} = require("../../../src/services/platforms");

function createPkcePair() {
  const codeVerifier = crypto.randomBytes(32).toString("base64url");
  const codeChallenge = crypto
    .createHash("sha256")
    .update(codeVerifier, "utf8")
    .digest("base64url");

  return { codeVerifier, codeChallenge };
}

describe("Member 2 - Sandbox Platform Adapter", () => {
  const REDIRECT_URI = "http://localhost:5000/api/integrations/sandbox/callback";
  const VALID_STATE = crypto.randomBytes(32).toString("hex");

  describe("contract validation, capabilities, and registry registration", () => {
    test("should pass adapter contract validation with zero required external env vars", () => {
      const adapter = createSandboxAdapter();

      expect(adapter.platform).toBe("sandbox");
      expect(adapter.requiredEnvVars).toEqual([]);
      expect(adapter.isConfigured({})).toBe(true);
      expect(() => validateAdapterContract(adapter)).not.toThrow();
    });

    test("should expose accurate deeply frozen Sandbox capabilities without invented publishing limits", () => {
      const adapter = createSandboxAdapter();
      const capabilities = adapter.getCapabilities();

      expect(capabilities).toEqual({
        platform: "sandbox",
        displayName: "Sandbox",
        isSandbox: true,
        oauth: {
          requiresPkce: false,
          supportsRefreshToken: true,
          supportsTokenRevocation: true,
          supportsMultipleAccounts: true,
        },
        health: {
          supportsHealthCheck: true,
        },
        publishing: {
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
        },
      });

      expect(Object.isFrozen(capabilities)).toBe(true);
      expect(Object.isFrozen(capabilities.oauth)).toBe(true);
      expect(Object.isFrozen(capabilities.health)).toBe(true);
      expect(Object.isFrozen(capabilities.publishing)).toBe(true);
      expect(Object.isFrozen(capabilities.publishing.supportedMediaTypes)).toBe(
        true
      );
    });

    test("should register Sandbox adapter once in defaultAdapterRegistry and handle duplicate registration safely", () => {
      expect(defaultAdapterRegistry.has("sandbox")).toBe(true);
      const registered = defaultAdapterRegistry.get("sandbox");
      expect(registered).toBeInstanceOf(SandboxAdapter);

      // Calling registerDefaultAdapters again must not duplicate or replace
      registerDefaultAdapters(defaultAdapterRegistry);
      expect(defaultAdapterRegistry.get("sandbox")).toBe(registered);

      // Direct duplicate registration without replace: true must throw DUPLICATE_ADAPTER_REGISTRATION
      const isolatedRegistry = createAdapterRegistry();
      const first = createSandboxAdapter();
      const second = createSandboxAdapter();

      isolatedRegistry.register(first);
      expect(() => isolatedRegistry.register(second)).toThrow(IntegrationError);
      try {
        isolatedRegistry.register(second);
      } catch (err) {
        expect(err.code).toBe(ERROR_CODES.DUPLICATE_ADAPTER_REGISTRATION);
        expect(err.statusCode).toBe(409);
      }

      isolatedRegistry.register(second, { replace: true });
      expect(isolatedRegistry.get("sandbox")).toBe(second);
    });

    test("should reject invalid constructor configuration", () => {
      expect(
        () => new SandboxAdapter({ authorizeBaseUrl: "javascript:alert(1)" })
      ).toThrow(IntegrationError);
      expect(() => new SandboxAdapter({ tokenTtlMs: 0 })).toThrow(
        IntegrationError
      );
      expect(() => new SandboxAdapter({ expiringWindowMs: -1 })).toThrow(
        IntegrationError
      );
      expect(() => new SandboxAdapter({ authCodeTtlMs: -100 })).toThrow(
        IntegrationError
      );
      expect(() => new SandboxAdapter({ now: "not-a-fn" })).toThrow(
        IntegrationError
      );
      expect(() => new SandboxAdapter({ accounts: [] })).toThrow(
        IntegrationError
      );
    });
  });

  describe("getAuthorizationUrl()", () => {
    test("should generate a valid simulated authorization URL without secrets", async () => {
      const adapter = createSandboxAdapter();

      const result = await adapter.getAuthorizationUrl({
        state: VALID_STATE,
        redirectUri: REDIRECT_URI,
        scopes: ["sandbox:read", "sandbox:profile"],
      });

      expect(result.usesPkce).toBe(false);
      expect(result.scopes).toEqual(["sandbox:read", "sandbox:profile"]);

      const parsed = new URL(result.authorizationUrl);
      expect(parsed.searchParams.get("response_type")).toBe("code");
      expect(parsed.searchParams.get("client_id")).toBe("omnipost_sandbox");
      expect(parsed.searchParams.get("redirect_uri")).toBe(REDIRECT_URI);
      expect(parsed.searchParams.get("state")).toBe(VALID_STATE);
      expect(parsed.searchParams.get("scope")).toBe(
        "sandbox:read sandbox:profile"
      );

      // Must never contain secret parameters
      expect(parsed.searchParams.has("client_secret")).toBe(false);
      expect(parsed.searchParams.has("access_token")).toBe(false);
      expect(parsed.searchParams.has("refresh_token")).toBe(false);
      expect(parsed.searchParams.has("code_verifier")).toBe(false);
    });

    test("should support optional PKCE S256 parameters in authorization URL", async () => {
      const adapter = createSandboxAdapter();
      const { codeChallenge } = createPkcePair();

      const result = await adapter.getAuthorizationUrl({
        state: VALID_STATE,
        redirectUri: REDIRECT_URI,
        codeChallenge,
        codeChallengeMethod: "S256",
      });

      expect(result.usesPkce).toBe(true);
      const parsed = new URL(result.authorizationUrl);
      expect(parsed.searchParams.get("code_challenge")).toBe(codeChallenge);
      expect(parsed.searchParams.get("code_challenge_method")).toBe("S256");
    });

    test("should reject invalid state, redirectUri, and PKCE parameters", async () => {
      const adapter = createSandboxAdapter();
      const { codeChallenge } = createPkcePair();

      await expect(
        adapter.getAuthorizationUrl({ state: "", redirectUri: REDIRECT_URI })
      ).rejects.toMatchObject({ code: ERROR_CODES.VALIDATION_ERROR });

      await expect(
        adapter.getAuthorizationUrl({
          state: VALID_STATE,
          redirectUri: "javascript:alert(1)",
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.VALIDATION_ERROR });

      await expect(
        adapter.getAuthorizationUrl({
          state: VALID_STATE,
          redirectUri: "https://user:pass@localhost/callback",
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.VALIDATION_ERROR });

      await expect(
        adapter.getAuthorizationUrl({
          state: VALID_STATE,
          redirectUri: REDIRECT_URI,
          codeChallenge: "too-short",
          codeChallengeMethod: "S256",
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.VALIDATION_ERROR });

      await expect(
        adapter.getAuthorizationUrl({
          state: VALID_STATE,
          redirectUri: REDIRECT_URI,
          codeChallenge,
          codeChallengeMethod: "plain",
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.VALIDATION_ERROR });

      await expect(
        adapter.getAuthorizationUrl({
          state: VALID_STATE,
          redirectUri: REDIRECT_URI,
          codeChallengeMethod: "S256",
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.VALIDATION_ERROR });
    });
  });

  describe("exchangeCodeForTokens() & PKCE verification", () => {
    test("should exchange a valid authorization code for cryptographically random mock tokens with expiry", async () => {
      let currentTime = 1_700_000_000_000;
      const adapter = createSandboxAdapter({
        tokenTtlMs: 3600 * 1000,
        now: () => currentTime,
      });

      const grant1 = adapter.issueAuthorizationCode({
        redirectUri: REDIRECT_URI,
        scopes: ["sandbox:read"],
      });
      const grant2 = adapter.issueAuthorizationCode({
        redirectUri: REDIRECT_URI,
        scopes: ["sandbox:read"],
      });

      const tokens1 = await adapter.exchangeCodeForTokens({
        code: grant1.code,
        redirectUri: REDIRECT_URI,
      });
      const tokens2 = await adapter.exchangeCodeForTokens({
        code: grant2.code,
        redirectUri: REDIRECT_URI,
      });

      expect(tokens1.accessToken).toMatch(/^sbx_at_[0-9a-f]{64}$/);
      expect(tokens1.refreshToken).toMatch(/^sbx_rt_[0-9a-f]{64}$/);
      expect(tokens1.tokenType).toBe("Bearer");
      expect(tokens1.scopes).toEqual(["sandbox:read"]);
      expect(tokens1.expiresAt).toEqual(new Date(currentTime + 3600 * 1000));

      // Tokens must be unique across exchanges
      expect(tokens1.accessToken).not.toBe(tokens2.accessToken);
      expect(tokens1.refreshToken).not.toBe(tokens2.refreshToken);
    });

    test("should prevent authorization code replay, redirect URI mismatch, and expired codes", async () => {
      let currentTime = 1_700_000_000_000;
      const adapter = createSandboxAdapter({
        authCodeTtlMs: 60_000,
        now: () => currentTime,
      });

      const grant = adapter.issueAuthorizationCode({
        redirectUri: REDIRECT_URI,
      });

      // Mismatched redirect URI fails without consuming the grant
      await expect(
        adapter.exchangeCodeForTokens({
          code: grant.code,
          redirectUri: "http://localhost:5000/other/callback",
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.INVALID_GRANT });

      // Valid exchange succeeds once
      const issued = await adapter.exchangeCodeForTokens({
        code: grant.code,
        redirectUri: REDIRECT_URI,
      });

      // Issued access token works initially
      await expect(
        adapter.fetchAccountProfile({ accessToken: issued.accessToken })
      ).resolves.toMatchObject({ platformAccountId: "sandbox_acc_1" });

      // Replay fails AND revokes previously issued tokens from the compromised grant
      await expect(
        adapter.exchangeCodeForTokens({
          code: grant.code,
          redirectUri: REDIRECT_URI,
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.INVALID_GRANT });

      await expect(
        adapter.fetchAccountProfile({ accessToken: issued.accessToken })
      ).rejects.toMatchObject({ code: ERROR_CODES.TOKEN_REVOKED });
      await expect(
        adapter.refreshAccessToken({ refreshToken: issued.refreshToken })
      ).rejects.toMatchObject({ code: ERROR_CODES.TOKEN_REVOKED });

      // Expired code fails
      const expiredGrant = adapter.issueAuthorizationCode({
        redirectUri: REDIRECT_URI,
      });
      currentTime += 60_001;
      await expect(
        adapter.exchangeCodeForTokens({
          code: expiredGrant.code,
          redirectUri: REDIRECT_URI,
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.INVALID_GRANT });
    });

    test("should verify PKCE S256 verifier on code exchange, reject wrong verifiers without DoS, and reject unexpected verifier on non-PKCE grants", async () => {
      const adapter = createSandboxAdapter();
      const { codeVerifier, codeChallenge } = createPkcePair();
      const wrongVerifier = crypto.randomBytes(32).toString("base64url");

      const grant = adapter.issueAuthorizationCode({
        redirectUri: REDIRECT_URI,
        codeChallenge,
        codeChallengeMethod: "S256",
      });

      // Missing verifier fails
      await expect(
        adapter.exchangeCodeForTokens({
          code: grant.code,
          redirectUri: REDIRECT_URI,
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.INVALID_GRANT });

      // Wrong verifier fails without burning the legitimate grant
      await expect(
        adapter.exchangeCodeForTokens({
          code: grant.code,
          redirectUri: REDIRECT_URI,
          codeVerifier: wrongVerifier,
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.INVALID_GRANT });

      // Correct verifier still succeeds
      const tokens = await adapter.exchangeCodeForTokens({
        code: grant.code,
        redirectUri: REDIRECT_URI,
        codeVerifier,
      });
      expect(tokens.accessToken).toMatch(/^sbx_at_[0-9a-f]{64}$/);

      // Unexpected PKCE verifier supplied for a non-PKCE grant must be rejected
      const nonPkceGrant = adapter.issueAuthorizationCode({
        redirectUri: REDIRECT_URI,
      });
      await expect(
        adapter.exchangeCodeForTokens({
          code: nonPkceGrant.code,
          redirectUri: REDIRECT_URI,
          codeVerifier,
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.INVALID_GRANT });
    });

    test("should handle deterministic invalid-grant, provider-error, rate-limited, and unknown codes", async () => {
      const adapter = createSandboxAdapter();

      await expect(
        adapter.exchangeCodeForTokens({
          code: "sandbox_invalid_grant",
          redirectUri: REDIRECT_URI,
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.INVALID_GRANT });

      await expect(
        adapter.exchangeCodeForTokens({
          code: "sandbox_expired_code",
          redirectUri: REDIRECT_URI,
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.INVALID_GRANT });

      await expect(
        adapter.exchangeCodeForTokens({
          code: "sandbox_provider_error",
          redirectUri: REDIRECT_URI,
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.PROVIDER_ERROR });

      await expect(
        adapter.exchangeCodeForTokens({
          code: "sandbox_rate_limited",
          redirectUri: REDIRECT_URI,
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.RATE_LIMITED });

      await expect(
        adapter.exchangeCodeForTokens({
          code: "unknown_random_code",
          redirectUri: REDIRECT_URI,
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.INVALID_GRANT });

      await expect(
        adapter.exchangeCodeForTokens({ code: "", redirectUri: REDIRECT_URI })
      ).rejects.toMatchObject({ code: ERROR_CODES.VALIDATION_ERROR });
    });
  });

  describe("fetchAccountProfile()", () => {
    test("should enforce strict account ownership and allow separate grants for multiple mock accounts", async () => {
      const adapter = createSandboxAdapter();
      const accounts = adapter.listMockAccounts();
      expect(accounts.length).toBeGreaterThanOrEqual(2);

      // Grant 1 authorized strictly for sandbox_acc_1
      const grant1 = adapter.issueAuthorizationCode({
        redirectUri: REDIRECT_URI,
        accountId: "sandbox_acc_1",
      });
      const tokens1 = await adapter.exchangeCodeForTokens({
        code: grant1.code,
        redirectUri: REDIRECT_URI,
      });

      const primary = await adapter.fetchAccountProfile({
        accessToken: tokens1.accessToken,
      });
      expect(primary).toEqual({
        platformAccountId: "sandbox_acc_1",
        accountName: "OmniPost Sandbox Main",
        username: "@omnipost_sandbox",
        accountType: "sandbox",
        avatarUrl: "https://sandbox.omnipost.local/avatars/sandbox-main.png",
        profileUrl: "https://sandbox.omnipost.local/accounts/sandbox_acc_1",
        isMock: true,
      });
      expect(primary).not.toHaveProperty("accessToken");
      expect(primary).not.toHaveProperty("refreshToken");

      // Matching explicit accountId succeeds
      const primaryExplicit = await adapter.fetchAccountProfile({
        accessToken: tokens1.accessToken,
        accountId: "sandbox_acc_1",
      });
      expect(primaryExplicit.platformAccountId).toBe("sandbox_acc_1");

      // Cross-account profile fetch using sandbox_acc_1 token for sandbox_acc_2 must be rejected
      await expect(
        adapter.fetchAccountProfile({
          accessToken: tokens1.accessToken,
          accountId: "sandbox_acc_2",
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.INSUFFICIENT_SCOPES,
        statusCode: 403,
      });

      // Separate grant authorized for sandbox_acc_2 accesses its own profile independently
      const grant2 = adapter.issueAuthorizationCode({
        redirectUri: REDIRECT_URI,
        accountId: "sandbox_acc_2",
      });
      const tokens2 = await adapter.exchangeCodeForTokens({
        code: grant2.code,
        redirectUri: REDIRECT_URI,
      });

      const secondary = await adapter.fetchAccountProfile({
        accessToken: tokens2.accessToken,
        accountId: "sandbox_acc_2",
      });
      expect(secondary.platformAccountId).toBe("sandbox_acc_2");
      expect(secondary.accountName).toBe("OmniPost Sandbox Brand");
      expect(secondary.accountType).toBe("sandbox");
      expect(secondary.isMock).toBe(true);

      // Reverse cross-account attempt must also be rejected
      await expect(
        adapter.fetchAccountProfile({
          accessToken: tokens2.accessToken,
          accountId: "sandbox_acc_1",
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.INSUFFICIENT_SCOPES,
        statusCode: 403,
      });
    });

    test("should reject unknown, expired, and revoked access tokens and unknown account IDs", async () => {
      let currentTime = 1_700_000_000_000;
      const adapter = createSandboxAdapter({
        tokenTtlMs: 60_000,
        now: () => currentTime,
      });

      await expect(
        adapter.fetchAccountProfile({ accessToken: "sbx_at_unknown" })
      ).rejects.toMatchObject({ code: ERROR_CODES.PROVIDER_AUTH_FAILED });

      const grant1 = adapter.issueAuthorizationCode({
        redirectUri: REDIRECT_URI,
      });
      const tokens1 = await adapter.exchangeCodeForTokens({
        code: grant1.code,
        redirectUri: REDIRECT_URI,
      });

      await expect(
        adapter.fetchAccountProfile({
          accessToken: tokens1.accessToken,
          accountId: "nonexistent_account",
        })
      ).rejects.toMatchObject({ code: ERROR_CODES.VALIDATION_ERROR });

      // Revoke token -> TOKEN_REVOKED
      await adapter.revokeToken({ accessToken: tokens1.accessToken });
      await expect(
        adapter.fetchAccountProfile({ accessToken: tokens1.accessToken })
      ).rejects.toMatchObject({ code: ERROR_CODES.TOKEN_REVOKED });

      // Expired token -> TOKEN_EXPIRED
      const grant2 = adapter.issueAuthorizationCode({
        redirectUri: REDIRECT_URI,
      });
      const tokens2 = await adapter.exchangeCodeForTokens({
        code: grant2.code,
        redirectUri: REDIRECT_URI,
      });
      currentTime += 60_001;
      await expect(
        adapter.fetchAccountProfile({ accessToken: tokens2.accessToken })
      ).rejects.toMatchObject({ code: ERROR_CODES.TOKEN_EXPIRED });
    });
  });

  describe("refreshAccessToken() & rotation / replay protection", () => {
    test("should rotate access and refresh tokens, invalidate old credentials, and prevent replay", async () => {
      let currentTime = 1_700_000_000_000;
      const adapter = createSandboxAdapter({
        tokenTtlMs: 3600 * 1000,
        now: () => currentTime,
      });

      const grant = adapter.issueAuthorizationCode({
        redirectUri: REDIRECT_URI,
        scopes: ["sandbox:read", "sandbox:profile"],
      });
      const initial = await adapter.exchangeCodeForTokens({
        code: grant.code,
        redirectUri: REDIRECT_URI,
      });

      currentTime += 1000 * 60 * 30; // +30 min
      const rotated = await adapter.refreshAccessToken({
        refreshToken: initial.refreshToken,
      });

      expect(rotated.accessToken).toMatch(/^sbx_at_[0-9a-f]{64}$/);
      expect(rotated.refreshToken).toMatch(/^sbx_rt_[0-9a-f]{64}$/);
      expect(rotated.accessToken).not.toBe(initial.accessToken);
      expect(rotated.refreshToken).not.toBe(initial.refreshToken);
      expect(rotated.expiresAt).toEqual(new Date(currentTime + 3600 * 1000));
      expect(rotated.scopes).toEqual(["sandbox:read", "sandbox:profile"]);

      // Old access token must no longer work after rotation
      await expect(
        adapter.fetchAccountProfile({ accessToken: initial.accessToken })
      ).rejects.toMatchObject({ code: ERROR_CODES.TOKEN_REVOKED });

      // New access token works
      const profile = await adapter.fetchAccountProfile({
        accessToken: rotated.accessToken,
      });
      expect(profile.platformAccountId).toBe("sandbox_acc_1");

      // Replaying previously consumed refresh token must fail AND revoke the compromised rotated chain
      await expect(
        adapter.refreshAccessToken({ refreshToken: initial.refreshToken })
      ).rejects.toMatchObject({ code: ERROR_CODES.INVALID_GRANT });

      await expect(
        adapter.fetchAccountProfile({ accessToken: rotated.accessToken })
      ).rejects.toMatchObject({ code: ERROR_CODES.TOKEN_REVOKED });
    });

    test("should reject missing, unknown, and revoked refresh tokens", async () => {
      const adapter = createSandboxAdapter();

      await expect(
        adapter.refreshAccessToken({ refreshToken: "" })
      ).rejects.toMatchObject({ code: ERROR_CODES.VALIDATION_ERROR });

      await expect(
        adapter.refreshAccessToken({ refreshToken: "sbx_rt_unknown" })
      ).rejects.toMatchObject({ code: ERROR_CODES.INVALID_GRANT });

      const grant = adapter.issueAuthorizationCode({
        redirectUri: REDIRECT_URI,
      });
      const tokens = await adapter.exchangeCodeForTokens({
        code: grant.code,
        redirectUri: REDIRECT_URI,
      });

      await adapter.revokeToken({ refreshToken: tokens.refreshToken });

      await expect(
        adapter.refreshAccessToken({ refreshToken: tokens.refreshToken })
      ).rejects.toMatchObject({ code: ERROR_CODES.TOKEN_REVOKED });
    });

    test("should handle simultaneous refresh attempts safely and revoke compromised token family on replay", async () => {
      const adapter = createSandboxAdapter();
      const grant = adapter.issueAuthorizationCode({
        redirectUri: REDIRECT_URI,
      });
      const initial = await adapter.exchangeCodeForTokens({
        code: grant.code,
        redirectUri: REDIRECT_URI,
      });

      const results = await Promise.allSettled([
        adapter.refreshAccessToken({ refreshToken: initial.refreshToken }),
        adapter.refreshAccessToken({ refreshToken: initial.refreshToken }),
      ]);

      const fulfilled = results.filter((r) => r.status === "fulfilled");
      const rejected = results.filter((r) => r.status === "rejected");

      expect(fulfilled).toHaveLength(1);
      expect(rejected).toHaveLength(1);
      expect(rejected[0].reason).toMatchObject({
        code: ERROR_CODES.INVALID_GRANT,
      });

      // Because the concurrent replay triggered reuse detection, the rotated family must be revoked
      const winnerTokens = fulfilled[0].value;
      await expect(
        adapter.fetchAccountProfile({ accessToken: winnerTokens.accessToken })
      ).rejects.toMatchObject({ code: ERROR_CODES.TOKEN_REVOKED });
      await expect(
        adapter.refreshAccessToken({ refreshToken: winnerTokens.refreshToken })
      ).rejects.toMatchObject({ code: ERROR_CODES.TOKEN_REVOKED });
    });

    test("should revoke multi-hop refresh chain (rt1 -> rt2 -> rt3) on rt1 replay without affecting unrelated Session B", async () => {
      const adapter = createSandboxAdapter();

      // Session A (sandbox_acc_1)
      const grantA = adapter.issueAuthorizationCode({
        redirectUri: REDIRECT_URI,
        accountId: "sandbox_acc_1",
      });
      const step1A = await adapter.exchangeCodeForTokens({
        code: grantA.code,
        redirectUri: REDIRECT_URI,
      });

      // Independent Session B (sandbox_acc_2)
      const grantB = adapter.issueAuthorizationCode({
        redirectUri: REDIRECT_URI,
        accountId: "sandbox_acc_2",
      });
      const sessionB = await adapter.exchangeCodeForTokens({
        code: grantB.code,
        redirectUri: REDIRECT_URI,
      });

      // Multi-hop rotation on Session A: rt1 -> rt2 -> rt3
      const step2A = await adapter.refreshAccessToken({
        refreshToken: step1A.refreshToken,
      });
      const step3A = await adapter.refreshAccessToken({
        refreshToken: step2A.refreshToken,
      });

      // Confirm step3A is active before replay
      await expect(
        adapter.fetchAccountProfile({ accessToken: step3A.accessToken })
      ).resolves.toMatchObject({ platformAccountId: "sandbox_acc_1" });

      // Replay rt1 -> must reject and revoke entire successor chain including rt3 / at3
      await expect(
        adapter.refreshAccessToken({ refreshToken: step1A.refreshToken })
      ).rejects.toMatchObject({ code: ERROR_CODES.INVALID_GRANT });

      await expect(
        adapter.fetchAccountProfile({ accessToken: step3A.accessToken })
      ).rejects.toMatchObject({ code: ERROR_CODES.TOKEN_REVOKED });
      await expect(
        adapter.refreshAccessToken({ refreshToken: step3A.refreshToken })
      ).rejects.toMatchObject({ code: ERROR_CODES.TOKEN_REVOKED });

      const healthA = await adapter.checkHealth({
        accessToken: step3A.accessToken,
      });
      expect(healthA.healthy).toBe(false);
      expect(healthA.status).toBe("revoked");

      // Unrelated Session B must remain completely healthy and usable
      const profileB = await adapter.fetchAccountProfile({
        accessToken: sessionB.accessToken,
        accountId: "sandbox_acc_2",
      });
      expect(profileB.platformAccountId).toBe("sandbox_acc_2");

      const healthB = await adapter.checkHealth({
        accessToken: sessionB.accessToken,
        platformAccountId: "sandbox_acc_2",
      });
      expect(healthB.healthy).toBe(true);
      expect(healthB.status).toBe("connected");

      const refreshedB = await adapter.refreshAccessToken({
        refreshToken: sessionB.refreshToken,
      });
      expect(refreshedB.accessToken).toMatch(/^sbx_at_[0-9a-f]{64}$/);
    });
  });

  describe("revokeToken() & checkHealth()", () => {
    test("should revoke linked access and refresh tokens and return normalized result", async () => {
      const adapter = createSandboxAdapter();
      const grant = adapter.issueAuthorizationCode({
        redirectUri: REDIRECT_URI,
      });
      const tokens = await adapter.exchangeCodeForTokens({
        code: grant.code,
        redirectUri: REDIRECT_URI,
      });

      const revokeResult = await adapter.revokeToken({
        accessToken: tokens.accessToken,
      });
      expect(revokeResult).toEqual({ revoked: true, supported: true });

      // Both access and refresh tokens must now be revoked
      await expect(
        adapter.fetchAccountProfile({ accessToken: tokens.accessToken })
      ).rejects.toMatchObject({ code: ERROR_CODES.TOKEN_REVOKED });
      await expect(
        adapter.refreshAccessToken({ refreshToken: tokens.refreshToken })
      ).rejects.toMatchObject({ code: ERROR_CODES.TOKEN_REVOKED });

      await expect(adapter.revokeToken({})).rejects.toMatchObject({
        code: ERROR_CODES.VALIDATION_ERROR,
      });
    });

    test("should report all five health-check states accurately with safe predefined messages", async () => {
      let currentTime = 1_700_000_000_000;
      const adapter = createSandboxAdapter({
        tokenTtlMs: 60 * 60 * 1000, // 60 min
        expiringWindowMs: 5 * 60 * 1000, // 5 min
        now: () => currentTime,
      });

      const grant = adapter.issueAuthorizationCode({
        redirectUri: REDIRECT_URI,
      });
      const tokens = await adapter.exchangeCodeForTokens({
        code: grant.code,
        redirectUri: REDIRECT_URI,
      });

      // 1. connected
      const connected = await adapter.checkHealth({
        accessToken: tokens.accessToken,
      });
      expect(connected).toEqual({
        healthy: true,
        status: "connected",
        checkedAt: new Date(currentTime),
        errorCode: null,
        message: null,
      });

      // 2. expiring (within 5-minute window)
      currentTime += 56 * 60 * 1000;
      const expiring = await adapter.checkHealth({
        accessToken: tokens.accessToken,
      });
      expect(expiring).toEqual({
        healthy: true,
        status: "expiring",
        checkedAt: new Date(currentTime),
        errorCode: null,
        message: "Connected social account token is expiring soon",
      });

      // 3. expired
      currentTime += 5 * 60 * 1000;
      const expired = await adapter.checkHealth({
        accessToken: tokens.accessToken,
      });
      expect(expired).toEqual({
        healthy: false,
        status: "expired",
        checkedAt: new Date(currentTime),
        errorCode: ERROR_CODES.TOKEN_EXPIRED,
        message: SAFE_ERROR_MESSAGES[ERROR_CODES.TOKEN_EXPIRED],
      });

      // 4. revoked
      const grant2 = adapter.issueAuthorizationCode({
        redirectUri: REDIRECT_URI,
      });
      const tokens2 = await adapter.exchangeCodeForTokens({
        code: grant2.code,
        redirectUri: REDIRECT_URI,
      });
      await adapter.revokeToken({ accessToken: tokens2.accessToken });
      const revoked = await adapter.checkHealth({
        accessToken: tokens2.accessToken,
      });
      expect(revoked).toEqual({
        healthy: false,
        status: "revoked",
        checkedAt: new Date(currentTime),
        errorCode: ERROR_CODES.TOKEN_REVOKED,
        message: SAFE_ERROR_MESSAGES[ERROR_CODES.TOKEN_REVOKED],
      });

      // 5. error (unknown token)
      const errored = await adapter.checkHealth({
        accessToken: "sbx_at_unknown_token",
      });
      expect(errored).toEqual({
        healthy: false,
        status: "error",
        checkedAt: new Date(currentTime),
        errorCode: ERROR_CODES.PROVIDER_AUTH_FAILED,
        message: SAFE_ERROR_MESSAGES[ERROR_CODES.PROVIDER_AUTH_FAILED],
      });
      expect(JSON.stringify(errored)).not.toContain("sbx_at_unknown_token");
    });

    test("should reject mismatched platformAccountId in checkHealth() and allow matching account", async () => {
      const adapter = createSandboxAdapter();
      const grant = adapter.issueAuthorizationCode({
        redirectUri: REDIRECT_URI,
        accountId: "sandbox_acc_1",
      });
      const tokens = await adapter.exchangeCodeForTokens({
        code: grant.code,
        redirectUri: REDIRECT_URI,
      });

      const matchingHealth = await adapter.checkHealth({
        accessToken: tokens.accessToken,
        platformAccountId: "sandbox_acc_1",
      });
      expect(matchingHealth.healthy).toBe(true);
      expect(matchingHealth.status).toBe("connected");

      const mismatchedHealth = await adapter.checkHealth({
        accessToken: tokens.accessToken,
        platformAccountId: "sandbox_acc_2",
      });
      expect(mismatchedHealth.healthy).toBe(false);
      expect(mismatchedHealth.status).toBe("error");
      expect(mismatchedHealth.errorCode).toBe(ERROR_CODES.INSUFFICIENT_SCOPES);
      expect(mismatchedHealth.message).toBe(
        SAFE_ERROR_MESSAGES[ERROR_CODES.INSUFFICIENT_SCOPES]
      );
    });
  });

  describe("instance isolation & SocialAccount encryption compatibility", () => {
    test("should keep private mock token state isolated between independent SandboxAdapter instances", async () => {
      const adapterA = createSandboxAdapter();
      const adapterB = createSandboxAdapter();

      const grantA = adapterA.issueAuthorizationCode({
        redirectUri: REDIRECT_URI,
      });
      const tokensA = await adapterA.exchangeCodeForTokens({
        code: grantA.code,
        redirectUri: REDIRECT_URI,
      });

      const grantB = adapterB.issueAuthorizationCode({
        redirectUri: REDIRECT_URI,
        accountId: "sandbox_acc_1",
      });
      const tokensB = await adapterB.exchangeCodeForTokens({
        code: grantB.code,
        redirectUri: REDIRECT_URI,
      });

      // adapterA recognizes its own token, adapterB must not
      await expect(
        adapterA.fetchAccountProfile({ accessToken: tokensA.accessToken })
      ).resolves.toMatchObject({ platformAccountId: "sandbox_acc_1" });

      await expect(
        adapterB.fetchAccountProfile({ accessToken: tokensA.accessToken })
      ).rejects.toMatchObject({ code: ERROR_CODES.PROVIDER_AUTH_FAILED });

      // Revoking tokens on adapterA must not affect adapterB
      await adapterA.revokeToken({
        accessToken: tokensA.accessToken,
        refreshToken: tokensA.refreshToken,
      });
      await expect(
        adapterA.fetchAccountProfile({ accessToken: tokensA.accessToken })
      ).rejects.toMatchObject({ code: ERROR_CODES.TOKEN_REVOKED });
      await expect(
        adapterB.fetchAccountProfile({ accessToken: tokensB.accessToken })
      ).resolves.toMatchObject({ platformAccountId: "sandbox_acc_1" });
      const healthB = await adapterB.checkHealth({
        accessToken: tokensB.accessToken,
        platformAccountId: "sandbox_acc_1",
      });
      expect(healthB.healthy).toBe(true);
      expect(healthB.status).toBe("connected");

      // Private state must not leak through enumerable keys or JSON serialization
      expect(JSON.stringify(adapterA)).not.toContain(tokensA.accessToken);
      expect(JSON.stringify(adapterA)).not.toContain(tokensA.refreshToken);
    });

    test("should interoperate end-to-end with oauthStateService (state creation, PKCE, consumption, and replay rejection)", async () => {
      const originalKey = process.env.TOKEN_ENCRYPTION_KEY;
      process.env.TOKEN_ENCRYPTION_KEY = crypto.randomBytes(32).toString("hex");

      const stateStore = new Map();
      const createSpy = jest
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
            expiresAt: modelDoc.expiresAt,
          };
          stateStore.set(saved.stateHash, saved);
          return saved;
        });

      const deleteSpy = jest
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

      try {
        const adapter = createSandboxAdapter();
        const userId = new mongoose.Types.ObjectId();
        const workspaceId = new mongoose.Types.ObjectId();
        const { codeVerifier, codeChallenge } = createPkcePair();

        // 1. Create OAuth state for platform "sandbox" with PKCE verifier
        const { state } = await createOAuthState({
          userId,
          workspaceId,
          platform: "sandbox",
          codeVerifier,
        });

        // 2. Generate sandbox authorization URL using that state and matching PKCE challenge
        const authUrlResult = await adapter.getAuthorizationUrl({
          state,
          redirectUri: REDIRECT_URI,
          codeChallenge,
          codeChallengeMethod: "S256",
        });
        const parsedAuthUrl = new URL(authUrlResult.authorizationUrl);
        expect(parsedAuthUrl.searchParams.get("state")).toBe(state);
        expect(parsedAuthUrl.searchParams.get("code_challenge")).toBe(
          codeChallenge
        );

        // Simulate user approval on sandbox authorize screen
        const { code } = adapter.issueAuthorizationCode({
          redirectUri: REDIRECT_URI,
          codeChallenge,
          codeChallengeMethod: "S256",
          accountId: "sandbox_acc_1",
        });

        // 3. Consume OAuth state with expected platform "sandbox"
        const consumedState = await consumeOAuthState(state, "sandbox");
        expect(consumedState).toEqual({
          userId: userId.toString(),
          workspaceId: workspaceId.toString(),
          platform: "sandbox",
          codeVerifier,
        });

        // 4 & 5. Exchange authorization code using recovered verifier & verify token issuance
        const tokens = await adapter.exchangeCodeForTokens({
          code,
          redirectUri: REDIRECT_URI,
          codeVerifier: consumedState.codeVerifier,
        });
        expect(tokens.accessToken).toMatch(/^sbx_at_[0-9a-f]{64}$/);
        expect(tokens.refreshToken).toMatch(/^sbx_rt_[0-9a-f]{64}$/);

        const profile = await adapter.fetchAccountProfile({
          accessToken: tokens.accessToken,
          accountId: "sandbox_acc_1",
        });
        expect(profile.platformAccountId).toBe("sandbox_acc_1");

        // 6. Verify both state replay and authorization-code replay are rejected
        await expect(consumeOAuthState(state, "sandbox")).rejects.toThrow(
          "Invalid or expired OAuth state"
        );
        await expect(
          adapter.exchangeCodeForTokens({
            code,
            redirectUri: REDIRECT_URI,
            codeVerifier: consumedState.codeVerifier,
          })
        ).rejects.toMatchObject({ code: ERROR_CODES.INVALID_GRANT });

        // Authorization-code replay must also revoke tokens issued from that grant
        await expect(
          adapter.fetchAccountProfile({ accessToken: tokens.accessToken })
        ).rejects.toMatchObject({ code: ERROR_CODES.TOKEN_REVOKED });
      } finally {
        createSpy.mockRestore();
        deleteSpy.mockRestore();
        if (originalKey === undefined) {
          delete process.env.TOKEN_ENCRYPTION_KEY;
        } else {
          process.env.TOKEN_ENCRYPTION_KEY = originalKey;
        }
      }
    });

    test("should integrate cleanly with SocialAccount and existing AES-256-GCM encryption across full lifecycle", async () => {
      const originalKey = process.env.TOKEN_ENCRYPTION_KEY;
      process.env.TOKEN_ENCRYPTION_KEY = crypto.randomBytes(32).toString("hex");

      try {
        const adapter = createSandboxAdapter();
        const { codeVerifier, codeChallenge } = createPkcePair();

        const authResult = await adapter.getAuthorizationUrl({
          state: VALID_STATE,
          redirectUri: REDIRECT_URI,
          codeChallenge,
          codeChallengeMethod: "S256",
        });
        expect(authResult.usesPkce).toBe(true);

        const { code } = adapter.issueAuthorizationCode({
          redirectUri: REDIRECT_URI,
          codeChallenge,
          codeChallengeMethod: "S256",
          accountId: "sandbox_acc_2",
        });

        const exchanged = await adapter.exchangeCodeForTokens({
          code,
          redirectUri: REDIRECT_URI,
          codeVerifier,
        });
        const profile = await adapter.fetchAccountProfile({
          accessToken: exchanged.accessToken,
        });

        const account = new SocialAccount({
          workspaceId: new mongoose.Types.ObjectId(),
          connectedBy: new mongoose.Types.ObjectId(),
          platform: "sandbox",
          ...profile,
          scopes: exchanged.scopes,
          tokenExpiresAt: exchanged.expiresAt,
        });
        account.setTokens(exchanged);

        await expect(account.validate()).resolves.toBeUndefined();
        expect(account.encryptedAccessToken.startsWith("v1:")).toBe(true);
        expect(account.encryptedAccessToken).not.toContain(
          exchanged.accessToken
        );
        expect(account.getAccessToken()).toBe(exchanged.accessToken);
        expect(account.getRefreshToken()).toBe(exchanged.refreshToken);

        // JSON response must never expose tokens
        const serialized = JSON.stringify(account.toJSON());
        expect(serialized).not.toContain(exchanged.accessToken);
        expect(serialized).not.toContain(exchanged.refreshToken);

        // Refresh + re-encrypt
        const refreshed = await adapter.refreshAccessToken({
          refreshToken: account.getRefreshToken(),
        });
        account.setTokens(refreshed);
        account.tokenExpiresAt = refreshed.expiresAt;
        await expect(account.validate()).resolves.toBeUndefined();
        expect(account.getAccessToken()).toBe(refreshed.accessToken);

        // Revoke + clearTokens + disconnect
        await adapter.revokeToken({
          accessToken: account.getAccessToken(),
          refreshToken: account.getRefreshToken(),
        });
        account.clearTokens();
        account.status = "disconnected";
        await expect(account.validate()).resolves.toBeUndefined();
        expect(account.getAccessToken()).toBeNull();
        expect(account.getRefreshToken()).toBeNull();
      } finally {
        if (originalKey === undefined) {
          delete process.env.TOKEN_ENCRYPTION_KEY;
        } else {
          process.env.TOKEN_ENCRYPTION_KEY = originalKey;
        }
      }
    });
  });

  describe("Task A3.2 - Sandbox publishing and optional post deletion", () => {
    async function issueSandboxToken(adapter, accountId = "sandbox_acc_1") {
      const { code } = adapter.issueAuthorizationCode({
        redirectUri: REDIRECT_URI,
        accountId,
      });
      return adapter.exchangeCodeForTokens({
        code,
        redirectUri: REDIRECT_URI,
      });
    }

    test("should publish text-only, M4 signed-URL image/video, and scheduled posts with sanitized allowlisted output", async () => {
      let nowMs = 1_700_000_000_000;
      const adapter = createSandboxAdapter({ now: () => nowMs });
      const { accessToken } = await issueSandboxToken(adapter, "sandbox_acc_1");

      // Text-only post
      const textPost = await adapter.publishPost({
        accessToken,
        platformAccountId: "sandbox_acc_1",
        payload: { text: "Hello from OmniPost Sandbox!" },
      });
      expect(textPost).toMatchObject({
        platform: "sandbox",
        platformAccountId: "sandbox_acc_1",
        status: "published",
        scheduledAt: null,
        isMock: true,
      });
      expect(textPost.platformPostId).toMatch(/^sbx_post_[0-9a-f]{24}$/);
      expect(textPost.postUrl).toBe(
        `https://sandbox.omnipost.local/posts/${textPost.platformPostId}`
      );
      expect(textPost.publishedAt).toBeInstanceOf(Date);

      // Image & video post using M4 signed media URLs (never exposed in result)
      const signedImageUrl =
        "http://localhost:5000/public/media/507f1f77bcf86cd799439011?expires=1700003600&sig=signed_img_secret";
      const signedVideoUrl =
        "http://localhost:5000/public/media/507f1f77bcf86cd799439012?expires=1700003600&sig=signed_vid_secret";

      const mediaPost = await adapter.publishPost({
        accessToken,
        platformAccountId: "sandbox_acc_1",
        payload: {
          text: "Campaign launch with media",
          media: [
            { url: signedImageUrl, mimeType: "image/webp", size: 2048 },
            {
              url: signedVideoUrl,
              mimeType: "video/mp4",
              size: 10240,
              durationSec: 12.5,
            },
          ],
        },
      });
      expect(mediaPost.status).toBe("published");
      const serializedMediaPost = JSON.stringify(mediaPost);
      expect(serializedMediaPost).not.toContain(accessToken);
      expect(serializedMediaPost).not.toContain("signed_img_secret");
      expect(serializedMediaPost).not.toContain("signed_vid_secret");

      // Scheduled post
      const scheduledAt = new Date(nowMs + 2 * 60 * 60 * 1000);
      const scheduledPost = await adapter.publishPost({
        accessToken,
        platformAccountId: "sandbox_acc_1",
        payload: {
          text: "Future scheduled announcement",
          scheduledAt,
        },
      });
      expect(scheduledPost.status).toBe("scheduled");
      expect(scheduledPost.publishedAt).toBeNull();
      expect(scheduledPost.scheduledAt).toEqual(scheduledAt);
    });

    test("should simulate deterministic publishing failures and reject unsupported content", async () => {
      const adapter = createSandboxAdapter();
      const { accessToken } = await issueSandboxToken(adapter, "sandbox_acc_1");

      await expect(
        adapter.publishPost({
          accessToken,
          platformAccountId: "sandbox_acc_1",
          payload: { text: "Trigger [sandbox:rate_limit]" },
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.RATE_LIMITED,
        statusCode: 429,
      });

      await expect(
        adapter.publishPost({
          accessToken,
          platformAccountId: "sandbox_acc_1",
          payload: { text: "Trigger [sandbox:provider_error]" },
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.PROVIDER_ERROR,
        statusCode: 502,
      });

      await expect(
        adapter.publishPost({
          accessToken,
          platformAccountId: "sandbox_acc_1",
          payload: { text: "Trigger [sandbox:unavailable]" },
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.PROVIDER_UNAVAILABLE,
        statusCode: 503,
      });

      // Unsupported MIME type & oversized text
      await expect(
        adapter.publishPost({
          accessToken,
          platformAccountId: "sandbox_acc_1",
          payload: {
            text: "Bad attachment",
            media: [
              {
                url: "https://cdn.example.com/file.exe",
                mimeType: "application/octet-stream",
              },
            ],
          },
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.CAPABILITY_NOT_SUPPORTED,
      });

      await expect(
        adapter.publishPost({
          accessToken,
          platformAccountId: "sandbox_acc_1",
          payload: { text: "x".repeat(2001) },
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.VALIDATION_ERROR,
      });
    });

    test("should enforce token validity, account ownership, and instance isolation on publishPost and deletePublishedPost", async () => {
      let nowMs = 1_700_000_000_000;
      const adapterA = createSandboxAdapter({
        tokenTtlMs: 60 * 1000,
        now: () => nowMs,
      });
      const adapterB = createSandboxAdapter({ now: () => nowMs });

      const tokenAcc1 = await issueSandboxToken(adapterA, "sandbox_acc_1");
      const tokenAcc2 = await issueSandboxToken(adapterA, "sandbox_acc_2");

      // Cross-account publish must be rejected
      await expect(
        adapterA.publishPost({
          accessToken: tokenAcc1.accessToken,
          platformAccountId: "sandbox_acc_2",
          payload: { text: "Cross-account attempt" },
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.INSUFFICIENT_SCOPES,
        statusCode: 403,
      });

      // Publish on acc1, then verify acc2 cannot delete acc1's post
      const published = await adapterA.publishPost({
        accessToken: tokenAcc1.accessToken,
        platformAccountId: "sandbox_acc_1",
        payload: { text: "Owned by acc1" },
      });

      await expect(
        adapterA.deletePublishedPost({
          accessToken: tokenAcc2.accessToken,
          platformAccountId: "sandbox_acc_2",
          platformPostId: published.platformPostId,
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.INSUFFICIENT_SCOPES,
        statusCode: 403,
      });

      // Token from adapterA cannot publish on adapterB
      await expect(
        adapterB.publishPost({
          accessToken: tokenAcc1.accessToken,
          platformAccountId: "sandbox_acc_1",
          payload: { text: "Wrong adapter instance" },
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.PROVIDER_AUTH_FAILED,
        statusCode: 401,
      });

      // Owner can delete post; second delete returns deleted: false
      const del1 = await adapterA.deletePublishedPost({
        accessToken: tokenAcc1.accessToken,
        platformAccountId: "sandbox_acc_1",
        platformPostId: published.platformPostId,
      });
      expect(del1).toEqual({ deleted: true, supported: true });

      const del2 = await adapterA.deletePublishedPost({
        accessToken: tokenAcc1.accessToken,
        platformAccountId: "sandbox_acc_1",
        platformPostId: published.platformPostId,
      });
      expect(del2).toEqual({ deleted: false, supported: true });

      // Expired token rejected on publish & delete
      nowMs += 120 * 1000;
      await expect(
        adapterA.publishPost({
          accessToken: tokenAcc1.accessToken,
          platformAccountId: "sandbox_acc_1",
          payload: { text: "Expired token" },
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.TOKEN_EXPIRED,
        statusCode: 401,
      });

      await expect(
        adapterA.deletePublishedPost({
          accessToken: tokenAcc1.accessToken,
          platformAccountId: "sandbox_acc_1",
          platformPostId: published.platformPostId,
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.TOKEN_EXPIRED,
        statusCode: 401,
      });

      // Revoked token rejected on publish
      nowMs = 1_700_000_000_000;
      const fresh = await issueSandboxToken(adapterA, "sandbox_acc_1");
      await adapterA.revokeToken({ accessToken: fresh.accessToken });
      await expect(
        adapterA.publishPost({
          accessToken: fresh.accessToken,
          platformAccountId: "sandbox_acc_1",
          payload: { text: "Revoked token" },
        })
      ).rejects.toMatchObject({
        code: ERROR_CODES.TOKEN_REVOKED,
        statusCode: 401,
      });
    });
  });

  describe("Authorization base URL resolution and validation", () => {
    test("should resolve default fallback to http://localhost:5173/sandbox/authorize when no env or override is set", async () => {
      const adapter = createSandboxAdapter({ env: {} });
      const result = await adapter.getAuthorizationUrl({
        state: VALID_STATE,
        redirectUri: REDIRECT_URI,
      });

      const parsed = new URL(result.authorizationUrl);
      expect(`${parsed.origin}${parsed.pathname}`).toBe(
        "http://localhost:5173/sandbox/authorize"
      );
    });

    test("should resolve to validated ${CLIENT_URL}/sandbox/authorize when CLIENT_URL is configured", async () => {
      const adapter = createSandboxAdapter({
        env: { CLIENT_URL: "https://app.omnipost.example/" },
      });
      const result = await adapter.getAuthorizationUrl({
        state: VALID_STATE,
        redirectUri: REDIRECT_URI,
      });

      const parsed = new URL(result.authorizationUrl);
      expect(`${parsed.origin}${parsed.pathname}`).toBe(
        "https://app.omnipost.example/sandbox/authorize"
      );
    });

    test("should prioritize SANDBOX_AUTH_URL over CLIENT_URL", async () => {
      const adapter = createSandboxAdapter({
        env: {
          CLIENT_URL: "https://app.omnipost.example",
          SANDBOX_AUTH_URL: "https://sandbox.omnipost.example/oauth/consent",
        },
      });
      const result = await adapter.getAuthorizationUrl({
        state: VALID_STATE,
        redirectUri: REDIRECT_URI,
      });

      const parsed = new URL(result.authorizationUrl);
      expect(`${parsed.origin}${parsed.pathname}`).toBe(
        "https://sandbox.omnipost.example/oauth/consent"
      );
    });

    test("should give explicit constructor authorizeBaseUrl highest priority over env vars", async () => {
      const adapter = createSandboxAdapter({
        authorizeBaseUrl: "https://override.omnipost.example/consent",
        env: {
          CLIENT_URL: "https://app.omnipost.example",
          SANDBOX_AUTH_URL: "https://sandbox.omnipost.example/oauth/consent",
        },
      });
      const result = await adapter.getAuthorizationUrl({
        state: VALID_STATE,
        redirectUri: REDIRECT_URI,
      });

      const parsed = new URL(result.authorizationUrl);
      expect(`${parsed.origin}${parsed.pathname}`).toBe(
        "https://override.omnipost.example/consent"
      );
    });

    test.each([
      { authorizeBaseUrl: "javascript:alert(1)", env: {} },
      { authorizeBaseUrl: "https://user:pass@app.omnipost.example/sandbox/authorize", env: {} },
      { authorizeBaseUrl: "https://app.omnipost.example/sandbox/authorize?foo=bar", env: {} },
      { authorizeBaseUrl: "https://app.omnipost.example/sandbox/authorize#frag", env: {} },
      { authorizeBaseUrl: "", env: {} },
      { env: { SANDBOX_AUTH_URL: "ftp://evil.example/authorize" } },
      { env: { SANDBOX_AUTH_URL: "https://user:secret@evil.example/authorize" } },
      { env: { SANDBOX_AUTH_URL: "https://evil.example/authorize?access_token=leak" } },
      { env: { CLIENT_URL: "javascript:alert(1)" } },
      { env: { CLIENT_URL: "https://user:pass@app.omnipost.example" } },
      { env: { CLIENT_URL: "https://app.omnipost.example?next=evil" } },
      { env: { CLIENT_URL: "https://app.omnipost.example#hash" } },
    ])(
      "should reject invalid or unsafe authorize URL config: %p",
      (options) => {
        expect(() => createSandboxAdapter(options)).toThrow(IntegrationError);
        try {
          createSandboxAdapter(options);
        } catch (err) {
          expect(err.code).toBe(ERROR_CODES.VALIDATION_ERROR);
          expect(err.platform).toBe("sandbox");
        }
      }
    );
  });

  describe("Strict scope validation", () => {
    test("uses default scopes when scopes are omitted and deduplicates valid trimmed scopes without broadening", async () => {
      const adapter = createSandboxAdapter({ env: {} });

      const omittedUrl = await adapter.getAuthorizationUrl({
        state: VALID_STATE,
        redirectUri: REDIRECT_URI,
      });
      expect(omittedUrl.scopes).toEqual(["sandbox:read", "sandbox:profile"]);

      const omittedCode = adapter.issueAuthorizationCode({
        redirectUri: REDIRECT_URI,
      });
      expect(omittedCode.scopes).toEqual(["sandbox:read", "sandbox:profile"]);

      const dedupedUrl = await adapter.getAuthorizationUrl({
        state: VALID_STATE,
        redirectUri: REDIRECT_URI,
        scopes: [" sandbox:read ", "sandbox:read"],
      });
      expect(dedupedUrl.scopes).toEqual(["sandbox:read"]);

      const dedupedCode = adapter.issueAuthorizationCode({
        redirectUri: REDIRECT_URI,
        scopes: [" sandbox:read ", "sandbox:read"],
      });
      expect(dedupedCode.scopes).toEqual(["sandbox:read"]);
    });

    test.each([
      null,
      "sandbox:read",
      123,
      {},
      [],
      [""],
      ["   "],
      ["sandbox:read", ""],
      ["sandbox:read", "   "],
      ["sandbox:read", 123],
      ["sandbox:read", null],
      ["sandbox:read", { scope: "sandbox:profile" }],
      ["sandbox read"],
      ["sandbox:read\nprofile"],
      ['sandbox:"read"'],
      ["sandbox:read\\profile"],
      Array.from({ length: 26 }, (_, i) => `scope:${i}`),
      ["a".repeat(101)],
    ])(
      "rejects malformed or mixed invalid scopes in both getAuthorizationUrl and issueAuthorizationCode: %p",
      async (badScopes) => {
        const adapter = createSandboxAdapter({ env: {} });

        await expect(
          adapter.getAuthorizationUrl({
            state: VALID_STATE,
            redirectUri: REDIRECT_URI,
            scopes: badScopes,
          })
        ).rejects.toMatchObject({
          code: ERROR_CODES.VALIDATION_ERROR,
          platform: "sandbox",
        });

        expect(() =>
          adapter.issueAuthorizationCode({
            redirectUri: REDIRECT_URI,
            scopes: badScopes,
          })
        ).toThrow(IntegrationError);

        try {
          adapter.issueAuthorizationCode({
            redirectUri: REDIRECT_URI,
            scopes: badScopes,
          });
        } catch (err) {
          expect(err.code).toBe(ERROR_CODES.VALIDATION_ERROR);
          expect(err.platform).toBe("sandbox");
        }
      }
    );
  });
});
