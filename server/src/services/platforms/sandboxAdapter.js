const crypto = require("crypto");
const { ERROR_CODES, IntegrationError } = require("./integrationError");
const { createPlatformCapabilities } = require("./platformCapabilities");
const {
  BasePlatformAdapter,
  validatePublishPayload,
  normalizeAuthorizationUrlResult,
  normalizeTokenExchangeResult,
  normalizeTokenRefreshResult,
  normalizeAccountProfileResult,
  normalizeHealthCheckResult,
  normalizeRevokeResult,
  normalizePublishResult,
  normalizeDeletePostResult,
} = require("./baseAdapter");

const DEFAULT_AUTHORIZE_BASE_URL =
  "http://localhost:5173/sandbox/authorize";
const DEFAULT_AUTHORIZE_PATH = "/sandbox/authorize";
const DEFAULT_SCOPES = Object.freeze(["sandbox:read", "sandbox:profile"]);
const DEFAULT_SANDBOX_MAX_TEXT_LENGTH = 2000;
const DEFAULT_SANDBOX_MAX_MEDIA_COUNT = 4;
const DEFAULT_SANDBOX_MEDIA_TYPES = Object.freeze([
  "image/jpeg",
  "image/png",
  "image/webp",
  "image/gif",
  "video/mp4",
  "video/webm",
  "video/quicktime",
]);
const SANDBOX_FAILURE_MARKERS = Object.freeze([
  ["[sandbox:rate_limit]", ERROR_CODES.RATE_LIMITED],
  ["[sandbox:provider_error]", ERROR_CODES.PROVIDER_ERROR],
  ["[sandbox:unavailable]", ERROR_CODES.PROVIDER_UNAVAILABLE],
  ["[sandbox:token_expired]", ERROR_CODES.TOKEN_EXPIRED],
  ["[sandbox:insufficient_scopes]", ERROR_CODES.INSUFFICIENT_SCOPES],
]);
const DEFAULT_TOKEN_TTL_MS = 60 * 60 * 1000; // 1 hour
const DEFAULT_EXPIRING_WINDOW_MS = 5 * 60 * 1000; // 5 minutes
const DEFAULT_AUTH_CODE_TTL_MS = 5 * 60 * 1000; // 5 minutes
const PKCE_CHALLENGE_REGEX = /^[A-Za-z0-9_-]{43,128}$/;
const PKCE_VERIFIER_REGEX = /^[A-Za-z0-9._~-]{43,128}$/;
const VISIBLE_ASCII_SCOPE_REGEX = /^[\x21\x23-\x5B\x5D-\x7E]+$/;
const MAX_SCOPES_COUNT = 25;
const MAX_SCOPE_LENGTH = 100;

const DEFAULT_MOCK_ACCOUNTS = Object.freeze([
  Object.freeze({
    platformAccountId: "sandbox_acc_1",
    accountName: "OmniPost Sandbox Main",
    username: "@omnipost_sandbox",
    accountType: "sandbox",
    avatarUrl: "https://sandbox.omnipost.local/avatars/sandbox-main.png",
    profileUrl: "https://sandbox.omnipost.local/accounts/sandbox_acc_1",
    isMock: true,
  }),
  Object.freeze({
    platformAccountId: "sandbox_acc_2",
    accountName: "OmniPost Sandbox Brand",
    username: "@omnipost_sandbox_brand",
    accountType: "sandbox",
    avatarUrl: "https://sandbox.omnipost.local/avatars/sandbox-brand.png",
    profileUrl: "https://sandbox.omnipost.local/accounts/sandbox_acc_2",
    isMock: true,
  }),
]);

function parseSafeAuthorizeBaseUrl(rawUrl, errorMessage) {
  if (typeof rawUrl !== "string" || rawUrl.trim().length === 0) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: errorMessage,
      platform: "sandbox",
    });
  }

  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: errorMessage,
      platform: "sandbox",
    });
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: errorMessage,
      platform: "sandbox",
    });
  }

  if (parsed.username.length > 0 || parsed.password.length > 0) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: errorMessage,
      platform: "sandbox",
    });
  }

  if (parsed.search.length > 0 || parsed.hash.length > 0) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: errorMessage,
      platform: "sandbox",
    });
  }

  return parsed;
}

function resolveAuthorizeBaseUrl({ authorizeBaseUrl, env = process.env } = {}) {
  // 1. Explicit constructor authorizeBaseUrl (highest priority)
  if (authorizeBaseUrl !== undefined && authorizeBaseUrl !== null) {
    return parseSafeAuthorizeBaseUrl(
      authorizeBaseUrl,
      "Sandbox authorizeBaseUrl must be a valid http or https URL without credentials, query parameters, or fragments"
    ).toString();
  }

  // 2. Environment variable SANDBOX_AUTH_URL
  const rawSandboxAuthUrl = env?.SANDBOX_AUTH_URL;
  if (
    rawSandboxAuthUrl !== undefined &&
    rawSandboxAuthUrl !== null &&
    (typeof rawSandboxAuthUrl !== "string" ||
      rawSandboxAuthUrl.trim().length > 0)
  ) {
    return parseSafeAuthorizeBaseUrl(
      rawSandboxAuthUrl,
      "SANDBOX_AUTH_URL must be a valid http or https URL without credentials, query parameters, or fragments"
    ).toString();
  }

  // 3. Validated ${CLIENT_URL}/sandbox/authorize
  const rawClientUrl = env?.CLIENT_URL;
  if (
    rawClientUrl !== undefined &&
    rawClientUrl !== null &&
    (typeof rawClientUrl !== "string" || rawClientUrl.trim().length > 0)
  ) {
    const parsedClient = parseSafeAuthorizeBaseUrl(
      rawClientUrl,
      "CLIENT_URL must be a valid http or https URL without credentials, query parameters, or fragments"
    );
    const trimmedPath = parsedClient.pathname.replace(/\/+$/, "");
    parsedClient.pathname = `${trimmedPath}${DEFAULT_AUTHORIZE_PATH}`;
    return parsedClient.toString();
  }

  // 4. Development/test fallback
  return DEFAULT_AUTHORIZE_BASE_URL;
}

function isValidHttpUrl(value) {
  if (typeof value !== "string" || value.trim().length === 0) {
    return false;
  }

  try {
    const parsed = new URL(value);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return false;
    }
    if (parsed.username.length > 0 || parsed.password.length > 0) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

function normalizeScopes(scopes) {
  if (scopes === undefined) {
    return [...DEFAULT_SCOPES];
  }

  if (!Array.isArray(scopes) || scopes.length === 0) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "Scopes must be a non-empty array of valid scope strings",
      platform: "sandbox",
    });
  }

  if (scopes.length > MAX_SCOPES_COUNT) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "Too many scopes requested",
      platform: "sandbox",
    });
  }

  const normalized = [];
  const seen = new Set();

  for (const scope of scopes) {
    if (typeof scope !== "string") {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "Every scope entry must be a non-empty string",
        platform: "sandbox",
      });
    }

    const trimmed = scope.trim();
    if (
      trimmed.length === 0 ||
      trimmed.length > MAX_SCOPE_LENGTH ||
      !VISIBLE_ASCII_SCOPE_REGEX.test(trimmed)
    ) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "Invalid scope entry",
        platform: "sandbox",
      });
    }

    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      normalized.push(trimmed);
    }
  }

  return normalized;
}

function validatePkceChallenge(codeChallenge, codeChallengeMethod) {
  const hasChallenge =
    codeChallenge !== undefined && codeChallenge !== null;
  const hasMethod =
    codeChallengeMethod !== undefined && codeChallengeMethod !== null;

  if (!hasChallenge && !hasMethod) {
    return { codeChallenge: null, codeChallengeMethod: null, usesPkce: false };
  }

  if (!hasChallenge && hasMethod) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "PKCE codeChallenge is required when codeChallengeMethod is set",
      platform: "sandbox",
    });
  }

  if (
    typeof codeChallenge !== "string" ||
    !PKCE_CHALLENGE_REGEX.test(codeChallenge)
  ) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "PKCE codeChallenge must be a valid base64url S256 challenge",
      platform: "sandbox",
    });
  }

  const resolvedMethod = hasMethod ? codeChallengeMethod : "S256";

  if (resolvedMethod !== "S256") {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: 'Only PKCE codeChallengeMethod "S256" is supported',
      platform: "sandbox",
    });
  }

  return {
    codeChallenge,
    codeChallengeMethod: "S256",
    usesPkce: true,
  };
}

function verifyPkceVerifier(codeVerifier, expectedChallenge) {
  if (
    typeof codeVerifier !== "string" ||
    !PKCE_VERIFIER_REGEX.test(codeVerifier)
  ) {
    return false;
  }

  const derivedChallenge = crypto
    .createHash("sha256")
    .update(codeVerifier, "utf8")
    .digest("base64url");

  const derivedBuffer = Buffer.from(derivedChallenge, "utf8");
  const expectedBuffer = Buffer.from(expectedChallenge, "utf8");

  if (derivedBuffer.length !== expectedBuffer.length) {
    return false;
  }

  return crypto.timingSafeEqual(derivedBuffer, expectedBuffer);
}

class SandboxAdapter extends BasePlatformAdapter {
  #capabilities;
  #authorizeBaseUrl;
  #tokenTtlMs;
  #expiringWindowMs;
  #authCodeTtlMs;
  #now;
  #accounts;
  #defaultAccountId;
  #authGrants;
  #accessTokens;
  #refreshTokens;
  #publishedPosts;

  constructor({
    authorizeBaseUrl,
    env = process.env,
    tokenTtlMs = DEFAULT_TOKEN_TTL_MS,
    expiringWindowMs = DEFAULT_EXPIRING_WINDOW_MS,
    authCodeTtlMs = DEFAULT_AUTH_CODE_TTL_MS,
    accounts = DEFAULT_MOCK_ACCOUNTS,
    now = () => Date.now(),
  } = {}) {
    super({ platform: "sandbox", requiredEnvVars: [] });

    const resolvedAuthorizeBaseUrl = resolveAuthorizeBaseUrl({
      authorizeBaseUrl,
      env,
    });

    if (!Number.isInteger(tokenTtlMs) || tokenTtlMs <= 0) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "Sandbox tokenTtlMs must be a positive integer",
        platform: "sandbox",
      });
    }

    if (!Number.isInteger(expiringWindowMs) || expiringWindowMs < 0) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "Sandbox expiringWindowMs must be a non-negative integer",
        platform: "sandbox",
      });
    }

    if (!Number.isInteger(authCodeTtlMs) || authCodeTtlMs <= 0) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "Sandbox authCodeTtlMs must be a positive integer",
        platform: "sandbox",
      });
    }

    if (typeof now !== "function") {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "Sandbox clock function must be a function",
        platform: "sandbox",
      });
    }

    if (!Array.isArray(accounts) || accounts.length === 0) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "Sandbox adapter requires at least one mock account",
        platform: "sandbox",
      });
    }

    const accountMap = new Map();
    for (const account of accounts) {
      const normalized = normalizeAccountProfileResult(
        {
          ...account,
          accountType: "sandbox",
          isMock: true,
        },
        { platform: "sandbox" }
      );
      accountMap.set(normalized.platformAccountId, Object.freeze(normalized));
    }

    this.#authorizeBaseUrl = resolvedAuthorizeBaseUrl;
    this.#tokenTtlMs = tokenTtlMs;
    this.#expiringWindowMs = expiringWindowMs;
    this.#authCodeTtlMs = authCodeTtlMs;
    this.#now = now;
    this.#accounts = accountMap;
    this.#defaultAccountId = accountMap.keys().next().value;
    this.#authGrants = new Map();
    this.#accessTokens = new Map();
    this.#refreshTokens = new Map();
    this.#publishedPosts = new Map();

    this.#capabilities = createPlatformCapabilities({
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
        maxTextLength: DEFAULT_SANDBOX_MAX_TEXT_LENGTH,
        supportedMediaTypes: [...DEFAULT_SANDBOX_MEDIA_TYPES],
        maxMediaCount: DEFAULT_SANDBOX_MAX_MEDIA_COUNT,
        supportsScheduling: true,
        supportsDeletePost: true,
      },
    });
  }

  getCapabilities() {
    return this.#capabilities;
  }

  listMockAccounts() {
    return Array.from(this.#accounts.values()).map((account) => ({
      ...account,
    }));
  }

  /**
   * Simulates user consent on the Sandbox authorization screen by issuing a
   * cryptographically random single-use authorization code bound to redirectUri,
   * scopes, mock account, and optional PKCE S256 codeChallenge.
   */
  issueAuthorizationCode({
    redirectUri,
    scopes,
    codeChallenge = null,
    codeChallengeMethod = null,
    accountId,
  } = {}) {
    if (!isValidHttpUrl(redirectUri)) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "Redirect URI must be a valid http or https URL",
        platform: "sandbox",
      });
    }

    const normalizedScopes = normalizeScopes(scopes);
    const pkce = validatePkceChallenge(codeChallenge, codeChallengeMethod);

    const targetAccountId =
      accountId !== undefined && accountId !== null
        ? accountId
        : this.#defaultAccountId;

    if (
      typeof targetAccountId !== "string" ||
      !this.#accounts.has(targetAccountId)
    ) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "Unknown sandbox mock account ID",
        platform: "sandbox",
      });
    }

    const code = `sbx_code_${crypto.randomBytes(24).toString("hex")}`;
    const expiresAt = new Date(this.#now() + this.#authCodeTtlMs);

    this.#authGrants.set(code, {
      redirectUri: new URL(redirectUri).toString(),
      scopes: normalizedScopes,
      codeChallenge: pkce.codeChallenge,
      codeChallengeMethod: pkce.codeChallengeMethod,
      accountId: targetAccountId,
      expiresAt,
      consumed: false,
      issuedRefreshToken: null,
    });

    return {
      code,
      expiresAt,
      accountId: targetAccountId,
      scopes: normalizedScopes,
    };
  }

  async getAuthorizationUrl({
    state,
    redirectUri,
    scopes,
    codeChallenge = null,
    codeChallengeMethod = null,
  } = {}) {
    if (typeof state !== "string" || state.trim().length === 0) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "OAuth state is required",
        platform: "sandbox",
      });
    }

    if (!isValidHttpUrl(redirectUri)) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "Redirect URI must be a valid http or https URL",
        platform: "sandbox",
      });
    }

    const normalizedScopes = normalizeScopes(scopes);
    const pkce = validatePkceChallenge(codeChallenge, codeChallengeMethod);

    const authUrl = new URL(this.#authorizeBaseUrl);
    authUrl.searchParams.set("response_type", "code");
    authUrl.searchParams.set("client_id", "omnipost_sandbox");
    authUrl.searchParams.set("redirect_uri", new URL(redirectUri).toString());
    authUrl.searchParams.set("state", state.trim());
    authUrl.searchParams.set("scope", normalizedScopes.join(" "));

    if (pkce.usesPkce) {
      authUrl.searchParams.set("code_challenge", pkce.codeChallenge);
      authUrl.searchParams.set(
        "code_challenge_method",
        pkce.codeChallengeMethod
      );
    }

    return normalizeAuthorizationUrlResult(
      {
        authorizationUrl: authUrl.toString(),
        scopes: normalizedScopes,
        usesPkce: pkce.usesPkce,
      },
      { platform: "sandbox" }
    );
  }

  async exchangeCodeForTokens({ code, redirectUri, codeVerifier = null } = {}) {
    if (typeof code !== "string" || code.trim().length === 0) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "Authorization code is required",
        platform: "sandbox",
      });
    }

    if (!isValidHttpUrl(redirectUri)) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "Redirect URI must be a valid http or https URL",
        platform: "sandbox",
      });
    }

    const trimmedCode = code.trim();

    if (
      trimmedCode === "sandbox_invalid_grant" ||
      trimmedCode === "sandbox_expired_code"
    ) {
      throw new IntegrationError({
        code: ERROR_CODES.INVALID_GRANT,
        platform: "sandbox",
      });
    }

    if (trimmedCode === "sandbox_provider_error") {
      throw new IntegrationError({
        code: ERROR_CODES.PROVIDER_ERROR,
        platform: "sandbox",
      });
    }

    if (trimmedCode === "sandbox_rate_limited") {
      throw new IntegrationError({
        code: ERROR_CODES.RATE_LIMITED,
        platform: "sandbox",
      });
    }

    const grant = this.#authGrants.get(trimmedCode);
    const normalizedRedirectUri = new URL(redirectUri).toString();

    if (!grant) {
      throw new IntegrationError({
        code: ERROR_CODES.INVALID_GRANT,
        platform: "sandbox",
      });
    }

    if (grant.consumed) {
      // Authorization-code replay detected (RFC 6749 §4.1.2):
      // revoke any tokens previously issued from this compromised grant.
      if (grant.issuedRefreshToken) {
        this.#revokeRefreshChain(grant.issuedRefreshToken);
      }

      throw new IntegrationError({
        code: ERROR_CODES.INVALID_GRANT,
        platform: "sandbox",
      });
    }

    if (
      grant.expiresAt.getTime() <= this.#now() ||
      grant.redirectUri !== normalizedRedirectUri
    ) {
      throw new IntegrationError({
        code: ERROR_CODES.INVALID_GRANT,
        platform: "sandbox",
      });
    }

    if (grant.codeChallenge) {
      if (!verifyPkceVerifier(codeVerifier, grant.codeChallenge)) {
        throw new IntegrationError({
          code: ERROR_CODES.INVALID_GRANT,
          platform: "sandbox",
        });
      }
    } else if (codeVerifier !== null && codeVerifier !== undefined) {
      throw new IntegrationError({
        code: ERROR_CODES.INVALID_GRANT,
        platform: "sandbox",
      });
    }

    grant.consumed = true;

    const { accessToken, refreshToken, expiresAt } = this.#issueTokenPair({
      accountId: grant.accountId,
      scopes: grant.scopes,
    });

    grant.issuedRefreshToken = refreshToken;

    return normalizeTokenExchangeResult(
      {
        accessToken,
        refreshToken,
        expiresAt,
        tokenType: "Bearer",
        scopes: grant.scopes,
      },
      { platform: "sandbox" }
    );
  }

  async fetchAccountProfile({ accessToken, accountId } = {}) {
    if (typeof accessToken !== "string" || accessToken.trim().length === 0) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "Access token is required",
        platform: "sandbox",
      });
    }

    const record = this.#accessTokens.get(accessToken);

    if (!record) {
      throw new IntegrationError({
        code: ERROR_CODES.PROVIDER_AUTH_FAILED,
        platform: "sandbox",
      });
    }

    if (record.revoked) {
      throw new IntegrationError({
        code: ERROR_CODES.TOKEN_REVOKED,
        platform: "sandbox",
      });
    }

    if (record.expiresAt.getTime() <= this.#now()) {
      throw new IntegrationError({
        code: ERROR_CODES.TOKEN_EXPIRED,
        platform: "sandbox",
      });
    }

    if (accountId !== undefined && accountId !== null) {
      if (typeof accountId !== "string" || !this.#accounts.has(accountId)) {
        throw new IntegrationError({
          code: ERROR_CODES.VALIDATION_ERROR,
          message: "Unknown sandbox mock account ID",
          platform: "sandbox",
        });
      }

      if (accountId !== record.accountId) {
        throw new IntegrationError({
          code: ERROR_CODES.INSUFFICIENT_SCOPES,
          message:
            "Access token is not authorized for the requested sandbox account",
          platform: "sandbox",
        });
      }
    }

    const account = this.#accounts.get(record.accountId);

    return normalizeAccountProfileResult(
      { ...account },
      { platform: "sandbox" }
    );
  }

  async refreshAccessToken({ refreshToken } = {}) {
    if (typeof refreshToken !== "string" || refreshToken.trim().length === 0) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "Refresh token is required",
        platform: "sandbox",
      });
    }

    const record = this.#refreshTokens.get(refreshToken);

    if (!record) {
      throw new IntegrationError({
        code: ERROR_CODES.INVALID_GRANT,
        platform: "sandbox",
      });
    }

    if (record.used) {
      // Refresh token replay detected: revoke linked session and reject
      const linkedAccess = this.#accessTokens.get(record.accessToken);
      if (linkedAccess) {
        linkedAccess.revoked = true;
      }
      if (record.replacedByRefreshToken) {
        this.#revokeRefreshChain(record.replacedByRefreshToken);
      }

      throw new IntegrationError({
        code: ERROR_CODES.INVALID_GRANT,
        platform: "sandbox",
      });
    }

    if (record.revoked) {
      throw new IntegrationError({
        code: ERROR_CODES.TOKEN_REVOKED,
        platform: "sandbox",
      });
    }

    // Rotate tokens and invalidate previous credentials
    record.used = true;
    record.revoked = true;

    const previousAccess = this.#accessTokens.get(record.accessToken);
    if (previousAccess) {
      previousAccess.revoked = true;
    }

    const nextPair = this.#issueTokenPair({
      accountId: record.accountId,
      scopes: record.scopes,
    });

    record.replacedByRefreshToken = nextPair.refreshToken;

    return normalizeTokenRefreshResult(
      {
        accessToken: nextPair.accessToken,
        refreshToken: nextPair.refreshToken,
        expiresAt: nextPair.expiresAt,
        tokenType: "Bearer",
        scopes: record.scopes,
      },
      { platform: "sandbox" }
    );
  }

  async revokeToken({ accessToken = null, refreshToken = null } = {}) {
    const hasAccess =
      typeof accessToken === "string" && accessToken.trim().length > 0;
    const hasRefresh =
      typeof refreshToken === "string" && refreshToken.trim().length > 0;

    if (!hasAccess && !hasRefresh) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "At least one token is required for revocation",
        platform: "sandbox",
      });
    }

    if (hasAccess) {
      const accessRecord = this.#accessTokens.get(accessToken);
      if (accessRecord) {
        accessRecord.revoked = true;
        const linkedRefresh = this.#refreshTokens.get(
          accessRecord.refreshToken
        );
        if (linkedRefresh) {
          linkedRefresh.revoked = true;
        }
      }
    }

    if (hasRefresh) {
      this.#revokeRefreshChain(refreshToken);
    }

    return normalizeRevokeResult(
      { revoked: true, supported: true },
      { platform: "sandbox" }
    );
  }

  async checkHealth({ accessToken, platformAccountId = null } = {}) {
    if (typeof accessToken !== "string" || accessToken.trim().length === 0) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "Access token is required",
        platform: "sandbox",
      });
    }

    const nowMs = this.#now();
    const checkedAt = new Date(nowMs);
    const record = this.#accessTokens.get(accessToken);

    if (!record) {
      return normalizeHealthCheckResult(
        {
          healthy: false,
          status: "error",
          checkedAt,
          errorCode: ERROR_CODES.PROVIDER_AUTH_FAILED,
        },
        { platform: "sandbox" }
      );
    }

    if (record.revoked) {
      return normalizeHealthCheckResult(
        {
          healthy: false,
          status: "revoked",
          checkedAt,
          errorCode: ERROR_CODES.TOKEN_REVOKED,
        },
        { platform: "sandbox" }
      );
    }

    if (record.expiresAt.getTime() <= nowMs) {
      return normalizeHealthCheckResult(
        {
          healthy: false,
          status: "expired",
          checkedAt,
          errorCode: ERROR_CODES.TOKEN_EXPIRED,
        },
        { platform: "sandbox" }
      );
    }

    if (platformAccountId !== null && platformAccountId !== undefined) {
      if (
        typeof platformAccountId !== "string" ||
        !this.#accounts.has(platformAccountId)
      ) {
        return normalizeHealthCheckResult(
          {
            healthy: false,
            status: "error",
            checkedAt,
            errorCode: ERROR_CODES.PROVIDER_ERROR,
          },
          { platform: "sandbox" }
        );
      }

      if (platformAccountId !== record.accountId) {
        return normalizeHealthCheckResult(
          {
            healthy: false,
            status: "error",
            checkedAt,
            errorCode: ERROR_CODES.INSUFFICIENT_SCOPES,
          },
          { platform: "sandbox" }
        );
      }
    }

    const remainingMs = record.expiresAt.getTime() - nowMs;

    if (remainingMs <= this.#expiringWindowMs) {
      return normalizeHealthCheckResult(
        {
          healthy: true,
          status: "expiring",
          checkedAt,
        },
        { platform: "sandbox" }
      );
    }

    return normalizeHealthCheckResult(
      {
        healthy: true,
        status: "connected",
        checkedAt,
      },
      { platform: "sandbox" }
    );
  }

  #assertActiveAccessToken(accessToken, platformAccountId = null) {
    if (typeof accessToken !== "string" || accessToken.trim().length === 0) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "Access token is required",
        platform: "sandbox",
      });
    }

    const record = this.#accessTokens.get(accessToken);

    if (!record) {
      throw new IntegrationError({
        code: ERROR_CODES.PROVIDER_AUTH_FAILED,
        platform: "sandbox",
      });
    }

    if (record.revoked) {
      throw new IntegrationError({
        code: ERROR_CODES.TOKEN_REVOKED,
        platform: "sandbox",
      });
    }

    if (record.expiresAt.getTime() <= this.#now()) {
      throw new IntegrationError({
        code: ERROR_CODES.TOKEN_EXPIRED,
        platform: "sandbox",
      });
    }

    if (platformAccountId !== null && platformAccountId !== undefined) {
      if (
        typeof platformAccountId !== "string" ||
        !this.#accounts.has(platformAccountId)
      ) {
        throw new IntegrationError({
          code: ERROR_CODES.VALIDATION_ERROR,
          message: "Unknown sandbox mock account ID",
          platform: "sandbox",
        });
      }

      if (platformAccountId !== record.accountId) {
        throw new IntegrationError({
          code: ERROR_CODES.INSUFFICIENT_SCOPES,
          message:
            "Access token is not authorized for the requested sandbox account",
          platform: "sandbox",
        });
      }
    }

    return record;
  }

  async publishPost({ accessToken, platformAccountId = null, payload } = {}) {
    const record = this.#assertActiveAccessToken(
      accessToken,
      platformAccountId
    );

    const normalizedPayload = validatePublishPayload(
      payload,
      this.#capabilities,
      { now: this.#now }
    );

    for (const [marker, errorCode] of SANDBOX_FAILURE_MARKERS) {
      if (normalizedPayload.text.includes(marker)) {
        throw new IntegrationError({
          code: errorCode,
          platform: "sandbox",
        });
      }
    }

    const platformPostId = `sbx_post_${crypto.randomBytes(12).toString("hex")}`;
    const isScheduled = normalizedPayload.scheduledAt !== null;
    const publishedAt = isScheduled ? null : new Date(this.#now());
    const scheduledAt = isScheduled ? normalizedPayload.scheduledAt : null;
    const status = isScheduled ? "scheduled" : "published";

    this.#publishedPosts.set(platformPostId, {
      platformAccountId: record.accountId,
      status,
      publishedAt,
      scheduledAt,
    });

    return normalizePublishResult(
      {
        platform: "sandbox",
        platformAccountId: record.accountId,
        platformPostId,
        postUrl: `https://sandbox.omnipost.local/posts/${platformPostId}`,
        status,
        publishedAt,
        scheduledAt,
        isMock: true,
      },
      { platform: "sandbox" }
    );
  }

  async deletePublishedPost({
    accessToken,
    platformAccountId = null,
    platformPostId,
  } = {}) {
    const record = this.#assertActiveAccessToken(
      accessToken,
      platformAccountId
    );

    if (
      typeof platformPostId !== "string" ||
      platformPostId.trim().length === 0
    ) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "platformPostId is required",
        platform: "sandbox",
      });
    }

    const trimmedPostId = platformPostId.trim();
    const existing = this.#publishedPosts.get(trimmedPostId);

    if (!existing) {
      return normalizeDeletePostResult(
        { deleted: false, supported: true },
        { platform: "sandbox" }
      );
    }

    if (existing.platformAccountId !== record.accountId) {
      throw new IntegrationError({
        code: ERROR_CODES.INSUFFICIENT_SCOPES,
        message: "Access token is not authorized to delete this sandbox post",
        platform: "sandbox",
      });
    }

    this.#publishedPosts.delete(trimmedPostId);

    return normalizeDeletePostResult(
      { deleted: true, supported: true },
      { platform: "sandbox" }
    );
  }

  #issueTokenPair({ accountId, scopes }) {
    const accessToken = `sbx_at_${crypto.randomBytes(32).toString("hex")}`;
    const refreshToken = `sbx_rt_${crypto.randomBytes(32).toString("hex")}`;
    const expiresAt = new Date(this.#now() + this.#tokenTtlMs);
    const frozenScopes = [...scopes];

    this.#accessTokens.set(accessToken, {
      refreshToken,
      accountId,
      scopes: frozenScopes,
      expiresAt,
      revoked: false,
    });

    this.#refreshTokens.set(refreshToken, {
      accessToken,
      accountId,
      scopes: frozenScopes,
      revoked: false,
      used: false,
      replacedByRefreshToken: null,
    });

    return { accessToken, refreshToken, expiresAt };
  }

  #revokeRefreshChain(startRefreshToken) {
    let currentToken = startRefreshToken;
    const visited = new Set();

    while (currentToken && !visited.has(currentToken)) {
      visited.add(currentToken);
      const refreshRecord = this.#refreshTokens.get(currentToken);
      if (!refreshRecord) {
        break;
      }

      refreshRecord.revoked = true;
      const linkedAccess = this.#accessTokens.get(refreshRecord.accessToken);
      if (linkedAccess) {
        linkedAccess.revoked = true;
      }

      currentToken = refreshRecord.replacedByRefreshToken;
    }
  }
}

function createSandboxAdapter(options) {
  return new SandboxAdapter(options);
}

module.exports = {
  DEFAULT_AUTHORIZE_BASE_URL,
  DEFAULT_SCOPES,
  DEFAULT_SANDBOX_MAX_TEXT_LENGTH,
  DEFAULT_SANDBOX_MAX_MEDIA_COUNT,
  DEFAULT_SANDBOX_MEDIA_TYPES,
  DEFAULT_TOKEN_TTL_MS,
  DEFAULT_EXPIRING_WINDOW_MS,
  DEFAULT_AUTH_CODE_TTL_MS,
  DEFAULT_MOCK_ACCOUNTS,
  SandboxAdapter,
  createSandboxAdapter,
};
