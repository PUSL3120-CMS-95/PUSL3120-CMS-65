const ALLOWED_ERROR_PLATFORMS = Object.freeze([
  "facebook",
  "instagram",
  "tiktok",
  "x",
  "linkedin",
  "sandbox",
]);

const ALLOWED_ERROR_PLATFORM_SET = new Set(ALLOWED_ERROR_PLATFORMS);

const ERROR_CODES = Object.freeze({
  // Contract, registry, and configuration errors
  UNSUPPORTED_PLATFORM: "UNSUPPORTED_PLATFORM",
  ADAPTER_NOT_REGISTERED: "ADAPTER_NOT_REGISTERED",
  INVALID_ADAPTER: "INVALID_ADAPTER",
  DUPLICATE_ADAPTER_REGISTRATION: "DUPLICATE_ADAPTER_REGISTRATION",
  INVALID_CAPABILITIES: "INVALID_CAPABILITIES",
  CAPABILITY_NOT_SUPPORTED: "CAPABILITY_NOT_SUPPORTED",
  PROVIDER_NOT_CONFIGURED: "PROVIDER_NOT_CONFIGURED",

  // Input, OAuth, and token lifecycle errors
  VALIDATION_ERROR: "VALIDATION_ERROR",
  INVALID_GRANT: "INVALID_GRANT",
  TOKEN_EXPIRED: "TOKEN_EXPIRED",
  TOKEN_REVOKED: "TOKEN_REVOKED",
  INSUFFICIENT_SCOPES: "INSUFFICIENT_SCOPES",
  ACCOUNT_NOT_FOUND: "ACCOUNT_NOT_FOUND",
  ACCOUNT_DISCONNECTED: "ACCOUNT_DISCONNECTED",
  TOKEN_PERSISTENCE_FAILED: "TOKEN_PERSISTENCE_FAILED",

  // External provider runtime errors
  PROVIDER_AUTH_FAILED: "PROVIDER_AUTH_FAILED",
  RATE_LIMITED: "RATE_LIMITED",
  PROVIDER_UNAVAILABLE: "PROVIDER_UNAVAILABLE",
  PROVIDER_ERROR: "PROVIDER_ERROR",
});

const DEFAULT_STATUS_CODES = Object.freeze({
  [ERROR_CODES.UNSUPPORTED_PLATFORM]: 400,
  [ERROR_CODES.ADAPTER_NOT_REGISTERED]: 503,
  [ERROR_CODES.INVALID_ADAPTER]: 500,
  [ERROR_CODES.DUPLICATE_ADAPTER_REGISTRATION]: 409,
  [ERROR_CODES.INVALID_CAPABILITIES]: 500,
  [ERROR_CODES.CAPABILITY_NOT_SUPPORTED]: 501,
  [ERROR_CODES.PROVIDER_NOT_CONFIGURED]: 503,
  [ERROR_CODES.VALIDATION_ERROR]: 400,
  [ERROR_CODES.INVALID_GRANT]: 400,
  [ERROR_CODES.TOKEN_EXPIRED]: 401,
  [ERROR_CODES.TOKEN_REVOKED]: 401,
  [ERROR_CODES.INSUFFICIENT_SCOPES]: 403,
  [ERROR_CODES.ACCOUNT_NOT_FOUND]: 404,
  [ERROR_CODES.ACCOUNT_DISCONNECTED]: 409,
  [ERROR_CODES.TOKEN_PERSISTENCE_FAILED]: 500,
  [ERROR_CODES.PROVIDER_AUTH_FAILED]: 401,
  [ERROR_CODES.RATE_LIMITED]: 429,
  [ERROR_CODES.PROVIDER_UNAVAILABLE]: 503,
  [ERROR_CODES.PROVIDER_ERROR]: 502,
});

const SAFE_ERROR_MESSAGES = Object.freeze({
  [ERROR_CODES.UNSUPPORTED_PLATFORM]: "Unsupported social platform",
  [ERROR_CODES.ADAPTER_NOT_REGISTERED]:
    "Platform integration adapter is not registered",
  [ERROR_CODES.INVALID_ADAPTER]: "Invalid platform integration adapter",
  [ERROR_CODES.DUPLICATE_ADAPTER_REGISTRATION]:
    "Platform integration adapter is already registered",
  [ERROR_CODES.INVALID_CAPABILITIES]:
    "Invalid platform integration capability definition",
  [ERROR_CODES.CAPABILITY_NOT_SUPPORTED]:
    "This operation is not supported by the selected social platform",
  [ERROR_CODES.PROVIDER_NOT_CONFIGURED]:
    "Social platform integration credentials are not configured",
  [ERROR_CODES.VALIDATION_ERROR]: "Invalid integration request parameters",
  [ERROR_CODES.INVALID_GRANT]:
    "Authorization code or refresh grant is invalid or expired",
  [ERROR_CODES.TOKEN_EXPIRED]:
    "Connected social account access token has expired",
  [ERROR_CODES.TOKEN_REVOKED]:
    "Connected social account access has been revoked",
  [ERROR_CODES.INSUFFICIENT_SCOPES]:
    "Connected social account lacks required permissions",
  [ERROR_CODES.ACCOUNT_NOT_FOUND]: "Connected social account not found",
  [ERROR_CODES.ACCOUNT_DISCONNECTED]:
    "Social account is disconnected and must be reconnected",
  [ERROR_CODES.TOKEN_PERSISTENCE_FAILED]:
    "Refreshed credentials could not be saved. Please reconnect the social account",
  [ERROR_CODES.PROVIDER_AUTH_FAILED]:
    "Social platform authentication failed",
  [ERROR_CODES.RATE_LIMITED]:
    "Social platform rate limit exceeded. Please try again later",
  [ERROR_CODES.PROVIDER_UNAVAILABLE]:
    "Social platform service is temporarily unavailable",
  [ERROR_CODES.PROVIDER_ERROR]: "Social platform request failed",
});

const DEFAULT_RETRYABLE_CODES = new Set([
  ERROR_CODES.RATE_LIMITED,
  ERROR_CODES.PROVIDER_UNAVAILABLE,
]);

const TRANSIENT_NETWORK_CODES = new Set([
  "ETIMEDOUT",
  "ECONNREFUSED",
  "ECONNRESET",
  "EHOSTUNREACH",
  "ENETUNREACH",
  "ENOTFOUND",
  "EAI_AGAIN",
  "UND_ERR_CONNECT_TIMEOUT",
  "UND_ERR_HEADERS_TIMEOUT",
  "UND_ERR_SOCKET",
]);

class IntegrationError extends Error {
  constructor({
    code = ERROR_CODES.PROVIDER_ERROR,
    message,
    statusCode,
    platform = null,
    retryable,
  } = {}) {
    const resolvedCode = Object.prototype.hasOwnProperty.call(
      SAFE_ERROR_MESSAGES,
      code
    )
      ? code
      : ERROR_CODES.PROVIDER_ERROR;

    const resolvedMessage =
      typeof message === "string" && message.trim().length > 0
        ? message.trim()
        : SAFE_ERROR_MESSAGES[resolvedCode];

    super(resolvedMessage);

    const normalizedPlatform =
      typeof platform === "string" ? platform.trim().toLowerCase() : null;

    this.name = "IntegrationError";
    this.code = resolvedCode;
    this.publicMessage = SAFE_ERROR_MESSAGES[resolvedCode];
    this.statusCode =
      Number.isInteger(statusCode) && statusCode >= 400 && statusCode <= 599
        ? statusCode
        : DEFAULT_STATUS_CODES[resolvedCode];
    this.platform =
      normalizedPlatform && ALLOWED_ERROR_PLATFORM_SET.has(normalizedPlatform)
        ? normalizedPlatform
        : null;
    this.retryable =
      typeof retryable === "boolean"
        ? retryable
        : DEFAULT_RETRYABLE_CODES.has(resolvedCode);

    if (Error.captureStackTrace) {
      Error.captureStackTrace(this, IntegrationError);
    }
  }

  toSafeJSON() {
    return {
      success: false,
      code: this.code,
      message: this.publicMessage,
      platform: this.platform,
      retryable: this.retryable,
    };
  }

  toJSON() {
    return this.toSafeJSON();
  }
}

function extractHttpStatus(error) {
  const candidates = [
    error?.statusCode,
    error?.status,
    error?.response?.status,
  ];

  for (const candidate of candidates) {
    if (Number.isInteger(candidate) && candidate >= 100 && candidate <= 599) {
      return candidate;
    }
  }

  return null;
}

function extractOAuthErrorCode(error) {
  const raw =
    error?.oauthError ??
    error?.response?.data?.error ??
    error?.data?.error ??
    null;

  if (typeof raw !== "string") {
    return null;
  }

  return raw.trim().toLowerCase();
}

/**
 * Conservatively converts raw provider/HTTP/network errors into an IntegrationError
 * using only predefined safe messages. Raw provider messages, bodies, headers,
 * tokens, authorization codes, and client secrets are never copied or exposed.
 */
function normalizeProviderError(
  error,
  { platform = null, defaultCode = ERROR_CODES.PROVIDER_ERROR } = {}
) {
  if (error instanceof IntegrationError) {
    const resolvedPlatform = error.platform || platform;
    return new IntegrationError({
      code: error.code,
      message: SAFE_ERROR_MESSAGES[error.code],
      statusCode: error.statusCode,
      platform: resolvedPlatform,
      retryable: error.retryable,
    });
  }

  const oauthError = extractOAuthErrorCode(error);

  if (oauthError === "invalid_grant") {
    return new IntegrationError({
      code: ERROR_CODES.INVALID_GRANT,
      message: SAFE_ERROR_MESSAGES[ERROR_CODES.INVALID_GRANT],
      platform,
    });
  }

  if (oauthError === "invalid_token" || oauthError === "expired_token") {
    return new IntegrationError({
      code: ERROR_CODES.TOKEN_EXPIRED,
      message: SAFE_ERROR_MESSAGES[ERROR_CODES.TOKEN_EXPIRED],
      platform,
    });
  }

  if (oauthError === "revoked_token") {
    return new IntegrationError({
      code: ERROR_CODES.TOKEN_REVOKED,
      message: SAFE_ERROR_MESSAGES[ERROR_CODES.TOKEN_REVOKED],
      platform,
    });
  }

  if (oauthError === "insufficient_scope") {
    return new IntegrationError({
      code: ERROR_CODES.INSUFFICIENT_SCOPES,
      message: SAFE_ERROR_MESSAGES[ERROR_CODES.INSUFFICIENT_SCOPES],
      platform,
    });
  }

  if (oauthError === "access_denied") {
    return new IntegrationError({
      code: ERROR_CODES.PROVIDER_AUTH_FAILED,
      message: SAFE_ERROR_MESSAGES[ERROR_CODES.PROVIDER_AUTH_FAILED],
      platform,
    });
  }

  const networkCode =
    typeof error?.code === "string"
      ? error.code
      : typeof error?.cause?.code === "string"
        ? error.cause.code
        : null;

  if (
    (networkCode && TRANSIENT_NETWORK_CODES.has(networkCode)) ||
    error?.name === "AbortError" ||
    error?.name === "TimeoutError"
  ) {
    return new IntegrationError({
      code: ERROR_CODES.PROVIDER_UNAVAILABLE,
      message: SAFE_ERROR_MESSAGES[ERROR_CODES.PROVIDER_UNAVAILABLE],
      platform,
      retryable: true,
    });
  }

  const status = extractHttpStatus(error);

  if (status === 401) {
    return new IntegrationError({
      code: ERROR_CODES.PROVIDER_AUTH_FAILED,
      message: SAFE_ERROR_MESSAGES[ERROR_CODES.PROVIDER_AUTH_FAILED],
      platform,
    });
  }

  if (status === 403) {
    return new IntegrationError({
      code: ERROR_CODES.INSUFFICIENT_SCOPES,
      message: SAFE_ERROR_MESSAGES[ERROR_CODES.INSUFFICIENT_SCOPES],
      platform,
    });
  }

  if (status === 429) {
    return new IntegrationError({
      code: ERROR_CODES.RATE_LIMITED,
      message: SAFE_ERROR_MESSAGES[ERROR_CODES.RATE_LIMITED],
      platform,
      retryable: true,
    });
  }

  if (status !== null && status >= 500 && status <= 599) {
    return new IntegrationError({
      code: ERROR_CODES.PROVIDER_UNAVAILABLE,
      message: SAFE_ERROR_MESSAGES[ERROR_CODES.PROVIDER_UNAVAILABLE],
      platform,
      retryable: true,
    });
  }

  const fallbackCode = Object.prototype.hasOwnProperty.call(
    SAFE_ERROR_MESSAGES,
    defaultCode
  )
    ? defaultCode
    : ERROR_CODES.PROVIDER_ERROR;

  return new IntegrationError({
    code: fallbackCode,
    message: SAFE_ERROR_MESSAGES[fallbackCode],
    platform,
  });
}

module.exports = {
  ERROR_CODES,
  DEFAULT_STATUS_CODES,
  SAFE_ERROR_MESSAGES,
  IntegrationError,
  normalizeProviderError,
};
