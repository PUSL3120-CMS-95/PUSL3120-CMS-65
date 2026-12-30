const {
  ERROR_CODES,
  SAFE_ERROR_MESSAGES,
  IntegrationError,
} = require("./integrationError");
const {
  normalizePlatformIdentifier,
  validatePlatformCapabilities,
  createPlatformCapabilities,
} = require("./platformCapabilities");

const PLACEHOLDER_METHOD = Symbol("omnipost.platformAdapter.placeholder");

const REQUIRED_ADAPTER_METHODS = Object.freeze([
  "getAuthorizationUrl",
  "exchangeCodeForTokens",
  "fetchAccountProfile",
  "checkHealth",
  "getCapabilities",
]);

const OPTIONAL_ADAPTER_METHODS = Object.freeze([
  "refreshAccessToken",
  "revokeToken",
  "publishPost",
  "deletePublishedPost",
]);

const ALLOWED_PUBLISH_STATUSES = Object.freeze([
  "published",
  "scheduled",
  "processing",
]);

const PROTOTYPE_POLLUTION_KEYS = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const MAX_ALT_TEXT_LENGTH = 1000;
const MAX_PLATFORM_POST_ID_LENGTH = 256;

const ALLOWED_ACCOUNT_TYPES = Object.freeze([
  "personal",
  "page",
  "business",
  "creator",
  "organization",
  "sandbox",
]);

const ALLOWED_HEALTH_STATUSES = Object.freeze([
  "connected",
  "expiring",
  "expired",
  "revoked",
  "error",
]);

const HEALTHY_STATUSES = new Set(["connected", "expiring"]);
const UNHEALTHY_STATUSES = new Set(["expired", "revoked", "error"]);
const VALID_ERROR_CODE_VALUES = new Set(Object.values(ERROR_CODES));
const MAX_HEALTH_MESSAGE_LENGTH = 500;

const SAFE_HEALTH_STATUS_MESSAGES = Object.freeze({
  connected: null,
  expiring: "Connected social account token is expiring soon",
  expired: SAFE_ERROR_MESSAGES[ERROR_CODES.TOKEN_EXPIRED],
  revoked: SAFE_ERROR_MESSAGES[ERROR_CODES.TOKEN_REVOKED],
  error: SAFE_ERROR_MESSAGES[ERROR_CODES.PROVIDER_ERROR],
});

const FORBIDDEN_AUTH_URL_PARAMS = new Set([
  "client_secret",
  "access_token",
  "refresh_token",
  "code_verifier",
]);

function assertPlainObjectPayload(
  payload,
  { code = ERROR_CODES.VALIDATION_ERROR, message, platform = null } = {}
) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new IntegrationError({
      code,
      message: message || "Response payload must be a non-null object",
      platform,
    });
  }
}

function markAsPlaceholder(fn) {
  Object.defineProperty(fn, PLACEHOLDER_METHOD, {
    value: true,
    enumerable: false,
    writable: false,
    configurable: false,
  });
  return fn;
}

function isPlaceholderMethod(fn) {
  return Boolean(fn && fn[PLACEHOLDER_METHOD] === true);
}

function isValidHttpUrl(value) {
  if (typeof value !== "string" || value.trim().length === 0) {
    return false;
  }

  try {
    const parsed = new URL(value);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

function hasPrototypePollutionKey(obj) {
  return Object.keys(obj).some((key) => PROTOTYPE_POLLUTION_KEYS.has(key));
}

/**
 * Validates an http/https URL while allowing legitimate signed media query
 * parameters (e.g. M4 expires/sig) and rejecting embedded URL credentials
 * or known OAuth secret parameters.
 */
function parseSafeHttpUrl(rawUrl, fieldName, platform) {
  if (!isValidHttpUrl(rawUrl)) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: `${fieldName} must be a valid http or https URL`,
      platform,
    });
  }

  const parsed = new URL(rawUrl.trim());

  if (parsed.username.length > 0 || parsed.password.length > 0) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: `${fieldName} must not include embedded credentials`,
      platform,
    });
  }

  for (const paramKey of parsed.searchParams.keys()) {
    if (FORBIDDEN_AUTH_URL_PARAMS.has(paramKey.trim().toLowerCase())) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: `${fieldName} must not include OAuth credential parameters`,
        platform,
      });
    }
  }

  if (parsed.hash && parsed.hash.length > 1) {
    const hashParams = new URLSearchParams(parsed.hash.slice(1));
    for (const hashKey of hashParams.keys()) {
      if (FORBIDDEN_AUTH_URL_PARAMS.has(hashKey.trim().toLowerCase())) {
        throw new IntegrationError({
          code: ERROR_CODES.VALIDATION_ERROR,
          message: `${fieldName} must not include OAuth credential parameters`,
          platform,
        });
      }
    }
  }

  return parsed.toString();
}

function normalizeScopesList(scopes) {
  if (scopes === null || scopes === undefined) {
    return [];
  }

  if (!Array.isArray(scopes)) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "Scopes must be an array of strings",
    });
  }

  return [
    ...new Set(
      scopes
        .filter((scope) => typeof scope === "string")
        .map((scope) => scope.trim())
        .filter((scope) => scope.length > 0)
    ),
  ];
}

function normalizeExpiresAt(expiresAt, platform) {
  if (expiresAt === null || expiresAt === undefined) {
    return null;
  }

  const parsed = expiresAt instanceof Date ? expiresAt : new Date(expiresAt);

  if (Number.isNaN(parsed.getTime())) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "Token expiration timestamp is invalid",
      platform,
    });
  }

  return parsed;
}

/**
 * Client-safe normalizer for getAuthorizationUrl().
 * Whitelists only safe redirect fields and blocks accidental secret leakage.
 */
function normalizeAuthorizationUrlResult(payload, { platform = null } = {}) {
  assertPlainObjectPayload(payload, {
    code: ERROR_CODES.VALIDATION_ERROR,
    message: "Authorization URL payload must be a non-null object",
    platform,
  });

  const { authorizationUrl, scopes = [], usesPkce = false } = payload;

  if (!isValidHttpUrl(authorizationUrl)) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "Authorization URL must be a valid http or https URL",
      platform,
    });
  }

  const parsed = new URL(authorizationUrl);

  if (parsed.username.length > 0 || parsed.password.length > 0) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "Authorization URL must not include embedded credentials",
      platform,
    });
  }

  for (const paramKey of parsed.searchParams.keys()) {
    if (FORBIDDEN_AUTH_URL_PARAMS.has(paramKey.trim().toLowerCase())) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "Authorization URL must never include sensitive credential parameters",
        platform,
      });
    }
  }

  if (parsed.hash && parsed.hash.length > 1) {
    const hashParams = new URLSearchParams(parsed.hash.slice(1));
    for (const hashKey of hashParams.keys()) {
      if (FORBIDDEN_AUTH_URL_PARAMS.has(hashKey.trim().toLowerCase())) {
        throw new IntegrationError({
          code: ERROR_CODES.VALIDATION_ERROR,
          message: "Authorization URL must never include sensitive credential parameters",
          platform,
        });
      }
    }
  }

  return {
    authorizationUrl: parsed.toString(),
    scopes: normalizeScopesList(scopes),
    usesPkce: Boolean(usesPkce),
  };
}

/**
 * Internal backend-only normalizer for exchangeCodeForTokens().
 * Returned credentials must be encrypted via SocialAccount.setTokens() and
 * must never be serialized to API clients.
 */
function normalizeTokenExchangeResult(payload, { platform = null } = {}) {
  assertPlainObjectPayload(payload, {
    code: ERROR_CODES.PROVIDER_ERROR,
    message: "Provider token exchange returned an invalid payload",
    platform,
  });

  const {
    accessToken,
    refreshToken = null,
    expiresAt = null,
    tokenType = "Bearer",
    scopes = [],
  } = payload;

  if (typeof accessToken !== "string" || accessToken.trim().length === 0) {
    throw new IntegrationError({
      code: ERROR_CODES.PROVIDER_ERROR,
      message: "Provider token exchange did not return a valid access token",
      platform,
    });
  }

  if (
    refreshToken !== null &&
    (typeof refreshToken !== "string" || refreshToken.trim().length === 0)
  ) {
    throw new IntegrationError({
      code: ERROR_CODES.PROVIDER_ERROR,
      message: "Provider token exchange returned an invalid refresh token",
      platform,
    });
  }

  return {
    accessToken,
    refreshToken,
    expiresAt: normalizeExpiresAt(expiresAt, platform),
    tokenType:
      typeof tokenType === "string" && tokenType.trim().length > 0
        ? tokenType.trim()
        : "Bearer",
    scopes: normalizeScopesList(scopes),
  };
}

/**
 * Internal backend-only normalizer for refreshAccessToken().
 * Preserves undefined refreshToken when a provider does not rotate refresh
 * tokens so SocialAccount.setTokens() will not erase an existing refresh token.
 */
function normalizeTokenRefreshResult(payload, { platform = null } = {}) {
  assertPlainObjectPayload(payload, {
    code: ERROR_CODES.PROVIDER_ERROR,
    message: "Provider token refresh returned an invalid payload",
    platform,
  });

  const { accessToken, expiresAt = null, tokenType = "Bearer" } = payload;

  if (typeof accessToken !== "string" || accessToken.trim().length === 0) {
    throw new IntegrationError({
      code: ERROR_CODES.PROVIDER_ERROR,
      message: "Provider token refresh did not return a valid access token",
      platform,
    });
  }

  const hasRefreshToken =
    Object.prototype.hasOwnProperty.call(payload, "refreshToken") &&
    payload.refreshToken !== undefined;

  if (
    hasRefreshToken &&
    payload.refreshToken !== null &&
    (typeof payload.refreshToken !== "string" ||
      payload.refreshToken.trim().length === 0)
  ) {
    throw new IntegrationError({
      code: ERROR_CODES.PROVIDER_ERROR,
      message: "Provider token refresh returned an invalid refresh token",
      platform,
    });
  }

  const result = {
    accessToken,
    expiresAt: normalizeExpiresAt(expiresAt, platform),
    tokenType:
      typeof tokenType === "string" && tokenType.trim().length > 0
        ? tokenType.trim()
        : "Bearer",
  };

  if (hasRefreshToken) {
    result.refreshToken = payload.refreshToken;
  }

  if (payload.scopes !== undefined) {
    result.scopes = normalizeScopesList(payload.scopes);
  }

  return result;
}

/**
 * Client-safe normalizer for fetchAccountProfile().
 * Whitelists only non-secret SocialAccount metadata fields.
 */
function normalizeAccountProfileResult(payload, { platform = null } = {}) {
  assertPlainObjectPayload(payload, {
    code: ERROR_CODES.PROVIDER_ERROR,
    message: "Provider profile returned an invalid payload",
    platform,
  });

  const {
    platformAccountId,
    accountName,
    username = null,
    accountType = "personal",
    avatarUrl = null,
    profileUrl = null,
    isMock = false,
  } = payload;

  if (
    typeof platformAccountId !== "string" ||
    platformAccountId.trim().length === 0
  ) {
    throw new IntegrationError({
      code: ERROR_CODES.PROVIDER_ERROR,
      message: "Provider profile did not return a valid platform account ID",
      platform,
    });
  }

  if (typeof accountName !== "string" || accountName.trim().length === 0) {
    throw new IntegrationError({
      code: ERROR_CODES.PROVIDER_ERROR,
      message: "Provider profile did not return a valid account name",
      platform,
    });
  }

  const normalizedAccountType =
    typeof accountType === "string" ? accountType.trim().toLowerCase() : "";

  if (!ALLOWED_ACCOUNT_TYPES.includes(normalizedAccountType)) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "Invalid social account type returned by adapter",
      platform,
    });
  }

  if (avatarUrl !== null && !isValidHttpUrl(avatarUrl)) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "Avatar URL must be null or a valid http or https URL",
      platform,
    });
  }

  if (profileUrl !== null && !isValidHttpUrl(profileUrl)) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "Profile URL must be null or a valid http or https URL",
      platform,
    });
  }

  return {
    platformAccountId: platformAccountId.trim(),
    accountName: accountName.trim(),
    username:
      typeof username === "string" && username.trim().length > 0
        ? username.trim()
        : null,
    accountType: normalizedAccountType,
    avatarUrl: avatarUrl ? avatarUrl.trim() : null,
    profileUrl: profileUrl ? profileUrl.trim() : null,
    isMock: Boolean(isMock),
  };
}

/**
 * Client-safe normalizer for checkHealth().
 * Enforces consistent healthy/status combinations, validates errorCode against
 * ERROR_CODES, uses predefined safe messages (never exposing arbitrary provider
 * error strings), and enforces the 500-character limit compatible with SocialAccount.lastError.
 */
function normalizeHealthCheckResult(payload, { platform = null } = {}) {
  assertPlainObjectPayload(payload, {
    code: ERROR_CODES.VALIDATION_ERROR,
    message: "Health check payload must be a non-null object",
    platform,
  });

  const {
    healthy,
    status,
    checkedAt = new Date(),
    errorCode = null,
  } = payload;

  if (typeof healthy !== "boolean") {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "Health check result must specify a boolean healthy flag",
      platform,
    });
  }

  const normalizedStatus =
    typeof status === "string" ? status.trim().toLowerCase() : "";

  if (!ALLOWED_HEALTH_STATUSES.includes(normalizedStatus)) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "Invalid health check status",
      platform,
    });
  }

  if (healthy && !HEALTHY_STATUSES.has(normalizedStatus)) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "Healthy result must use a connected or expiring status",
      platform,
    });
  }

  if (!healthy && !UNHEALTHY_STATUSES.has(normalizedStatus)) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "Unhealthy result must use an expired, revoked, or error status",
      platform,
    });
  }

  let normalizedErrorCode = null;

  if (errorCode !== null && errorCode !== undefined) {
    if (
      typeof errorCode !== "string" ||
      !VALID_ERROR_CODE_VALUES.has(errorCode.trim())
    ) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "Health check errorCode must be a valid standard error code",
        platform,
      });
    }

    if (healthy) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "Healthy check result must not include an errorCode",
        platform,
      });
    }

    normalizedErrorCode = errorCode.trim();
  }

  const normalizedCheckedAt =
    checkedAt instanceof Date ? checkedAt : new Date(checkedAt);

  if (Number.isNaN(normalizedCheckedAt.getTime())) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "Invalid health check timestamp",
      platform,
    });
  }

  const rawSafeMessage = normalizedErrorCode
    ? SAFE_ERROR_MESSAGES[normalizedErrorCode]
    : SAFE_HEALTH_STATUS_MESSAGES[normalizedStatus];

  const safeMessage =
    typeof rawSafeMessage === "string"
      ? rawSafeMessage.slice(0, MAX_HEALTH_MESSAGE_LENGTH)
      : null;

  return {
    healthy,
    status: normalizedStatus,
    checkedAt: normalizedCheckedAt,
    errorCode: normalizedErrorCode,
    message: safeMessage,
  };
}

/**
 * Client-safe normalizer for revokeToken().
 */
function normalizeRevokeResult(payload, { platform = null } = {}) {
  assertPlainObjectPayload(payload, {
    code: ERROR_CODES.VALIDATION_ERROR,
    message: "Token revocation payload must be a non-null object",
    platform,
  });

  const { revoked = false, supported = false } = payload;

  return {
    revoked: Boolean(revoked),
    supported: Boolean(supported),
  };
}

/**
 * Validates and normalizes a multi-platform publishing payload against a
 * platform's capability descriptor. Compatible with M4 signed media URLs
 * while rejecting embedded credentials and OAuth secret query parameters.
 */
function validatePublishPayload(
  payload,
  capabilities,
  { now = () => Date.now() } = {}
) {
  const normalizedCapabilities = createPlatformCapabilities(capabilities);
  const platform = normalizedCapabilities.platform;
  const pubCaps = normalizedCapabilities.publishing;

  if (pubCaps.supportsPublishing === false) {
    throw new IntegrationError({
      code: ERROR_CODES.CAPABILITY_NOT_SUPPORTED,
      message: "Publishing is not supported by this platform",
      platform,
    });
  }

  assertPlainObjectPayload(payload, {
    code: ERROR_CODES.VALIDATION_ERROR,
    message: "Publish payload must be a non-null object",
    platform,
  });

  if (hasPrototypePollutionKey(payload)) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "Publish payload contains forbidden property names",
      platform,
    });
  }

  const rawText = payload.text === undefined ? "" : payload.text;
  if (typeof rawText !== "string") {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "Publish text must be a string",
      platform,
    });
  }
  const text = rawText.trim();

  const rawMedia = payload.media === undefined ? [] : payload.media;
  if (!Array.isArray(rawMedia)) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "Publish media must be an array",
      platform,
    });
  }

  if (
    pubCaps.maxMediaCount !== null &&
    rawMedia.length > pubCaps.maxMediaCount
  ) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "Publish media exceeds platform attachment limit",
      platform,
    });
  }

  const media = rawMedia.map((item) => {
    assertPlainObjectPayload(item, {
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "Media attachment must be a non-null object",
      platform,
    });

    if (hasPrototypePollutionKey(item)) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "Media attachment contains forbidden property names",
        platform,
      });
    }

    const url = parseSafeHttpUrl(item.url, "Media URL", platform);

    if (typeof item.mimeType !== "string" || item.mimeType.trim().length === 0) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "Media attachment mimeType is required",
        platform,
      });
    }

    const mimeType = item.mimeType.trim().toLowerCase();

    if (
      pubCaps.supportedMediaTypes.length === 0 ||
      !pubCaps.supportedMediaTypes.includes(mimeType)
    ) {
      throw new IntegrationError({
        code: ERROR_CODES.CAPABILITY_NOT_SUPPORTED,
        message: "Media MIME type is not supported by this platform",
        platform,
      });
    }

    let size = null;
    if (item.size !== undefined && item.size !== null) {
      if (!Number.isInteger(item.size) || item.size <= 0) {
        throw new IntegrationError({
          code: ERROR_CODES.VALIDATION_ERROR,
          message: "Media size must be a positive integer",
          platform,
        });
      }
      size = item.size;
    }

    let altText = null;
    if (item.altText !== undefined && item.altText !== null) {
      if (
        typeof item.altText !== "string" ||
        item.altText.trim().length > MAX_ALT_TEXT_LENGTH
      ) {
        throw new IntegrationError({
          code: ERROR_CODES.VALIDATION_ERROR,
          message: "Media altText is invalid",
          platform,
        });
      }
      altText = item.altText.trim().length > 0 ? item.altText.trim() : null;
    }

    let width = null;
    if (item.width !== undefined && item.width !== null) {
      if (!Number.isInteger(item.width) || item.width <= 0) {
        throw new IntegrationError({
          code: ERROR_CODES.VALIDATION_ERROR,
          message: "Media width must be a positive integer",
          platform,
        });
      }
      width = item.width;
    }

    let height = null;
    if (item.height !== undefined && item.height !== null) {
      if (!Number.isInteger(item.height) || item.height <= 0) {
        throw new IntegrationError({
          code: ERROR_CODES.VALIDATION_ERROR,
          message: "Media height must be a positive integer",
          platform,
        });
      }
      height = item.height;
    }

    let durationSec = null;
    if (item.durationSec !== undefined && item.durationSec !== null) {
      if (
        typeof item.durationSec !== "number" ||
        !Number.isFinite(item.durationSec) ||
        item.durationSec < 0
      ) {
        throw new IntegrationError({
          code: ERROR_CODES.VALIDATION_ERROR,
          message: "Media durationSec must be a non-negative number",
          platform,
        });
      }
      durationSec = item.durationSec;
    }

    return {
      url,
      mimeType,
      size,
      altText,
      width,
      height,
      durationSec,
    };
  });

  let linkUrl = null;
  if (payload.linkUrl !== undefined && payload.linkUrl !== null) {
    linkUrl = parseSafeHttpUrl(payload.linkUrl, "Link URL", platform);
  }

  if (text.length === 0 && media.length === 0 && linkUrl === null) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "Publish payload must include text, media, or linkUrl",
      platform,
    });
  }

  if (
    media.length === 0 &&
    linkUrl === null &&
    pubCaps.supportsTextOnly === false
  ) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "Text-only posts are not supported by this platform",
      platform,
    });
  }

  if (pubCaps.maxTextLength !== null && text.length > pubCaps.maxTextLength) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "Publish text exceeds platform character limit",
      platform,
    });
  }

  let scheduledAt = null;
  if (payload.scheduledAt !== undefined && payload.scheduledAt !== null) {
    if (pubCaps.supportsScheduling !== true) {
      throw new IntegrationError({
        code: ERROR_CODES.CAPABILITY_NOT_SUPPORTED,
        message: "Native scheduling is not supported by this platform",
        platform,
      });
    }

    const parsedSchedule =
      payload.scheduledAt instanceof Date
        ? payload.scheduledAt
        : new Date(payload.scheduledAt);

    if (
      Number.isNaN(parsedSchedule.getTime()) ||
      parsedSchedule.getTime() <= now()
    ) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "scheduledAt must be a valid future timestamp",
        platform,
      });
    }

    scheduledAt = parsedSchedule;
  }

  return {
    text,
    media,
    linkUrl,
    scheduledAt,
  };
}

/**
 * Strictly validates and sanitizes a provider publishPost() response.
 * Allowlists only non-secret post metadata fields.
 */
function normalizePublishResult(payload, { platform = null } = {}) {
  assertPlainObjectPayload(payload, {
    code: ERROR_CODES.PROVIDER_ERROR,
    message: "Provider publish returned an invalid payload",
    platform,
  });

  const resolvedPlatform = normalizePlatformIdentifier(
    payload.platform !== undefined ? payload.platform : platform
  );

  if (
    platform !== null &&
    resolvedPlatform !== normalizePlatformIdentifier(platform)
  ) {
    throw new IntegrationError({
      code: ERROR_CODES.PROVIDER_ERROR,
      message: "Provider publish platform mismatch",
      platform: normalizePlatformIdentifier(platform),
    });
  }

  const {
    platformAccountId,
    platformPostId,
    postUrl = null,
    status = "published",
    publishedAt = null,
    scheduledAt = null,
    isMock = false,
  } = payload;

  if (
    typeof platformAccountId !== "string" ||
    platformAccountId.trim().length === 0
  ) {
    throw new IntegrationError({
      code: ERROR_CODES.PROVIDER_ERROR,
      message: "Provider publish did not return a valid platformAccountId",
      platform: resolvedPlatform,
    });
  }

  if (
    typeof platformPostId !== "string" ||
    platformPostId.trim().length === 0 ||
    platformPostId.trim().length > MAX_PLATFORM_POST_ID_LENGTH
  ) {
    throw new IntegrationError({
      code: ERROR_CODES.PROVIDER_ERROR,
      message: "Provider publish did not return a valid platformPostId",
      platform: resolvedPlatform,
    });
  }

  const normalizedStatus =
    typeof status === "string" ? status.trim().toLowerCase() : "";

  if (!ALLOWED_PUBLISH_STATUSES.includes(normalizedStatus)) {
    throw new IntegrationError({
      code: ERROR_CODES.PROVIDER_ERROR,
      message: "Provider publish returned an invalid status",
      platform: resolvedPlatform,
    });
  }

  let normalizedPostUrl = null;
  if (postUrl !== null && postUrl !== undefined) {
    normalizedPostUrl = parseSafeHttpUrl(postUrl, "Post URL", resolvedPlatform);
  }

  const normalizedPublishedAt =
    publishedAt !== null && publishedAt !== undefined
      ? normalizeExpiresAt(publishedAt, resolvedPlatform)
      : normalizedStatus === "published"
        ? new Date()
        : null;

  const normalizedScheduledAt =
    scheduledAt !== null && scheduledAt !== undefined
      ? normalizeExpiresAt(scheduledAt, resolvedPlatform)
      : null;

  if (normalizedStatus === "scheduled" && normalizedScheduledAt === null) {
    throw new IntegrationError({
      code: ERROR_CODES.PROVIDER_ERROR,
      message: "Scheduled publish result must include scheduledAt",
      platform: resolvedPlatform,
    });
  }

  if (typeof isMock !== "boolean") {
    throw new IntegrationError({
      code: ERROR_CODES.PROVIDER_ERROR,
      message: "Provider publish isMock must be a boolean",
      platform: resolvedPlatform,
    });
  }

  return {
    platform: resolvedPlatform,
    platformAccountId: platformAccountId.trim(),
    platformPostId: platformPostId.trim(),
    postUrl: normalizedPostUrl,
    status: normalizedStatus,
    publishedAt: normalizedPublishedAt,
    scheduledAt: normalizedScheduledAt,
    isMock,
  };
}

/**
 * Strictly validates and sanitizes a provider deletePublishedPost() response.
 */
function normalizeDeletePostResult(payload, { platform = null } = {}) {
  assertPlainObjectPayload(payload, {
    code: ERROR_CODES.PROVIDER_ERROR,
    message: "Provider post deletion returned an invalid payload",
    platform,
  });

  if (
    typeof payload.deleted !== "boolean" ||
    typeof payload.supported !== "boolean"
  ) {
    throw new IntegrationError({
      code: ERROR_CODES.PROVIDER_ERROR,
      message:
        "Provider post deletion result must include boolean deleted and supported flags",
      platform,
    });
  }

  return {
    deleted: payload.deleted,
    supported: payload.supported,
  };
}

class BasePlatformAdapter {
  constructor({ platform, requiredEnvVars = [] } = {}) {
    this.platform = normalizePlatformIdentifier(platform);
    this.requiredEnvVars = Object.freeze(
      Array.isArray(requiredEnvVars)
        ? requiredEnvVars
            .filter((name) => typeof name === "string" && name.trim().length > 0)
            .map((name) => name.trim())
        : []
    );
  }

  isConfigured(env = process.env) {
    return this.requiredEnvVars.every(
      (envName) =>
        typeof env?.[envName] === "string" && env[envName].trim().length > 0
    );
  }

  getPublishingCapabilities() {
    return this.getCapabilities().publishing;
  }
}

BasePlatformAdapter.prototype.getAuthorizationUrl = markAsPlaceholder(
  async function getAuthorizationUrl() {
    throw new IntegrationError({
      code: ERROR_CODES.INVALID_ADAPTER,
      message: "Adapter must implement getAuthorizationUrl()",
      platform: this.platform,
    });
  }
);

BasePlatformAdapter.prototype.exchangeCodeForTokens = markAsPlaceholder(
  async function exchangeCodeForTokens() {
    throw new IntegrationError({
      code: ERROR_CODES.INVALID_ADAPTER,
      message: "Adapter must implement exchangeCodeForTokens()",
      platform: this.platform,
    });
  }
);

BasePlatformAdapter.prototype.fetchAccountProfile = markAsPlaceholder(
  async function fetchAccountProfile() {
    throw new IntegrationError({
      code: ERROR_CODES.INVALID_ADAPTER,
      message: "Adapter must implement fetchAccountProfile()",
      platform: this.platform,
    });
  }
);

BasePlatformAdapter.prototype.checkHealth = markAsPlaceholder(
  async function checkHealth() {
    throw new IntegrationError({
      code: ERROR_CODES.INVALID_ADAPTER,
      message: "Adapter must implement checkHealth()",
      platform: this.platform,
    });
  }
);

BasePlatformAdapter.prototype.getCapabilities = markAsPlaceholder(
  function getCapabilities() {
    throw new IntegrationError({
      code: ERROR_CODES.INVALID_ADAPTER,
      message: "Adapter must implement getCapabilities()",
      platform: this.platform,
    });
  }
);

BasePlatformAdapter.prototype.refreshAccessToken = markAsPlaceholder(
  async function refreshAccessToken() {
    throw new IntegrationError({
      code: ERROR_CODES.CAPABILITY_NOT_SUPPORTED,
      message: "Token refresh is not supported by this platform",
      platform: this.platform,
    });
  }
);

BasePlatformAdapter.prototype.revokeToken = markAsPlaceholder(
  async function revokeToken() {
    throw new IntegrationError({
      code: ERROR_CODES.CAPABILITY_NOT_SUPPORTED,
      message: "Remote token revocation is not supported by this platform",
      platform: this.platform,
    });
  }
);

BasePlatformAdapter.prototype.publishPost = markAsPlaceholder(
  async function publishPost() {
    throw new IntegrationError({
      code: ERROR_CODES.CAPABILITY_NOT_SUPPORTED,
      message: "Publishing is not supported by this platform",
      platform: this.platform,
    });
  }
);

BasePlatformAdapter.prototype.deletePublishedPost = markAsPlaceholder(
  async function deletePublishedPost() {
    throw new IntegrationError({
      code: ERROR_CODES.CAPABILITY_NOT_SUPPORTED,
      message: "Deleting published posts is not supported by this platform",
      platform: this.platform,
    });
  }
);

function hasConcreteMethod(adapter, methodName) {
  const fn = adapter[methodName];
  return (
    typeof fn === "function" &&
    !isPlaceholderMethod(fn) &&
    fn !== BasePlatformAdapter.prototype[methodName]
  );
}

/**
 * Validates that an adapter satisfies the common platform adapter contract.
 * Inherited placeholder methods from BasePlatformAdapter are explicitly rejected
 * for mandatory methods and for optional methods advertised as supported.
 */
function validateAdapterContract(adapter) {
  if (!adapter || typeof adapter !== "object" || Array.isArray(adapter)) {
    throw new IntegrationError({
      code: ERROR_CODES.INVALID_ADAPTER,
      message: "Adapter must be a non-null object",
    });
  }

  const normalizedPlatform = normalizePlatformIdentifier(adapter.platform);

  for (const methodName of REQUIRED_ADAPTER_METHODS) {
    if (!hasConcreteMethod(adapter, methodName)) {
      throw new IntegrationError({
        code: ERROR_CODES.INVALID_ADAPTER,
        message: `Adapter for "${normalizedPlatform}" must implement concrete method "${methodName}()"`,
        platform: normalizedPlatform,
      });
    }
  }

  for (const methodName of OPTIONAL_ADAPTER_METHODS) {
    if (
      adapter[methodName] !== undefined &&
      typeof adapter[methodName] !== "function"
    ) {
      throw new IntegrationError({
        code: ERROR_CODES.INVALID_ADAPTER,
        message: `Optional adapter member "${methodName}" must be a function`,
        platform: normalizedPlatform,
      });
    }
  }

  const rawCapabilities = adapter.getCapabilities();
  validatePlatformCapabilities(rawCapabilities, normalizedPlatform);
  const capabilities = createPlatformCapabilities(rawCapabilities);

  if (
    capabilities.oauth.supportsRefreshToken &&
    !hasConcreteMethod(adapter, "refreshAccessToken")
  ) {
    throw new IntegrationError({
      code: ERROR_CODES.INVALID_ADAPTER,
      message: `Adapter for "${normalizedPlatform}" advertises refresh token support but does not implement concrete refreshAccessToken()`,
      platform: normalizedPlatform,
    });
  }

  if (
    capabilities.oauth.supportsTokenRevocation &&
    !hasConcreteMethod(adapter, "revokeToken")
  ) {
    throw new IntegrationError({
      code: ERROR_CODES.INVALID_ADAPTER,
      message: `Adapter for "${normalizedPlatform}" advertises token revocation support but does not implement concrete revokeToken()`,
      platform: normalizedPlatform,
    });
  }

  if (
    capabilities.publishing.supportsPublishing === true &&
    !hasConcreteMethod(adapter, "publishPost")
  ) {
    throw new IntegrationError({
      code: ERROR_CODES.INVALID_ADAPTER,
      message: `Adapter for "${normalizedPlatform}" advertises publishing support but does not implement concrete publishPost()`,
      platform: normalizedPlatform,
    });
  }

  if (
    capabilities.publishing.supportsDeletePost === true &&
    !hasConcreteMethod(adapter, "deletePublishedPost")
  ) {
    throw new IntegrationError({
      code: ERROR_CODES.INVALID_ADAPTER,
      message: `Adapter for "${normalizedPlatform}" advertises post deletion support but does not implement concrete deletePublishedPost()`,
      platform: normalizedPlatform,
    });
  }

  return {
    platform: normalizedPlatform,
    capabilities,
  };
}

module.exports = {
  REQUIRED_ADAPTER_METHODS,
  OPTIONAL_ADAPTER_METHODS,
  ALLOWED_PUBLISH_STATUSES,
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
};
