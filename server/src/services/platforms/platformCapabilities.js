const { ERROR_CODES, IntegrationError } = require("./integrationError");

const SUPPORTED_PLATFORMS = Object.freeze([
  "facebook",
  "instagram",
  "tiktok",
  "x",
  "linkedin",
  "sandbox",
]);

function deepFreeze(value) {
  if (value === null || typeof value !== "object" || Object.isFrozen(value)) {
    return value;
  }

  if (Array.isArray(value)) {
    value.forEach((item) => deepFreeze(item));
    return Object.freeze(value);
  }

  Object.keys(value).forEach((key) => {
    deepFreeze(value[key]);
  });

  return Object.freeze(value);
}

function normalizePlatformIdentifier(platform) {
  if (typeof platform !== "string" || platform.trim().length === 0) {
    throw new IntegrationError({
      code: ERROR_CODES.UNSUPPORTED_PLATFORM,
      message: "Platform identifier is required",
      platform: null,
    });
  }

  const normalized = platform.trim().toLowerCase();

  if (!SUPPORTED_PLATFORMS.includes(normalized)) {
    throw new IntegrationError({
      code: ERROR_CODES.UNSUPPORTED_PLATFORM,
      message: "Unsupported social platform",
      platform: null,
    });
  }

  return normalized;
}

function assertBoolean(value, fieldPath, platform) {
  if (typeof value !== "boolean") {
    throw new IntegrationError({
      code: ERROR_CODES.INVALID_CAPABILITIES,
      message: `Capability field "${fieldPath}" must be a boolean`,
      platform,
    });
  }
}

function validatePlatformCapabilities(capabilities, expectedPlatform = null) {
  if (
    !capabilities ||
    typeof capabilities !== "object" ||
    Array.isArray(capabilities)
  ) {
    throw new IntegrationError({
      code: ERROR_CODES.INVALID_CAPABILITIES,
      message: "Capabilities must be a non-null object",
      platform: expectedPlatform,
    });
  }

  const normalizedPlatform = normalizePlatformIdentifier(capabilities.platform);

  if (expectedPlatform !== null) {
    const normalizedExpected = normalizePlatformIdentifier(expectedPlatform);
    if (normalizedPlatform !== normalizedExpected) {
      throw new IntegrationError({
        code: ERROR_CODES.INVALID_CAPABILITIES,
        message: "Capabilities platform does not match adapter platform",
        platform: normalizedExpected,
      });
    }
  }

  if (
    typeof capabilities.displayName !== "string" ||
    capabilities.displayName.trim().length === 0
  ) {
    throw new IntegrationError({
      code: ERROR_CODES.INVALID_CAPABILITIES,
      message: 'Capability field "displayName" must be a non-empty string',
      platform: normalizedPlatform,
    });
  }

  assertBoolean(capabilities.isSandbox, "isSandbox", normalizedPlatform);

  if (
    !capabilities.oauth ||
    typeof capabilities.oauth !== "object" ||
    Array.isArray(capabilities.oauth)
  ) {
    throw new IntegrationError({
      code: ERROR_CODES.INVALID_CAPABILITIES,
      message: 'Capability section "oauth" must be an object',
      platform: normalizedPlatform,
    });
  }

  assertBoolean(
    capabilities.oauth.requiresPkce,
    "oauth.requiresPkce",
    normalizedPlatform
  );
  assertBoolean(
    capabilities.oauth.supportsRefreshToken,
    "oauth.supportsRefreshToken",
    normalizedPlatform
  );
  assertBoolean(
    capabilities.oauth.supportsTokenRevocation,
    "oauth.supportsTokenRevocation",
    normalizedPlatform
  );
  assertBoolean(
    capabilities.oauth.supportsMultipleAccounts,
    "oauth.supportsMultipleAccounts",
    normalizedPlatform
  );

  if (
    !capabilities.health ||
    typeof capabilities.health !== "object" ||
    Array.isArray(capabilities.health)
  ) {
    throw new IntegrationError({
      code: ERROR_CODES.INVALID_CAPABILITIES,
      message: 'Capability section "health" must be an object',
      platform: normalizedPlatform,
    });
  }

  assertBoolean(
    capabilities.health.supportsHealthCheck,
    "health.supportsHealthCheck",
    normalizedPlatform
  );

  if (
    !capabilities.publishing ||
    typeof capabilities.publishing !== "object" ||
    Array.isArray(capabilities.publishing)
  ) {
    throw new IntegrationError({
      code: ERROR_CODES.INVALID_CAPABILITIES,
      message: 'Capability section "publishing" must be an object',
      platform: normalizedPlatform,
    });
  }

  const {
    supportsPublishing,
    supportsTextOnly,
    maxTextLength,
    supportedMediaTypes,
    maxMediaCount,
    supportsScheduling,
    supportsDeletePost,
  } = capabilities.publishing;

  if (
    supportsPublishing !== undefined &&
    supportsPublishing !== null &&
    typeof supportsPublishing !== "boolean"
  ) {
    throw new IntegrationError({
      code: ERROR_CODES.INVALID_CAPABILITIES,
      message:
        'Capability field "publishing.supportsPublishing" must be null or a boolean',
      platform: normalizedPlatform,
    });
  }

  if (
    supportsTextOnly !== undefined &&
    supportsTextOnly !== null &&
    typeof supportsTextOnly !== "boolean"
  ) {
    throw new IntegrationError({
      code: ERROR_CODES.INVALID_CAPABILITIES,
      message:
        'Capability field "publishing.supportsTextOnly" must be null or a boolean',
      platform: normalizedPlatform,
    });
  }

  if (
    maxTextLength !== null &&
    (!Number.isInteger(maxTextLength) || maxTextLength <= 0)
  ) {
    throw new IntegrationError({
      code: ERROR_CODES.INVALID_CAPABILITIES,
      message:
        'Capability field "publishing.maxTextLength" must be null or a positive integer',
      platform: normalizedPlatform,
    });
  }

  if (
    !Array.isArray(supportedMediaTypes) ||
    supportedMediaTypes.some(
      (item) => typeof item !== "string" || item.trim().length === 0
    )
  ) {
    throw new IntegrationError({
      code: ERROR_CODES.INVALID_CAPABILITIES,
      message:
        'Capability field "publishing.supportedMediaTypes" must be an array of non-empty strings',
      platform: normalizedPlatform,
    });
  }

  if (
    maxMediaCount !== undefined &&
    maxMediaCount !== null &&
    (!Number.isInteger(maxMediaCount) || maxMediaCount <= 0)
  ) {
    throw new IntegrationError({
      code: ERROR_CODES.INVALID_CAPABILITIES,
      message:
        'Capability field "publishing.maxMediaCount" must be null or a positive integer',
      platform: normalizedPlatform,
    });
  }

  if (supportsScheduling !== null && typeof supportsScheduling !== "boolean") {
    throw new IntegrationError({
      code: ERROR_CODES.INVALID_CAPABILITIES,
      message:
        'Capability field "publishing.supportsScheduling" must be null or a boolean',
      platform: normalizedPlatform,
    });
  }

  if (
    supportsDeletePost !== undefined &&
    supportsDeletePost !== null &&
    typeof supportsDeletePost !== "boolean"
  ) {
    throw new IntegrationError({
      code: ERROR_CODES.INVALID_CAPABILITIES,
      message:
        'Capability field "publishing.supportsDeletePost" must be null or a boolean',
      platform: normalizedPlatform,
    });
  }

  return true;
}

/**
 * Builds, validates, and deep-freezes a platform capability descriptor.
 * Provider-specific publishing constraints default to unverified placeholders
 * (null / empty array) until verified against official provider documentation.
 */
function createPlatformCapabilities(definition = {}) {
  if (!definition || typeof definition !== "object" || Array.isArray(definition)) {
    throw new IntegrationError({
      code: ERROR_CODES.INVALID_CAPABILITIES,
      message: "Capability definition must be an object",
    });
  }

  const normalizedPlatform = normalizePlatformIdentifier(definition.platform);
  const oauthInput = definition.oauth;
  const healthInput = definition.health;
  const publishingInput =
    definition.publishing === undefined ? {} : definition.publishing;

  if (
    !publishingInput ||
    typeof publishingInput !== "object" ||
    Array.isArray(publishingInput)
  ) {
    throw new IntegrationError({
      code: ERROR_CODES.INVALID_CAPABILITIES,
      message: 'Capability section "publishing" must be an object',
      platform: normalizedPlatform,
    });
  }

  const normalizedMediaTypes = Array.isArray(publishingInput.supportedMediaTypes)
    ? [
        ...new Set(
          publishingInput.supportedMediaTypes.map((type) =>
            typeof type === "string" ? type.trim().toLowerCase() : type
          )
        ),
      ]
    : publishingInput.supportedMediaTypes === undefined
      ? []
      : publishingInput.supportedMediaTypes;

  const built = {
    platform: normalizedPlatform,
    displayName:
      typeof definition.displayName === "string"
        ? definition.displayName.trim()
        : definition.displayName,
    isSandbox: definition.isSandbox,
    oauth:
      oauthInput && typeof oauthInput === "object" && !Array.isArray(oauthInput)
        ? {
            requiresPkce: oauthInput.requiresPkce,
            supportsRefreshToken: oauthInput.supportsRefreshToken,
            supportsTokenRevocation: oauthInput.supportsTokenRevocation,
            supportsMultipleAccounts: oauthInput.supportsMultipleAccounts,
          }
        : oauthInput,
    health:
      healthInput &&
      typeof healthInput === "object" &&
      !Array.isArray(healthInput)
        ? {
            supportsHealthCheck: healthInput.supportsHealthCheck,
          }
        : healthInput,
    publishing: {
      supportsPublishing:
        publishingInput.supportsPublishing === undefined
          ? null
          : publishingInput.supportsPublishing,
      supportsTextOnly:
        publishingInput.supportsTextOnly === undefined
          ? null
          : publishingInput.supportsTextOnly,
      maxTextLength:
        publishingInput.maxTextLength === undefined
          ? null
          : publishingInput.maxTextLength,
      supportedMediaTypes: normalizedMediaTypes,
      maxMediaCount:
        publishingInput.maxMediaCount === undefined
          ? null
          : publishingInput.maxMediaCount,
      supportsScheduling:
        publishingInput.supportsScheduling === undefined
          ? null
          : publishingInput.supportsScheduling,
      supportsDeletePost:
        publishingInput.supportsDeletePost === undefined
          ? null
          : publishingInput.supportsDeletePost,
    },
  };

  validatePlatformCapabilities(built, normalizedPlatform);

  return deepFreeze(built);
}

module.exports = {
  SUPPORTED_PLATFORMS,
  deepFreeze,
  normalizePlatformIdentifier,
  validatePlatformCapabilities,
  createPlatformCapabilities,
};
