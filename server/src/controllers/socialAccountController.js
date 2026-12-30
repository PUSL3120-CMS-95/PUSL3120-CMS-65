const defaultSocialAccountService = require("../services/socialAccountService");
const {
  ERROR_CODES,
  IntegrationError,
} = require("../services/platforms/integrationError");

const SENSITIVE_RESPONSE_KEYS = new Set([
  "accessToken",
  "access_token",
  "refreshToken",
  "refresh_token",
  "encryptedAccessToken",
  "encryptedRefreshToken",
  "codeVerifier",
  "code_verifier",
  "encryptedCodeVerifier",
  "clientSecret",
  "client_secret",
]);

function isPlainObject(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }

  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function normalizeContextId(value) {
  if (value === null || value === undefined) {
    return null;
  }

  if (typeof value === "string") {
    const trimmed = value.trim();
    return trimmed.length > 0 ? trimmed : null;
  }

  if (
    typeof value === "object" &&
    !Array.isArray(value) &&
    typeof value.toHexString === "function"
  ) {
    const hex = value.toHexString();
    return typeof hex === "string" && hex.length > 0 ? hex : null;
  }

  return null;
}

function extractAuthContext(req) {
  const user = req?.user;
  if (!user || typeof user !== "object" || Array.isArray(user)) {
    return null;
  }

  const userId = normalizeContextId(user._id ?? user.id);
  const workspaceId = normalizeContextId(user.workspaceId);

  if (!userId || !workspaceId) {
    return null;
  }

  return { userId, workspaceId };
}

function getValidatedSection(req, section) {
  const validated = req?.validated;
  if (!isPlainObject(validated)) {
    return null;
  }

  const sectionData = validated[section];
  if (!isPlainObject(sectionData)) {
    return null;
  }

  return sectionData;
}

function stripSensitiveFields(value) {
  if (value === null || value === undefined) {
    return value;
  }

  if (value instanceof Date) {
    return value;
  }

  if (Array.isArray(value)) {
    return value.map((item) => stripSensitiveFields(item));
  }

  if (typeof value !== "object") {
    return value;
  }

  const source =
    typeof value.toJSON === "function" ? value.toJSON() : value;

  if (!source || typeof source !== "object" || Array.isArray(source)) {
    return stripSensitiveFields(source);
  }

  const sanitized = {};
  for (const [key, entry] of Object.entries(source)) {
    if (SENSITIVE_RESPONSE_KEYS.has(key)) {
      continue;
    }
    sanitized[key] = stripSensitiveFields(entry);
  }

  return sanitized;
}

function sendUnauthenticated(res) {
  return res.status(401).json({
    success: false,
    message: "Authentication required",
  });
}

function sendValidationError(res) {
  const err = new IntegrationError({ code: ERROR_CODES.VALIDATION_ERROR });
  return res.status(err.statusCode).json(err.toSafeJSON());
}

function handleControllerError(res, error) {
  if (error instanceof IntegrationError) {
    return res.status(error.statusCode).json(error.toSafeJSON());
  }

  return res.status(500).json({
    success: false,
    code: "INTERNAL_ERROR",
    message: "An unexpected error occurred",
  });
}

function createSocialAccountController({
  socialAccountService = defaultSocialAccountService,
} = {}) {
  if (!socialAccountService || typeof socialAccountService !== "object") {
    throw new Error("socialAccountService dependency is required");
  }

  async function listAvailablePlatforms(req, res) {
    const auth = extractAuthContext(req);
    if (!auth) {
      return sendUnauthenticated(res);
    }

    try {
      const platforms = await socialAccountService.listAvailablePlatforms();
      return res.status(200).json({
        success: true,
        data: stripSensitiveFields(platforms),
      });
    } catch (error) {
      return handleControllerError(res, error);
    }
  }

  async function listAccounts(req, res) {
    const auth = extractAuthContext(req);
    if (!auth) {
      return sendUnauthenticated(res);
    }

    const query = getValidatedSection(req, "query");
    if (!query) {
      return sendValidationError(res);
    }

    try {
      const accounts = await socialAccountService.listWorkspaceAccounts({
        workspaceId: auth.workspaceId,
        ...(query.platform !== undefined ? { platform: query.platform } : {}),
        ...(query.status !== undefined ? { status: query.status } : {}),
      });

      return res.status(200).json({
        success: true,
        data: stripSensitiveFields(accounts),
      });
    } catch (error) {
      return handleControllerError(res, error);
    }
  }

  async function getAccount(req, res) {
    const auth = extractAuthContext(req);
    if (!auth) {
      return sendUnauthenticated(res);
    }

    const params = getValidatedSection(req, "params");
    if (
      !params ||
      typeof params.accountId !== "string" ||
      params.accountId.length === 0
    ) {
      return sendValidationError(res);
    }

    try {
      const account = await socialAccountService.getWorkspaceAccount({
        workspaceId: auth.workspaceId,
        accountId: params.accountId,
      });

      return res.status(200).json({
        success: true,
        data: stripSensitiveFields(account),
      });
    } catch (error) {
      return handleControllerError(res, error);
    }
  }

  async function initiateConnection(req, res) {
    const auth = extractAuthContext(req);
    if (!auth) {
      return sendUnauthenticated(res);
    }

    const params = getValidatedSection(req, "params");
    const body = getValidatedSection(req, "body");

    if (
      !params ||
      typeof params.platform !== "string" ||
      params.platform.length === 0 ||
      !body
    ) {
      return sendValidationError(res);
    }

    try {
      const result = await socialAccountService.initiateConnection({
        userId: auth.userId,
        workspaceId: auth.workspaceId,
        platform: params.platform,
        ...(body.scopes !== undefined ? { scopes: body.scopes } : {}),
        ...(body.usePkce !== undefined ? { usePkce: body.usePkce } : {}),
      });

      return res.status(201).json({
        success: true,
        message: "OAuth connection initiated",
        data: {
          platform: result.platform,
          authorizationUrl: result.authorizationUrl,
          expiresAt: result.expiresAt,
          scopes: result.scopes,
          usesPkce: result.usesPkce,
        },
      });
    } catch (error) {
      return handleControllerError(res, error);
    }
  }

  async function handleOAuthCallback(req, res) {
    const params = getValidatedSection(req, "params");
    const query = getValidatedSection(req, "query");

    if (
      !params ||
      typeof params.platform !== "string" ||
      params.platform.length === 0 ||
      !query ||
      typeof query.state !== "string" ||
      query.state.length === 0
    ) {
      return sendValidationError(res);
    }

    const hasCode = typeof query.code === "string" && query.code.length > 0;
    const hasError = typeof query.error === "string" && query.error.length > 0;

    if (hasCode === hasError) {
      return sendValidationError(res);
    }

    try {
      const account = await socialAccountService.completeOAuthCallback({
        platform: params.platform,
        state: query.state,
        ...(hasCode ? { code: query.code } : {}),
        ...(hasError ? { error: query.error } : {}),
      });

      return res.status(200).json({
        success: true,
        message: "Social account connected successfully",
        data: stripSensitiveFields(account),
      });
    } catch (error) {
      return handleControllerError(res, error);
    }
  }

  async function refreshAccountToken(req, res) {
    const auth = extractAuthContext(req);
    if (!auth) {
      return sendUnauthenticated(res);
    }

    const params = getValidatedSection(req, "params");
    if (
      !params ||
      typeof params.accountId !== "string" ||
      params.accountId.length === 0
    ) {
      return sendValidationError(res);
    }

    try {
      const account = await socialAccountService.refreshAccountToken({
        workspaceId: auth.workspaceId,
        accountId: params.accountId,
      });

      return res.status(200).json({
        success: true,
        message: "Social account token refreshed",
        data: stripSensitiveFields(account),
      });
    } catch (error) {
      return handleControllerError(res, error);
    }
  }

  async function checkAccountHealth(req, res) {
    const auth = extractAuthContext(req);
    if (!auth) {
      return sendUnauthenticated(res);
    }

    const params = getValidatedSection(req, "params");
    if (
      !params ||
      typeof params.accountId !== "string" ||
      params.accountId.length === 0
    ) {
      return sendValidationError(res);
    }

    try {
      const result = await socialAccountService.checkAccountHealth({
        workspaceId: auth.workspaceId,
        accountId: params.accountId,
      });

      return res.status(200).json({
        success: true,
        data: {
          account: stripSensitiveFields(result.account),
          health: stripSensitiveFields(result.health),
        },
      });
    } catch (error) {
      return handleControllerError(res, error);
    }
  }

  async function disconnectAccount(req, res) {
    const auth = extractAuthContext(req);
    if (!auth) {
      return sendUnauthenticated(res);
    }

    const params = getValidatedSection(req, "params");
    if (
      !params ||
      typeof params.accountId !== "string" ||
      params.accountId.length === 0
    ) {
      return sendValidationError(res);
    }

    try {
      const result = await socialAccountService.disconnectAccount({
        workspaceId: auth.workspaceId,
        accountId: params.accountId,
      });

      return res.status(200).json({
        success: true,
        message: "Social account disconnected",
        data: {
          account: stripSensitiveFields(result.account),
          remoteRevoked: Boolean(result.remoteRevoked),
        },
      });
    } catch (error) {
      return handleControllerError(res, error);
    }
  }

  return Object.freeze({
    listAvailablePlatforms,
    listAccounts,
    getAccount,
    initiateConnection,
    handleOAuthCallback,
    refreshAccountToken,
    checkAccountHealth,
    disconnectAccount,
  });
}

const defaultSocialAccountController = createSocialAccountController();

module.exports = {
  createSocialAccountController,
  ...defaultSocialAccountController,
};
