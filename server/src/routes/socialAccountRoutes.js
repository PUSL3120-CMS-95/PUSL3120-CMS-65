const express = require("express");
const { rateLimit } = require("express-rate-limit");
const defaultSocialAccountController = require("../controllers/socialAccountController");
const defaultSocialAccountValidator = require("../validators/socialAccountValidator");
const { ERROR_CODES } = require("../services/platforms/integrationError");

const AUTHORIZED_VIEW_ROLES = Object.freeze([
  "admin",
  "editor",
  "reviewer",
  "viewer",
]);

const ADMIN_ONLY_ROLES = Object.freeze(["admin"]);

const REQUIRED_CONTROLLER_HANDLERS = Object.freeze([
  "listAvailablePlatforms",
  "listAccounts",
  "getAccount",
  "initiateConnection",
  "getSandboxAuthorizeContext",
  "authorizeSandboxConnection",
  "handleOAuthCallback",
  "refreshAccountToken",
  "checkAccountHealth",
  "disconnectAccount",
]);

const REQUIRED_VALIDATORS = Object.freeze([
  "validatePlatformParam",
  "validateAccountIdParam",
  "validateListAccountsQuery",
  "validateConnectBody",
  "validateOAuthCallbackQuery",
  "validateSandboxAuthorizeContextQuery",
  "validateSandboxAuthorizeBody",
]);

function tryLoadOptionalM1Middleware(modulePath, exportName) {
  let resolvedPath;
  try {
    resolvedPath = require.resolve(modulePath);
  } catch (error) {
    if (error && error.code === "MODULE_NOT_FOUND") {
      return null;
    }
    throw error;
  }

  const loaded = require(resolvedPath);
  return typeof loaded?.[exportName] === "function"
    ? loaded[exportName]
    : null;
}

function createFailClosedMiddleware(message) {
  return function failClosedSecurityGuard(req, res) {
    return res.status(503).json({
      success: false,
      code: "SERVICE_UNAVAILABLE",
      message,
    });
  };
}

function createConnectRateLimiter({
  windowMs = 15 * 60 * 1000,
  limit = 30,
} = {}) {
  return rateLimit({
    windowMs,
    limit,
    standardHeaders: "draft-7",
    legacyHeaders: false,
    message: {
      success: false,
      code: ERROR_CODES.RATE_LIMITED,
      message: "Too many OAuth connection requests. Please try again later.",
    },
  });
}

function createCallbackRateLimiter({
  windowMs = 15 * 60 * 1000,
  limit = 60,
} = {}) {
  return rateLimit({
    windowMs,
    limit,
    standardHeaders: "draft-7",
    legacyHeaders: false,
    message: {
      success: false,
      code: ERROR_CODES.RATE_LIMITED,
      message: "Too many OAuth callback requests. Please try again later.",
    },
  });
}

function createSandboxAuthorizeRateLimiter({
  windowMs = 15 * 60 * 1000,
  limit = 60,
} = {}) {
  return rateLimit({
    windowMs,
    limit,
    standardHeaders: "draft-7",
    legacyHeaders: false,
    message: {
      success: false,
      code: ERROR_CODES.RATE_LIMITED,
      message:
        "Too many Sandbox authorization requests. Please try again later.",
    },
  });
}

function resolveRoleGuard(authorizeRoles, roles) {
  if (typeof authorizeRoles !== "function") {
    return createFailClosedMiddleware(
      "Authorization middleware is not configured"
    );
  }

  try {
    const guard = authorizeRoles(...roles);
    if (typeof guard !== "function") {
      return createFailClosedMiddleware(
        "Authorization middleware is not configured"
      );
    }
    return guard;
  } catch {
    return createFailClosedMiddleware(
      "Authorization middleware is not configured"
    );
  }
}

function resolveValidator(validators, name) {
  const middleware =
    validators && typeof validators === "object" ? validators[name] : null;

  if (typeof middleware !== "function") {
    return createFailClosedMiddleware(
      "Validation middleware is not configured"
    );
  }

  return middleware;
}

function resolveControllerHandler(controller, name) {
  const handler =
    controller && typeof controller === "object" ? controller[name] : null;

  if (typeof handler !== "function") {
    return createFailClosedMiddleware(
      "Social account controller is not configured"
    );
  }

  return handler;
}

function resolveRateLimiter(providedLimiter, createDefaultLimiter) {
  if (providedLimiter === undefined) {
    return createDefaultLimiter();
  }

  if (typeof providedLimiter !== "function") {
    return createFailClosedMiddleware(
      "Rate limiting middleware is not configured"
    );
  }

  return providedLimiter;
}

function createSocialAccountRouter(options = {}) {
  const hasAuthenticateOption = Object.prototype.hasOwnProperty.call(
    options,
    "authenticate"
  );
  const hasAuthorizeRolesOption = Object.prototype.hasOwnProperty.call(
    options,
    "authorizeRoles"
  );
  const hasControllerOption = Object.prototype.hasOwnProperty.call(
    options,
    "controller"
  );
  const hasValidatorsOption = Object.prototype.hasOwnProperty.call(
    options,
    "validators"
  );

  const controller = hasControllerOption
    ? options.controller
    : defaultSocialAccountController;
  const validators = hasValidatorsOption
    ? options.validators
    : defaultSocialAccountValidator;

  const authenticate = hasAuthenticateOption
    ? options.authenticate
    : tryLoadOptionalM1Middleware("../middleware/authMiddleware", "authenticate");

  const authorizeRoles = hasAuthorizeRolesOption
    ? options.authorizeRoles
    : tryLoadOptionalM1Middleware(
        "../middleware/roleMiddleware",
        "authorizeRoles"
      );

  const authGuard =
    typeof authenticate === "function"
      ? authenticate
      : createFailClosedMiddleware(
          "Authentication middleware is not configured"
        );

  const viewRoleGuard = resolveRoleGuard(authorizeRoles, AUTHORIZED_VIEW_ROLES);
  const adminRoleGuard = resolveRoleGuard(authorizeRoles, ADMIN_ONLY_ROLES);

  const connectLimiter = resolveRateLimiter(
    options.connectRateLimiter,
    createConnectRateLimiter
  );
  const callbackLimiter = resolveRateLimiter(
    options.callbackRateLimiter,
    createCallbackRateLimiter
  );
  const sandboxAuthorizeLimiter = resolveRateLimiter(
    options.sandboxAuthorizeRateLimiter,
    createSandboxAuthorizeRateLimiter
  );

  const validatePlatformParam = resolveValidator(
    validators,
    "validatePlatformParam"
  );
  const validateAccountIdParam = resolveValidator(
    validators,
    "validateAccountIdParam"
  );
  const validateListAccountsQuery = resolveValidator(
    validators,
    "validateListAccountsQuery"
  );
  const validateConnectBody = resolveValidator(
    validators,
    "validateConnectBody"
  );
  const validateOAuthCallbackQuery = resolveValidator(
    validators,
    "validateOAuthCallbackQuery"
  );
  const validateSandboxAuthorizeContextQuery = resolveValidator(
    validators,
    "validateSandboxAuthorizeContextQuery"
  );
  const validateSandboxAuthorizeBody = resolveValidator(
    validators,
    "validateSandboxAuthorizeBody"
  );

  const listAvailablePlatforms = resolveControllerHandler(
    controller,
    "listAvailablePlatforms"
  );
  const listAccounts = resolveControllerHandler(controller, "listAccounts");
  const getAccount = resolveControllerHandler(controller, "getAccount");
  const initiateConnection = resolveControllerHandler(
    controller,
    "initiateConnection"
  );
  const getSandboxAuthorizeContext = resolveControllerHandler(
    controller,
    "getSandboxAuthorizeContext"
  );
  const authorizeSandboxConnection = resolveControllerHandler(
    controller,
    "authorizeSandboxConnection"
  );
  const handleOAuthCallback = resolveControllerHandler(
    controller,
    "handleOAuthCallback"
  );
  const refreshAccountToken = resolveControllerHandler(
    controller,
    "refreshAccountToken"
  );
  const checkAccountHealth = resolveControllerHandler(
    controller,
    "checkAccountHealth"
  );
  const disconnectAccount = resolveControllerHandler(
    controller,
    "disconnectAccount"
  );

  const router = express.Router();

  // 1. Static read routes registered BEFORE parameterized /:accountId routes
  router.get("/platforms", authGuard, viewRoleGuard, listAvailablePlatforms);

  router.get(
    "/",
    authGuard,
    viewRoleGuard,
    validateListAccountsQuery,
    listAccounts
  );

  // 1b. Static Sandbox browser OAuth consent routes (Admin only, before parameterized routes)
  router.get(
    "/sandbox/authorize",
    authGuard,
    adminRoleGuard,
    sandboxAuthorizeLimiter,
    validateSandboxAuthorizeContextQuery,
    getSandboxAuthorizeContext
  );

  router.post(
    "/sandbox/authorize",
    authGuard,
    adminRoleGuard,
    sandboxAuthorizeLimiter,
    validateSandboxAuthorizeBody,
    authorizeSandboxConnection
  );

  // 2. OAuth callback (no JWT middleware; authenticated via atomic OAuthState)
  router.get(
    "/:platform/callback",
    callbackLimiter,
    validatePlatformParam,
    validateOAuthCallbackQuery,
    handleOAuthCallback
  );

  // 3. OAuth connection initiation (Admin only)
  router.post(
    "/:platform/connect",
    authGuard,
    adminRoleGuard,
    connectLimiter,
    validatePlatformParam,
    validateConnectBody,
    initiateConnection
  );

  // 4. Account-specific Admin management actions
  router.post(
    "/:accountId/refresh",
    authGuard,
    adminRoleGuard,
    validateAccountIdParam,
    refreshAccountToken
  );

  router.get(
    "/:accountId/health",
    authGuard,
    adminRoleGuard,
    validateAccountIdParam,
    checkAccountHealth
  );

  // 5. Parameterized single-account routes registered last
  router.get(
    "/:accountId",
    authGuard,
    viewRoleGuard,
    validateAccountIdParam,
    getAccount
  );

  router.delete(
    "/:accountId",
    authGuard,
    adminRoleGuard,
    validateAccountIdParam,
    disconnectAccount
  );

  return router;
}

const defaultSocialAccountRouter = createSocialAccountRouter();

module.exports = {
  AUTHORIZED_VIEW_ROLES,
  ADMIN_ONLY_ROLES,
  REQUIRED_CONTROLLER_HANDLERS,
  REQUIRED_VALIDATORS,
  createConnectRateLimiter,
  createCallbackRateLimiter,
  createSandboxAuthorizeRateLimiter,
  createSocialAccountRouter,
  defaultSocialAccountRouter,
};
