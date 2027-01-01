const { z } = require("zod");
const SocialAccount = require("../models/SocialAccount");
const {
  SUPPORTED_PLATFORMS,
} = require("../services/platforms/platformCapabilities");
const {
  ERROR_CODES,
  IntegrationError,
} = require("../services/platforms/integrationError");

const ACCOUNT_STATUSES = SocialAccount.ACCOUNT_STATUSES;

const OBJECT_ID_REGEX = /^[0-9a-fA-F]{24}$/;
const OAUTH_STATE_REGEX = /^[0-9a-f]{64}$/;
const VISIBLE_ASCII_TOKEN_REGEX = /^[\x21-\x7E]+$/;
const RFC6749_SCOPE_TOKEN_REGEX = /^[\x21\x23-\x5B\x5D-\x7E]+$/;
const PKCE_CHALLENGE_REGEX = /^[A-Za-z0-9_-]{43,128}$/;
const CONTROL_CHAR_REGEX = /[\x00-\x1F\x7F]/;

const SANDBOX_CONSENT_DECISIONS = Object.freeze(["approve", "deny"]);

const MAX_SCOPES_COUNT = 25;
const MAX_SCOPE_LENGTH = 100;
const MAX_ACCOUNT_ID_LENGTH = 200;
const MAX_OAUTH_CODE_LENGTH = 2048;
const MAX_OAUTH_ERROR_LENGTH = 100;

const PROTOTYPE_POLLUTION_KEYS = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const FORBIDDEN_CALLBACK_PARAMS = Object.freeze([
  "redirectUri",
  "redirect_uri",
  "accountId",
  "account_id",
  "workspaceId",
  "workspace_id",
  "userId",
  "user_id",
  "codeVerifier",
  "code_verifier",
  "accessToken",
  "access_token",
  "refreshToken",
  "refresh_token",
  "clientSecret",
  "client_secret",
]);

const FORBIDDEN_CALLBACK_PARAM_SET = new Set(
  FORBIDDEN_CALLBACK_PARAMS.map((key) => key.toLowerCase())
);

function isPlainObject(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }

  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function hasPrototypePollutionKey(obj) {
  return Object.keys(obj).some((key) => PROTOTYPE_POLLUTION_KEYS.has(key));
}

const platformSchema = z
  .string()
  .transform((value) => value.trim().toLowerCase())
  .pipe(z.enum(SUPPORTED_PLATFORMS));

const objectIdSchema = z.string().regex(OBJECT_ID_REGEX);

const accountStatusSchema = z
  .string()
  .transform((value) => value.trim().toLowerCase())
  .pipe(z.enum(ACCOUNT_STATUSES));

const scopeItemSchema = z
  .string()
  .transform((value) => value.trim())
  .refine(
    (value) =>
      value.length >= 1 &&
      value.length <= MAX_SCOPE_LENGTH &&
      VISIBLE_ASCII_TOKEN_REGEX.test(value),
    { message: "Invalid scope item" }
  );

const scopesArraySchema = z
  .array(scopeItemSchema)
  .min(1)
  .max(MAX_SCOPES_COUNT)
  .transform((scopes) => [...new Set(scopes)]);

const oauthStateSchema = z.string().regex(OAUTH_STATE_REGEX);

const oauthCodeSchema = z
  .string()
  .transform((value) => value.trim())
  .refine(
    (value) =>
      value.length >= 1 &&
      value.length <= MAX_OAUTH_CODE_LENGTH &&
      VISIBLE_ASCII_TOKEN_REGEX.test(value),
    { message: "Invalid authorization code" }
  );

const oauthErrorSchema = z
  .string()
  .transform((value) => value.trim())
  .refine(
    (value) =>
      value.length >= 1 &&
      value.length <= MAX_OAUTH_ERROR_LENGTH &&
      VISIBLE_ASCII_TOKEN_REGEX.test(value),
    { message: "Invalid OAuth error" }
  );

const platformParamSchema = z.strictObject({
  platform: platformSchema,
});

const accountIdParamSchema = z.strictObject({
  accountId: objectIdSchema,
});

const listAccountsQuerySchema = z.strictObject({
  platform: platformSchema.optional(),
  status: accountStatusSchema.optional(),
});

const connectBodySchema = z.strictObject({
  scopes: scopesArraySchema.optional(),
  usePkce: z.boolean().optional(),
});

const strictRedirectUriSchema = z
  .string()
  .transform((value, ctx) => {
    if (CONTROL_CHAR_REGEX.test(value)) {
      ctx.addIssue({
        code: "custom",
        message: "Invalid redirect URI",
      });
      return z.NEVER;
    }

    const trimmed = value.trim();
    if (
      trimmed.length === 0 ||
      /\s/.test(trimmed) ||
      trimmed.includes("\\") ||
      trimmed.includes("?") ||
      trimmed.includes("#")
    ) {
      ctx.addIssue({
        code: "custom",
        message: "Invalid redirect URI",
      });
      return z.NEVER;
    }

    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch {
      ctx.addIssue({
        code: "custom",
        message: "Invalid redirect URI",
      });
      return z.NEVER;
    }

    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      ctx.addIssue({
        code: "custom",
        message: "Redirect URI must use http or https",
      });
      return z.NEVER;
    }

    if (parsed.username.length > 0 || parsed.password.length > 0) {
      ctx.addIssue({
        code: "custom",
        message: "Redirect URI must not contain embedded credentials",
      });
      return z.NEVER;
    }

    if (parsed.search.length > 0 || parsed.hash.length > 0) {
      ctx.addIssue({
        code: "custom",
        message: "Redirect URI must not contain query parameters or fragments",
      });
      return z.NEVER;
    }

    return parsed.toString();
  });

const sandboxConsentDecisionSchema = z
  .string()
  .transform((value) => value.trim().toLowerCase())
  .pipe(z.enum(SANDBOX_CONSENT_DECISIONS));

const sandboxAccountIdSchema = z
  .string()
  .refine((value) => !CONTROL_CHAR_REGEX.test(value), {
    message: "Invalid sandbox accountId",
  })
  .transform((value) => value.trim())
  .refine(
    (value) => value.length >= 1 && value.length <= MAX_ACCOUNT_ID_LENGTH,
    { message: "Invalid sandbox accountId" }
  );

const sandboxScopeItemSchema = z
  .string()
  .refine(
    (value) =>
      value.length >= 1 &&
      value.length <= MAX_SCOPE_LENGTH &&
      !CONTROL_CHAR_REGEX.test(value) &&
      RFC6749_SCOPE_TOKEN_REGEX.test(value),
    { message: "Invalid OAuth scope token" }
  );

const sandboxScopesArraySchema = z
  .array(sandboxScopeItemSchema)
  .min(1)
  .max(MAX_SCOPES_COUNT)
  .refine((scopes) => new Set(scopes).size === scopes.length, {
    message: "Duplicate OAuth scope tokens are not allowed",
  });

const pkceChallengeSchema = z.string().regex(PKCE_CHALLENGE_REGEX);

const sandboxAuthorizeContextQuerySchema = z.strictObject({
  state: oauthStateSchema,
  redirectUri: strictRedirectUriSchema,
});

const sandboxAuthorizeBodySchema = z
  .strictObject({
    state: oauthStateSchema,
    redirectUri: strictRedirectUriSchema,
    decision: sandboxConsentDecisionSchema,
    accountId: sandboxAccountIdSchema.optional(),
    scopes: sandboxScopesArraySchema.optional(),
    codeChallenge: pkceChallengeSchema.optional(),
    codeChallengeMethod: z.literal("S256").optional(),
  })
  .superRefine((data, ctx) => {
    if (
      data.codeChallengeMethod !== undefined &&
      data.codeChallenge === undefined
    ) {
      ctx.addIssue({
        code: "custom",
        path: ["codeChallenge"],
        message: "codeChallenge is required when codeChallengeMethod is set",
      });
    }
  });

const rawOAuthCallbackQuerySchema = z
  .object({
    state: oauthStateSchema,
    code: oauthCodeSchema.optional(),
    error: oauthErrorSchema.optional(),
  })
  .superRefine((data, ctx) => {
    const hasCode = data.code !== undefined;
    const hasError = data.error !== undefined;

    if (hasCode === hasError) {
      ctx.addIssue({
        code: "custom",
        path: hasCode ? ["code"] : ["code"],
        message: "Callback must include either code or error, but not both",
      });
    }
  });

/**
 * Validates OAuth callback query parameters while:
 * 1. Rejecting non-plain objects and prototype-pollution keys.
 * 2. Explicitly rejecting forbidden client/internal fields (redirectUri,
 *    accountId, workspaceId, userId, codeVerifier, tokens, secrets).
 * 3. Stripping harmless provider metadata (e.g. error_description, scope, iss)
 *    so only validated { state, code } or { state, error } reaches controllers.
 */
const oauthCallbackQuerySchema = z
  .unknown()
  .superRefine((input, ctx) => {
    if (!isPlainObject(input) || hasPrototypePollutionKey(input)) {
      ctx.addIssue({
        code: "custom",
        message: "Invalid callback query payload",
      });
      return;
    }

    const keys = Object.keys(input);
    for (const key of keys) {
      if (FORBIDDEN_CALLBACK_PARAM_SET.has(key.toLowerCase())) {
        ctx.addIssue({
          code: "custom",
          path: [key],
          message: "Forbidden callback parameter",
        });
        return;
      }
    }
  })
  .pipe(rawOAuthCallbackQuerySchema)
  .transform((data) => {
    const sanitized = { state: data.state };
    if (data.code !== undefined) {
      sanitized.code = data.code;
    }
    if (data.error !== undefined) {
      sanitized.error = data.error;
    }
    return sanitized;
  });

function resolveValidationErrorCode(zodError, defaultErrorCode) {
  const issues = Array.isArray(zodError?.issues) ? zodError.issues : [];

  if (
    issues.length > 0 &&
    issues.every(
      (issue) =>
        Array.isArray(issue.path) &&
        issue.path.length === 1 &&
        issue.path[0] === "platform" &&
        issue.code !== "unrecognized_keys"
    )
  ) {
    return ERROR_CODES.UNSUPPORTED_PLATFORM;
  }

  return defaultErrorCode;
}

function createValidationMiddleware(
  schema,
  {
    source = "body",
    errorCode = ERROR_CODES.VALIDATION_ERROR,
    defaultEmptyObject = false,
  } = {}
) {
  if (!["params", "query", "body"].includes(source)) {
    throw new Error(`Unsupported validation source: ${source}`);
  }

  return function validateRequest(req, res, next) {
    let rawInput = req?.[source];

    if (rawInput === undefined && defaultEmptyObject) {
      rawInput = {};
    }

    if (!isPlainObject(rawInput) || hasPrototypePollutionKey(rawInput)) {
      const err = new IntegrationError({ code: errorCode });
      return res.status(err.statusCode).json(err.toSafeJSON());
    }

    const parsed = schema.safeParse(rawInput);

    if (!parsed.success) {
      const resolvedCode = resolveValidationErrorCode(parsed.error, errorCode);
      const err = new IntegrationError({ code: resolvedCode });
      return res.status(err.statusCode).json(err.toSafeJSON());
    }

    if (!req.validated || typeof req.validated !== "object") {
      req.validated = {};
    }

    if (source === "params") {
      req.validated.params = {
        ...(req.validated.params || {}),
        ...parsed.data,
      };
      req.params = {
        ...req.params,
        ...parsed.data,
      };
    } else if (source === "body") {
      req.validated.body = parsed.data;
      req.body = parsed.data;
    } else {
      // Express 5 defines req.query as a read-only getter; expose parsed
      // query values cleanly on req.validated.query without mutating req.query.
      req.validated.query = parsed.data;
    }

    return next();
  };
}

const validatePlatformParam = createValidationMiddleware(platformParamSchema, {
  source: "params",
});

const validateAccountIdParam = createValidationMiddleware(
  accountIdParamSchema,
  {
    source: "params",
  }
);

const validateListAccountsQuery = createValidationMiddleware(
  listAccountsQuerySchema,
  {
    source: "query",
  }
);

const validateConnectBody = createValidationMiddleware(connectBodySchema, {
  source: "body",
  defaultEmptyObject: true,
});

const validateOAuthCallbackQuery = createValidationMiddleware(
  oauthCallbackQuerySchema,
  {
    source: "query",
  }
);

const validateSandboxAuthorizeContextQuery = createValidationMiddleware(
  sandboxAuthorizeContextQuerySchema,
  {
    source: "query",
  }
);

const validateSandboxAuthorizeBody = createValidationMiddleware(
  sandboxAuthorizeBodySchema,
  {
    source: "body",
  }
);

module.exports = {
  SUPPORTED_PLATFORMS,
  ACCOUNT_STATUSES,
  SANDBOX_CONSENT_DECISIONS,
  OBJECT_ID_REGEX,
  OAUTH_STATE_REGEX,
  RFC6749_SCOPE_TOKEN_REGEX,
  PKCE_CHALLENGE_REGEX,
  MAX_SCOPES_COUNT,
  MAX_SCOPE_LENGTH,
  MAX_ACCOUNT_ID_LENGTH,
  MAX_OAUTH_CODE_LENGTH,
  MAX_OAUTH_ERROR_LENGTH,
  FORBIDDEN_CALLBACK_PARAMS,
  platformSchema,
  objectIdSchema,
  accountStatusSchema,
  platformParamSchema,
  accountIdParamSchema,
  listAccountsQuerySchema,
  connectBodySchema,
  oauthCallbackQuerySchema,
  strictRedirectUriSchema,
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
};
