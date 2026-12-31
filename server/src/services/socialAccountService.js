const crypto = require("crypto");
const mongoose = require("mongoose");
const SocialAccount = require("../models/SocialAccount");
const oauthStateService = require("./oauthStateService");
const { defaultAdapterRegistry } = require("./platforms");
const {
  ERROR_CODES,
  SAFE_ERROR_MESSAGES,
  IntegrationError,
  normalizeProviderError,
} = require("./platforms/integrationError");
const {
  normalizePlatformIdentifier,
  createPlatformCapabilities,
} = require("./platforms/platformCapabilities");
const {
  validatePublishPayload,
  normalizeAuthorizationUrlResult,
  normalizeTokenExchangeResult,
  normalizeTokenRefreshResult,
  normalizeAccountProfileResult,
  normalizeHealthCheckResult,
  normalizePublishResult,
  normalizeDeletePostResult,
} = require("./platforms/baseAdapter");

const DEFAULT_DEV_CALLBACK_BASE_URL = "http://localhost:5000/api/social-accounts";
const DEFAULT_REFRESH_BUFFER_MS = 5 * 60 * 1000; // 5 minutes
const MAX_ACCOUNT_BATCH_SIZE = 100;
const MAX_PLATFORM_POST_ID_LENGTH = 256;
const MAX_SCOPES_COUNT = 25;
const MAX_SCOPE_LENGTH = 100;
const OBJECT_ID_HEX_REGEX = /^[0-9a-fA-F]{24}$/;
const CONTROL_CHAR_REGEX = /[\x00-\x1F\x7F]/;
const VISIBLE_ASCII_SCOPE_REGEX = /^[\x21\x23-\x5B\x5D-\x7E]+$/;
const PKCE_CHALLENGE_REGEX = /^[A-Za-z0-9_-]{43,128}$/;
const LOCAL_FALLBACK_ENVS = new Set(["development", "test"]);

function assertValidObjectId(value, fieldName, platform = null) {
  const isValid =
    value instanceof mongoose.Types.ObjectId ||
    (typeof value === "string" && OBJECT_ID_HEX_REGEX.test(value));

  if (!isValid || !mongoose.isValidObjectId(value)) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: `Invalid ${fieldName}`,
      platform,
    });
  }
}

function validateStrictCallbackUrl(rawUrl, platform) {
  if (typeof rawUrl !== "string" || rawUrl.trim().length === 0) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "OAuth callback URL must be a non-empty string",
      platform,
    });
  }

  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "OAuth callback URL is malformed",
      platform,
    });
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "OAuth callback URL must use http or https",
      platform,
    });
  }

  if (parsed.username.length > 0 || parsed.password.length > 0) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "OAuth callback URL must not include embedded credentials",
      platform,
    });
  }

  if (parsed.search.length > 0 || parsed.hash.length > 0) {
    throw new IntegrationError({
      code: ERROR_CODES.VALIDATION_ERROR,
      message: "OAuth callback URL must not include query parameters or hash",
      platform,
    });
  }

  return parsed;
}

function generatePkcePair() {
  const codeVerifier = crypto.randomBytes(32).toString("base64url");
  const codeChallenge = crypto
    .createHash("sha256")
    .update(codeVerifier, "utf8")
    .digest("base64url");

  return {
    codeVerifier,
    codeChallenge,
    codeChallengeMethod: "S256",
  };
}

function isDuplicateKeyError(error) {
  return Boolean(error && (error.code === 11000 || error.code === 11001));
}

async function persistAccountOrThrow(account, platform) {
  try {
    await account.save();
  } catch {
    throw new IntegrationError({
      code: ERROR_CODES.PROVIDER_ERROR,
      message: "Failed to persist social account changes",
      platform,
    });
  }
}

function createSocialAccountService({
  registry = defaultAdapterRegistry,
  SocialAccountModel = SocialAccount,
  oauthState = oauthStateService,
  callbackBaseUrl = undefined,
  redirectUriResolver = null,
  env = process.env,
  now = () => Date.now(),
  refreshBufferMs = DEFAULT_REFRESH_BUFFER_MS,
} = {}) {
  const inFlightRefreshes = new Map();

  function resolveRedirectUri(platform) {
    const normalizedPlatform = normalizePlatformIdentifier(platform);

    if (typeof redirectUriResolver === "function") {
      const resolved = redirectUriResolver(normalizedPlatform);
      return validateStrictCallbackUrl(resolved, normalizedPlatform).toString();
    }

    const configuredBase =
      callbackBaseUrl !== undefined
        ? callbackBaseUrl
        : env?.OAUTH_CALLBACK_BASE_URL;

    let baseToUse =
      typeof configuredBase === "string" && configuredBase.trim().length > 0
        ? configuredBase.trim()
        : null;

    if (!baseToUse) {
      const rawNodeEnv =
        typeof env?.NODE_ENV === "string" && env.NODE_ENV.trim().length > 0
          ? env.NODE_ENV.trim().toLowerCase()
          : "development";

      if (!LOCAL_FALLBACK_ENVS.has(rawNodeEnv)) {
        throw new IntegrationError({
          code: ERROR_CODES.PROVIDER_NOT_CONFIGURED,
          message: "OAUTH_CALLBACK_BASE_URL must be configured in production",
          platform: normalizedPlatform,
        });
      }

      baseToUse = DEFAULT_DEV_CALLBACK_BASE_URL;
    }

    const parsedBase = validateStrictCallbackUrl(baseToUse, normalizedPlatform);
    const trimmedPath = parsedBase.pathname.replace(/\/+$/, "");
    parsedBase.pathname = `${trimmedPath}/${normalizedPlatform}/callback`;

    return parsedBase.toString();
  }

  function listAvailablePlatforms() {
    return registry.listRegisteredPlatforms().map((platform) => {
      const adapter = registry.get(platform);
      const capabilities = createPlatformCapabilities(adapter.getCapabilities());
      return {
        ...capabilities,
        configured: Boolean(
          typeof adapter.isConfigured === "function"
            ? adapter.isConfigured(env)
            : true
        ),
      };
    });
  }

  async function initiateConnection({
    userId,
    workspaceId,
    platform,
    scopes,
    usePkce = false,
  } = {}) {
    assertValidObjectId(userId, "userId");
    assertValidObjectId(workspaceId, "workspaceId");

    const normalizedPlatform = normalizePlatformIdentifier(platform);
    const adapter = registry.get(normalizedPlatform);

    if (
      typeof adapter.isConfigured === "function" &&
      !adapter.isConfigured(env)
    ) {
      throw new IntegrationError({
        code: ERROR_CODES.PROVIDER_NOT_CONFIGURED,
        platform: normalizedPlatform,
      });
    }

    const redirectUri = resolveRedirectUri(normalizedPlatform);
    const capabilities = adapter.getCapabilities();
    const shouldUsePkce = Boolean(capabilities.oauth.requiresPkce || usePkce);
    const pkce = shouldUsePkce ? generatePkcePair() : null;

    let createdState;
    try {
      createdState = await oauthState.createOAuthState({
        userId,
        workspaceId,
        platform: normalizedPlatform,
        ...(pkce ? { codeVerifier: pkce.codeVerifier } : {}),
      });
    } catch (err) {
      if (err instanceof IntegrationError) {
        throw err;
      }
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "Failed to initialize OAuth state",
        platform: normalizedPlatform,
      });
    }

    let authResult;
    try {
      const rawAuth = await adapter.getAuthorizationUrl({
        state: createdState.state,
        redirectUri,
        ...(scopes !== undefined ? { scopes } : {}),
        ...(pkce
          ? {
              codeChallenge: pkce.codeChallenge,
              codeChallengeMethod: pkce.codeChallengeMethod,
            }
          : {}),
      });

      authResult = normalizeAuthorizationUrlResult(rawAuth, {
        platform: normalizedPlatform,
      });
    } catch (err) {
      throw normalizeProviderError(err, { platform: normalizedPlatform });
    }

    return {
      platform: normalizedPlatform,
      authorizationUrl: authResult.authorizationUrl,
      state: createdState.state,
      expiresAt: createdState.expiresAt,
      scopes: authResult.scopes,
      usesPkce: authResult.usesPkce,
    };
  }

  function validateStrictSandboxScopes(scopes) {
    if (scopes === undefined) {
      return undefined;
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

  function validateSandboxPkceInputs(codeChallenge, codeChallengeMethod) {
    const hasChallenge =
      codeChallenge !== undefined && codeChallenge !== null;
    const hasMethod =
      codeChallengeMethod !== undefined && codeChallengeMethod !== null;

    if (!hasChallenge && !hasMethod) {
      return;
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
  }

  function getValidSandboxMockAccounts(adapter) {
    if (typeof adapter.listMockAccounts !== "function") {
      throw new IntegrationError({
        code: ERROR_CODES.CAPABILITY_NOT_SUPPORTED,
        platform: "sandbox",
      });
    }

    const rawAccounts = adapter.listMockAccounts();
    if (!Array.isArray(rawAccounts) || rawAccounts.length === 0) {
      throw new IntegrationError({
        code: ERROR_CODES.PROVIDER_ERROR,
        message: "No sandbox mock accounts are available",
        platform: "sandbox",
      });
    }

    const validatedAccounts = [];
    for (const account of rawAccounts) {
      if (
        !account ||
        typeof account !== "object" ||
        Array.isArray(account) ||
        typeof account.platformAccountId !== "string" ||
        account.platformAccountId.trim().length === 0 ||
        typeof account.accountName !== "string" ||
        account.accountName.trim().length === 0
      ) {
        throw new IntegrationError({
          code: ERROR_CODES.PROVIDER_ERROR,
          message: "Sandbox adapter returned an invalid mock account list",
          platform: "sandbox",
        });
      }

      validatedAccounts.push({
        platformAccountId: account.platformAccountId.trim(),
        accountName: account.accountName.trim(),
        username: account.username ?? null,
        accountType: account.accountType,
        avatarUrl: account.avatarUrl ?? null,
        profileUrl: account.profileUrl ?? null,
        isMock: Boolean(account.isMock),
      });
    }

    return validatedAccounts;
  }

  function resolveValidatedSandboxBase({
    userId,
    workspaceId,
    state,
    redirectUri,
  }) {
    assertValidObjectId(userId, "userId", "sandbox");
    assertValidObjectId(workspaceId, "workspaceId", "sandbox");

    const adapter = registry.get("sandbox");

    if (
      typeof adapter.isConfigured === "function" &&
      !adapter.isConfigured(env)
    ) {
      throw new IntegrationError({
        code: ERROR_CODES.PROVIDER_NOT_CONFIGURED,
        platform: "sandbox",
      });
    }

    const trustedRedirectUri = resolveRedirectUri("sandbox");
    const suppliedRedirectUri = validateStrictCallbackUrl(
      redirectUri,
      "sandbox"
    ).toString();

    if (suppliedRedirectUri !== trustedRedirectUri) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "Redirect URI does not match trusted server callback URL",
        platform: "sandbox",
      });
    }

    if (typeof state !== "string" || state.trim().length === 0) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "OAuth state is required",
        platform: "sandbox",
      });
    }

    return {
      adapter,
      trustedRedirectUri,
      normalizedState: state.trim(),
    };
  }

  async function getSandboxAuthorizeContext({
    userId,
    workspaceId,
    state,
    redirectUri,
  } = {}) {
    const { adapter, trustedRedirectUri, normalizedState } =
      resolveValidatedSandboxBase({
        userId,
        workspaceId,
        state,
        redirectUri,
      });

    let verifiedState;
    try {
      verifiedState = await oauthState.verifyPendingOAuthState({
        state: normalizedState,
        expectedPlatform: "sandbox",
        userId,
        workspaceId,
      });
    } catch {
      throw new IntegrationError({
        code: ERROR_CODES.INVALID_GRANT,
        platform: "sandbox",
      });
    }

    const accounts = getValidSandboxMockAccounts(adapter);

    return {
      platform: "sandbox",
      displayName: adapter.getCapabilities().displayName,
      isSandbox: true,
      expiresAt: verifiedState.expiresAt,
      redirectUri: trustedRedirectUri,
      accounts,
    };
  }

  async function authorizeSandboxConnection({
    userId,
    workspaceId,
    state,
    redirectUri,
    decision,
    accountId,
    scopes,
    codeChallenge = null,
    codeChallengeMethod = null,
  } = {}) {
    const normalizedDecision =
      typeof decision === "string" ? decision.trim().toLowerCase() : "";

    if (normalizedDecision !== "approve" && normalizedDecision !== "deny") {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: 'Sandbox authorization decision must be "approve" or "deny"',
        platform: "sandbox",
      });
    }

    const { adapter, trustedRedirectUri, normalizedState } =
      resolveValidatedSandboxBase({
        userId,
        workspaceId,
        state,
        redirectUri,
      });

    // Validate all approval inputs and adapter preconditions BEFORE recording the
    // persistent decision so invalid requests never burn a pending state or issue codes.
    let validatedScopes;
    let selectedAccountId;

    if (normalizedDecision === "approve") {
      if (typeof adapter.issueAuthorizationCode !== "function") {
        throw new IntegrationError({
          code: ERROR_CODES.CAPABILITY_NOT_SUPPORTED,
          platform: "sandbox",
        });
      }

      validatedScopes = validateStrictSandboxScopes(scopes);
      validateSandboxPkceInputs(codeChallenge, codeChallengeMethod);

      const mockAccounts = getValidSandboxMockAccounts(adapter);
      const validAccountIds = new Set(
        mockAccounts.map((item) => item.platformAccountId)
      );

      if (accountId !== undefined && accountId !== null) {
        if (
          typeof accountId !== "string" ||
          accountId.trim().length === 0 ||
          !validAccountIds.has(accountId.trim())
        ) {
          throw new IntegrationError({
            code: ERROR_CODES.VALIDATION_ERROR,
            message: "Invalid sandbox mock account ID",
            platform: "sandbox",
          });
        }
        selectedAccountId = accountId.trim();
      } else {
        selectedAccountId = mockAccounts[0].platformAccountId;
      }
    }

    // Atomically lock a single decision on the pending MongoDB OAuthState without
    // consuming it (the OAuth callback remains the sole atomic consumer).
    try {
      await oauthState.recordPendingOAuthDecision({
        state: normalizedState,
        expectedPlatform: "sandbox",
        userId,
        workspaceId,
        decision: normalizedDecision,
      });
    } catch {
      throw new IntegrationError({
        code: ERROR_CODES.INVALID_GRANT,
        platform: "sandbox",
      });
    }

    const callbackUrl = new URL(trustedRedirectUri);
    callbackUrl.searchParams.set("state", normalizedState);

    if (normalizedDecision === "deny") {
      callbackUrl.searchParams.set("error", "access_denied");
      return {
        platform: "sandbox",
        decision: "deny",
        callbackUrl: callbackUrl.toString(),
      };
    }

    let issued;
    try {
      issued = adapter.issueAuthorizationCode({
        redirectUri: trustedRedirectUri,
        ...(validatedScopes !== undefined ? { scopes: validatedScopes } : {}),
        codeChallenge,
        codeChallengeMethod,
        accountId: selectedAccountId,
      });
    } catch (err) {
      throw normalizeProviderError(err, { platform: "sandbox" });
    }

    callbackUrl.searchParams.set("code", issued.code);

    return {
      platform: "sandbox",
      decision: "approve",
      accountId: issued.accountId,
      scopes: issued.scopes,
      expiresAt: issued.expiresAt,
      callbackUrl: callbackUrl.toString(),
    };
  }

  function applyConnectedState(account, { userId, profile, tokens, syncedAt }) {
    account.connectedBy = userId;
    account.accountName = profile.accountName;
    account.username = profile.username;
    account.accountType = profile.accountType;
    account.avatarUrl = profile.avatarUrl;
    account.profileUrl = profile.profileUrl;
    account.isMock = profile.isMock;
    account.scopes = tokens.scopes;
    account.tokenExpiresAt = tokens.expiresAt;
    account.status = "connected";
    account.lastSyncedAt = syncedAt;
    account.lastHealthCheckAt = syncedAt;
    account.lastError = null;
    account.setTokens({
      accessToken: tokens.accessToken,
      refreshToken: tokens.refreshToken,
    });
  }

  async function completeOAuthCallback({ platform, code, state, error } = {}) {
    const normalizedPlatform = normalizePlatformIdentifier(platform);
    const adapter = registry.get(normalizedPlatform);

    if (
      typeof adapter.isConfigured === "function" &&
      !adapter.isConfigured(env)
    ) {
      throw new IntegrationError({
        code: ERROR_CODES.PROVIDER_NOT_CONFIGURED,
        platform: normalizedPlatform,
      });
    }

    // Resolve and validate server-owned redirect URI BEFORE consuming OAuth state
    const redirectUri = resolveRedirectUri(normalizedPlatform);

    // Validate callback parameters BEFORE consuming OAuth state
    if (typeof state !== "string" || state.trim().length === 0) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "OAuth state is required",
        platform: normalizedPlatform,
      });
    }

    if (error !== undefined && error !== null && typeof error !== "string") {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "OAuth error parameter must be a string",
        platform: normalizedPlatform,
      });
    }

    if (code !== undefined && code !== null && typeof code !== "string") {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "OAuth authorization code must be a string",
        platform: normalizedPlatform,
      });
    }

    const hasProviderError =
      typeof error === "string" && error.trim().length > 0;
    const hasCode = typeof code === "string" && code.trim().length > 0;

    if (!hasProviderError && !hasCode) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "OAuth callback requires an authorization code or error",
        platform: normalizedPlatform,
      });
    }

    let consumedState;
    try {
      consumedState = await oauthState.consumeOAuthState(
        state.trim(),
        normalizedPlatform
      );
    } catch {
      throw new IntegrationError({
        code: ERROR_CODES.INVALID_GRANT,
        platform: normalizedPlatform,
      });
    }

    // Provider denied or returned an OAuth error: never attempt token exchange
    if (hasProviderError) {
      throw normalizeProviderError(
        { oauthError: error.trim() },
        {
          platform: normalizedPlatform,
          defaultCode: ERROR_CODES.PROVIDER_AUTH_FAILED,
        }
      );
    }

    let tokens;
    try {
      const rawTokens = await adapter.exchangeCodeForTokens({
        code: code.trim(),
        redirectUri,
        codeVerifier: consumedState.codeVerifier,
      });

      tokens = normalizeTokenExchangeResult(rawTokens, {
        platform: normalizedPlatform,
      });
    } catch (err) {
      throw normalizeProviderError(err, { platform: normalizedPlatform });
    }

    let profile;
    try {
      const rawProfile = await adapter.fetchAccountProfile({
        accessToken: tokens.accessToken,
      });

      profile = normalizeAccountProfileResult(rawProfile, {
        platform: normalizedPlatform,
      });
    } catch (err) {
      throw normalizeProviderError(err, { platform: normalizedPlatform });
    }

    const syncedAt = new Date(now());
    const lookup = {
      workspaceId: consumedState.workspaceId,
      platform: normalizedPlatform,
      platformAccountId: profile.platformAccountId,
    };

    let account = await SocialAccountModel.findOne(lookup).select(
      "+encryptedAccessToken +encryptedRefreshToken"
    );

    if (account) {
      applyConnectedState(account, {
        userId: consumedState.userId,
        profile,
        tokens,
        syncedAt,
      });
      await persistAccountOrThrow(account, normalizedPlatform);
      return account.toJSON();
    }

    account = new SocialAccountModel({
      workspaceId: consumedState.workspaceId,
      connectedBy: consumedState.userId,
      platform: normalizedPlatform,
      platformAccountId: profile.platformAccountId,
      accountName: profile.accountName,
    });

    applyConnectedState(account, {
      userId: consumedState.userId,
      profile,
      tokens,
      syncedAt,
    });

    try {
      await account.save();
      return account.toJSON();
    } catch (saveErr) {
      if (isDuplicateKeyError(saveErr)) {
        const existing = await SocialAccountModel.findOne(lookup).select(
          "+encryptedAccessToken +encryptedRefreshToken"
        );
        if (existing) {
          applyConnectedState(existing, {
            userId: consumedState.userId,
            profile,
            tokens,
            syncedAt,
          });
          await persistAccountOrThrow(existing, normalizedPlatform);
          return existing.toJSON();
        }
      }

      throw new IntegrationError({
        code: ERROR_CODES.PROVIDER_ERROR,
        message: "Failed to persist connected social account",
        platform: normalizedPlatform,
      });
    }
  }

  async function listWorkspaceAccounts({ workspaceId, platform, status } = {}) {
    assertValidObjectId(workspaceId, "workspaceId");

    const query = { workspaceId };

    if (platform !== undefined && platform !== null) {
      query.platform = normalizePlatformIdentifier(platform);
    }

    if (status !== undefined && status !== null) {
      if (typeof status !== "string" || status.trim().length === 0) {
        throw new IntegrationError({
          code: ERROR_CODES.VALIDATION_ERROR,
          message: "Invalid social account status filter",
        });
      }

      const normalizedStatus = status.trim().toLowerCase();
      if (!SocialAccountModel.ACCOUNT_STATUSES.includes(normalizedStatus)) {
        throw new IntegrationError({
          code: ERROR_CODES.VALIDATION_ERROR,
          message: "Invalid social account status filter",
        });
      }

      query.status = normalizedStatus;
    }

    const accounts = await SocialAccountModel.find(query).sort({
      createdAt: -1,
    });

    return accounts.map((account) => account.toJSON());
  }

  async function getWorkspaceAccount({ workspaceId, accountId } = {}) {
    assertValidObjectId(workspaceId, "workspaceId");
    assertValidObjectId(accountId, "accountId");

    const account = await SocialAccountModel.findOne({
      _id: accountId,
      workspaceId,
    });

    if (!account) {
      throw new IntegrationError({
        code: ERROR_CODES.ACCOUNT_NOT_FOUND,
      });
    }

    return account.toJSON();
  }

  async function getAccountsByIds({ workspaceId, accountIds } = {}) {
    assertValidObjectId(workspaceId, "workspaceId");

    if (!Array.isArray(accountIds)) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "accountIds must be an array",
      });
    }

    if (accountIds.length > MAX_ACCOUNT_BATCH_SIZE) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "Too many accountIds requested",
      });
    }

    if (accountIds.length === 0) {
      return [];
    }

    const uniqueIds = [];
    const seen = new Set();

    for (const accountId of accountIds) {
      assertValidObjectId(accountId, "accountId");
      const normalizedId = accountId.toString().toLowerCase();
      if (!seen.has(normalizedId)) {
        seen.add(normalizedId);
        uniqueIds.push(normalizedId);
      }
    }

    const accounts = await SocialAccountModel.find({
      _id: { $in: uniqueIds },
      workspaceId,
    });

    const accountsById = new Map();
    for (const account of accounts) {
      const serialized = account.toJSON();
      accountsById.set(serialized._id.toString().toLowerCase(), serialized);
    }

    return uniqueIds.map((id) => accountsById.get(id)).filter(Boolean);
  }

  function sanitizeValidatedTargetAccount(account) {
    const sanitized = { ...account };
    delete sanitized.lastError;
    delete sanitized.encryptedAccessToken;
    delete sanitized.encryptedRefreshToken;
    delete sanitized.__v;
    return sanitized;
  }

  function createInvalidTargetEntry(
    accountId,
    reason,
    { status = null, platform = null } = {}
  ) {
    return {
      accountId,
      reason,
      message: SAFE_ERROR_MESSAGES[reason],
      status,
      platform,
    };
  }

  async function validateTargetAccounts({
    workspaceId,
    accountIds,
    requirePublishable = true,
  } = {}) {
    if (typeof requirePublishable !== "boolean") {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "requirePublishable must be a boolean",
      });
    }

    assertValidObjectId(workspaceId, "workspaceId");

    if (!Array.isArray(accountIds) || accountIds.length === 0) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "accountIds must be a non-empty array",
      });
    }

    const foundAccounts = await getAccountsByIds({ workspaceId, accountIds });

    const uniqueIds = [];
    const seen = new Set();
    for (const accountId of accountIds) {
      const normalizedId = accountId.toString().toLowerCase();
      if (!seen.has(normalizedId)) {
        seen.add(normalizedId);
        uniqueIds.push(normalizedId);
      }
    }

    const foundById = new Map();
    for (const account of foundAccounts) {
      foundById.set(account._id.toString().toLowerCase(), account);
    }

    const validAccounts = [];
    const invalidAccounts = [];
    const nowMs = now();

    for (const accountId of uniqueIds) {
      const account = foundById.get(accountId);

      if (!account) {
        invalidAccounts.push(
          createInvalidTargetEntry(accountId, ERROR_CODES.ACCOUNT_NOT_FOUND)
        );
        continue;
      }

      if (!requirePublishable) {
        validAccounts.push(sanitizeValidatedTargetAccount(account));
        continue;
      }

      const meta = { status: account.status, platform: account.platform };

      if (account.status === "disconnected") {
        invalidAccounts.push(
          createInvalidTargetEntry(
            accountId,
            ERROR_CODES.ACCOUNT_DISCONNECTED,
            meta
          )
        );
        continue;
      }

      if (account.status === "revoked") {
        invalidAccounts.push(
          createInvalidTargetEntry(accountId, ERROR_CODES.TOKEN_REVOKED, meta)
        );
        continue;
      }

      if (account.status === "expired") {
        invalidAccounts.push(
          createInvalidTargetEntry(accountId, ERROR_CODES.TOKEN_EXPIRED, meta)
        );
        continue;
      }

      if (account.status === "error") {
        invalidAccounts.push(
          createInvalidTargetEntry(accountId, ERROR_CODES.PROVIDER_ERROR, meta)
        );
        continue;
      }

      if (account.status !== "connected" && account.status !== "expiring") {
        invalidAccounts.push(
          createInvalidTargetEntry(accountId, ERROR_CODES.PROVIDER_ERROR, meta)
        );
        continue;
      }

      if (!registry.has(account.platform)) {
        invalidAccounts.push(
          createInvalidTargetEntry(
            accountId,
            ERROR_CODES.ADAPTER_NOT_REGISTERED,
            meta
          )
        );
        continue;
      }

      const adapter = registry.get(account.platform);

      if (
        typeof adapter.isConfigured === "function" &&
        !adapter.isConfigured(env)
      ) {
        invalidAccounts.push(
          createInvalidTargetEntry(
            accountId,
            ERROR_CODES.PROVIDER_NOT_CONFIGURED,
            meta
          )
        );
        continue;
      }

      const capabilities = adapter.getCapabilities();

      if (capabilities?.publishing?.supportsPublishing === false) {
        invalidAccounts.push(
          createInvalidTargetEntry(
            accountId,
            ERROR_CODES.CAPABILITY_NOT_SUPPORTED,
            meta
          )
        );
        continue;
      }

      const expiresAtMs =
        account.tokenExpiresAt instanceof Date
          ? account.tokenExpiresAt.getTime()
          : typeof account.tokenExpiresAt === "string"
            ? Date.parse(account.tokenExpiresAt)
            : null;
      const isPastExpiry =
        expiresAtMs !== null &&
        !Number.isNaN(expiresAtMs) &&
        expiresAtMs <= nowMs;

      if (isPastExpiry && !capabilities?.oauth?.supportsRefreshToken) {
        invalidAccounts.push(
          createInvalidTargetEntry(accountId, ERROR_CODES.TOKEN_EXPIRED, meta)
        );
        continue;
      }

      validAccounts.push(sanitizeValidatedTargetAccount(account));
    }

    return {
      valid: invalidAccounts.length === 0,
      requestedCount: uniqueIds.length,
      validAccounts,
      invalidAccounts,
    };
  }

  async function executeRefresh({ workspaceId, accountId }) {
    const account = await SocialAccountModel.findOne({
      _id: accountId,
      workspaceId,
    }).select("+encryptedAccessToken +encryptedRefreshToken");

    if (!account) {
      throw new IntegrationError({
        code: ERROR_CODES.ACCOUNT_NOT_FOUND,
      });
    }

    const platform = account.platform;

    if (account.status === "disconnected") {
      throw new IntegrationError({
        code: ERROR_CODES.ACCOUNT_DISCONNECTED,
        platform,
      });
    }

    if (
      account.status === "error" &&
      account.lastError ===
        SAFE_ERROR_MESSAGES[ERROR_CODES.TOKEN_PERSISTENCE_FAILED]
    ) {
      throw new IntegrationError({
        code: ERROR_CODES.TOKEN_PERSISTENCE_FAILED,
        platform,
        retryable: false,
      });
    }

    const adapter = registry.get(platform);
    const capabilities = adapter.getCapabilities();

    if (!capabilities.oauth.supportsRefreshToken) {
      throw new IntegrationError({
        code: ERROR_CODES.CAPABILITY_NOT_SUPPORTED,
        platform,
      });
    }

    let refreshToken;
    let accessToken;
    try {
      refreshToken = account.getRefreshToken();
      accessToken = account.getAccessToken();
    } catch {
      account.status = "expired";
      account.lastError = SAFE_ERROR_MESSAGES[ERROR_CODES.TOKEN_EXPIRED];
      account.lastHealthCheckAt = new Date(now());

      try {
        await account.save();
      } catch {
        // Swallow secondary persistence failure so original auth error surfaces
      }

      throw new IntegrationError({
        code: ERROR_CODES.TOKEN_EXPIRED,
        platform,
      });
    }

    if (!refreshToken && !accessToken) {
      throw new IntegrationError({
        code: ERROR_CODES.TOKEN_EXPIRED,
        platform,
      });
    }

    let rotated;
    try {
      const rawRotated = await adapter.refreshAccessToken({
        refreshToken,
        accessToken,
      });

      rotated = normalizeTokenRefreshResult(rawRotated, { platform });
    } catch (err) {
      const normalizedErr = normalizeProviderError(err, { platform });

      let nextStatus = null;
      if (
        normalizedErr.code === ERROR_CODES.TOKEN_REVOKED ||
        normalizedErr.code === ERROR_CODES.INVALID_GRANT
      ) {
        nextStatus = "revoked";
      } else if (normalizedErr.code === ERROR_CODES.TOKEN_EXPIRED) {
        nextStatus = "expired";
      } else if (
        normalizedErr.code === ERROR_CODES.PROVIDER_AUTH_FAILED ||
        normalizedErr.code === ERROR_CODES.INSUFFICIENT_SCOPES
      ) {
        nextStatus = "error";
      }

      if (nextStatus !== null) {
        account.status = nextStatus;
        account.lastError = SAFE_ERROR_MESSAGES[normalizedErr.code];
        account.lastHealthCheckAt = new Date(now());

        try {
          await account.save();
        } catch {
          // Swallow secondary persistence failure so original auth error surfaces
        }
      }

      throw normalizedErr;
    }

    const syncedAt = new Date(now());
    const tokenPatch = { accessToken: rotated.accessToken };
    if (Object.prototype.hasOwnProperty.call(rotated, "refreshToken")) {
      tokenPatch.refreshToken = rotated.refreshToken;
    }

    account.setTokens(tokenPatch);
    account.tokenExpiresAt = rotated.expiresAt;
    if (rotated.scopes !== undefined) {
      account.scopes = rotated.scopes;
    }
    account.status = "connected";
    account.lastSyncedAt = syncedAt;
    account.lastHealthCheckAt = syncedAt;
    account.lastError = null;

    try {
      await account.save();
      return account.toJSON();
    } catch {
      // Provider already rotated the token remotely: never retry the old token.
      // Clear stale tokens and flag account as requiring reconnection.
      try {
        await SocialAccountModel.updateOne(
          { _id: account._id, workspaceId },
          {
            $set: {
              status: "error",
              lastError:
                SAFE_ERROR_MESSAGES[ERROR_CODES.TOKEN_PERSISTENCE_FAILED],
              lastHealthCheckAt: new Date(now()),
              encryptedAccessToken: null,
              encryptedRefreshToken: null,
              tokenExpiresAt: null,
            },
          }
        );
      } catch {
        // Swallow secondary persistence failure when MongoDB is unavailable
      }

      throw new IntegrationError({
        code: ERROR_CODES.TOKEN_PERSISTENCE_FAILED,
        platform,
        retryable: false,
      });
    }
  }

  async function refreshAccountToken({ workspaceId, accountId } = {}) {
    assertValidObjectId(workspaceId, "workspaceId");
    assertValidObjectId(accountId, "accountId");

    const lockKey = `${workspaceId.toString()}:${accountId.toString()}`;

    if (inFlightRefreshes.has(lockKey)) {
      return inFlightRefreshes.get(lockKey);
    }

    const refreshPromise = executeRefresh({ workspaceId, accountId }).finally(
      () => {
        inFlightRefreshes.delete(lockKey);
      }
    );

    inFlightRefreshes.set(lockKey, refreshPromise);
    return refreshPromise;
  }

  async function checkAccountHealth({ workspaceId, accountId } = {}) {
    assertValidObjectId(workspaceId, "workspaceId");
    assertValidObjectId(accountId, "accountId");

    const account = await SocialAccountModel.findOne({
      _id: accountId,
      workspaceId,
    }).select("+encryptedAccessToken");

    if (!account) {
      throw new IntegrationError({
        code: ERROR_CODES.ACCOUNT_NOT_FOUND,
      });
    }

    const platform = account.platform;
    const checkedAt = new Date(now());

    if (account.status === "disconnected") {
      return {
        account: account.toJSON(),
        health: {
          healthy: false,
          status: "disconnected",
          checkedAt,
          errorCode: ERROR_CODES.ACCOUNT_DISCONNECTED,
          message: SAFE_ERROR_MESSAGES[ERROR_CODES.ACCOUNT_DISCONNECTED],
        },
      };
    }

    const adapter = registry.get(platform);

    let accessToken = null;
    let decryptFailed = false;
    try {
      accessToken = account.getAccessToken();
    } catch {
      decryptFailed = true;
    }

    let health;

    if (decryptFailed || !accessToken) {
      health = normalizeHealthCheckResult(
        {
          healthy: false,
          status: "expired",
          checkedAt,
          errorCode: ERROR_CODES.TOKEN_EXPIRED,
        },
        { platform }
      );
    } else {
      try {
        const rawHealth = await adapter.checkHealth({
          accessToken,
          platformAccountId: account.platformAccountId,
        });

        health = normalizeHealthCheckResult(rawHealth, { platform });
      } catch (err) {
        const normalizedErr = normalizeProviderError(err, { platform });
        const mappedStatus =
          normalizedErr.code === ERROR_CODES.TOKEN_REVOKED
            ? "revoked"
            : normalizedErr.code === ERROR_CODES.TOKEN_EXPIRED
              ? "expired"
              : "error";

        health = normalizeHealthCheckResult(
          {
            healthy: false,
            status: mappedStatus,
            checkedAt,
            errorCode: normalizedErr.code,
          },
          { platform }
        );
      }
    }

    account.status = health.status;
    account.lastHealthCheckAt = health.checkedAt;
    account.lastError = health.healthy ? null : health.message;

    await persistAccountOrThrow(account, platform);

    return {
      account: account.toJSON(),
      health,
    };
  }

  async function disconnectAccount({ workspaceId, accountId } = {}) {
    assertValidObjectId(workspaceId, "workspaceId");
    assertValidObjectId(accountId, "accountId");

    const account = await SocialAccountModel.findOne({
      _id: accountId,
      workspaceId,
    }).select("+encryptedAccessToken +encryptedRefreshToken");

    if (!account) {
      throw new IntegrationError({
        code: ERROR_CODES.ACCOUNT_NOT_FOUND,
      });
    }

    if (account.status === "disconnected") {
      if (account.encryptedAccessToken || account.encryptedRefreshToken) {
        account.clearTokens();
        await persistAccountOrThrow(account, account.platform);
      }
      return {
        account: account.toJSON(),
        remoteRevoked: false,
      };
    }

    let remoteRevoked = false;

    if (registry.has(account.platform)) {
      const adapter = registry.get(account.platform);
      const capabilities = adapter.getCapabilities();

      if (capabilities.oauth.supportsTokenRevocation) {
        let accessToken = null;
        let refreshToken = null;

        try {
          accessToken = account.getAccessToken();
        } catch {
          accessToken = null;
        }

        try {
          refreshToken = account.getRefreshToken();
        } catch {
          refreshToken = null;
        }

        if (accessToken || refreshToken) {
          try {
            const revokeRes = await adapter.revokeToken({
              accessToken,
              refreshToken,
            });
            remoteRevoked = Boolean(revokeRes?.revoked);
          } catch {
            // Remote revocation is best-effort; local token erasure must still complete
            remoteRevoked = false;
          }
        }
      }
    }

    account.clearTokens();
    account.status = "disconnected";
    account.lastError = null;

    await persistAccountOrThrow(account, account.platform);

    return {
      account: account.toJSON(),
      remoteRevoked,
    };
  }

  /**
   * Backend-internal token accessor for downstream server modules (M4 / M6).
   * Never expose the returned accessToken to API clients.
   */
  async function getValidAccessToken({ workspaceId, accountId } = {}) {
    assertValidObjectId(workspaceId, "workspaceId");
    assertValidObjectId(accountId, "accountId");

    let account = await SocialAccountModel.findOne({
      _id: accountId,
      workspaceId,
    }).select("+encryptedAccessToken +encryptedRefreshToken");

    if (!account) {
      throw new IntegrationError({
        code: ERROR_CODES.ACCOUNT_NOT_FOUND,
      });
    }

    const platform = account.platform;

    if (account.status === "disconnected") {
      throw new IntegrationError({
        code: ERROR_CODES.ACCOUNT_DISCONNECTED,
        platform,
      });
    }

    if (account.status === "revoked") {
      throw new IntegrationError({
        code: ERROR_CODES.TOKEN_REVOKED,
        platform,
      });
    }

    if (account.status === "error") {
      if (
        account.lastError ===
        SAFE_ERROR_MESSAGES[ERROR_CODES.TOKEN_PERSISTENCE_FAILED]
      ) {
        throw new IntegrationError({
          code: ERROR_CODES.TOKEN_PERSISTENCE_FAILED,
          platform,
          retryable: false,
        });
      }

      if (!account.encryptedAccessToken) {
        throw new IntegrationError({
          code: ERROR_CODES.TOKEN_EXPIRED,
          platform,
        });
      }
    }

    const nowMs = now();
    const expiresAtMs =
      account.tokenExpiresAt instanceof Date
        ? account.tokenExpiresAt.getTime()
        : null;
    const isExpired =
      account.status === "expired" ||
      (expiresAtMs !== null && expiresAtMs <= nowMs);
    const needsRefresh =
      isExpired ||
      account.status === "expiring" ||
      (expiresAtMs !== null && expiresAtMs - nowMs <= refreshBufferMs);

    if (needsRefresh) {
      const adapter = registry.get(platform);
      const canRefresh =
        adapter.getCapabilities().oauth.supportsRefreshToken &&
        Boolean(account.encryptedRefreshToken);

      if (canRefresh) {
        await refreshAccountToken({ workspaceId, accountId });

        account = await SocialAccountModel.findOne({
          _id: accountId,
          workspaceId,
        }).select("+encryptedAccessToken");

        if (!account) {
          throw new IntegrationError({
            code: ERROR_CODES.ACCOUNT_NOT_FOUND,
          });
        }
      } else if (isExpired) {
        throw new IntegrationError({
          code: ERROR_CODES.TOKEN_EXPIRED,
          platform,
        });
      }
    }

    let accessToken;
    try {
      accessToken = account.getAccessToken();
    } catch {
      throw new IntegrationError({
        code: ERROR_CODES.TOKEN_EXPIRED,
        platform,
      });
    }

    if (!accessToken) {
      throw new IntegrationError({
        code: ERROR_CODES.TOKEN_EXPIRED,
        platform,
      });
    }

    return {
      accessToken,
      platform,
      platformAccountId: account.platformAccountId,
      account: account.toJSON(),
    };
  }

  /**
   * Backend-internal helper returning target validation results alongside
   * deeply frozen publishing capabilities for each valid workspace account.
   */
  async function getPublishingCapabilitiesForAccounts({
    workspaceId,
    accountIds,
  } = {}) {
    const validation = await validateTargetAccounts({
      workspaceId,
      accountIds,
      requirePublishable: true,
    });

    const capabilitiesByAccountId = {};
    for (const account of validation.validAccounts) {
      const adapter = registry.get(account.platform);
      const capabilities = createPlatformCapabilities(adapter.getCapabilities());
      capabilitiesByAccountId[account._id.toString()] = capabilities.publishing;
    }

    return {
      valid: validation.valid,
      requestedCount: validation.requestedCount,
      validAccounts: validation.validAccounts,
      invalidAccounts: validation.invalidAccounts,
      capabilitiesByAccountId,
    };
  }

  /**
   * Backend-internal publishing orchestrator for downstream modules (M3).
   * Validates workspace ownership, adapter capability (supportsPublishing === true),
   * and publish payload BEFORE decrypting or refreshing access tokens.
   */
  async function publishPostToAccount({
    workspaceId,
    accountId,
    payload,
  } = {}) {
    assertValidObjectId(workspaceId, "workspaceId");
    assertValidObjectId(accountId, "accountId");

    const validation = await validateTargetAccounts({
      workspaceId,
      accountIds: [accountId],
      requirePublishable: true,
    });

    if (!validation.valid) {
      const failure = validation.invalidAccounts[0];
      throw new IntegrationError({
        code: failure.reason,
        platform: failure.platform,
      });
    }

    const targetAccount = validation.validAccounts[0];
    const platform = targetAccount.platform;
    const adapter = registry.get(platform);
    const capabilities = createPlatformCapabilities(adapter.getCapabilities());

    if (capabilities.publishing.supportsPublishing !== true) {
      throw new IntegrationError({
        code: ERROR_CODES.CAPABILITY_NOT_SUPPORTED,
        platform,
      });
    }

    // Fail-fast payload validation BEFORE decrypting or refreshing credentials
    const normalizedPayload = validatePublishPayload(payload, capabilities, {
      now,
    });

    const { accessToken, platformAccountId } = await getValidAccessToken({
      workspaceId,
      accountId,
    });

    try {
      const rawResult = await adapter.publishPost({
        accessToken,
        platformAccountId,
        payload: normalizedPayload,
      });

      return normalizePublishResult(rawResult, { platform });
    } catch (err) {
      throw normalizeProviderError(err, { platform });
    }
  }

  /**
   * Backend-internal remote post deletion orchestrator for downstream modules (M3).
   * Requires supportsDeletePost === true and validates inputs before touching tokens.
   */
  async function deletePublishedPostFromAccount({
    workspaceId,
    accountId,
    platformPostId,
  } = {}) {
    assertValidObjectId(workspaceId, "workspaceId");
    assertValidObjectId(accountId, "accountId");

    if (
      typeof platformPostId !== "string" ||
      platformPostId.trim().length === 0 ||
      platformPostId.trim().length > MAX_PLATFORM_POST_ID_LENGTH ||
      CONTROL_CHAR_REGEX.test(platformPostId.trim())
    ) {
      throw new IntegrationError({
        code: ERROR_CODES.VALIDATION_ERROR,
        message: "Invalid platformPostId",
      });
    }

    const trimmedPostId = platformPostId.trim();

    const validation = await validateTargetAccounts({
      workspaceId,
      accountIds: [accountId],
      requirePublishable: true,
    });

    if (!validation.valid) {
      const failure = validation.invalidAccounts[0];
      throw new IntegrationError({
        code: failure.reason,
        platform: failure.platform,
      });
    }

    const targetAccount = validation.validAccounts[0];
    const platform = targetAccount.platform;
    const adapter = registry.get(platform);
    const capabilities = createPlatformCapabilities(adapter.getCapabilities());

    if (capabilities.publishing.supportsDeletePost !== true) {
      throw new IntegrationError({
        code: ERROR_CODES.CAPABILITY_NOT_SUPPORTED,
        platform,
      });
    }

    const { accessToken, platformAccountId } = await getValidAccessToken({
      workspaceId,
      accountId,
    });

    try {
      const rawResult = await adapter.deletePublishedPost({
        accessToken,
        platformAccountId,
        platformPostId: trimmedPostId,
      });

      return normalizeDeletePostResult(rawResult, { platform });
    } catch (err) {
      throw normalizeProviderError(err, { platform });
    }
  }

  return Object.freeze({
    resolveRedirectUri,
    listAvailablePlatforms,
    initiateConnection,
    getSandboxAuthorizeContext,
    authorizeSandboxConnection,
    completeOAuthCallback,
    listWorkspaceAccounts,
    getWorkspaceAccount,
    getAccountsByIds,
    validateTargetAccounts,
    refreshAccountToken,
    checkAccountHealth,
    disconnectAccount,
    getValidAccessToken,
    getPublishingCapabilitiesForAccounts,
    publishPostToAccount,
    deletePublishedPostFromAccount,
  });
}

const defaultSocialAccountService = createSocialAccountService();

module.exports = {
  DEFAULT_DEV_CALLBACK_BASE_URL,
  DEFAULT_REFRESH_BUFFER_MS,
  MAX_ACCOUNT_BATCH_SIZE,
  createSocialAccountService,
  ...defaultSocialAccountService,
};
