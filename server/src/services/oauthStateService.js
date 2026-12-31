const crypto = require("crypto");
const mongoose = require("mongoose");
const OAuthState = require("../models/OAuthState");
const {
  encryptToken,
  decryptToken,
} = require("./tokenEncryptionService");

const STATE_TTL_MS = 10 * 60 * 1000; // 10 minutes
const STATE_BYTES = 32;
const STATE_HEX_REGEX = /^[0-9a-f]{64}$/;
const OBJECT_ID_HEX_REGEX = /^[0-9a-fA-F]{24}$/;

function hashOAuthState(state) {
  return crypto.createHash("sha256").update(state, "utf8").digest("hex");
}

function validateObjectId(value, fieldName) {
  const isValid =
    value instanceof mongoose.Types.ObjectId ||
    (typeof value === "string" && OBJECT_ID_HEX_REGEX.test(value));

  if (!isValid || !mongoose.isValidObjectId(value)) {
    throw new Error(`Invalid ${fieldName}`);
  }
}

function normalizePlatform(platform) {
  if (typeof platform !== "string" || platform.trim().length === 0) {
    throw new Error("Platform is required");
  }

  const normalized = platform.trim().toLowerCase();

  if (!OAuthState.SUPPORTED_PLATFORMS.includes(normalized)) {
    throw new Error("Unsupported OAuth platform");
  }

  return normalized;
}

async function createOAuthState({
  userId,
  workspaceId,
  platform,
  codeVerifier,
} = {}) {
  validateObjectId(userId, "userId");
  validateObjectId(workspaceId, "workspaceId");

  const normalizedPlatform = normalizePlatform(platform);

  let encryptedCodeVerifier = null;

  if (codeVerifier !== undefined && codeVerifier !== null) {
    if (typeof codeVerifier !== "string" || codeVerifier.trim().length === 0) {
      throw new Error("PKCE code verifier must be a non-empty string");
    }

    encryptedCodeVerifier = encryptToken(codeVerifier);
  }

  const state = crypto.randomBytes(STATE_BYTES).toString("hex");
  const stateHash = hashOAuthState(state);
  const expiresAt = new Date(Date.now() + STATE_TTL_MS);

  await OAuthState.create({
    stateHash,
    userId,
    workspaceId,
    platform: normalizedPlatform,
    encryptedCodeVerifier,
    expiresAt,
  });

  return {
    state,
    expiresAt,
    platform: normalizedPlatform,
  };
}

async function consumeOAuthState(state, expectedPlatform) {
  const normalizedExpectedPlatform = normalizePlatform(expectedPlatform);

  if (typeof state !== "string" || !STATE_HEX_REGEX.test(state)) {
    throw new Error("Invalid or expired OAuth state");
  }

  const stateHash = hashOAuthState(state);
  const now = new Date();

  const query = {
    stateHash,
    platform: normalizedExpectedPlatform,
    expiresAt: { $gt: now },
  };

  const record = await OAuthState.findOneAndDelete(query).select(
    "+encryptedCodeVerifier"
  );

  if (
    !record ||
    !(record.expiresAt instanceof Date) ||
    record.expiresAt.getTime() <= now.getTime()
  ) {
    throw new Error("Invalid or expired OAuth state");
  }

  const codeVerifier = record.encryptedCodeVerifier
    ? decryptToken(record.encryptedCodeVerifier)
    : null;

  return {
    userId: record.userId.toString(),
    workspaceId: record.workspaceId.toString(),
    platform: record.platform,
    codeVerifier,
  };
}

const VALID_CONSENT_DECISIONS = new Set(
  OAuthState.CONSENT_DECISIONS || ["approve", "deny"]
);

function normalizeConsentDecision(decision) {
  if (typeof decision !== "string" || decision.trim().length === 0) {
    throw new Error("Consent decision is required");
  }

  const normalized = decision.trim().toLowerCase();

  if (!VALID_CONSENT_DECISIONS.has(normalized)) {
    throw new Error("Invalid OAuth consent decision");
  }

  return normalized;
}

async function verifyPendingOAuthState({
  state,
  expectedPlatform,
  userId,
  workspaceId,
} = {}) {
  const normalizedExpectedPlatform = normalizePlatform(expectedPlatform);
  validateObjectId(userId, "userId");
  validateObjectId(workspaceId, "workspaceId");

  if (typeof state !== "string" || !STATE_HEX_REGEX.test(state)) {
    throw new Error("Invalid or expired OAuth state");
  }

  const stateHash = hashOAuthState(state);
  const now = new Date();

  const record = await OAuthState.findOne({
    stateHash,
    platform: normalizedExpectedPlatform,
    userId,
    workspaceId,
    consentDecision: null,
    expiresAt: { $gt: now },
  });

  if (
    !record ||
    !(record.expiresAt instanceof Date) ||
    record.expiresAt.getTime() <= now.getTime() ||
    !record.userId ||
    record.userId.toString() !== userId.toString() ||
    !record.workspaceId ||
    record.workspaceId.toString() !== workspaceId.toString() ||
    record.platform !== normalizedExpectedPlatform ||
    (record.consentDecision !== undefined && record.consentDecision !== null)
  ) {
    throw new Error("Invalid or expired OAuth state");
  }

  return {
    userId: record.userId.toString(),
    workspaceId: record.workspaceId.toString(),
    platform: record.platform,
    expiresAt: record.expiresAt,
  };
}

/**
 * Atomically records a single consent decision ("approve" or "deny") on a
 * pending OAuthState document without deleting or consuming it. The callback
 * flow remains responsible for atomic state consumption and PKCE verification.
 */
async function recordPendingOAuthDecision({
  state,
  expectedPlatform,
  userId,
  workspaceId,
  decision,
} = {}) {
  const normalizedExpectedPlatform = normalizePlatform(expectedPlatform);
  validateObjectId(userId, "userId");
  validateObjectId(workspaceId, "workspaceId");
  const normalizedDecision = normalizeConsentDecision(decision);

  if (typeof state !== "string" || !STATE_HEX_REGEX.test(state)) {
    throw new Error("Invalid or expired OAuth state");
  }

  const stateHash = hashOAuthState(state);
  const now = new Date();

  const record = await OAuthState.findOneAndUpdate(
    {
      stateHash,
      platform: normalizedExpectedPlatform,
      userId,
      workspaceId,
      consentDecision: null,
      expiresAt: { $gt: now },
    },
    {
      $set: { consentDecision: normalizedDecision },
    },
    {
      new: true,
    }
  );

  if (
    !record ||
    !(record.expiresAt instanceof Date) ||
    record.expiresAt.getTime() <= now.getTime() ||
    !record.userId ||
    record.userId.toString() !== userId.toString() ||
    !record.workspaceId ||
    record.workspaceId.toString() !== workspaceId.toString() ||
    record.platform !== normalizedExpectedPlatform
  ) {
    throw new Error("Invalid or expired OAuth state");
  }

  return {
    userId: record.userId.toString(),
    workspaceId: record.workspaceId.toString(),
    platform: record.platform,
    decision: normalizedDecision,
    expiresAt: record.expiresAt,
  };
}

module.exports = {
  STATE_TTL_MS,
  SUPPORTED_PLATFORMS: OAuthState.SUPPORTED_PLATFORMS,
  CONSENT_DECISIONS: OAuthState.CONSENT_DECISIONS,
  hashOAuthState,
  createOAuthState,
  verifyPendingOAuthState,
  recordPendingOAuthDecision,
  consumeOAuthState,
};
