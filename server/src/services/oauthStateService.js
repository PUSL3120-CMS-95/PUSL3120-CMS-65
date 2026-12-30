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

module.exports = {
  STATE_TTL_MS,
  SUPPORTED_PLATFORMS: OAuthState.SUPPORTED_PLATFORMS,
  hashOAuthState,
  createOAuthState,
  consumeOAuthState,
};
