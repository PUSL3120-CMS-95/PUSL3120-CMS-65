const mongoose = require("mongoose");
const {
  encryptToken,
  decryptToken,
} = require("../services/tokenEncryptionService");

const SUPPORTED_PLATFORMS = Object.freeze([
  "facebook",
  "instagram",
  "tiktok",
  "x",
  "linkedin",
  "sandbox",
]);

const ACCOUNT_TYPES = Object.freeze([
  "personal",
  "page",
  "business",
  "creator",
  "organization",
  "sandbox",
]);

const ACCOUNT_STATUSES = Object.freeze([
  "connected",
  "expiring",
  "expired",
  "revoked",
  "error",
  "disconnected",
]);

const ENCRYPTED_TOKEN_FORMAT_REGEX =
  /^v1:[0-9a-f]{24}:[0-9a-f]{32}:(?:[0-9a-f]{2})+$/;

function isValidEncryptedToken(value) {
  if (value === null || value === undefined) {
    return true;
  }

  return typeof value === "string" && ENCRYPTED_TOKEN_FORMAT_REGEX.test(value);
}

function isValidHttpUrl(value) {
  if (value === null || value === undefined) {
    return true;
  }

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

function normalizeScopes(scopes) {
  if (scopes === null || scopes === undefined) {
    return [];
  }

  if (!Array.isArray(scopes)) {
    return scopes;
  }

  const normalized = scopes
    .filter((scope) => typeof scope === "string")
    .map((scope) => scope.trim())
    .filter((scope) => scope.length > 0);

  return [...new Set(normalized)];
}

function sanitizeSerializedAccount(doc, ret) {
  delete ret.encryptedAccessToken;
  delete ret.encryptedRefreshToken;
  delete ret.__v;
  return ret;
}

const socialAccountSchema = new mongoose.Schema(
  {
    workspaceId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Workspace",
      required: true,
    },

    connectedBy: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
    },

    platform: {
      type: String,
      enum: SUPPORTED_PLATFORMS,
      required: true,
      lowercase: true,
      trim: true,
    },

    platformAccountId: {
      type: String,
      required: true,
      trim: true,
      maxlength: 200,
    },

    accountName: {
      type: String,
      required: true,
      trim: true,
      maxlength: 200,
    },

    username: {
      type: String,
      default: null,
      trim: true,
      maxlength: 150,
    },

    accountType: {
      type: String,
      enum: ACCOUNT_TYPES,
      default: "personal",
      lowercase: true,
      trim: true,
    },

    avatarUrl: {
      type: String,
      default: null,
      trim: true,
      validate: {
        validator: isValidHttpUrl,
        message: "avatarUrl must be a valid http or https URL",
      },
    },

    profileUrl: {
      type: String,
      default: null,
      trim: true,
      validate: {
        validator: isValidHttpUrl,
        message: "profileUrl must be a valid http or https URL",
      },
    },

    encryptedAccessToken: {
      type: String,
      default: null,
      select: false,
      required: function () {
        return this.status === "connected";
      },
      validate: {
        validator: isValidEncryptedToken,
        message:
          "encryptedAccessToken must be a valid AES-256-GCM encrypted token",
      },
    },

    encryptedRefreshToken: {
      type: String,
      default: null,
      select: false,
      validate: {
        validator: isValidEncryptedToken,
        message:
          "encryptedRefreshToken must be a valid AES-256-GCM encrypted token",
      },
    },

    tokenExpiresAt: {
      type: Date,
      default: null,
    },

    scopes: {
      type: [String],
      default: [],
      set: normalizeScopes,
    },

    status: {
      type: String,
      enum: ACCOUNT_STATUSES,
      default: "connected",
      required: true,
      lowercase: true,
      trim: true,
    },

    lastSyncedAt: {
      type: Date,
      default: null,
    },

    lastHealthCheckAt: {
      type: Date,
      default: null,
    },

    lastError: {
      type: String,
      default: null,
      trim: true,
      maxlength: 500,
    },

    isMock: {
      type: Boolean,
      default: false,
      required: true,
    },
  },
  {
    timestamps: true,
    toJSON: {
      transform: sanitizeSerializedAccount,
    },
    toObject: {
      transform: sanitizeSerializedAccount,
    },
  }
);

// Prevent duplicate connections of the same social account inside one workspace
socialAccountSchema.index(
  { workspaceId: 1, platform: 1, platformAccountId: 1 },
  { unique: true }
);

// Optimize workspace-scoped account listing and status/platform filtering
socialAccountSchema.index({ workspaceId: 1, status: 1, platform: 1 });

socialAccountSchema.methods.setTokens = function setTokens(tokens = {}) {
  if (!tokens || typeof tokens !== "object" || Array.isArray(tokens)) {
    throw new Error("Tokens payload must be an object");
  }

  const hasAccessToken =
    Object.prototype.hasOwnProperty.call(tokens, "accessToken") &&
    tokens.accessToken !== undefined;
  const hasRefreshToken =
    Object.prototype.hasOwnProperty.call(tokens, "refreshToken") &&
    tokens.refreshToken !== undefined;

  const nextAccessToken = hasAccessToken
    ? tokens.accessToken === null
      ? null
      : encryptToken(tokens.accessToken)
    : undefined;

  const nextRefreshToken = hasRefreshToken
    ? tokens.refreshToken === null
      ? null
      : encryptToken(tokens.refreshToken)
    : undefined;

  if (hasAccessToken) {
    this.encryptedAccessToken = nextAccessToken;
  }

  if (hasRefreshToken) {
    this.encryptedRefreshToken = nextRefreshToken;
  }

  return this;
};

socialAccountSchema.methods.getAccessToken = function getAccessToken() {
  if (
    typeof this.encryptedAccessToken !== "string" ||
    this.encryptedAccessToken.length === 0
  ) {
    return null;
  }

  return decryptToken(this.encryptedAccessToken);
};

socialAccountSchema.methods.getRefreshToken = function getRefreshToken() {
  if (
    typeof this.encryptedRefreshToken !== "string" ||
    this.encryptedRefreshToken.length === 0
  ) {
    return null;
  }

  return decryptToken(this.encryptedRefreshToken);
};

socialAccountSchema.methods.clearTokens = function clearTokens() {
  this.encryptedAccessToken = null;
  this.encryptedRefreshToken = null;
  this.tokenExpiresAt = null;
  return this;
};

const SocialAccount = mongoose.model("SocialAccount", socialAccountSchema);
SocialAccount.SUPPORTED_PLATFORMS = SUPPORTED_PLATFORMS;
SocialAccount.ACCOUNT_TYPES = ACCOUNT_TYPES;
SocialAccount.ACCOUNT_STATUSES = ACCOUNT_STATUSES;

module.exports = SocialAccount;
