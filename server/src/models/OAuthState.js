const mongoose = require("mongoose");

const SUPPORTED_PLATFORMS = Object.freeze([
  "facebook",
  "instagram",
  "tiktok",
  "x",
  "linkedin",
  "sandbox",
]);

const CONSENT_DECISIONS = Object.freeze(["approve", "deny"]);

const oauthStateSchema = new mongoose.Schema(
  {
    stateHash: {
      type: String,
      required: true,
      unique: true,
      select: false,
      match: /^[0-9a-f]{64}$/,
    },

    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },

    workspaceId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Workspace",
      required: true,
      index: true,
    },

    platform: {
      type: String,
      enum: SUPPORTED_PLATFORMS,
      required: true,
      lowercase: true,
      trim: true,
    },

    encryptedCodeVerifier: {
      type: String,
      default: null,
      select: false,
    },

    consentDecision: {
      type: String,
      enum: [...CONSENT_DECISIONS, null],
      default: null,
      select: false,
    },

    expiresAt: {
      type: Date,
      required: true,
    },
  },
  {
    timestamps: true,
    toJSON: {
      transform(doc, ret) {
        delete ret.stateHash;
        delete ret.encryptedCodeVerifier;
        delete ret.consentDecision;
        delete ret.__v;
        return ret;
      },
    },
  }
);

// Automatically purge expired OAuth states
oauthStateSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

const OAuthState = mongoose.model("OAuthState", oauthStateSchema);
OAuthState.SUPPORTED_PLATFORMS = SUPPORTED_PLATFORMS;
OAuthState.CONSENT_DECISIONS = CONSENT_DECISIONS;

module.exports = OAuthState;
