
const mongoose = require("mongoose");

const mediaAssetSchema = new mongoose.Schema(
  {
    filename: {
      type: String,
      required: true,
      trim: true,
      maxlength: 255,
    },

    gridFsId: {
      type: mongoose.Schema.Types.ObjectId,
      required: true,
      unique: true,
    },

    workspaceId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Workspace",
      required: true,
    },

    mimeType: {
      type: String,
      required: true,
      enum: [
        "image/jpeg",
        "image/png",
        "image/webp",
        "image/gif",
        "video/mp4",
        "video/webm",
        "video/quicktime",
      ],
    },

    size: {
      type: Number,
      required: true,
      min: 1,
    },

    width: {
      type: Number,
      min: 1,
      default: null,
    },

    height: {
      type: Number,
      min: 1,
      default: null,
    },

    durationSec: {
      type: Number,
      min: 0,
      default: null,
    },

    altText: {
      type: String,
      trim: true,
      maxlength: 500,
      default: "",
    },

    tags: {
      type: [
        {
          type: String,
          trim: true,
          lowercase: true,
          maxlength: 50,
        },
      ],
      default: [],
    },

    folder: {
      type: String,
      trim: true,
      maxlength: 100,
      default: "General",
    },

    uploadedBy: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
    },
  },
  {
    timestamps: true,

    toJSON: {
      transform: function (doc, ret) {
        delete ret.__v;
        return ret;
      },
    },
  }
);

mediaAssetSchema.index({
  workspaceId: 1,
  createdAt: -1,
});

mediaAssetSchema.index({
  workspaceId: 1,
  tags: 1,
});

mediaAssetSchema.index({
  workspaceId: 1,
  folder: 1,
});

module.exports = mongoose.model(
  "MediaAsset",
  mediaAssetSchema
);
