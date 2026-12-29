const path = require("node:path");
const mongoose = require("mongoose");
const MediaAsset = require("../models/MediaAsset");

const { pipeline } = require("node:stream/promises");

const {
  uploadFile,
  downloadFile,
  getFileInfo,
  deleteFile,
} = require("../services/gridFsService");

const {
  signMediaUrl,
  verifyMediaUrl,
} = require("../services/mediaUrlService");

const {
  parseMediaRange,
} = require("../services/mediaRangeService");

// UPLOAD MEDIA
async function uploadMediaAsset(req, res) {
  let gridFsId = null;

  try {
    if (!req.file || !req.mediaInfo) {
      return res.status(400).json({
        success: false,
        message: "Valid media file is required",
      });
    }

    const filename = req.file.originalname
      .replace(/\\/g, "/")
      .split("/")
      .pop()
      .replace(/[\u0000-\u001f\u007f]/g, "")
      .trim();

    if (!filename || filename.length > 255) {
      return res.status(400).json({
        success: false,
        message: "Invalid filename",
      });
    }

    const media = new MediaAsset({
      filename,
      gridFsId: new mongoose.Types.ObjectId(),
      workspaceId: req.user.workspaceId,
      mimeType: req.mediaInfo.mimeType,
      size: req.mediaInfo.size,
      uploadedBy: req.user._id,
    });

    await media.validate();

    gridFsId = await uploadFile({
      buffer: req.file.buffer,
      filename,
      mimeType: req.mediaInfo.mimeType,
      metadata: {
        workspaceId: req.user.workspaceId,
        uploadedBy: req.user._id,
      },
    });

    media.gridFsId = gridFsId;

    await media.save();

    return res.status(201).json({
      success: true,
      message: "Media uploaded successfully",
      data: media,
    });
  } catch (error) {
    if (gridFsId) {
      try {
        await deleteFile(gridFsId);
      } catch (cleanupError) {
        console.error(
          "Media cleanup failed:",
          cleanupError.name
        );
      }
    }

    console.error("Media upload failed:", error.name);

    return res.status(500).json({
      success: false,
      message: "Failed to upload media",
    });
  }
}

// LIST WORKSPACE MEDIA
async function listMediaAssets(req, res) {
  try {
    const {
      search = "",
      type = "all",
      folder = "",
      tag = "",
      page = "1",
      limit = "20",
      sort = "newest",
    } = req.query;

    // Validate query parameter types
    const parameters = [
      search,
      type,
      folder,
      tag,
      page,
      limit,
      sort,
    ];

    if (
      parameters.some(
        (value) => typeof value !== "string"
      )
    ) {
      return res.status(400).json({
        success: false,
        message: "Invalid query parameters",
      });
    }

    // Validate pagination
    const pageNumber = Number(page);
    const pageSize = Number(limit);

    if (
      !/^\d+$/.test(page) ||
      !/^\d+$/.test(limit) ||
      !Number.isSafeInteger(pageNumber) ||
      !Number.isSafeInteger(pageSize) ||
      pageNumber < 1 ||
      pageNumber > 10000 ||
      pageSize < 1 ||
      pageSize > 100
    ) {
      return res.status(400).json({
        success: false,
        message: "Invalid pagination parameters",
      });
    }

    // Validate media type
    if (!["all", "image", "video"].includes(type)) {
      return res.status(400).json({
        success: false,
        message: "Invalid media type",
      });
    }

    // Validate sorting
    if (!["newest", "oldest"].includes(sort)) {
      return res.status(400).json({
        success: false,
        message: "Invalid sort option",
      });
    }

    // Validate search and filter lengths
    if (
      search.length > 100 ||
      folder.length > 100 ||
      tag.length > 50
    ) {
      return res.status(400).json({
        success: false,
        message: "Search or filter value is too long",
      });
    }

    // Always restrict media to the user's workspace
    const filter = {
      workspaceId: req.user.workspaceId,
    };

    // Search by filename, alt text or tags
    if (search.trim()) {
      const escapedSearch = search
        .trim()
        .replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

      const searchRegex = new RegExp(
        escapedSearch,
        "i"
      );

      filter.$or = [
        { filename: searchRegex },
        { altText: searchRegex },
        { tags: searchRegex },
      ];
    }

    // Filter images or videos
    if (type === "image") {
      filter.mimeType = /^image\//;
    }

    if (type === "video") {
      filter.mimeType = /^video\//;
    }

    // Filter by folder
    if (folder.trim()) {
      filter.folder = folder.trim();
    }

    // Filter by tag
    if (tag.trim()) {
      filter.tags = tag.trim().toLowerCase();
    }

    // Sorting
    const sortOrder = sort === "oldest" ? 1 : -1;

    // Pagination
    const skip = (pageNumber - 1) * pageSize;

    const [media, total] = await Promise.all([
      MediaAsset.find(filter)
        .sort({
          createdAt: sortOrder,
          _id: sortOrder,
        })
        .skip(skip)
        .limit(pageSize),

      MediaAsset.countDocuments(filter),
    ]);

    const totalPages = Math.ceil(total / pageSize);

    return res.status(200).json({
      success: true,
      data: media,
      pagination: {
        page: pageNumber,
        limit: pageSize,
        total,
        totalPages,
        hasNextPage: pageNumber < totalPages,
        hasPreviousPage: pageNumber > 1,
      },
    });
  } catch (error) {
    console.error(
      "Media listing failed:",
      error.name
    );

    return res.status(500).json({
      success: false,
      message: "Failed to retrieve media",
    });
  }
}

// GET SINGLE MEDIA ASSET
async function getMediaAsset(req, res) {
  const { mediaId } = req.params;

  if (!mongoose.isObjectIdOrHexString(mediaId)) {
    return res.status(400).json({
      success: false,
      message: "Invalid media ID",
    });
  }

  try {
    const media = await MediaAsset.findOne({
      _id: mediaId,
      workspaceId: req.user.workspaceId,
    });

    if (!media) {
      return res.status(404).json({
        success: false,
        message: "Media not found",
      });
    }

    return res.status(200).json({
      success: true,
      data: media,
    });
  } catch (error) {
    console.error("Media retrieval failed:", error.name);

    return res.status(500).json({
      success: false,
      message: "Failed to retrieve media",
    });
  }
}
// GENERATE SIGNED MEDIA URL
async function generateSignedMediaUrl(req, res) {
  const { mediaId } = req.params;

  if (!mongoose.isObjectIdOrHexString(mediaId)) {
    return res.status(400).json({
      success: false,
      message: "Invalid media ID",
    });
  }

  try {
    const media = await MediaAsset.findOne({
      _id: mediaId,
      workspaceId: req.user.workspaceId,
    });

    if (!media) {
      return res.status(404).json({
        success: false,
        message: "Media not found",
      });
    }

    const fileInfo = await getFileInfo(
      media.gridFsId
    );

    if (!fileInfo) {
      return res.status(404).json({
        success: false,
        message: "Media file not found",
      });
    }

    const baseUrl = new URL(
      process.env.MEDIA_PUBLIC_BASE_URL
    );

    if (
      !["http:", "https:"].includes(baseUrl.protocol) ||
      baseUrl.username ||
      baseUrl.password ||
      baseUrl.pathname !== "/" ||
      baseUrl.search ||
      baseUrl.hash ||
      (
        process.env.NODE_ENV === "production" &&
        baseUrl.protocol !== "https:"
      )
    ) {
      throw new Error("Invalid public media base URL");
    }

    const signed = signMediaUrl(
      media._id.toString()
    );

    const url = new URL(
      signed.path,
      baseUrl.origin
    ).toString();

    res.setHeader(
      "Cache-Control",
      "private, no-store"
    );

    return res.status(200).json({
      success: true,
      data: {
        mediaId: media._id,
        url,
        expiresAt: signed.expiresAt,
      },
    });
  } catch (error) {
    console.error(
      "Signed media URL generation failed:",
      error.name
    );

    return res.status(500).json({
      success: false,
      message: "Failed to generate signed media URL",
    });
  }
}

// SHARED MEDIA FILE STREAMING
async function streamMediaFile(
  req,
  res,
  media,
  disposition,
  isPublic = false
) {
  const fileInfo = await getFileInfo(
    media.gridFsId
  );

  if (!fileInfo) {
    return res.status(404).json({
      success: false,
      message: "Media file not found",
    });
  }

  const fileSize = fileInfo.length;

  const range = parseMediaRange(
    req.method === "HEAD" || req.headers["if-range"]
      ? undefined
      : req.headers.range,
    fileSize
  );

  res.setHeader("Accept-Ranges", "bytes");
  res.setHeader("Cache-Control", "private, no-store");

  if (range?.invalid) {
    res.setHeader(
      "Content-Range",
      `bytes */${fileSize}`
    );

    return res.status(416).json({
      success: false,
      message: "Requested range is not satisfiable",
    });
  }

  const safeFilename = encodeURIComponent(
    media.filename
  ).replace(/[!'()*]/g, (char) =>
    "%" + char.charCodeAt(0).toString(16).toUpperCase()
  );

  res.setHeader("Content-Type", media.mimeType);

  res.setHeader(
    "Content-Disposition",
    `${disposition}; filename*=UTF-8''${safeFilename}`
  );

  res.setHeader(
    "X-Content-Type-Options",
    "nosniff"
  );

  if (isPublic) {
    res.setHeader(
      "Cross-Origin-Resource-Policy",
      "cross-origin"
    );

    res.setHeader(
      "Referrer-Policy",
      "no-referrer"
    );
  }

  if (range) {
    res.status(206);

    res.setHeader(
      "Content-Range",
      `bytes ${range.start}-${range.end}/${fileSize}`
    );

    res.setHeader(
      "Content-Length",
      String(range.length)
    );

    return pipeline(
      downloadFile(media.gridFsId, {
        start: range.start,
        end: range.end + 1,
      }),
      res
    );
  }

  res.status(200);

  res.setHeader(
    "Content-Length",
    String(fileSize)
  );

  if (req.method === "HEAD") {
    return res.end();
  }

  return pipeline(
    downloadFile(media.gridFsId),
    res
  );
}
// STREAM PUBLIC SIGNED MEDIA
async function streamPublicMediaAsset(req, res) {
  const { mediaId } = req.params;
  const { exp, sig } = req.query;

  res.setHeader("Cache-Control", "private, no-store");

  try {
    if (!verifyMediaUrl(mediaId, exp, sig)) {
      return res.status(403).json({
        success: false,
        message: "Invalid or expired media URL",
      });
    }

    const media = await MediaAsset.findById(mediaId);

    if (!media) {
      return res.status(404).json({
        success: false,
        message: "Media not found",
      });
    }

    return await streamMediaFile(
      req,
      res,
      media,
      "inline",
      true
    );
  } catch (error) {
    console.error(
      "Public media streaming failed:",
      error.name
    );

    if (res.destroyed) {
      return;
    }

    if (res.headersSent) {
      return res.destroy();
    }

    res.removeHeader("Content-Type");
    res.removeHeader("Content-Length");
    res.removeHeader("Content-Disposition");
    res.removeHeader("Content-Range");
    res.removeHeader("Accept-Ranges");

    return res.status(500).json({
      success: false,
      message: "Failed to retrieve media file",
    });
  }
}
// STREAM WORKSPACE MEDIA
async function streamMediaAsset(req, res, disposition) {
  const { mediaId } = req.params;

  if (!mongoose.isObjectIdOrHexString(mediaId)) {
    return res.status(400).json({
      success: false,
      message: "Invalid media ID",
    });
  }

  try {
    const media = await MediaAsset.findOne({
      _id: mediaId,
      workspaceId: req.user.workspaceId,
    });

    if (!media) {
      return res.status(404).json({
        success: false,
        message: "Media not found",
      });
    }

    return await streamMediaFile(
      req,
      res,
      media,
      disposition
    );
  } catch (error) {
    console.error(
      "Media streaming failed:",
      error.name
    );

    if (res.destroyed) {
      return;
    }

    if (res.headersSent) {
      return res.destroy();
    }

    res.removeHeader("Content-Type");
    res.removeHeader("Content-Length");
    res.removeHeader("Content-Disposition");
    res.removeHeader("Content-Range");
    res.removeHeader("Accept-Ranges");

    return res.status(500).json({
      success: false,
      message: "Failed to retrieve media file",
    });
  }
}
// PREVIEW MEDIA
async function previewMediaAsset(req, res) {
  return streamMediaAsset(req, res, "inline");
}

// DOWNLOAD MEDIA
async function downloadMediaAsset(req, res) {
  return streamMediaAsset(req, res, "attachment");
}


// UPDATE MEDIA METADATA
async function updateMediaAsset(req, res) {
  const { mediaId } = req.params;
  const { filename, altText, tags, folder } = req.body || {};

  if (!mongoose.isObjectIdOrHexString(mediaId)) {
    return res.status(400).json({
      success: false,
      message: "Invalid media ID",
    });
  }

  const updates = {};
    // Validate and update media filename
  if (filename !== undefined) {
    if (
      typeof filename !== "string" ||
      !filename.trim() ||
      filename.trim().length > 255 ||
      /[<>:"/\\|?*\u0000-\u001f\u007f]/.test(filename) ||
      [".", ".."].includes(filename.trim()) ||
      /[. ]$/.test(filename.trim())
    ) {
      return res.status(400).json({
        success: false,
        message: "Invalid filename",
      });
    }

    updates.filename = filename.trim();
  }

  if (altText !== undefined) {
    if (
      typeof altText !== "string" ||
      altText.trim().length > 500
    ) {
      return res.status(400).json({
        success: false,
        message: "Invalid alt text",
      });
    }

    updates.altText = altText.trim();
  }

  if (tags !== undefined) {
    if (
      !Array.isArray(tags) ||
      tags.length > 20 ||
      tags.some(
        (tag) =>
          typeof tag !== "string" ||
          !tag.trim() ||
          tag.trim().length > 50
      )
    ) {
      return res.status(400).json({
        success: false,
        message: "Invalid media tags",
      });
    }

    updates.tags = [
      ...new Set(
        tags.map((tag) => tag.trim().toLowerCase())
      ),
    ];
  }

  if (folder !== undefined) {
    if (
      typeof folder !== "string" ||
      !folder.trim() ||
      folder.trim().length > 100
    ) {
      return res.status(400).json({
        success: false,
        message: "Invalid folder name",
      });
    }

    updates.folder = folder.trim();
  }

  if (Object.keys(updates).length === 0) {
    return res.status(400).json({
      success: false,
      message: "No valid metadata updates provided",
    });
  }

  try {
        if (updates.filename !== undefined) {
      const existingMedia = await MediaAsset.findOne({
        _id: mediaId,
        workspaceId: req.user.workspaceId,
      });

      if (!existingMedia) {
        return res.status(404).json({
          success: false,
          message: "Media not found",
        });
      }

      const allowedExtensions = {
        "image/jpeg": [".jpg", ".jpeg"],
        "image/png": [".png"],
        "image/webp": [".webp"],
        "image/gif": [".gif"],
        "video/mp4": [".mp4"],
        "video/webm": [".webm"],
        "video/quicktime": [".mov"],
      };

      const extension = path
        .extname(updates.filename)
        .toLowerCase();

      if (
        !allowedExtensions[existingMedia.mimeType]
          ?.includes(extension)
      ) {
        return res.status(400).json({
          success: false,
          message: "Filename extension must match the media type",
        });
      }
    }
    const media = await MediaAsset.findOneAndUpdate(
      {
        _id: mediaId,
        workspaceId: req.user.workspaceId,
      },
      { $set: updates },
      {
        returnDocument: "after",
        runValidators: true,
      }
    );

    if (!media) {
      return res.status(404).json({
        success: false,
        message: "Media not found",
      });
    }

    return res.status(200).json({
      success: true,
      message: "Media metadata updated successfully",
      data: media,
    });
  } catch (error) {
    console.error("Media update failed:", error.name);

    return res.status(500).json({
      success: false,
      message: "Failed to update media metadata",
    });
  }
}

// DELETE MEDIA ASSET
async function deleteMediaAsset(req, res) {
  const { mediaId } = req.params;

  if (!mongoose.isObjectIdOrHexString(mediaId)) {
    return res.status(400).json({
      success: false,
      message: "Invalid media ID",
    });
  }

  try {
    const media = await MediaAsset.findOne({
      _id: mediaId,
      workspaceId: req.user.workspaceId,
    });

    if (!media) {
      return res.status(404).json({
        success: false,
        message: "Media not found",
      });
    }

    const fileInfo = await getFileInfo(media.gridFsId);

    if (fileInfo) {
      await deleteFile(media.gridFsId);
    }

    await MediaAsset.deleteOne({
      _id: media._id,
      workspaceId: req.user.workspaceId,
    });

    return res.status(200).json({
      success: true,
      message: "Media deleted successfully",
    });
  } catch (error) {
    console.error("Media deletion failed:", error.name);

    return res.status(500).json({
      success: false,
      message: "Failed to delete media",
    });
  }
}

module.exports = {
  uploadMediaAsset,
  listMediaAssets,
  getMediaAsset,
  previewMediaAsset,
  downloadMediaAsset,
  updateMediaAsset,
  deleteMediaAsset,
  generateSignedMediaUrl,
  streamPublicMediaAsset,
};
