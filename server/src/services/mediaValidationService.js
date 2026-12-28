
const MAX_IMAGE_SIZE = 10 * 1024 * 1024;
const MAX_VIDEO_SIZE = 50 * 1024 * 1024;

const ALLOWED_IMAGE_TYPES = [
  "image/jpeg",
  "image/png",
  "image/webp",
  "image/gif",
];

const ALLOWED_VIDEO_TYPES = [
  "video/mp4",
  "video/webm",
  "video/quicktime",
];

const ALLOWED_MIME_TYPES = [
  ...ALLOWED_IMAGE_TYPES,
  ...ALLOWED_VIDEO_TYPES,
];

function isAllowedMimeType(mimeType) {
  return ALLOWED_MIME_TYPES.includes(mimeType);
}

function getMaxFileSize(mimeType) {
  if (ALLOWED_IMAGE_TYPES.includes(mimeType)) {
    return MAX_IMAGE_SIZE;
  }

  if (ALLOWED_VIDEO_TYPES.includes(mimeType)) {
    return MAX_VIDEO_SIZE;
  }

  return 0;
}

function validationError(message, statusCode = 400) {
  const error = new Error(message);
  error.statusCode = statusCode;
  return error;
}

async function validateMediaFile(file) {
  if (
    !file ||
    !Buffer.isBuffer(file.buffer) ||
    file.buffer.length === 0
  ) {
    throw validationError("A valid media file is required");
  }

  if (!isAllowedMimeType(file.mimetype)) {
    throw validationError(
      "Unsupported media type",
      415
    );
  }

  const actualSize = file.buffer.length;

  if (actualSize > getMaxFileSize(file.mimetype)) {
    throw validationError(
      "File exceeds the allowed size limit",
      413
    );
  }

  const { fileTypeFromBuffer } = await import("file-type");

  let detectedType;

  try {
    detectedType = await fileTypeFromBuffer(file.buffer);
  } catch {
    throw validationError(
      "Invalid or unreadable media file",
      415
    );
  }

  if (
    !detectedType ||
    !isAllowedMimeType(detectedType.mime)
  ) {
    throw validationError(
      "Invalid or unsupported file content",
      415
    );
  }

  if (detectedType.mime !== file.mimetype) {
    throw validationError(
      "File content does not match the declared MIME type",
      415
    );
  }

  return {
    mimeType: detectedType.mime,
    extension: detectedType.ext,
    size: actualSize,
    mediaType: detectedType.mime.startsWith("image/")
      ? "image"
      : "video",
  };
}

module.exports = {
  MAX_IMAGE_SIZE,
  MAX_VIDEO_SIZE,
  ALLOWED_IMAGE_TYPES,
  ALLOWED_VIDEO_TYPES,
  ALLOWED_MIME_TYPES,
  isAllowedMimeType,
  getMaxFileSize,
  validateMediaFile,
};
