
const mongoose = require("mongoose");
const { Readable } = require("node:stream");
const { pipeline } = require("node:stream/promises");

const BUCKET_NAME = "media";

function getBucket() {
  if (
    mongoose.connection.readyState !== 1 ||
    !mongoose.connection.db
  ) {
    throw new Error("MongoDB connection is not ready");
  }

  return new mongoose.mongo.GridFSBucket(
    mongoose.connection.db,
    {
      bucketName: BUCKET_NAME,
    }
  );
}

function toObjectId(fileId) {
  if (!mongoose.isObjectIdOrHexString(fileId)) {
    throw new Error("Invalid GridFS file ID");
  }

  return new mongoose.Types.ObjectId(fileId);
}

async function uploadFile({
  buffer,
  filename,
  mimeType,
  metadata = {},
}) {
  if (!Buffer.isBuffer(buffer) || buffer.length === 0) {
    throw new Error("A valid file buffer is required");
  }

  if (
    typeof filename !== "string" ||
    !filename.trim()
  ) {
    throw new Error("Filename is required");
  }

  const bucket = getBucket();

  const uploadStream = bucket.openUploadStream(
    filename,
    {
      metadata: {
        ...metadata,
        mimeType,
      },
    }
  );

  try {
    await pipeline(
      Readable.from([buffer]),
      uploadStream
    );

    return uploadStream.id;
  } catch (error) {
    try {
      await bucket.delete(uploadStream.id);
    } catch {
      // Preserve the original upload error.
    }

    throw error;
  }
}

function downloadFile(fileId, options = {}) {
  const bucket = getBucket();

  const { start, end } = options;

  const streamOptions = {};

  if (start !== undefined) {
    if (
      !Number.isSafeInteger(start) ||
      start < 0
    ) {
      throw new Error("Invalid download start");
    }

    streamOptions.start = start;
  }

  if (end !== undefined) {
    if (
      !Number.isSafeInteger(end) ||
      end <= (start ?? 0)
    ) {
      throw new Error("Invalid download end");
    }

    streamOptions.end = end;
  }

  return bucket.openDownloadStream(
    toObjectId(fileId),
    streamOptions
  );
}

async function getFileInfo(fileId) {
  const bucket = getBucket();

  const files = await bucket
    .find({
      _id: toObjectId(fileId),
    })
    .limit(1)
    .toArray();

  return files[0] || null;
}

async function deleteFile(fileId) {
  const bucket = getBucket();

  await bucket.delete(
    toObjectId(fileId)
  );
}

module.exports = {
  getBucket,
  uploadFile,
  downloadFile,
  getFileInfo,
  deleteFile,
};
