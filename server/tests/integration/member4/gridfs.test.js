
const { describe, test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const mongoose = require("mongoose");
const { randomUUID, createHash } = require("node:crypto");

const {
  getBucket,
  uploadFile,
  downloadFile,
  getFileInfo,
  deleteFile,
} = require("../../../src/services/gridFsService");

const dbName = `omnipost_m4_test_${randomUUID().replace(/-/g, "")}`;

const validPng = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aZ1sAAAAASUVORK5CYII=",
  "base64"
);

async function createTestFile(overrides = {}) {
  return uploadFile({
    buffer: validPng,
    filename: "member4-test.png",
    mimeType: "image/png",
    metadata: {
      purpose: "integration-test",
    },
    ...overrides,
  });
}

async function readFileBuffer(fileId) {
  const chunks = [];

  for await (const chunk of downloadFile(fileId)) {
    chunks.push(chunk);
  }

  return Buffer.concat(chunks);
}

function calculateHash(buffer) {
  return createHash("sha256")
    .update(buffer)
    .digest("hex");
}

before(async () => {
  console.log("Connecting to Member 4 test database...");

  await mongoose.connect(
    "mongodb://127.0.0.1:27017",
    {
      dbName,
      serverSelectionTimeoutMS: 5000,
    }
  );

  assert.equal(mongoose.connection.name, dbName);

  console.log("Test database connected:", dbName);
}, { timeout: 30000 });

after(async () => {
  try {
    if (
      mongoose.connection.readyState === 1 &&
      mongoose.connection.name === dbName &&
      dbName.startsWith("omnipost_m4_test_")
    ) {
      await mongoose.connection.dropDatabase();

      console.log("Temporary Member 4 test database removed");
    }
  } finally {
    await mongoose.disconnect();
  }
});

describe(
  "Member 4 - GridFS Integration",
  { concurrency: false },
  () => {
    test("connects to an isolated test database", () => {
      assert.equal(mongoose.connection.readyState, 1);
      assert.equal(mongoose.connection.name, dbName);
      assert.notEqual(mongoose.connection.name, "omnipost");
    });

    test("creates a valid GridFS bucket", () => {
      const bucket = getBucket();

      assert.ok(bucket);
      assert.equal(typeof bucket.openUploadStream, "function");
      assert.equal(typeof bucket.openDownloadStream, "function");
    });

    test("uploads a file and returns a valid ObjectId", async () => {
      const fileId = await createTestFile();

      assert.ok(mongoose.isObjectIdOrHexString(fileId));

      const file = await getFileInfo(fileId);

      assert.ok(file);
      assert.equal(file.filename, "member4-test.png");
    });

    test("stores correct file size and MIME type", async () => {
      const fileId = await createTestFile();
      const file = await getFileInfo(fileId);

      assert.equal(file.length, validPng.length);
      assert.equal(file.metadata.mimeType, "image/png");
    });

    test("preserves custom file metadata", async () => {
      const fileId = await createTestFile({
        metadata: {
          workspaceId: "test-workspace",
          uploadedBy: "test-user",
          purpose: "media-library",
        },
      });

      const file = await getFileInfo(fileId);

      assert.equal(file.metadata.workspaceId, "test-workspace");
      assert.equal(file.metadata.uploadedBy, "test-user");
      assert.equal(file.metadata.purpose, "media-library");
    });

    test("downloads the original file content", async () => {
      const fileId = await createTestFile();
      const downloaded = await readFileBuffer(fileId);

      assert.deepEqual(downloaded, validPng);
    });

    test("preserves file integrity using SHA-256", async () => {
      const fileId = await createTestFile();
      const downloaded = await readFileBuffer(fileId);

      assert.equal(
        calculateHash(downloaded),
        calculateHash(validPng)
      );
    });

    test("stores and retrieves files across multiple chunks", async () => {
      const largeBuffer = Buffer.alloc(1024 * 1024, 0x61);

      const fileId = await createTestFile({
        buffer: largeBuffer,
        filename: "large-test-file.bin",
        mimeType: "application/octet-stream",
      });

      const chunkCount = await mongoose.connection.db
        .collection("media.chunks")
        .countDocuments({
          files_id: fileId,
        });

      assert.ok(chunkCount > 1);

      const downloaded = await readFileBuffer(fileId);

      assert.deepEqual(downloaded, largeBuffer);
    });

    test("accepts a string representation of a file ID", async () => {
      const fileId = await createTestFile();
      const file = await getFileInfo(fileId.toString());

      assert.ok(file);
      assert.equal(file._id.toString(), fileId.toString());
    });

    test("returns null for a nonexistent file", async () => {
      const missingId = new mongoose.Types.ObjectId();

      const file = await getFileInfo(missingId);

      assert.equal(file, null);
    });

    test("rejects an invalid GridFS file ID", async () => {
      await assert.rejects(
        () => getFileInfo("invalid-id"),
        /Invalid GridFS file ID/
      );
    });

    test("rejects an empty file buffer", async () => {
      await assert.rejects(
        () => createTestFile({
          buffer: Buffer.alloc(0),
        }),
        /A valid file buffer is required/
      );
    });

    test("rejects a non-buffer file", async () => {
      await assert.rejects(
        () => createTestFile({
          buffer: "invalid-buffer",
        }),
        /A valid file buffer is required/
      );
    });

    test("rejects an empty filename", async () => {
      await assert.rejects(
        () => createTestFile({
          filename: "   ",
        }),
        /Filename is required/
      );
    });

    test("rejects downloading a nonexistent file", async () => {
      const missingId = new mongoose.Types.ObjectId();

      await assert.rejects(
        () => readFileBuffer(missingId)
      );
    });

    test("deletes a stored file", async () => {
      const fileId = await createTestFile();

      await deleteFile(fileId);

      const file = await getFileInfo(fileId);

      assert.equal(file, null);
    });

    test("removes GridFS file records and chunks after deletion", async () => {
      const fileId = await createTestFile({
        buffer: Buffer.alloc(1024 * 1024, 0x62),
      });

      const db = mongoose.connection.db;

      const filesBefore = await db
        .collection("media.files")
        .countDocuments({
          _id: fileId,
        });

      const chunksBefore = await db
        .collection("media.chunks")
        .countDocuments({
          files_id: fileId,
        });

      assert.equal(filesBefore, 1);
      assert.ok(chunksBefore > 1);

      await deleteFile(fileId);

      const filesAfter = await db
        .collection("media.files")
        .countDocuments({
          _id: fileId,
        });

      const chunksAfter = await db
        .collection("media.chunks")
        .countDocuments({
          files_id: fileId,
        });

      assert.equal(filesAfter, 0);
      assert.equal(chunksAfter, 0);
    });

    test("deleting one file does not affect another file", async () => {
      const firstId = await createTestFile({
        filename: "first.png",
      });

      const secondId = await createTestFile({
        filename: "second.png",
      });

      await deleteFile(firstId);

      assert.equal(await getFileInfo(firstId), null);

      const remainingFile = await getFileInfo(secondId);

      assert.ok(remainingFile);
      assert.equal(remainingFile.filename, "second.png");

      const downloaded = await readFileBuffer(secondId);

      assert.deepEqual(downloaded, validPng);
    });
  }
);
