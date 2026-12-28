
const {
  MAX_IMAGE_SIZE,
  MAX_VIDEO_SIZE,
  ALLOWED_MIME_TYPES,
  isAllowedMimeType,
  getMaxFileSize,
  validateMediaFile,
} = require("../../../src/services/mediaValidationService");

const validPng = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aZ1sAAAAASUVORK5CYII=",
  "base64"
);

describe("Member 4 - Media Validation Service", () => {
  describe("File size configuration", () => {
    test("sets image size limit to 10 MiB", () => {
      expect(MAX_IMAGE_SIZE).toBe(10 * 1024 * 1024);
    });

    test("sets video size limit to 50 MiB", () => {
      expect(MAX_VIDEO_SIZE).toBe(50 * 1024 * 1024);
    });

    test.each([
      "image/jpeg",
      "image/png",
      "image/webp",
      "image/gif",
    ])("returns image size limit for %s", (mimeType) => {
      expect(getMaxFileSize(mimeType)).toBe(MAX_IMAGE_SIZE);
    });

    test.each([
      "video/mp4",
      "video/webm",
      "video/quicktime",
    ])("returns video size limit for %s", (mimeType) => {
      expect(getMaxFileSize(mimeType)).toBe(MAX_VIDEO_SIZE);
    });

    test("returns zero for unsupported MIME types", () => {
      expect(getMaxFileSize("application/pdf")).toBe(0);
    });
  });

  describe("MIME type validation", () => {
    test("contains seven supported MIME types", () => {
      expect(ALLOWED_MIME_TYPES).toHaveLength(7);
    });

    test.each([
      "image/jpeg",
      "image/png",
      "image/webp",
      "image/gif",
      "video/mp4",
      "video/webm",
      "video/quicktime",
    ])("allows supported MIME type: %s", (mimeType) => {
      expect(isAllowedMimeType(mimeType)).toBe(true);
    });

    test.each([
      "application/pdf",
      "text/plain",
      "application/zip",
      "image/svg+xml",
      "application/octet-stream",
    ])("rejects unsupported MIME type: %s", (mimeType) => {
      expect(isAllowedMimeType(mimeType)).toBe(false);
    });
  });

  describe("File validation", () => {
    test("rejects missing file", async () => {
      await expect(validateMediaFile(null)).rejects.toMatchObject({
        statusCode: 400,
      });
    });

    test("rejects missing file buffer", async () => {
      await expect(
        validateMediaFile({
          mimetype: "image/png",
        })
      ).rejects.toMatchObject({
        statusCode: 400,
      });
    });

    test("rejects non-buffer file content", async () => {
      await expect(
        validateMediaFile({
          mimetype: "image/png",
          buffer: "invalid buffer",
        })
      ).rejects.toMatchObject({
        statusCode: 400,
      });
    });

    test("rejects empty file buffer", async () => {
      await expect(
        validateMediaFile({
          mimetype: "image/png",
          buffer: Buffer.alloc(0),
        })
      ).rejects.toMatchObject({
        statusCode: 400,
      });
    });

    test("rejects unsupported declared MIME type", async () => {
      await expect(
        validateMediaFile({
          mimetype: "text/plain",
          buffer: Buffer.from("test file"),
        })
      ).rejects.toMatchObject({
        statusCode: 415,
      });
    });

    test("rejects oversized image", async () => {
      await expect(
        validateMediaFile({
          mimetype: "image/png",
          buffer: Buffer.alloc(MAX_IMAGE_SIZE + 1),
        })
      ).rejects.toMatchObject({
        statusCode: 413,
      });
    });

    test("rejects oversized video", async () => {
      await expect(
        validateMediaFile({
          mimetype: "video/mp4",
          buffer: Buffer.alloc(MAX_VIDEO_SIZE + 1),
        })
      ).rejects.toMatchObject({
        statusCode: 413,
      });
    });

    test("rejects fake PNG file content", async () => {
      await expect(
        validateMediaFile({
          mimetype: "image/png",
          buffer: Buffer.from("This is not a PNG image"),
        })
      ).rejects.toMatchObject({
        statusCode: 415,
      });
    });

    test("rejects MIME type and content mismatch", async () => {
      await expect(
        validateMediaFile({
          mimetype: "image/jpeg",
          buffer: validPng,
        })
      ).rejects.toMatchObject({
        statusCode: 415,
      });
    });

    test("accepts valid PNG content and returns metadata", async () => {
      const result = await validateMediaFile({
        mimetype: "image/png",
        buffer: validPng,
      });

      expect(result).toEqual({
        mimeType: "image/png",
        extension: "png",
        size: validPng.length,
        mediaType: "image",
      });
    });

    test("uses actual buffer size instead of declared size", async () => {
      const result = await validateMediaFile({
        mimetype: "image/png",
        buffer: validPng,
        size: 999999,
      });

      expect(result.size).toBe(validPng.length);
    });
  });
});
