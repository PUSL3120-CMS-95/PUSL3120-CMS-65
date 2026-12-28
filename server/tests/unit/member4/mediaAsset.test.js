
const mongoose = require("mongoose");
const MediaAsset = require("../../../src/models/MediaAsset");

function createValidMedia(overrides = {}) {
  return new MediaAsset({
    filename: "test-image.png",
    gridFsId: new mongoose.Types.ObjectId(),
    workspaceId: new mongoose.Types.ObjectId(),
    mimeType: "image/png",
    size: 1024,
    uploadedBy: new mongoose.Types.ObjectId(),
    ...overrides,
  });
}

describe("Member 4 - MediaAsset Model", () => {
  test("accepts a valid image media asset", async () => {
    const media = createValidMedia();

    await expect(media.validate()).resolves.toBeUndefined();
  });

  test("accepts a valid video media asset", async () => {
    const media = createValidMedia({
      filename: "test-video.mp4",
      mimeType: "video/mp4",
      size: 2048,
    });

    await expect(media.validate()).resolves.toBeUndefined();
  });

  test.each([
    "filename",
    "gridFsId",
    "workspaceId",
    "mimeType",
    "size",
    "uploadedBy",
  ])("rejects missing required field: %s", async (field) => {
    const media = createValidMedia({
      [field]: undefined,
    });

    await expect(media.validate()).rejects.toMatchObject({
      errors: {
        [field]: expect.anything(),
      },
    });
  });

  test.each([
    "image/jpeg",
    "image/png",
    "image/webp",
    "image/gif",
    "video/mp4",
    "video/webm",
    "video/quicktime",
  ])("accepts supported MIME type: %s", async (mimeType) => {
    const media = createValidMedia({ mimeType });

    await expect(media.validate()).resolves.toBeUndefined();
  });

  test("rejects unsupported MIME types", async () => {
    const media = createValidMedia({
      mimeType: "application/pdf",
    });

    await expect(media.validate()).rejects.toMatchObject({
      errors: {
        mimeType: expect.anything(),
      },
    });
  });

  test.each([0, -100])(
    "rejects invalid file size: %s",
    async (size) => {
      const media = createValidMedia({ size });

      await expect(media.validate()).rejects.toMatchObject({
        errors: {
          size: expect.anything(),
        },
      });
    }
  );

  test("assigns correct default metadata values", () => {
    const media = createValidMedia();

    expect(media.folder).toBe("General");
    expect(media.altText).toBe("");
    expect(media.tags).toEqual([]);
    expect(media.width).toBeNull();
    expect(media.height).toBeNull();
    expect(media.durationSec).toBeNull();
  });

  test("trims filename and metadata strings", () => {
    const media = createValidMedia({
      filename: "  banner.png  ",
      altText: "  Marketing banner  ",
      folder: "  Marketing  ",
    });

    expect(media.filename).toBe("banner.png");
    expect(media.altText).toBe("Marketing banner");
    expect(media.folder).toBe("Marketing");
  });

  test("normalizes tags to lowercase and trims spaces", () => {
    const media = createValidMedia({
      tags: ["  BANNER  ", "Marketing", "TEST"],
    });

    expect(media.tags).toEqual([
      "banner",
      "marketing",
      "test",
    ]);
  });

  test.each([
    ["filename", "a".repeat(256)],
    ["altText", "a".repeat(501)],
    ["folder", "a".repeat(101)],
  ])("rejects excessive length for %s", async (field, value) => {
    const media = createValidMedia({
      [field]: value,
    });

    await expect(media.validate()).rejects.toMatchObject({
      errors: {
        [field]: expect.anything(),
      },
    });
  });

  test("rejects excessively long tags", async () => {
    const media = createValidMedia({
      tags: ["a".repeat(51)],
    });

    await expect(media.validate()).rejects.toBeInstanceOf(
      mongoose.Error.ValidationError
    );
  });

  test.each([
    ["width", 0],
    ["height", 0],
    ["durationSec", -1],
  ])("rejects invalid %s", async (field, value) => {
    const media = createValidMedia({
      [field]: value,
    });

    await expect(media.validate()).rejects.toMatchObject({
      errors: {
        [field]: expect.anything(),
      },
    });
  });

  test("removes version key from JSON output", () => {
    const media = createValidMedia({
      __v: 0,
    });

    const json = media.toJSON();

    expect(json).not.toHaveProperty("__v");
  });
});
