
const { describe, test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const mongoose = require("mongoose");
const request = require("supertest");
const { randomUUID } = require("node:crypto");

process.env.NODE_ENV = "test";
process.env.CLIENT_URL = "http://localhost:5173";
process.env.JWT_ACCESS_SECRET = "member4-test-access-secret";
process.env.JWT_REFRESH_SECRET = "member4-test-refresh-secret";
process.env.JWT_ACCESS_EXPIRES_IN = "15m";
process.env.JWT_REFRESH_EXPIRES_IN = "7d";
process.env.MEDIA_URL_SECRET = "a".repeat(64);
process.env.MEDIA_URL_EXPIRES_IN = "900";
process.env.MEDIA_PUBLIC_BASE_URL = "http://localhost:5000";

const app = require("../../../src/app");

const User = require("../../../src/models/User");
const Workspace = require("../../../src/models/Workspace");
const Invitation = require("../../../src/models/Invitation");
const RefreshSession = require("../../../src/models/RefreshSession");
const MediaAsset = require("../../../src/models/MediaAsset");

const dbName =
  `omnipost_m4_test_${randomUUID().replace(/-/g, "")}`;

const password = "Integration123!";

const validPng = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aZ1sAAAAASUVORK5CYII=",
  "base64"
);

let admin;
let otherAdmin;
let editor;
let reviewer;
let viewer;

let mediaId;
let secondMediaId;
let gridFsId;

const bearer = (account) =>
  `Bearer ${account.accessToken}`;

async function login(email) {
  const response = await request(app)
    .post("/api/auth/login")
    .send({ email, password });

  assert.equal(
    response.status,
    200,
    JSON.stringify(response.body)
  );

  assert.ok(response.body.data.accessToken);

  return response.body.data;
}

async function createAdmin(email, workspaceName) {
  const response = await request(app)
    .post("/api/auth/register")
    .send({
      name: "Media Test Administrator",
      email,
      password,
      workspaceType: "organization",
      workspaceName,
    });

  assert.equal(
    response.status,
    201,
    JSON.stringify(response.body)
  );

  return login(email);
}

async function createRoleAccount(role) {
  const email = `${role}@member4-test.example.com`;

  const invitation = await request(app)
    .post("/api/invitations")
    .set("Authorization", bearer(admin))
    .send({ email, role });

  assert.equal(
    invitation.status,
    201,
    JSON.stringify(invitation.body)
  );

  const token = invitation.body.data.invitationToken;

  assert.ok(token);

  const accepted = await request(app)
    .post("/api/invitations/accept")
    .send({
      token,
      name: `Media Test ${role}`,
      password,
    });

  assert.ok(
    [200, 201].includes(accepted.status),
    JSON.stringify(accepted.body)
  );

  const account = await login(email);

  assert.equal(account.user.role, role);

  return account;
}

function uploadMedia(
  account,
  filename = "marketing-banner.png",
  buffer = validPng,
  contentType = "image/png"
) {
  return request(app)
    .post("/api/media/upload")
    .set("Authorization", bearer(account))
    .attach("file", buffer, {
      filename,
      contentType,
    });
}

function binaryParser(res, callback) {
  const chunks = [];

  res.on("data", (chunk) => chunks.push(chunk));

  res.on("end", () => {
    callback(null, Buffer.concat(chunks));
  });

  res.on("error", callback);
}

before(async () => {
  await mongoose.connect(
    "mongodb://127.0.0.1:27017",
    {
      dbName,
      serverSelectionTimeoutMS: 5000,
    }
  );

  assert.equal(mongoose.connection.name, dbName);

  await Promise.all([
    User.init(),
    Workspace.init(),
    Invitation.init(),
    RefreshSession.init(),
    MediaAsset.init(),
  ]);

  admin = await createAdmin(
    "admin@member4-test.example.com",
    "Member 4 Test Workspace"
  );

  otherAdmin = await createAdmin(
    "other-admin@member4-test.example.com",
    "Other Test Workspace"
  );

  editor = await createRoleAccount("editor");
  reviewer = await createRoleAccount("reviewer");
  viewer = await createRoleAccount("viewer");

  const first = await uploadMedia(admin);

  assert.equal(first.status, 201);

  mediaId = first.body.data._id;
  gridFsId = first.body.data.gridFsId;

  const second = await uploadMedia(
    admin,
    "second-image.png"
  );

  assert.equal(second.status, 201);

  secondMediaId = second.body.data._id;

  console.log("Member 4 API test setup completed");
}, { timeout: 60000 });

after(async () => {
  try {
    if (
      mongoose.connection.readyState === 1 &&
      mongoose.connection.name === dbName &&
      dbName.startsWith("omnipost_m4_test_")
    ) {
      await mongoose.connection.dropDatabase();

      console.log(
        "Temporary Member 4 API test database removed"
      );
    }
  } finally {
    await mongoose.disconnect();
  }
});

describe(
  "Member 4 - Media API Integration",
  { concurrency: false },
  () => {
    // AUTHENTICATION

    test("rejects unauthenticated media listing", async () => {
      const response = await request(app)
        .get("/api/media");

      assert.equal(response.status, 401);
    });

    test("rejects invalid access tokens", async () => {
      const response = await request(app)
        .get("/api/media")
        .set("Authorization", "Bearer invalid-token");

      assert.equal(response.status, 401);
    });

    test("rejects unauthenticated media upload", async () => {
      const response = await request(app)
        .post("/api/media/upload")
        .attach("file", validPng, "test.png");

      assert.equal(response.status, 401);
    });

    // UPLOAD AND LISTING

    test("allows admin to upload a valid image", async () => {
      const response = await uploadMedia(
        admin,
        "admin-upload.png"
      );

      assert.equal(response.status, 201);
      assert.equal(response.body.success, true);
      assert.equal(response.body.data.mimeType, "image/png");
      assert.equal(response.body.data.size, validPng.length);
      assert.ok(response.body.data.gridFsId);
      assert.equal(
        String(response.body.data.workspaceId),
        String(admin.user.workspaceId)
      );
    });

    test("lists media belonging to the workspace", async () => {
      const response = await request(app)
        .get("/api/media")
        .set("Authorization", bearer(admin));

      assert.equal(response.status, 200);
      assert.ok(Array.isArray(response.body.data));
      assert.ok(response.body.pagination.total >= 2);

      for (const media of response.body.data) {
        assert.equal(
          String(media.workspaceId),
          String(admin.user.workspaceId)
        );
      }
    });

    test("retrieves a single media asset", async () => {
      const response = await request(app)
        .get(`/api/media/${mediaId}`)
        .set("Authorization", bearer(admin));

      assert.equal(response.status, 200);
      assert.equal(response.body.data._id, mediaId);
      assert.equal(
        response.body.data.filename,
        "marketing-banner.png"
      );
    });

    test("rejects an invalid media ID", async () => {
      const response = await request(app)
        .get("/api/media/invalid-id")
        .set("Authorization", bearer(admin));

      assert.equal(response.status, 400);
    });

    test("returns 404 for nonexistent media", async () => {
      const missingId = new mongoose.Types.ObjectId();

      const response = await request(app)
        .get(`/api/media/${missingId}`)
        .set("Authorization", bearer(admin));

      assert.equal(response.status, 404);
    });

    // PREVIEW AND DOWNLOAD

    test("previews media with correct binary content", async () => {
      const response = await request(app)
        .get(`/api/media/${mediaId}/preview`)
        .set("Authorization", bearer(admin))
        .buffer(true)
        .parse(binaryParser);

      assert.equal(response.status, 200);
      assert.match(
        response.headers["content-type"],
        /^image\/png/
      );
      assert.match(
        response.headers["content-disposition"],
        /^inline/
      );
      assert.deepEqual(response.body, validPng);
    });

    test("downloads media with correct binary content", async () => {
      const response = await request(app)
        .get(`/api/media/${mediaId}/download`)
        .set("Authorization", bearer(admin))
        .buffer(true)
        .parse(binaryParser);

      assert.equal(response.status, 200);
      assert.match(
        response.headers["content-disposition"],
        /^attachment/
      );
      assert.deepEqual(response.body, validPng);
    });

    // METADATA

    test("updates and normalizes media metadata", async () => {
      const response = await request(app)
        .patch(`/api/media/${mediaId}`)
        .set("Authorization", bearer(admin))
        .send({
          altText: "  Marketing banner  ",
          tags: ["BANNER", "Marketing", "banner"],
          folder: "Marketing",
        });

      assert.equal(response.status, 200);
      assert.equal(
        response.body.data.altText,
        "Marketing banner"
      );
      assert.deepEqual(
        response.body.data.tags,
        ["banner", "marketing"]
      );
      assert.equal(response.body.data.folder, "Marketing");
      assert.equal(response.body.data.gridFsId, gridFsId);
    });

    test("rejects invalid metadata updates", async () => {
      const response = await request(app)
        .patch(`/api/media/${mediaId}`)
        .set("Authorization", bearer(admin))
        .send({ folder: "   " });

      assert.equal(response.status, 400);
    });

    test("rejects empty metadata updates", async () => {
      const response = await request(app)
        .patch(`/api/media/${mediaId}`)
        .set("Authorization", bearer(admin))
        .send({});

      assert.equal(response.status, 400);
    });

    // SEARCH AND FILTERS

    test("searches media by filename", async () => {
      const response = await request(app)
        .get("/api/media")
        .query({ search: "marketing-banner" })
        .set("Authorization", bearer(admin));

      assert.equal(response.status, 200);
      assert.equal(response.body.pagination.total, 1);
      assert.equal(response.body.data[0]._id, mediaId);
    });

    test("filters media by image type", async () => {
      const response = await request(app)
        .get("/api/media")
        .query({ type: "image" })
        .set("Authorization", bearer(admin));

      assert.equal(response.status, 200);
      assert.ok(response.body.data.length > 0);

      for (const media of response.body.data) {
        assert.ok(media.mimeType.startsWith("image/"));
      }
    });

    test("returns no videos when only images exist", async () => {
      const response = await request(app)
        .get("/api/media")
        .query({ type: "video" })
        .set("Authorization", bearer(admin));

      assert.equal(response.status, 200);
      assert.equal(response.body.pagination.total, 0);
    });

    test("filters media by folder", async () => {
      const response = await request(app)
        .get("/api/media")
        .query({ folder: "Marketing" })
        .set("Authorization", bearer(admin));

      assert.equal(response.status, 200);
      assert.equal(response.body.pagination.total, 1);
      assert.equal(response.body.data[0]._id, mediaId);
    });

    test("filters media by normalized tag", async () => {
      const response = await request(app)
        .get("/api/media")
        .query({ tag: "BANNER" })
        .set("Authorization", bearer(admin));

      assert.equal(response.status, 200);
      assert.equal(response.body.pagination.total, 1);
      assert.equal(response.body.data[0]._id, mediaId);
    });

    test("treats regex characters as literal search text", async () => {
      const response = await request(app)
        .get("/api/media")
        .query({ search: ".*" })
        .set("Authorization", bearer(admin));

      assert.equal(response.status, 200);
      assert.equal(response.body.pagination.total, 0);
    });

    test("returns correct pagination results", async () => {
      const first = await request(app)
        .get("/api/media")
        .query({ page: 1, limit: 1 })
        .set("Authorization", bearer(admin));

      const second = await request(app)
        .get("/api/media")
        .query({ page: 2, limit: 1 })
        .set("Authorization", bearer(admin));

      assert.equal(first.status, 200);
      assert.equal(second.status, 200);

      assert.equal(first.body.data.length, 1);
      assert.equal(second.body.data.length, 1);

      assert.equal(
        first.body.pagination.hasNextPage,
        true
      );

      assert.equal(
        second.body.pagination.hasPreviousPage,
        true
      );

      assert.notEqual(
        first.body.data[0]._id,
        second.body.data[0]._id
      );
    });

    test("rejects invalid pagination parameters", async () => {
      const response = await request(app)
        .get("/api/media")
        .query({ page: 0, limit: 101 })
        .set("Authorization", bearer(admin));

      assert.equal(response.status, 400);
    });

    test("rejects invalid media type filters", async () => {
      const response = await request(app)
        .get("/api/media")
        .query({ type: "document" })
        .set("Authorization", bearer(admin));

      assert.equal(response.status, 400);
    });

    // FILE VALIDATION

    test("rejects unsupported file types", async () => {
      const response = await uploadMedia(
        admin,
        "test.txt",
        Buffer.from("invalid file"),
        "text/plain"
      );

      assert.equal(response.status, 415);
    });

    test("rejects fake image content", async () => {
      const response = await uploadMedia(
        admin,
        "fake.png",
        Buffer.from("not a real image"),
        "image/png"
      );

      assert.equal(response.status, 415);
    });

    test("rejects oversized images", async () => {
      const response = await uploadMedia(
        admin,
        "oversized.png",
        Buffer.alloc(10 * 1024 * 1024 + 1),
        "image/png"
      );

      assert.equal(response.status, 413);
    });

    test("rejects oversized videos", async () => {
      const response = await uploadMedia(
        admin,
        "oversized.mp4",
        Buffer.alloc(50 * 1024 * 1024 + 1),
        "video/mp4"
      );

      assert.equal(response.status, 413);
    });

    test("rejects upload without a file", async () => {
      const response = await request(app)
        .post("/api/media/upload")
        .set("Authorization", bearer(admin));

      assert.equal(response.status, 400);
    });

    // ROLE-BASED ACCESS CONTROL

    test("allows editor to upload media", async () => {
      const response = await uploadMedia(
        editor,
        "editor-upload.png"
      );

      assert.equal(response.status, 201);
    });

    test("allows editor to update media metadata", async () => {
      const response = await request(app)
        .patch(`/api/media/${mediaId}`)
        .set("Authorization", bearer(editor))
        .send({ altText: "Updated by editor" });

      assert.equal(response.status, 200);
      assert.equal(
        response.body.data.altText,
        "Updated by editor"
      );
    });

    for (const role of ["editor", "reviewer", "viewer"]) {
      const accountForRole = () => ({
        editor,
        reviewer,
        viewer,
      })[role];

      test(`allows ${role} to list and read media`, async () => {
        const account = accountForRole();

        for (const endpoint of [
          "/api/media",
          `/api/media/${mediaId}`,
          `/api/media/${mediaId}/preview`,
          `/api/media/${mediaId}/download`,
        ]) {
          const response = await request(app)
            .get(endpoint)
            .set("Authorization", bearer(account));

          assert.equal(response.status, 200);
        }
      });

      test(`prevents ${role} from deleting media`, async () => {
        const response = await request(app)
          .delete(`/api/media/${mediaId}`)
          .set(
            "Authorization",
            bearer(accountForRole())
          );

        assert.equal(response.status, 403);
      });

      if (role !== "editor") {
        test(`prevents ${role} from uploading media`, async () => {
          const response = await uploadMedia(
            accountForRole(),
            "forbidden.png"
          );

          assert.equal(response.status, 403);
        });

        test(`prevents ${role} from editing media`, async () => {
          const response = await request(app)
            .patch(`/api/media/${mediaId}`)
            .set(
              "Authorization",
              bearer(accountForRole())
            )
            .send({ altText: "Unauthorized update" });

          assert.equal(response.status, 403);
        });
      }
    }

    // WORKSPACE ISOLATION

    test("does not list media from another workspace", async () => {
      const response = await request(app)
        .get("/api/media")
        .set("Authorization", bearer(otherAdmin));

      assert.equal(response.status, 200);
      assert.equal(response.body.pagination.total, 0);
    });

    test("blocks cross-workspace media details", async () => {
      const response = await request(app)
        .get(`/api/media/${mediaId}`)
        .set("Authorization", bearer(otherAdmin));

      assert.equal(response.status, 404);
    });

    test("blocks cross-workspace preview", async () => {
      const response = await request(app)
        .get(`/api/media/${mediaId}/preview`)
        .set("Authorization", bearer(otherAdmin));

      assert.equal(response.status, 404);
    });

    test("blocks cross-workspace download", async () => {
      const response = await request(app)
        .get(`/api/media/${mediaId}/download`)
        .set("Authorization", bearer(otherAdmin));

      assert.equal(response.status, 404);
    });

    test("blocks cross-workspace metadata updates", async () => {
      const response = await request(app)
        .patch(`/api/media/${mediaId}`)
        .set("Authorization", bearer(otherAdmin))
        .send({ altText: "Unauthorized update" });

      assert.equal(response.status, 404);
    });

    test("blocks cross-workspace deletion", async () => {
      const response = await request(app)
        .delete(`/api/media/${mediaId}`)
        .set("Authorization", bearer(otherAdmin));

      assert.equal(response.status, 404);
    });
    // FILENAME RENAME

    test("allows admin to rename media", async () => {
      const response = await request(app)
        .patch(`/api/media/${mediaId}`)
        .set("Authorization", bearer(admin))
        .send({ filename: "renamed-banner.png" });

      assert.equal(response.status, 200);
      assert.equal(response.body.success, true);
      assert.equal(
        response.body.data.filename,
        "renamed-banner.png"
      );
      assert.equal(response.body.data.gridFsId, gridFsId);
      assert.equal(response.body.data.mimeType, "image/png");
      assert.equal(response.body.data.size, validPng.length);
    });

    test("persists the renamed filename in database", async () => {
      const media = await MediaAsset.findById(mediaId);

      assert.ok(media);
      assert.equal(media.filename, "renamed-banner.png");
      assert.equal(String(media.gridFsId), gridFsId);
    });

    test("rejects empty filenames", async () => {
      const response = await request(app)
        .patch(`/api/media/${mediaId}`)
        .set("Authorization", bearer(admin))
        .send({ filename: "   " });

      assert.equal(response.status, 400);
    });

    test("rejects invalid filename characters", async () => {
      const response = await request(app)
        .patch(`/api/media/${mediaId}`)
        .set("Authorization", bearer(admin))
        .send({ filename: "../invalid.png" });

      assert.equal(response.status, 400);
    });

    test("rejects filenames longer than 255 characters", async () => {
      const response = await request(app)
        .patch(`/api/media/${mediaId}`)
        .set("Authorization", bearer(admin))
        .send({
          filename: "a".repeat(252) + ".png",
        });

      assert.equal(response.status, 400);
    });

    test("rejects incorrect filename extensions", async () => {
      const response = await request(app)
        .patch(`/api/media/${mediaId}`)
        .set("Authorization", bearer(admin))
        .send({ filename: "renamed-banner.mp4" });

      assert.equal(response.status, 400);
      assert.equal(
        response.body.message,
        "Filename extension must match the media type"
      );

      const media = await MediaAsset.findById(mediaId);

      assert.equal(media.filename, "renamed-banner.png");
    });

    test("preserves original file content after rename", async () => {
      const response = await request(app)
        .get(`/api/media/${mediaId}/download`)
        .set("Authorization", bearer(admin))
        .buffer(true)
        .parse(binaryParser);

      assert.equal(response.status, 200);

      assert.match(
        response.headers["content-disposition"],
        /renamed-banner\.png/
      );

      assert.deepEqual(response.body, validPng);
    });

    test("searches media using the renamed filename", async () => {
      const response = await request(app)
        .get("/api/media")
        .query({ search: "renamed-banner" })
        .set("Authorization", bearer(admin));

      assert.equal(response.status, 200);
      assert.equal(response.body.pagination.total, 1);
      assert.equal(response.body.data[0]._id, mediaId);
    });

    test("rejects unauthenticated media rename", async () => {
      const response = await request(app)
        .patch(`/api/media/${mediaId}`)
        .send({ filename: "unauthorized.png" });

      assert.equal(response.status, 401);
    });

    test("prevents reviewer and viewer from renaming media", async () => {
      for (const account of [reviewer, viewer]) {
        const response = await request(app)
          .patch(`/api/media/${mediaId}`)
          .set("Authorization", bearer(account))
          .send({ filename: "unauthorized.png" });

        assert.equal(response.status, 403);
      }
    });

    test("blocks cross-workspace media rename", async () => {
      const response = await request(app)
        .patch(`/api/media/${mediaId}`)
        .set("Authorization", bearer(otherAdmin))
        .send({ filename: "unauthorized.png" });

      assert.equal(response.status, 404);
    });

    test("allows editor to rename media", async () => {
      const response = await request(app)
        .patch(`/api/media/${mediaId}`)
        .set("Authorization", bearer(editor))
        .send({ filename: "editor-renamed.png" });

      assert.equal(response.status, 200);
      assert.equal(
        response.body.data.filename,
        "editor-renamed.png"
      );
      assert.equal(response.body.data.gridFsId, gridFsId);
    });
  // SIGNED MEDIA URL AND RANGE STREAMING

  test("generates a valid signed media URL", async () => {
    const response = await request(app)
      .get(`/api/media/${mediaId}/signed-url`)
      .set("Authorization", bearer(admin));

    assert.equal(response.status, 200);
    assert.ok(response.body.data.url);
    assert.ok(response.body.data.expiresAt);

    const url = new URL(response.body.data.url);

    assert.equal(
      url.pathname,
      `/public/media/${mediaId}`
    );

    assert.ok(url.searchParams.get("exp"));
    assert.ok(url.searchParams.get("sig"));
  });

  test("rejects unauthenticated signed URL generation", async () => {
    const response = await request(app)
      .get(`/api/media/${mediaId}/signed-url`);

    assert.equal(response.status, 401);
  });

  test("blocks cross-workspace signed URL generation", async () => {
    const response = await request(app)
      .get(`/api/media/${mediaId}/signed-url`)
      .set("Authorization", bearer(otherAdmin));

    assert.equal(response.status, 404);
  });

  test("streams signed media without authentication", async () => {
    const signed = await request(app)
      .get(`/api/media/${mediaId}/signed-url`)
      .set("Authorization", bearer(admin));

    assert.equal(signed.status, 200);

    const url = new URL(signed.body.data.url);

    const response = await request(app)
      .get(url.pathname + url.search)
      .buffer(true)
      .parse(binaryParser);

    assert.equal(response.status, 200);
    assert.deepEqual(response.body, validPng);
  });

  test("rejects unsigned public media requests", async () => {
    const response = await request(app)
      .get(`/public/media/${mediaId}`);

    assert.equal(response.status, 403);
  });

  test("rejects tampered signed media URLs", async () => {
    const signed = await request(app)
      .get(`/api/media/${mediaId}/signed-url`)
      .set("Authorization", bearer(admin));

    assert.equal(signed.status, 200);

    const url = new URL(signed.body.data.url);
    const signature = url.searchParams.get("sig");

    const tampered =
      (signature[0] === "a" ? "b" : "a") +
      signature.slice(1);

    url.searchParams.set("sig", tampered);

    const response = await request(app)
      .get(url.pathname + url.search);

    assert.equal(response.status, 403);
  });

  test("rejects expired signed media URLs", async () => {
    const { createHmac } = require("node:crypto");

    const expiredAt =
      Math.floor(Date.now() / 1000) - 60;

    const signature = createHmac(
      "sha256",
      Buffer.from(process.env.MEDIA_URL_SECRET, "hex")
    )
      .update(`media:${mediaId}:${expiredAt}`)
      .digest("hex");

    const response = await request(app)
      .get(
        `/public/media/${mediaId}?exp=${expiredAt}&sig=${signature}`
      );

    assert.equal(response.status, 403);
  });

  test("returns partial media content with HTTP 206", async () => {
    const response = await request(app)
      .get(`/api/media/${mediaId}/preview`)
      .set("Authorization", bearer(admin))
      .set("Range", "bytes=0-9")
      .buffer(true)
      .parse(binaryParser);

    assert.equal(response.status, 206);
    assert.equal(response.headers["accept-ranges"], "bytes");

    assert.equal(
      response.headers["content-range"],
      `bytes 0-9/${validPng.length}`
    );

    assert.equal(response.headers["content-length"], "10");

    assert.deepEqual(
      response.body,
      validPng.subarray(0, 10)
    );
  });

  test("supports range streaming through signed URLs", async () => {
    const signed = await request(app)
      .get(`/api/media/${mediaId}/signed-url`)
      .set("Authorization", bearer(admin));

    assert.equal(signed.status, 200);

    const url = new URL(signed.body.data.url);

    const response = await request(app)
      .get(url.pathname + url.search)
      .set("Range", "bytes=0-9")
      .buffer(true)
      .parse(binaryParser);

    assert.equal(response.status, 206);

    assert.equal(
      response.headers["content-range"],
      `bytes 0-9/${validPng.length}`
    );

    assert.deepEqual(
      response.body,
      validPng.subarray(0, 10)
    );
  });

  test("rejects unsatisfiable media ranges with HTTP 416", async () => {
    const response = await request(app)
      .get(`/api/media/${mediaId}/preview`)
      .set("Authorization", bearer(admin))
      .set("Range", "bytes=999999-1000000");

    assert.equal(response.status, 416);

    assert.equal(
      response.headers["content-range"],
      `bytes */${validPng.length}`
    );
  });

  test("blocks cross-workspace range streaming", async () => {
    const response = await request(app)
      .get(`/api/media/${mediaId}/preview`)
      .set("Authorization", bearer(otherAdmin))
      .set("Range", "bytes=0-9");

    assert.equal(response.status, 404);
  });

    // ADMIN DELETION AND CLEANUP

    test("allows admin to delete media", async () => {
      const response = await request(app)
        .delete(`/api/media/${mediaId}`)
        .set("Authorization", bearer(admin));

      assert.equal(response.status, 200);
      assert.equal(response.body.success, true);
    });

    test("returns 404 for deleted media", async () => {
      for (const suffix of [
        "",
        "/preview",
        "/download",
      ]) {
        const response = await request(app)
          .get(`/api/media/${mediaId}${suffix}`)
          .set("Authorization", bearer(admin));

        assert.equal(response.status, 404);
      }
    });

    test("removes media database record after deletion", async () => {
      const media = await MediaAsset.findById(mediaId);

      assert.equal(media, null);
    });

    test("removes GridFS file and chunks after deletion", async () => {
      const objectId = new mongoose.Types.ObjectId(gridFsId);
      const db = mongoose.connection.db;

      const files = await db
        .collection("media.files")
        .countDocuments({ _id: objectId });

      const chunks = await db
        .collection("media.chunks")
        .countDocuments({ files_id: objectId });

      assert.equal(files, 0);
      assert.equal(chunks, 0);
    });

    test("preserves other media after deletion", async () => {
      const response = await request(app)
        .get(`/api/media/${secondMediaId}`)
        .set("Authorization", bearer(admin));

      assert.equal(response.status, 200);
      assert.equal(
        response.body.data._id,
        secondMediaId
      );
    });
  }
);
