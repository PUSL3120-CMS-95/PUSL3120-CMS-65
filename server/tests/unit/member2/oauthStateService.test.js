const crypto = require("crypto");
const mongoose = require("mongoose");
const OAuthState = require("../../../src/models/OAuthState");
const {
  STATE_TTL_MS,
  SUPPORTED_PLATFORMS,
  hashOAuthState,
  createOAuthState,
  consumeOAuthState,
} = require("../../../src/services/oauthStateService");

describe("Member 2 - OAuth State Management", () => {
  const ORIGINAL_KEY = process.env.TOKEN_ENCRYPTION_KEY;
  const TEST_KEY = crypto.randomBytes(32).toString("hex");

  let store;

  beforeEach(() => {
    process.env.TOKEN_ENCRYPTION_KEY = TEST_KEY;
    store = new Map();

    // Simulate MongoDB unique insert and atomic findOneAndDelete semantics
    jest.spyOn(OAuthState, "create").mockImplementation(async (doc) => {
      const modelDoc = new OAuthState(doc);
      await modelDoc.validate();

      if (store.has(doc.stateHash)) {
        throw new Error("Duplicate stateHash");
      }

      const saved = {
        _id: new mongoose.Types.ObjectId(),
        stateHash: modelDoc.stateHash,
        userId: modelDoc.userId,
        workspaceId: modelDoc.workspaceId,
        platform: modelDoc.platform,
        encryptedCodeVerifier: modelDoc.encryptedCodeVerifier,
        expiresAt: modelDoc.expiresAt,
        createdAt: new Date(),
      };

      store.set(saved.stateHash, saved);
      return saved;
    });

    jest.spyOn(OAuthState, "findOneAndDelete").mockImplementation((query) => {
      return {
        select: async (projection) => {
          // Atomic lookup & deletion before any async yield, mirroring MongoDB document lock
          const record = store.get(query.stateHash);

          if (!record) {
            return null;
          }

          if (
            query.platform !== undefined &&
            record.platform !== query.platform
          ) {
            return null;
          }

          if (
            query.expiresAt &&
            query.expiresAt.$gt instanceof Date &&
            !(record.expiresAt.getTime() > query.expiresAt.$gt.getTime())
          ) {
            return null;
          }

          store.delete(query.stateHash);

          // Simulate asynchronous I/O completion after atomic delete
          await new Promise((resolve) => setImmediate(resolve));

          const result = {
            _id: record._id,
            userId: record.userId,
            workspaceId: record.workspaceId,
            platform: record.platform,
            expiresAt: record.expiresAt,
            createdAt: record.createdAt,
          };

          if (
            typeof projection === "string" &&
            projection.includes("+encryptedCodeVerifier")
          ) {
            result.encryptedCodeVerifier = record.encryptedCodeVerifier;
          }

          return result;
        },
      };
    });
  });

  afterEach(() => {
    jest.restoreAllMocks();

    if (ORIGINAL_KEY === undefined) {
      delete process.env.TOKEN_ENCRYPTION_KEY;
    } else {
      process.env.TOKEN_ENCRYPTION_KEY = ORIGINAL_KEY;
    }
  });

  describe("OAuthState Mongoose schema", () => {
    test("should validate a valid OAuthState document", async () => {
      const doc = new OAuthState({
        stateHash: "a".repeat(64),
        userId: new mongoose.Types.ObjectId(),
        workspaceId: new mongoose.Types.ObjectId(),
        platform: "facebook",
        expiresAt: new Date(Date.now() + STATE_TTL_MS),
      });

      await expect(doc.validate()).resolves.toBeUndefined();
    });

    test.each(["stateHash", "userId", "workspaceId", "platform", "expiresAt"])(
      "should require %s",
      async (field) => {
        const payload = {
          stateHash: "a".repeat(64),
          userId: new mongoose.Types.ObjectId(),
          workspaceId: new mongoose.Types.ObjectId(),
          platform: "linkedin",
          expiresAt: new Date(Date.now() + STATE_TTL_MS),
          [field]: undefined,
        };

        const doc = new OAuthState(payload);
        await expect(doc.validate()).rejects.toThrow();
      }
    );

    test("should reject unsupported platform values", async () => {
      const doc = new OAuthState({
        stateHash: "a".repeat(64),
        userId: new mongoose.Types.ObjectId(),
        workspaceId: new mongoose.Types.ObjectId(),
        platform: "myspace",
        expiresAt: new Date(Date.now() + STATE_TTL_MS),
      });

      await expect(doc.validate()).rejects.toThrow();
    });

    test("should define a MongoDB TTL index on expiresAt with expireAfterSeconds: 0", () => {
      const indexes = OAuthState.schema.indexes();
      const ttlIndex = indexes.find(
        ([fields, options]) =>
          fields.expiresAt === 1 && options.expireAfterSeconds === 0
      );

      expect(ttlIndex).toBeDefined();
    });

    test("should hide stateHash, encryptedCodeVerifier, and __v in toJSON output", () => {
      const doc = new OAuthState({
        stateHash: "b".repeat(64),
        userId: new mongoose.Types.ObjectId(),
        workspaceId: new mongoose.Types.ObjectId(),
        platform: "x",
        encryptedCodeVerifier: "v1:encrypted:value:here",
        expiresAt: new Date(Date.now() + STATE_TTL_MS),
      });

      const json = doc.toJSON();

      expect(json).not.toHaveProperty("stateHash");
      expect(json).not.toHaveProperty("encryptedCodeVerifier");
      expect(json).not.toHaveProperty("__v");
    });
  });

  describe("createOAuthState", () => {
    test("should generate a state with 10-minute lifetime and store only its SHA-256 hash", async () => {
      const userId = new mongoose.Types.ObjectId();
      const workspaceId = new mongoose.Types.ObjectId();
      const before = Date.now();

      const result = await createOAuthState({
        userId,
        workspaceId,
        platform: "Facebook",
      });

      const after = Date.now();

      expect(result.state).toMatch(/^[0-9a-f]{64}$/);
      expect(result.platform).toBe("facebook");
      expect(result.expiresAt).toBeInstanceOf(Date);
      expect(result.expiresAt.getTime()).toBeGreaterThanOrEqual(
        before + STATE_TTL_MS
      );
      expect(result.expiresAt.getTime()).toBeLessThanOrEqual(
        after + STATE_TTL_MS
      );

      // Should not return internal DB fields
      expect(result).not.toHaveProperty("stateHash");
      expect(result).not.toHaveProperty("encryptedCodeVerifier");
      expect(result).not.toHaveProperty("_id");

      // Plaintext state must never be stored in MongoDB
      const expectedHash = hashOAuthState(result.state);
      expect(store.has(result.state)).toBe(false);
      expect(store.has(expectedHash)).toBe(true);

      const storedRecord = store.get(expectedHash);
      expect(storedRecord.stateHash).toBe(expectedHash);
      expect(storedRecord.stateHash).not.toBe(result.state);
      expect(storedRecord.userId.toString()).toBe(userId.toString());
      expect(storedRecord.workspaceId.toString()).toBe(workspaceId.toString());
      expect(storedRecord.platform).toBe("facebook");
      expect(storedRecord.encryptedCodeVerifier).toBeNull();
    });

    test("should generate cryptographically distinct random states on repeated calls", async () => {
      const userId = new mongoose.Types.ObjectId();
      const workspaceId = new mongoose.Types.ObjectId();

      const generated = await Promise.all(
        Array.from({ length: 10 }, () =>
          createOAuthState({
            userId,
            workspaceId,
            platform: "instagram",
          })
        )
      );

      const uniqueStates = new Set(generated.map((item) => item.state));
      expect(uniqueStates.size).toBe(10);
      expect(store.size).toBe(10);
    });

    test("should expose the exact required supported platforms", () => {
      expect(SUPPORTED_PLATFORMS).toEqual([
        "facebook",
        "instagram",
        "tiktok",
        "x",
        "linkedin",
        "sandbox",
      ]);
    });

    test.each(SUPPORTED_PLATFORMS)(
      "should accept supported platform: %s",
      async (platform) => {
        const result = await createOAuthState({
          userId: new mongoose.Types.ObjectId(),
          workspaceId: new mongoose.Types.ObjectId(),
          platform,
        });

        expect(result.platform).toBe(platform);
      }
    );

    test("should reject invalid userId, workspaceId, or platform", async () => {
      const validId = new mongoose.Types.ObjectId();

      await expect(
        createOAuthState({
          userId: "invalid-user-id",
          workspaceId: validId,
          platform: "facebook",
        })
      ).rejects.toThrow("Invalid userId");

      await expect(
        createOAuthState({
          userId: validId,
          workspaceId: "invalid-workspace-id",
          platform: "facebook",
        })
      ).rejects.toThrow("Invalid workspaceId");

      await expect(
        createOAuthState({
          userId: validId,
          workspaceId: validId,
          platform: "unsupported-network",
        })
      ).rejects.toThrow("Unsupported OAuth platform");

      await expect(
        createOAuthState({
          userId: validId,
          workspaceId: validId,
          platform: "",
        })
      ).rejects.toThrow("Platform is required");
    });
  });

  describe("consumeOAuthState", () => {
    test("should validate and consume a valid state with exact user, workspace, and platform", async () => {
      const userId = new mongoose.Types.ObjectId();
      const workspaceId = new mongoose.Types.ObjectId();

      const { state } = await createOAuthState({
        userId,
        workspaceId,
        platform: "linkedin",
      });

      const consumed = await consumeOAuthState(state, "linkedin");

      expect(consumed).toEqual({
        userId: userId.toString(),
        workspaceId: workspaceId.toString(),
        platform: "linkedin",
        codeVerifier: null,
      });

      // Internal database fields must not be returned
      expect(consumed).not.toHaveProperty("_id");
      expect(consumed).not.toHaveProperty("stateHash");
      expect(consumed).not.toHaveProperty("encryptedCodeVerifier");

      // Record must be deleted from storage
      expect(store.size).toBe(0);
    });

    test.each([null, undefined, "", "short", "z".repeat(64), "a".repeat(64)])(
      "should reject invalid or unknown state: %p",
      async (badState) => {
        await expect(consumeOAuthState(badState, "facebook")).rejects.toThrow(
          "Invalid or expired OAuth state"
        );
      }
    );

    test.each([undefined, null, "", "   "])(
      "should reject missing, null, or empty expectedPlatform without consuming state: %p",
      async (missingPlatform) => {
        const { state } = await createOAuthState({
          userId: new mongoose.Types.ObjectId(),
          workspaceId: new mongoose.Types.ObjectId(),
          platform: "facebook",
        });

        const call =
          missingPlatform === undefined
            ? consumeOAuthState(state)
            : consumeOAuthState(state, missingPlatform);

        await expect(call).rejects.toThrow("Platform is required");
        expect(store.size).toBe(1);
      }
    );

    test("should reject an unsupported expectedPlatform without consuming state", async () => {
      const { state } = await createOAuthState({
        userId: new mongoose.Types.ObjectId(),
        workspaceId: new mongoose.Types.ObjectId(),
        platform: "facebook",
      });

      await expect(consumeOAuthState(state, "unsupported")).rejects.toThrow(
        "Unsupported OAuth platform"
      );
      expect(store.size).toBe(1);
    });

    test("should normalize expectedPlatform when consuming a valid state", async () => {
      const userId = new mongoose.Types.ObjectId();
      const workspaceId = new mongoose.Types.ObjectId();

      const { state } = await createOAuthState({
        userId,
        workspaceId,
        platform: "instagram",
      });

      const consumed = await consumeOAuthState(state, " Instagram ");

      expect(consumed).toEqual({
        userId: userId.toString(),
        workspaceId: workspaceId.toString(),
        platform: "instagram",
        codeVerifier: null,
      });
      expect(store.size).toBe(0);
    });

    test("should reject a valid state when expectedPlatform does not match and preserve it for the correct platform", async () => {
      const userId = new mongoose.Types.ObjectId();
      const workspaceId = new mongoose.Types.ObjectId();

      const { state } = await createOAuthState({
        userId,
        workspaceId,
        platform: "facebook",
      });

      await expect(consumeOAuthState(state, "sandbox")).rejects.toThrow(
        "Invalid or expired OAuth state"
      );
      expect(store.size).toBe(1);

      const consumed = await consumeOAuthState(state, "facebook");
      expect(consumed).toEqual({
        userId: userId.toString(),
        workspaceId: workspaceId.toString(),
        platform: "facebook",
        codeVerifier: null,
      });
      expect(store.size).toBe(0);
    });

    test("should reject expired states explicitly even if still present in MongoDB", async () => {
      const { state } = await createOAuthState({
        userId: new mongoose.Types.ObjectId(),
        workspaceId: new mongoose.Types.ObjectId(),
        platform: "tiktok",
      });

      // Force the stored record's expiration timestamp into the past (simulating TTL lag)
      const stateHash = hashOAuthState(state);
      const record = store.get(stateHash);
      record.expiresAt = new Date(Date.now() - 1000);

      await expect(consumeOAuthState(state, "tiktok")).rejects.toThrow(
        "Invalid or expired OAuth state"
      );
    });

    test("should reject reused states (replay protection)", async () => {
      const { state } = await createOAuthState({
        userId: new mongoose.Types.ObjectId(),
        workspaceId: new mongoose.Types.ObjectId(),
        platform: "sandbox",
      });

      const first = await consumeOAuthState(state, "sandbox");
      expect(first.platform).toBe("sandbox");

      await expect(consumeOAuthState(state, "sandbox")).rejects.toThrow(
        "Invalid or expired OAuth state"
      );
    });

    test("should allow only one winner under concurrent consumption attempts", async () => {
      const userId = new mongoose.Types.ObjectId();
      const workspaceId = new mongoose.Types.ObjectId();

      const { state } = await createOAuthState({
        userId,
        workspaceId,
        platform: "x",
      });

      const results = await Promise.allSettled([
        consumeOAuthState(state, "x"),
        consumeOAuthState(state, "x"),
        consumeOAuthState(state, "x"),
        consumeOAuthState(state, "x"),
        consumeOAuthState(state, "x"),
      ]);

      const fulfilled = results.filter((r) => r.status === "fulfilled");
      const rejected = results.filter((r) => r.status === "rejected");

      expect(fulfilled).toHaveLength(1);
      expect(rejected).toHaveLength(4);
      expect(fulfilled[0].value.userId).toBe(userId.toString());
      expect(fulfilled[0].value.workspaceId).toBe(workspaceId.toString());
      expect(fulfilled[0].value.platform).toBe("x");
      rejected.forEach((r) => {
        expect(r.reason.message).toBe("Invalid or expired OAuth state");
      });
    });
  });

  describe("Optional PKCE codeVerifier handling", () => {
    test("should encrypt PKCE codeVerifier at rest and decrypt it upon consumption", async () => {
      const userId = new mongoose.Types.ObjectId();
      const workspaceId = new mongoose.Types.ObjectId();
      const pkceVerifier = crypto.randomBytes(32).toString("base64url");

      const { state } = await createOAuthState({
        userId,
        workspaceId,
        platform: "x",
        codeVerifier: pkceVerifier,
      });

      const storedRecord = store.get(hashOAuthState(state));
      expect(typeof storedRecord.encryptedCodeVerifier).toBe("string");
      expect(storedRecord.encryptedCodeVerifier).not.toBe(pkceVerifier);
      expect(storedRecord.encryptedCodeVerifier).not.toContain(pkceVerifier);
      expect(storedRecord.encryptedCodeVerifier.startsWith("v1:")).toBe(true);

      const consumed = await consumeOAuthState(state, "x");
      expect(consumed.codeVerifier).toBe(pkceVerifier);
    });

    test.each(["", "   ", 12345, {}])(
      "should reject invalid optional PKCE codeVerifier: %p",
      async (badVerifier) => {
        await expect(
          createOAuthState({
            userId: new mongoose.Types.ObjectId(),
            workspaceId: new mongoose.Types.ObjectId(),
            platform: "x",
            codeVerifier: badVerifier,
          })
        ).rejects.toThrow("PKCE code verifier must be a non-empty string");
      }
    );

    test("should fail safely without plaintext fallback if TOKEN_ENCRYPTION_KEY is missing for PKCE", async () => {
      delete process.env.TOKEN_ENCRYPTION_KEY;

      await expect(
        createOAuthState({
          userId: new mongoose.Types.ObjectId(),
          workspaceId: new mongoose.Types.ObjectId(),
          platform: "x",
          codeVerifier: "valid_pkce_code_verifier_value",
        })
      ).rejects.toThrow(
        "TOKEN_ENCRYPTION_KEY environment variable is not configured"
      );

      expect(store.size).toBe(0);
    });
  });
});
