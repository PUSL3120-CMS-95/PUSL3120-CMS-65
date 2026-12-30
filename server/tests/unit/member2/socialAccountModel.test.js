const crypto = require("crypto");
const mongoose = require("mongoose");
const SocialAccount = require("../../../src/models/SocialAccount");
const { encryptToken } = require("../../../src/services/tokenEncryptionService");

describe("Member 2 - SocialAccount Model", () => {
  const ORIGINAL_KEY = process.env.TOKEN_ENCRYPTION_KEY;
  const TEST_KEY = crypto.randomBytes(32).toString("hex");
  const DIFFERENT_KEY = crypto.randomBytes(32).toString("hex");

  function buildAccount(overrides = {}) {
    return new SocialAccount({
      workspaceId: new mongoose.Types.ObjectId(),
      connectedBy: new mongoose.Types.ObjectId(),
      platform: "facebook",
      platformAccountId: "fb_page_123456",
      accountName: "OmniPost Official",
      encryptedAccessToken: encryptToken("sample_access_token_value"),
      ...overrides,
    });
  }

  beforeEach(() => {
    process.env.TOKEN_ENCRYPTION_KEY = TEST_KEY;
  });

  afterEach(() => {
    if (ORIGINAL_KEY === undefined) {
      delete process.env.TOKEN_ENCRYPTION_KEY;
    } else {
      process.env.TOKEN_ENCRYPTION_KEY = ORIGINAL_KEY;
    }
  });

  describe("schema defaults and validation", () => {
    test("should validate a valid SocialAccount document with expected defaults", async () => {
      const account = buildAccount();

      await expect(account.validate()).resolves.toBeUndefined();

      expect(account.status).toBe("connected");
      expect(account.accountType).toBe("personal");
      expect(account.username).toBeNull();
      expect(account.avatarUrl).toBeNull();
      expect(account.profileUrl).toBeNull();
      expect(account.encryptedRefreshToken).toBeNull();
      expect(account.tokenExpiresAt).toBeNull();
      expect(account.scopes).toEqual([]);
      expect(account.lastSyncedAt).toBeNull();
      expect(account.lastHealthCheckAt).toBeNull();
      expect(account.lastError).toBeNull();
      expect(account.isMock).toBe(false);
    });

    test("should expose exact supported platforms, account types, and statuses", () => {
      expect(SocialAccount.SUPPORTED_PLATFORMS).toEqual([
        "facebook",
        "instagram",
        "tiktok",
        "x",
        "linkedin",
        "sandbox",
      ]);

      expect(SocialAccount.ACCOUNT_TYPES).toEqual([
        "personal",
        "page",
        "business",
        "creator",
        "organization",
        "sandbox",
      ]);

      expect(SocialAccount.ACCOUNT_STATUSES).toEqual([
        "connected",
        "expiring",
        "expired",
        "revoked",
        "error",
        "disconnected",
      ]);
    });

    test.each([
      "facebook",
      "instagram",
      "tiktok",
      "x",
      "linkedin",
      "sandbox",
    ])("should accept supported platform: %s", async (platform) => {
      const account = buildAccount({ platform });
      await expect(account.validate()).resolves.toBeUndefined();
      expect(account.platform).toBe(platform);
    });

    test("should normalize platform, accountType, and status casing and whitespace", async () => {
      const account = buildAccount({
        platform: " LinkedIn ",
        accountType: " Organization ",
        status: " Connected ",
      });

      await expect(account.validate()).resolves.toBeUndefined();
      expect(account.platform).toBe("linkedin");
      expect(account.accountType).toBe("organization");
      expect(account.status).toBe("connected");
    });

    test.each(["twitter", "youtube", "myspace", ""])(
      "should reject unsupported platform: %p",
      async (platform) => {
        const account = buildAccount({ platform });
        await expect(account.validate()).rejects.toThrow();
      }
    );

    test.each([
      "workspaceId",
      "connectedBy",
      "platform",
      "platformAccountId",
      "accountName",
    ])("should require %s", async (field) => {
      const account = buildAccount({ [field]: undefined });
      await expect(account.validate()).rejects.toThrow();
    });

    test("should require encryptedAccessToken when status is connected", async () => {
      const account = buildAccount({
        status: "connected",
        encryptedAccessToken: null,
      });

      await expect(account.validate()).rejects.toThrow();
    });

    test.each(["disconnected", "revoked"])(
      "should allow %s accounts to validate after tokens have been cleared",
      async (status) => {
        const account = buildAccount({
          status: "connected",
          tokenExpiresAt: new Date(Date.now() + 3600000),
        });
        account.setTokens({ refreshToken: "sample_refresh_token_value" });

        account.clearTokens();
        account.status = status;

        await expect(account.validate()).resolves.toBeUndefined();
        expect(account.encryptedAccessToken).toBeNull();
        expect(account.encryptedRefreshToken).toBeNull();
        expect(account.tokenExpiresAt).toBeNull();
      }
    );

    test.each(["invalid_status", "pending", ""])(
      "should reject invalid status: %p",
      async (status) => {
        const account = buildAccount({ status });
        await expect(account.validate()).rejects.toThrow();
      }
    );

    test.each(["invalid_type", "group", ""])(
      "should reject invalid accountType: %p",
      async (accountType) => {
        const account = buildAccount({ accountType });
        await expect(account.validate()).rejects.toThrow();
      }
    );

    test("should normalize and deduplicate scopes", async () => {
      const account = buildAccount({
        scopes: [
          " pages_manage_posts ",
          "",
          "   ",
          "pages_read_engagement",
          "pages_manage_posts",
        ],
      });

      await expect(account.validate()).resolves.toBeUndefined();
      expect(account.scopes).toEqual([
        "pages_manage_posts",
        "pages_read_engagement",
      ]);
    });

    test("should accept valid http and https avatarUrl and profileUrl", async () => {
      const account = buildAccount({
        avatarUrl: "https://cdn.example.com/avatars/omnipost.png",
        profileUrl: "http://example.com/omnipost",
      });

      await expect(account.validate()).resolves.toBeUndefined();
    });

    test.each([
      "javascript:alert(1)",
      "ftp://example.com/avatar.png",
      "not-a-url",
      "data:text/html,<script>alert(1)</script>",
    ])("should reject unsafe or malformed avatarUrl/profileUrl: %p", async (badUrl) => {
      const badAvatar = buildAccount({ avatarUrl: badUrl });
      const badProfile = buildAccount({ profileUrl: badUrl });

      await expect(badAvatar.validate()).rejects.toThrow();
      await expect(badProfile.validate()).rejects.toThrow();
    });
  });

  describe("plaintext and malformed token rejection", () => {
    test.each([
      "ya29.plaintext_oauth_access_token",
      "Bearer secret_token",
      "v2:00112233445566778899aabb:00112233445566778899aabbccddeeff:aabb",
      "v1:shortiv:00112233445566778899aabbccddeeff:aabb",
      "v1:00112233445566778899aabb:shorttag:aabb",
      "v1:00112233445566778899aabb:00112233445566778899aabbccddeeff:",
      "v1:00112233445566778899aabb:00112233445566778899aabbccddeeff:abc", // odd hex length
      "v1:zzzzzzzzzzzzzzzzzzzzzzzz:00112233445566778899aabbccddeeff:aabb",
    ])(
      "should reject plaintext or malformed encryptedAccessToken: %p",
      async (badToken) => {
        const account = buildAccount({ encryptedAccessToken: badToken });
        await expect(account.validate()).rejects.toThrow(
          "encryptedAccessToken must be a valid AES-256-GCM encrypted token"
        );
      }
    );

    test.each([
      "plaintext_refresh_token",
      "v1:invalid:payload",
      "v1:00112233445566778899aabb:00112233445566778899aabbccddeeff:",
    ])(
      "should reject plaintext or malformed encryptedRefreshToken: %p",
      async (badToken) => {
        const account = buildAccount({ encryptedRefreshToken: badToken });
        await expect(account.validate()).rejects.toThrow(
          "encryptedRefreshToken must be a valid AES-256-GCM encrypted token"
        );
      }
    );
  });

  describe("token helper methods (reusing tokenEncryptionService)", () => {
    test("should encrypt tokens via setTokens and decrypt via getAccessToken / getRefreshToken", async () => {
      const accessPlaintext = "oauth_access_token_secret_123";
      const refreshPlaintext = "oauth_refresh_token_secret_456";

      const account = buildAccount({ encryptedAccessToken: null });
      account.setTokens({
        accessToken: accessPlaintext,
        refreshToken: refreshPlaintext,
      });

      await expect(account.validate()).resolves.toBeUndefined();

      expect(account.encryptedAccessToken).not.toBe(accessPlaintext);
      expect(account.encryptedAccessToken).not.toContain(accessPlaintext);
      expect(account.encryptedAccessToken.startsWith("v1:")).toBe(true);

      expect(account.encryptedRefreshToken).not.toBe(refreshPlaintext);
      expect(account.encryptedRefreshToken).not.toContain(refreshPlaintext);
      expect(account.encryptedRefreshToken.startsWith("v1:")).toBe(true);

      expect(account.getAccessToken()).toBe(accessPlaintext);
      expect(account.getRefreshToken()).toBe(refreshPlaintext);
    });

    test("should preserve existing refreshToken when omitted or undefined in setTokens", () => {
      const account = buildAccount();
      account.setTokens({
        accessToken: "initial_access_token",
        refreshToken: "persistent_refresh_token",
      });

      const originalEncryptedRefresh = account.encryptedRefreshToken;

      // Omitted refreshToken
      account.setTokens({ accessToken: "rotated_access_token" });
      expect(account.getAccessToken()).toBe("rotated_access_token");
      expect(account.encryptedRefreshToken).toBe(originalEncryptedRefresh);
      expect(account.getRefreshToken()).toBe("persistent_refresh_token");

      // Explicitly undefined refreshToken
      account.setTokens({
        accessToken: "rotated_access_token_2",
        refreshToken: undefined,
      });
      expect(account.getAccessToken()).toBe("rotated_access_token_2");
      expect(account.encryptedRefreshToken).toBe(originalEncryptedRefresh);
      expect(account.getRefreshToken()).toBe("persistent_refresh_token");
    });

    test("should preserve existing accessToken when omitted in setTokens and clear refreshToken when explicitly null", () => {
      const account = buildAccount();
      account.setTokens({
        accessToken: "persistent_access_token",
        refreshToken: "removable_refresh_token",
      });

      const originalEncryptedAccess = account.encryptedAccessToken;

      account.setTokens({ refreshToken: null });

      expect(account.encryptedAccessToken).toBe(originalEncryptedAccess);
      expect(account.getAccessToken()).toBe("persistent_access_token");
      expect(account.encryptedRefreshToken).toBeNull();
      expect(account.getRefreshToken()).toBeNull();
    });

    test("should return null from getAccessToken and getRefreshToken when encrypted fields are absent", () => {
      const account = buildAccount({
        status: "disconnected",
        encryptedAccessToken: null,
        encryptedRefreshToken: null,
      });

      expect(account.getAccessToken()).toBeNull();
      expect(account.getRefreshToken()).toBeNull();

      // Also when fields are undefined (e.g. unselected query document)
      account.encryptedAccessToken = undefined;
      account.encryptedRefreshToken = undefined;

      expect(account.getAccessToken()).toBeNull();
      expect(account.getRefreshToken()).toBeNull();
    });

    test("should clear both encrypted tokens and tokenExpiresAt via clearTokens", () => {
      const account = buildAccount({
        tokenExpiresAt: new Date(Date.now() + 7200000),
      });
      account.setTokens({
        accessToken: "active_access",
        refreshToken: "active_refresh",
      });

      account.clearTokens();

      expect(account.encryptedAccessToken).toBeNull();
      expect(account.encryptedRefreshToken).toBeNull();
      expect(account.tokenExpiresAt).toBeNull();
      expect(account.getAccessToken()).toBeNull();
      expect(account.getRefreshToken()).toBeNull();
    });

    test("should fail safely in setTokens without partially mutating existing tokens", () => {
      const account = buildAccount();
      account.setTokens({
        accessToken: "original_access",
        refreshToken: "original_refresh",
      });

      const originalAccessCipher = account.encryptedAccessToken;
      const originalRefreshCipher = account.encryptedRefreshToken;

      expect(() =>
        account.setTokens({ accessToken: "new_access", refreshToken: "" })
      ).toThrow("Plaintext token must be a non-empty string");

      expect(account.encryptedAccessToken).toBe(originalAccessCipher);
      expect(account.encryptedRefreshToken).toBe(originalRefreshCipher);
    });

    test("should reject invalid payloads passed to setTokens", () => {
      const account = buildAccount();

      expect(() => account.setTokens(null)).toThrow(
        "Tokens payload must be an object"
      );
      expect(() => account.setTokens([])).toThrow(
        "Tokens payload must be an object"
      );
      expect(() => account.setTokens("raw_token")).toThrow(
        "Tokens payload must be an object"
      );
    });

    test("should fail safely if TOKEN_ENCRYPTION_KEY is missing or wrong during encrypt/decrypt", () => {
      const account = buildAccount();
      account.setTokens({
        accessToken: "secret_access",
        refreshToken: "secret_refresh",
      });

      process.env.TOKEN_ENCRYPTION_KEY = DIFFERENT_KEY;
      expect(() => account.getAccessToken()).toThrow(
        "Failed to decrypt token: authentication or integrity check failed"
      );
      expect(() => account.getRefreshToken()).toThrow(
        "Failed to decrypt token: authentication or integrity check failed"
      );

      delete process.env.TOKEN_ENCRYPTION_KEY;
      expect(() => account.setTokens({ accessToken: "another_secret" })).toThrow(
        "TOKEN_ENCRYPTION_KEY environment variable is not configured"
      );
    });
  });

  describe("query projection and serialization security", () => {
    test("should mark encryptedAccessToken and encryptedRefreshToken as select: false", () => {
      expect(SocialAccount.schema.path("encryptedAccessToken").options.select).toBe(
        false
      );
      expect(
        SocialAccount.schema.path("encryptedRefreshToken").options.select
      ).toBe(false);
    });

    test("should strip encryptedAccessToken, encryptedRefreshToken, and __v from toJSON and toObject", () => {
      const account = buildAccount();
      account.setTokens({
        accessToken: "json_hidden_access_token",
        refreshToken: "json_hidden_refresh_token",
      });

      const json = account.toJSON();
      const obj = account.toObject();

      expect(json).not.toHaveProperty("encryptedAccessToken");
      expect(json).not.toHaveProperty("encryptedRefreshToken");
      expect(json).not.toHaveProperty("__v");
      expect(json.platform).toBe("facebook");
      expect(json.accountName).toBe("OmniPost Official");

      expect(obj).not.toHaveProperty("encryptedAccessToken");
      expect(obj).not.toHaveProperty("encryptedRefreshToken");
      expect(obj).not.toHaveProperty("__v");
      expect(obj.platform).toBe("facebook");
      expect(obj.accountName).toBe("OmniPost Official");
    });

    test("should enable Mongoose timestamps and symbolic User/Workspace references", () => {
      expect(SocialAccount.schema.options.timestamps).toBe(true);
      expect(SocialAccount.schema.path("workspaceId").options.ref).toBe(
        "Workspace"
      );
      expect(SocialAccount.schema.path("connectedBy").options.ref).toBe("User");
    });
  });

  describe("compound indexes", () => {
    test("should define unique compound index on { workspaceId, platform, platformAccountId }", () => {
      const indexes = SocialAccount.schema.indexes();
      const uniqueIndex = indexes.find(
        ([fields, options]) =>
          fields.workspaceId === 1 &&
          fields.platform === 1 &&
          fields.platformAccountId === 1 &&
          options.unique === true
      );

      expect(uniqueIndex).toBeDefined();
    });

    test("should define query index on { workspaceId, status, platform }", () => {
      const indexes = SocialAccount.schema.indexes();
      const queryIndex = indexes.find(
        ([fields]) =>
          fields.workspaceId === 1 &&
          fields.status === 1 &&
          fields.platform === 1
      );

      expect(queryIndex).toBeDefined();
    });
  });
});
