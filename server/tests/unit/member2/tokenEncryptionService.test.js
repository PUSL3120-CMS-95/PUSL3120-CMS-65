const crypto = require("crypto");
const {
  encryptToken,
  decryptToken,
} = require("../../../src/services/tokenEncryptionService");

describe("Member 2 - Token Encryption Service (AES-256-GCM)", () => {
  const ORIGINAL_KEY = process.env.TOKEN_ENCRYPTION_KEY;
  const TEST_KEY = crypto.randomBytes(32).toString("hex");
  const DIFFERENT_KEY = crypto.randomBytes(32).toString("hex");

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

  describe("encryptToken and decryptToken round-trip", () => {
    test("should encrypt and decrypt a standard OAuth token successfully", () => {
      const plaintext = "ya29.a0AfH6SMC_example_oauth_access_token_1234567890";

      const encrypted = encryptToken(plaintext);

      expect(typeof encrypted).toBe("string");
      expect(encrypted).not.toBe(plaintext);
      expect(encrypted).not.toContain(plaintext);

      const parts = encrypted.split(":");
      expect(parts).toHaveLength(4);
      expect(parts[0]).toBe("v1");
      expect(Buffer.from(parts[1], "hex")).toHaveLength(12); // 12-byte IV
      expect(Buffer.from(parts[2], "hex")).toHaveLength(16); // 16-byte GCM auth tag
      expect(Buffer.from(parts[3], "hex").length).toBeGreaterThan(0);

      const decrypted = decryptToken(encrypted);
      expect(decrypted).toBe(plaintext);
    });

    test("should encrypt and decrypt tokens with special and Unicode characters", () => {
      const plaintext = "token:with:colons/+=?&%$#@! — café 🔐";

      const encrypted = encryptToken(plaintext);
      const decrypted = decryptToken(encrypted);

      expect(decrypted).toBe(plaintext);
    });

    test("should generate different IVs and ciphertexts for repeated encryption of the same plaintext", () => {
      const plaintext = "same_oauth_refresh_token_value";

      const first = encryptToken(plaintext);
      const second = encryptToken(plaintext);

      expect(first).not.toBe(second);

      const [, firstIv, firstTag, firstCiphertext] = first.split(":");
      const [, secondIv, secondTag, secondCiphertext] = second.split(":");

      expect(firstIv).not.toBe(secondIv);
      expect(firstTag).not.toBe(secondTag);
      expect(firstCiphertext).not.toBe(secondCiphertext);

      expect(decryptToken(first)).toBe(plaintext);
      expect(decryptToken(second)).toBe(plaintext);
    });
  });

  describe("incorrect encryption key", () => {
    test("should fail safely when decrypting with a different valid 32-byte key", () => {
      const encrypted = encryptToken("secret_social_token");

      process.env.TOKEN_ENCRYPTION_KEY = DIFFERENT_KEY;

      expect(() => decryptToken(encrypted)).toThrow(
        "Failed to decrypt token: authentication or integrity check failed"
      );
    });
  });

  describe("tampering detection", () => {
    function flipFirstHexByte(hex) {
      const bytes = Buffer.from(hex, "hex");
      bytes[0] = bytes[0] ^ 0xff;
      return bytes.toString("hex");
    }

    test("should fail safely when ciphertext is tampered with", () => {
      const encrypted = encryptToken("oauth_token_for_tamper_test");
      const [version, ivHex, authTagHex, ciphertextHex] = encrypted.split(":");

      const tampered = [
        version,
        ivHex,
        authTagHex,
        flipFirstHexByte(ciphertextHex),
      ].join(":");

      expect(() => decryptToken(tampered)).toThrow(
        "Failed to decrypt token: authentication or integrity check failed"
      );
    });

    test("should fail safely when initialization vector (IV) is tampered with", () => {
      const encrypted = encryptToken("oauth_token_for_iv_test");
      const [version, ivHex, authTagHex, ciphertextHex] = encrypted.split(":");

      const tampered = [
        version,
        flipFirstHexByte(ivHex),
        authTagHex,
        ciphertextHex,
      ].join(":");

      expect(() => decryptToken(tampered)).toThrow(
        "Failed to decrypt token: authentication or integrity check failed"
      );
    });

    test("should fail safely when authentication tag is tampered with", () => {
      const encrypted = encryptToken("oauth_token_for_tag_test");
      const [version, ivHex, authTagHex, ciphertextHex] = encrypted.split(":");

      const tampered = [
        version,
        ivHex,
        flipFirstHexByte(authTagHex),
        ciphertextHex,
      ].join(":");

      expect(() => decryptToken(tampered)).toThrow(
        "Failed to decrypt token: authentication or integrity check failed"
      );
    });
  });

  describe("invalid encrypted data and plaintext inputs", () => {
    test.each([
      null,
      undefined,
      "",
      12345,
      {},
      "not-formatted-properly",
      "v1:only:three",
      "v1:a:b:c:extra",
      "v2:00112233445566778899aabb:00112233445566778899aabbccddeeff:aabb",
      "v1:zzzzzzzzzzzzzzzzzzzzzzzz:00112233445566778899aabbccddeeff:aabb",
      "v1:0011223344556677:00112233445566778899aabbccddeeff:aabb", // 8-byte IV instead of 12
      "v1:00112233445566778899aabb:0011223344556677:aabb", // 8-byte auth tag instead of 16
      "v1:00112233445566778899aabb:00112233445566778899aabbccddeeff:", // empty ciphertext
    ])("should reject invalid encryptedData input: %p", (invalidInput) => {
      expect(() => decryptToken(invalidInput)).toThrow();
    });

    test.each([null, undefined, "", 12345, {}, []])(
      "should reject invalid plaintext input: %p",
      (invalidPlaintext) => {
        expect(() => encryptToken(invalidPlaintext)).toThrow(
          "Plaintext token must be a non-empty string"
        );
      }
    );
  });

  describe("TOKEN_ENCRYPTION_KEY environment validation", () => {
    test("should fail when TOKEN_ENCRYPTION_KEY is missing", () => {
      const encrypted = encryptToken("valid_token");
      delete process.env.TOKEN_ENCRYPTION_KEY;

      expect(() => encryptToken("valid_token")).toThrow(
        "TOKEN_ENCRYPTION_KEY environment variable is not configured"
      );
      expect(() => decryptToken(encrypted)).toThrow(
        "TOKEN_ENCRYPTION_KEY environment variable is not configured"
      );
    });

    test("should fail when TOKEN_ENCRYPTION_KEY is empty or whitespace", () => {
      const encrypted = encryptToken("valid_token");
      process.env.TOKEN_ENCRYPTION_KEY = "   ";

      expect(() => encryptToken("valid_token")).toThrow(
        "TOKEN_ENCRYPTION_KEY environment variable is not configured"
      );
      expect(() => decryptToken(encrypted)).toThrow(
        "TOKEN_ENCRYPTION_KEY environment variable is not configured"
      );
    });

    test.each([
      "short_key",
      "a".repeat(63), // too short
      "a".repeat(65), // too long
      "g".repeat(64), // non-hex characters
      `${"a".repeat(62)}!@`, // invalid characters
      ` ${TEST_KEY}`, // leading whitespace
    ])(
      "should fail when TOKEN_ENCRYPTION_KEY has invalid format: %p",
      (badKey) => {
        const encrypted = encryptToken("valid_token");
        process.env.TOKEN_ENCRYPTION_KEY = badKey;

        expect(() => encryptToken("valid_token")).toThrow(
          "TOKEN_ENCRYPTION_KEY must be a 64-character hexadecimal string (32 bytes)"
        );
        expect(() => decryptToken(encrypted)).toThrow(
          "TOKEN_ENCRYPTION_KEY must be a 64-character hexadecimal string (32 bytes)"
        );
      }
    );
  });
});
