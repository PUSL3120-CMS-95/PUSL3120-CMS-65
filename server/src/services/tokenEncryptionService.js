const crypto = require("crypto");

const ALGORITHM = "aes-256-gcm";
const KEY_LENGTH_BYTES = 32;
const IV_LENGTH_BYTES = 12;
const AUTH_TAG_LENGTH_BYTES = 16;
const PAYLOAD_VERSION = "v1";
const KEY_HEX_REGEX = /^[0-9a-fA-F]{64}$/;
const HEX_REGEX = /^[0-9a-fA-F]+$/;

function getEncryptionKey() {
  const rawKey = process.env.TOKEN_ENCRYPTION_KEY;

  if (typeof rawKey !== "string" || rawKey.trim().length === 0) {
    throw new Error("TOKEN_ENCRYPTION_KEY environment variable is not configured");
  }

  if (!KEY_HEX_REGEX.test(rawKey)) {
    throw new Error(
      "TOKEN_ENCRYPTION_KEY must be a 64-character hexadecimal string (32 bytes)"
    );
  }

  const key = Buffer.from(rawKey, "hex");

  if (key.length !== KEY_LENGTH_BYTES) {
    throw new Error("TOKEN_ENCRYPTION_KEY must decode to 32 bytes");
  }

  return key;
}

function parseHexSegment(hexString, expectedBytes) {
  if (
    typeof hexString !== "string" ||
    hexString.length === 0 ||
    hexString.length % 2 !== 0 ||
    !HEX_REGEX.test(hexString)
  ) {
    return null;
  }

  const buffer = Buffer.from(hexString, "hex");

  if (expectedBytes !== null && buffer.length !== expectedBytes) {
    return null;
  }

  return buffer;
}

function encryptToken(plaintext) {
  if (typeof plaintext !== "string" || plaintext.length === 0) {
    throw new Error("Plaintext token must be a non-empty string");
  }

  const key = getEncryptionKey();
  const iv = crypto.randomBytes(IV_LENGTH_BYTES);

  const cipher = crypto.createCipheriv(ALGORITHM, key, iv, {
    authTagLength: AUTH_TAG_LENGTH_BYTES,
  });

  const ciphertext = Buffer.concat([
    cipher.update(plaintext, "utf8"),
    cipher.final(),
  ]);

  const authTag = cipher.getAuthTag();

  return [
    PAYLOAD_VERSION,
    iv.toString("hex"),
    authTag.toString("hex"),
    ciphertext.toString("hex"),
  ].join(":");
}

function decryptToken(encryptedData) {
  if (typeof encryptedData !== "string" || encryptedData.length === 0) {
    throw new Error("Encrypted token data must be a non-empty string");
  }

  const key = getEncryptionKey();
  const parts = encryptedData.split(":");

  if (parts.length !== 4) {
    throw new Error("Invalid encrypted token format");
  }

  const [version, ivHex, authTagHex, ciphertextHex] = parts;

  if (version !== PAYLOAD_VERSION) {
    throw new Error("Unsupported encrypted token version");
  }

  const iv = parseHexSegment(ivHex, IV_LENGTH_BYTES);
  const authTag = parseHexSegment(authTagHex, AUTH_TAG_LENGTH_BYTES);
  const ciphertext = parseHexSegment(ciphertextHex, null);

  if (!iv || !authTag || !ciphertext || ciphertext.length === 0) {
    throw new Error("Invalid encrypted token payload");
  }

  try {
    const decipher = crypto.createDecipheriv(ALGORITHM, key, iv, {
      authTagLength: AUTH_TAG_LENGTH_BYTES,
    });

    decipher.setAuthTag(authTag);

    const decrypted = Buffer.concat([
      decipher.update(ciphertext),
      decipher.final(),
    ]);

    return decrypted.toString("utf8");
  } catch {
    throw new Error("Failed to decrypt token: authentication or integrity check failed");
  }
}

module.exports = {
  encryptToken,
  decryptToken,
};
