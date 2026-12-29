const {
  createHmac,
  timingSafeEqual,
} = require("node:crypto");

const DEFAULT_EXPIRY_SECONDS = 900;
const MAX_EXPIRY_SECONDS = 86400;

function getSecret() {
  const secret = process.env.MEDIA_URL_SECRET;

  if (
    typeof secret !== "string" ||
    !/^[a-f0-9]{64}$/i.test(secret)
  ) {
    throw new Error(
      "MEDIA_URL_SECRET must be a 64-character hexadecimal key"
    );
  }

  return Buffer.from(secret, "hex");
}

function getExpirySeconds() {
  const seconds = Number(
    process.env.MEDIA_URL_EXPIRES_IN ||
    DEFAULT_EXPIRY_SECONDS
  );

  if (
    !Number.isSafeInteger(seconds) ||
    seconds < 1 ||
    seconds > MAX_EXPIRY_SECONDS
  ) {
    throw new Error("Invalid media URL expiry configuration");
  }

  return seconds;
}

function isValidMediaId(mediaId) {
  return (
    typeof mediaId === "string" &&
    /^[a-f0-9]{24}$/i.test(mediaId)
  );
}

function createSignature(mediaId, expiresAt) {
  return createHmac("sha256", getSecret())
    .update(`media:${mediaId}:${expiresAt}`)
    .digest("hex");
}

function signMediaUrl(mediaId) {
  if (!isValidMediaId(mediaId)) {
    throw new Error("Invalid media ID");
  }

  const expiresAt =
    Math.floor(Date.now() / 1000) +
    getExpirySeconds();

  const signature = createSignature(
    mediaId,
    expiresAt
  );

  return {
    expiresAt,
    signature,
    path:
      `/public/media/${mediaId}` +
      `?exp=${expiresAt}&sig=${signature}`,
  };
}

function verifyMediaUrl(mediaId, exp, sig) {
  if (
    !isValidMediaId(mediaId) ||
    typeof exp !== "string" ||
    !/^[1-9]\d*$/.test(exp) ||
    typeof sig !== "string" ||
    !/^[a-f0-9]{64}$/i.test(sig)
  ) {
    return false;
  }

  const expiresAt = Number(exp);
  const now = Math.floor(Date.now() / 1000);

  if (
    !Number.isSafeInteger(expiresAt) ||
    expiresAt <= now ||
    expiresAt > now + MAX_EXPIRY_SECONDS
  ) {
    return false;
  }

  const expectedSignature = createSignature(
    mediaId,
    expiresAt
  );

  return timingSafeEqual(
    Buffer.from(sig, "hex"),
    Buffer.from(expectedSignature, "hex")
  );
}

module.exports = {
  signMediaUrl,
  verifyMediaUrl,
};