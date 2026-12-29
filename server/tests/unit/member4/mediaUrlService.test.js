const {
  signMediaUrl,
  verifyMediaUrl,
} = require("../../../src/services/mediaUrlService");

describe("Member 4 - Signed Media URLs", () => {
  const mediaId = "507f1f77bcf86cd799439011";

  const originalSecret = process.env.MEDIA_URL_SECRET;
  const originalExpiry = process.env.MEDIA_URL_EXPIRES_IN;

  beforeEach(() => {
    process.env.MEDIA_URL_SECRET = "a".repeat(64);
    process.env.MEDIA_URL_EXPIRES_IN = "900";

    jest.useFakeTimers();
    jest.setSystemTime(
      new Date("2026-01-01T00:00:00Z")
    );
  });

  afterEach(() => {
    jest.useRealTimers();

    if (originalSecret === undefined) {
      delete process.env.MEDIA_URL_SECRET;
    } else {
      process.env.MEDIA_URL_SECRET = originalSecret;
    }

    if (originalExpiry === undefined) {
      delete process.env.MEDIA_URL_EXPIRES_IN;
    } else {
      process.env.MEDIA_URL_EXPIRES_IN = originalExpiry;
    }
  });

  test("generates a signed media URL", () => {
    const signed = signMediaUrl(mediaId);

    expect(signed.path).toBe(
      `/public/media/${mediaId}?exp=${signed.expiresAt}&sig=${signed.signature}`
    );

    expect(signed.signature).toMatch(/^[a-f0-9]{64}$/);
  });

  test("uses the configured expiration time", () => {
    const signed = signMediaUrl(mediaId);

    expect(signed.expiresAt).toBe(
      Math.floor(Date.now() / 1000) + 900
    );
  });

  test("accepts a valid signed URL", () => {
    const signed = signMediaUrl(mediaId);

    expect(
      verifyMediaUrl(
        mediaId,
        String(signed.expiresAt),
        signed.signature
      )
    ).toBe(true);
  });

  test("rejects an expired signed URL", () => {
    const signed = signMediaUrl(mediaId);

    jest.advanceTimersByTime(901000);

    expect(
      verifyMediaUrl(
        mediaId,
        String(signed.expiresAt),
        signed.signature
      )
    ).toBe(false);
  });

  test("rejects a tampered signature", () => {
    const signed = signMediaUrl(mediaId);

    const tampered =
      (signed.signature[0] === "a" ? "b" : "a") +
      signed.signature.slice(1);

    expect(
      verifyMediaUrl(
        mediaId,
        String(signed.expiresAt),
        tampered
      )
    ).toBe(false);
  });

  test("rejects a modified expiration time", () => {
    const signed = signMediaUrl(mediaId);

    expect(
      verifyMediaUrl(
        mediaId,
        String(signed.expiresAt + 60),
        signed.signature
      )
    ).toBe(false);
  });

  test("rejects a modified media ID", () => {
    const signed = signMediaUrl(mediaId);

    expect(
      verifyMediaUrl(
        "507f1f77bcf86cd799439012",
        String(signed.expiresAt),
        signed.signature
      )
    ).toBe(false);
  });

  test("rejects missing signature parameters", () => {
    expect(
      verifyMediaUrl(mediaId, undefined, undefined)
    ).toBe(false);
  });

  test("rejects an invalid media ID", () => {
    expect(() => signMediaUrl("invalid-id"))
      .toThrow("Invalid media ID");
  });

  test("rejects an invalid secret configuration", () => {
    process.env.MEDIA_URL_SECRET = "invalid-secret";

    expect(() => signMediaUrl(mediaId)).toThrow();
  });
});