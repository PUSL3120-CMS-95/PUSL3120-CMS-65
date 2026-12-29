function parseMediaRange(rangeHeader, fileSize) {
  if (
    !Number.isSafeInteger(fileSize) ||
    fileSize < 1
  ) {
    throw new Error("Invalid media file size");
  }

  // No Range header: return the complete file
  if (rangeHeader === undefined) {
    return null;
  }

  if (typeof rangeHeader !== "string") {
    return { invalid: true };
  }

  // Support a single byte range
  const match = /^bytes=(\d*)-(\d*)$/i.exec(
    rangeHeader.trim()
  );

  if (!match) {
    return { invalid: true };
  }

  const [, startValue, endValue] = match;

  if (!startValue && !endValue) {
    return { invalid: true };
  }

  let start;
  let end;

  // Suffix range: bytes=-500
  if (!startValue) {
    const suffixLength = Number(endValue);

    if (
      !Number.isSafeInteger(suffixLength) ||
      suffixLength < 1
    ) {
      return { invalid: true };
    }

    start = Math.max(
      fileSize - suffixLength,
      0
    );

    end = fileSize - 1;
  } else {
    start = Number(startValue);

    end = endValue
      ? Number(endValue)
      : fileSize - 1;

    if (
      !Number.isSafeInteger(start) ||
      !Number.isSafeInteger(end) ||
      start < 0 ||
      start >= fileSize ||
      end < start
    ) {
      return { invalid: true };
    }

    end = Math.min(end, fileSize - 1);
  }

  return {
    start,
    end,
    length: end - start + 1,
  };
}

module.exports = {
  parseMediaRange,
};