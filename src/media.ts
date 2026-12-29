import type {
  DetectedMediaFormat,
  MediaIntegrity,
  ProbeObservation,
} from "./types.js";

const IMAGE_FORMATS = new Set<DetectedMediaFormat>([
  "png",
  "jpeg",
  "webp",
  "gif",
  "avif",
]);

const IMAGE_EXTENSIONS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".webp",
  ".gif",
  ".avif",
]);

const MAX_REASONABLE_DIMENSION = 100_000;
const TINY_HTML_SHELL_MAX_BYTES = 256;
const TINY_MEDIA_SHELL_MAX_BYTES = 64;
const DUPLICATE_ASSET_SOFT_BLOCK_MAX_BYTES = 8192;

const SOFT_BLOCK_HTML_MARKERS = [
  "access denied",
  "request blocked",
  "enable javascript",
  "hotlink",
  "forbidden",
  "rate limit",
  "captcha",
  "bot detected",
  "error 1020",
  "attention required",
] as const;

export function isImageFormat(format: DetectedMediaFormat): boolean {
  return IMAGE_FORMATS.has(format);
}

function readAscii(bytes: Uint8Array, start: number, length: number): string {
  if (start < 0 || start + length > bytes.length) {
    return "";
  }
  let out = "";
  for (let i = 0; i < length; i++) {
    out += String.fromCharCode(bytes[start + i]);
  }
  return out;
}

function readUInt16BE(bytes: Uint8Array, offset: number): number {
  return (bytes[offset] << 8) | bytes[offset + 1];
}

function readUInt16LE(bytes: Uint8Array, offset: number): number {
  return bytes[offset] | (bytes[offset + 1] << 8);
}

function readUInt32BE(bytes: Uint8Array, offset: number): number {
  return (
    ((bytes[offset] << 24) >>> 0) +
    ((bytes[offset + 1] << 16) | (bytes[offset + 2] << 8) | bytes[offset + 3])
  );
}

function readUInt32LE(bytes: Uint8Array, offset: number): number {
  return (
    (bytes[offset] |
      (bytes[offset + 1] << 8) |
      (bytes[offset + 2] << 16) |
      ((bytes[offset + 3] << 24) >>> 0)) >>>
    0
  );
}

function validDimensions(
  width: number,
  height: number,
): { width: number; height: number } | null {
  if (
    !Number.isInteger(width) ||
    !Number.isInteger(height) ||
    width <= 0 ||
    height <= 0 ||
    width > MAX_REASONABLE_DIMENSION ||
    height > MAX_REASONABLE_DIMENSION
  ) {
    return null;
  }
  return { width, height };
}

function isPng(bytes: Uint8Array): boolean {
  return (
    bytes.length >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  );
}

function parsePngDimensions(
  bytes: Uint8Array,
): { width: number; height: number } | null {
  if (bytes.length < 24) return null;
  if (readAscii(bytes, 12, 4) !== "IHDR") return null;
  const width = readUInt32BE(bytes, 16);
  const height = readUInt32BE(bytes, 20);
  return validDimensions(width, height);
}

function isJpeg(bytes: Uint8Array): boolean {
  return (
    bytes.length >= 3 &&
    bytes[0] === 0xff &&
    bytes[1] === 0xd8 &&
    bytes[2] === 0xff
  );
}

function isJpegSofMarker(marker: number): boolean {
  return (
    (marker >= 0xc0 && marker <= 0xc3) ||
    (marker >= 0xc5 && marker <= 0xc7) ||
    (marker >= 0xc9 && marker <= 0xcb) ||
    (marker >= 0xcd && marker <= 0xcf)
  );
}

function parseJpegDimensions(
  bytes: Uint8Array,
): { width: number; height: number } | null {
  let offset = 2;
  let guard = 0;
  while (offset < bytes.length && guard < 2048) {
    guard += 1;
    if (bytes[offset] !== 0xff) {
      return null;
    }
    while (offset < bytes.length && bytes[offset] === 0xff) {
      offset += 1;
    }
    if (offset >= bytes.length) {
      return null;
    }

    const marker = bytes[offset];
    offset += 1;

    // EOI or SOS (image scan data starts)
    if (marker === 0xd9 || marker === 0xda) {
      return null;
    }
    // Standalone markers without length field
    if (
      marker === 0x00 ||
      marker === 0x01 ||
      (marker >= 0xd0 && marker <= 0xd8)
    ) {
      continue;
    }

    if (offset + 2 > bytes.length) {
      return null;
    }
    const segLen = readUInt16BE(bytes, offset);
    if (segLen < 2 || offset + segLen > bytes.length) {
      return null;
    }

    if (isJpegSofMarker(marker)) {
      if (segLen < 7) {
        return null;
      }
      const height = readUInt16BE(bytes, offset + 3);
      const width = readUInt16BE(bytes, offset + 5);
      return validDimensions(width, height);
    }

    offset += segLen;
  }
  return null;
}

function isWebp(bytes: Uint8Array): boolean {
  return (
    bytes.length >= 12 &&
    readAscii(bytes, 0, 4) === "RIFF" &&
    readAscii(bytes, 8, 4) === "WEBP"
  );
}

function parseWebpDimensions(
  bytes: Uint8Array,
): { width: number; height: number } | null {
  if (bytes.length < 16) return null;
  const chunk = readAscii(bytes, 12, 4);

  if (chunk === "VP8 ") {
    if (bytes.length < 30) return null;
    if (bytes[23] !== 0x9d || bytes[24] !== 0x01 || bytes[25] !== 0x2a) {
      return null;
    }
    const width = readUInt16LE(bytes, 26) & 0x3fff;
    const height = readUInt16LE(bytes, 28) & 0x3fff;
    return validDimensions(width, height);
  }

  if (chunk === "VP8L") {
    if (bytes.length < 25) return null;
    if (bytes[20] !== 0x2f) return null;
    const bits = readUInt32LE(bytes, 21);
    const width = (bits & 0x3fff) + 1;
    const height = ((bits >>> 14) & 0x3fff) + 1;
    return validDimensions(width, height);
  }

  if (chunk === "VP8X") {
    if (bytes.length < 30) return null;
    const width = 1 + (bytes[24] | (bytes[25] << 8) | (bytes[26] << 16));
    const height = 1 + (bytes[27] | (bytes[28] << 8) | (bytes[29] << 16));
    return validDimensions(width, height);
  }

  return null;
}

function isGif(bytes: Uint8Array): boolean {
  if (bytes.length < 6) return false;
  const header = readAscii(bytes, 0, 6);
  return header === "GIF87a" || header === "GIF89a";
}

function parseGifDimensions(
  bytes: Uint8Array,
): { width: number; height: number } | null {
  if (bytes.length < 10) return null;
  const width = readUInt16LE(bytes, 6);
  const height = readUInt16LE(bytes, 8);
  return validDimensions(width, height);
}

function isAvif(bytes: Uint8Array): boolean {
  if (bytes.length < 12) return false;
  if (readAscii(bytes, 4, 4) !== "ftyp") return false;
  const boxSize = readUInt32BE(bytes, 0);
  if (boxSize < 12) return false;
  const scanEnd = Math.min(bytes.length, boxSize, 128);
  const majorBrand = readAscii(bytes, 8, 4);
  if (majorBrand === "avif" || majorBrand === "avis") {
    return true;
  }
  for (let offset = 16; offset + 4 <= scanEnd; offset += 4) {
    const brand = readAscii(bytes, offset, 4);
    if (brand === "avif" || brand === "avis") {
      return true;
    }
  }
  return false;
}

function findIspeDimensionsInBoxes(
  bytes: Uint8Array,
  start: number,
  end: number,
  depth: number,
): { width: number; height: number } | null {
  if (depth > 6) return null;
  let offset = start;
  let guard = 0;

  while (offset + 8 <= end && guard < 256) {
    guard += 1;
    let boxSize = readUInt32BE(bytes, offset);
    const boxType = readAscii(bytes, offset + 4, 4);
    let headerSize = 8;

    if (boxSize === 0) {
      boxSize = end - offset;
    } else if (boxSize === 1) {
      // 64-bit extended size not needed for small header boxes; skip safely if truncated
      if (offset + 16 > end) return null;
      const hi = readUInt32BE(bytes, offset + 8);
      const lo = readUInt32BE(bytes, offset + 12);
      if (hi !== 0) return null;
      boxSize = lo;
      headerSize = 16;
    }

    if (boxSize < headerSize || offset + boxSize > end) {
      return null;
    }

    const payloadStart = offset + headerSize;
    const boxEnd = offset + boxSize;

    if (boxType === "ispe") {
      if (boxEnd - payloadStart >= 12) {
        // FullBox: 4 bytes version+flags, then 4 bytes width BE, 4 bytes height BE
        const width = readUInt32BE(bytes, payloadStart + 4);
        const height = readUInt32BE(bytes, payloadStart + 8);
        const dims = validDimensions(width, height);
        if (dims) return dims;
      }
    } else if (boxType === "meta") {
      if (payloadStart + 4 <= boxEnd) {
        const found = findIspeDimensionsInBoxes(
          bytes,
          payloadStart + 4,
          boxEnd,
          depth + 1,
        );
        if (found) return found;
      }
    } else if (boxType === "iprp" || boxType === "ipco") {
      const found = findIspeDimensionsInBoxes(
        bytes,
        payloadStart,
        boxEnd,
        depth + 1,
      );
      if (found) return found;
    }

    offset = boxEnd;
  }

  return null;
}

function parseAvifDimensions(
  bytes: Uint8Array,
): { width: number; height: number } | null {
  return findIspeDimensionsInBoxes(bytes, 0, bytes.length, 0);
}

function looksLikeText(bytes: Uint8Array): boolean {
  const sampleLen = Math.min(bytes.length, 512);
  if (sampleLen === 0) return false;
  let printable = 0;
  for (let i = 0; i < sampleLen; i++) {
    const b = bytes[i];
    if (b === 0x00) return false;
    if (
      b === 0x09 ||
      b === 0x0a ||
      b === 0x0d ||
      (b >= 0x20 && b <= 0x7e) ||
      b >= 0x80
    ) {
      printable += 1;
    }
  }
  return printable / sampleLen >= 0.85;
}

function detectNonImageFormat(bytes: Uint8Array): {
  format: DetectedMediaFormat;
  textSnippet: string;
} {
  if (bytes.length === 0) {
    return { format: "empty", textSnippet: "" };
  }

  if (!looksLikeText(bytes)) {
    return { format: "unknown", textSnippet: "" };
  }

  const snippetBytes = bytes.subarray(0, Math.min(bytes.length, 4096));
  const rawText = new TextDecoder("utf-8", { fatal: false }).decode(
    snippetBytes,
  );
  const trimmed = rawText.replace(/^\uFEFF/, "").trimStart();
  const lower = trimmed.toLowerCase();

  if (
    lower.startsWith("<!doctype html") ||
    lower.startsWith("<html") ||
    lower.startsWith("<head") ||
    lower.startsWith("<body") ||
    lower.startsWith("<script") ||
    lower.startsWith("<title") ||
    lower.startsWith("<meta") ||
    lower.startsWith("<div") ||
    (lower.startsWith("<!--") &&
      (lower.includes("<html") || lower.includes("<!doctype html")))
  ) {
    return { format: "html", textSnippet: lower };
  }

  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    if (bytes.length <= 65_536) {
      try {
        const fullText = new TextDecoder("utf-8", { fatal: false })
          .decode(bytes)
          .replace(/^\uFEFF/, "")
          .trim();
        const parsed: unknown = JSON.parse(fullText);
        if (typeof parsed === "object" && parsed !== null) {
          return { format: "json", textSnippet: lower };
        }
      } catch {
        // Fall through to text
      }
    } else if (/^(\{\s*"|\[\s*[\{"\d\-tfn\]])/.test(trimmed)) {
      return { format: "json", textSnippet: lower };
    }
  }

  return { format: "text", textSnippet: lower };
}

export function normalizeContentType(
  contentType: string | undefined,
): string | undefined {
  if (!contentType) return undefined;
  const base = contentType.split(";")[0]?.trim().toLowerCase();
  return base && base.length > 0 ? base : undefined;
}

function expectedFormatFromContentType(
  mime: string | undefined,
): DetectedMediaFormat | "image_any" | null {
  if (!mime) return null;
  if (mime === "image/png") return "png";
  if (mime === "image/jpeg" || mime === "image/jpg") return "jpeg";
  if (mime === "image/webp") return "webp";
  if (mime === "image/gif") return "gif";
  if (mime === "image/avif") return "avif";
  if (mime.startsWith("image/")) return "image_any";
  if (mime === "text/html" || mime === "application/xhtml+xml") return "html";
  if (mime === "application/json" || mime.endsWith("+json")) return "json";
  return null;
}

function urlLooksLikeImageAsset(url: string | undefined): boolean {
  if (!url) return false;
  try {
    const pathname = new URL(url).pathname.toLowerCase();
    for (const ext of IMAGE_EXTENSIONS) {
      if (pathname.endsWith(ext)) {
        return true;
      }
    }
  } catch {
    const lower = url.toLowerCase().split("?")[0];
    for (const ext of IMAGE_EXTENSIONS) {
      if (lower.endsWith(ext)) {
        return true;
      }
    }
  }
  return false;
}

export function inspectMediaBuffer(params: {
  bytes: Uint8Array;
  contentType?: string;
  status: number | null;
  url?: string;
}): MediaIntegrity {
  const { bytes, contentType, status, url } = params;
  const declaredContentType = normalizeContentType(contentType);
  const expected = expectedFormatFromContentType(declaredContentType);
  const urlExpectsImage = urlLooksLikeImageAsset(url);

  let detectedFormat: DetectedMediaFormat = "unknown";
  let dims: { width: number; height: number } | null = null;
  let textSnippet = "";

  if (isPng(bytes)) {
    detectedFormat = "png";
    dims = parsePngDimensions(bytes);
  } else if (isJpeg(bytes)) {
    detectedFormat = "jpeg";
    dims = parseJpegDimensions(bytes);
  } else if (isWebp(bytes)) {
    detectedFormat = "webp";
    dims = parseWebpDimensions(bytes);
  } else if (isGif(bytes)) {
    detectedFormat = "gif";
    dims = parseGifDimensions(bytes);
  } else if (isAvif(bytes)) {
    detectedFormat = "avif";
    dims = parseAvifDimensions(bytes);
  } else {
    const nonImg = detectNonImageFormat(bytes);
    detectedFormat = nonImg.format;
    textSnippet = nonImg.textSnippet;
  }

  let contentMismatch = false;
  if (expected === "image_any") {
    contentMismatch = !isImageFormat(detectedFormat);
  } else if (expected !== null && isImageFormat(expected)) {
    contentMismatch = detectedFormat !== expected;
  } else if (expected === "json") {
    contentMismatch = detectedFormat === "html" || isImageFormat(detectedFormat);
  } else if (expected === "html") {
    contentMismatch = isImageFormat(detectedFormat);
  } else if (urlExpectsImage && status === 200 && !isImageFormat(detectedFormat)) {
    contentMismatch = true;
  }

  const is2xx = status !== null && status >= 200 && status < 300;
  const declaredImage =
    expected === "image_any" || (expected !== null && isImageFormat(expected));

  const isDecoyPayload =
    is2xx &&
    (((declaredImage || urlExpectsImage) &&
      (detectedFormat === "html" ||
        detectedFormat === "json" ||
        (detectedFormat === "text" &&
          SOFT_BLOCK_HTML_MARKERS.some((m) => textSnippet.includes(m))))) ||
      (expected === "json" && detectedFormat === "html"));

  const softBlockReasons: string[] = [];
  if (isDecoyPayload) {
    softBlockReasons.push(
      `200 OK decoy payload (${detectedFormat}) masquerading as ${declaredContentType ?? "image asset"}`,
    );
  } else if (status === 200 && bytes.length === 0) {
    softBlockReasons.push("200 OK empty body (0 bytes)");
  } else if (
    status === 200 &&
    declaredImage &&
    !isImageFormat(detectedFormat) &&
    bytes.length < TINY_MEDIA_SHELL_MAX_BYTES
  ) {
    softBlockReasons.push(
      `200 OK tiny non-image payload (${bytes.length} bytes) for ${declaredContentType}`,
    );
  } else if (
    status === 200 &&
    detectedFormat === "html" &&
    bytes.length < TINY_HTML_SHELL_MAX_BYTES &&
    SOFT_BLOCK_HTML_MARKERS.some((m) => textSnippet.includes(m))
  ) {
    softBlockReasons.push(
      `200 OK tiny HTML shell (${bytes.length} bytes) containing soft-block marker`,
    );
  }

  const result: MediaIntegrity = {
    detectedFormat,
    contentMismatch,
    isDecoyPayload,
  };

  if (declaredContentType !== undefined) {
    result.declaredContentType = declaredContentType;
  }
  if (dims) {
    result.width = dims.width;
    result.height = dims.height;
    result.aspectRatio = Number((dims.width / dims.height).toFixed(4));
  }
  if (softBlockReasons.length > 0) {
    result.softBlock = true;
    result.softBlockReasons = softBlockReasons;
  }

  return result;
}

function addReason(
  target: MediaIntegrity,
  kind: "softBlock" | "scrambleOrTileRisk",
  reason: string,
): void {
  if (kind === "softBlock") {
    target.softBlock = true;
    const list = target.softBlockReasons ?? [];
    if (!list.includes(reason)) {
      list.push(reason);
    }
    target.softBlockReasons = list;
  } else {
    target.scrambleOrTileRisk = true;
    const list = target.scrambleOrTileReasons ?? [];
    if (!list.includes(reason)) {
      list.push(reason);
    }
    target.scrambleOrTileReasons = list;
  }
}

function getHostGroupKey(obs: ProbeObservation): string {
  if (obs.hostKey) return obs.hostKey;
  try {
    return new URL(obs.url).host;
  } catch {
    return "default";
  }
}

function isMediaCandidateObservation(obs: ProbeObservation): boolean {
  if (!obs.media) return false;
  return (
    isImageFormat(obs.media.detectedFormat) ||
    Boolean(obs.media.declaredContentType?.startsWith("image/")) ||
    urlLooksLikeImageAsset(obs.url)
  );
}

/**
 * Compares bodySha256, dimensions, and byte-size/distribution signals across
 * observations within a run to enrich `obs.media` with cross-observation
 * `softBlock` and heuristic `scrambleOrTileRisk` flags.
 *
 * NOTE: `scrambleOrTileRisk` is strictly a heuristic risk signal, NOT proof of DRM.
 */
export function analyzeRunMediaIntegrity(
  observations: ProbeObservation[],
): void {
  const openMediaObs = observations.filter(
    (o) =>
      o.status !== null &&
      o.status >= 200 &&
      o.status < 300 &&
      o.media !== undefined &&
      isMediaCandidateObservation(o),
  );

  // 1. Cross-route duplicate small payload on the same host (placeholder / hotlink soft-block)
  const byHostAndHash = new Map<string, ProbeObservation[]>();
  for (const obs of openMediaObs) {
    if (!obs.bodySha256 || obs.byteLength >= DUPLICATE_ASSET_SOFT_BLOCK_MAX_BYTES) {
      continue;
    }
    const key = `${getHostGroupKey(obs)}|${obs.bodySha256}`;
    const list = byHostAndHash.get(key) ?? [];
    list.push(obs);
    byHostAndHash.set(key, list);
  }

  for (const group of byHostAndHash.values()) {
    const distinctRoutes = new Set(group.map((o) => `${o.route}:${o.url}`));
    if (distinctRoutes.size >= 2) {
      const shaShort = (group[0].bodySha256 ?? "").slice(0, 12);
      const host = getHostGroupKey(group[0]);
      const reason = `Identical small payload (${shaShort}, ${group[0].byteLength} bytes) served across ${distinctRoutes.size} distinct asset routes on host "${host}"`;
      for (const obs of group) {
        if (obs.media) {
          addReason(obs.media, "softBlock", reason);
        }
      }
    }
  }

  // 2. Per-image extreme strip/tile aspect ratio heuristic
  const validImageObs = openMediaObs.filter(
    (o) => o.media && isImageFormat(o.media.detectedFormat),
  );

  for (const obs of validImageObs) {
    const media = obs.media!;
    if (
      media.width !== undefined &&
      media.height !== undefined &&
      media.aspectRatio !== undefined &&
      (media.aspectRatio >= 8 || media.aspectRatio <= 0.125)
    ) {
      addReason(
        media,
        "scrambleOrTileRisk",
        `Heuristic signal (not proof of DRM): extreme strip/tile-like aspect ratio (${media.width}x${media.height}, ratio=${media.aspectRatio})`,
      );
    }
  }

  // 3. Same-route repeat comparison for valid images: dimension shifts or hash/size shifts
  const byRouteAndUrl = new Map<string, ProbeObservation[]>();
  for (const obs of validImageObs) {
    const key = `${obs.route}|${obs.url}`;
    const list = byRouteAndUrl.get(key) ?? [];
    list.push(obs);
    byRouteAndUrl.set(key, list);
  }

  for (const group of byRouteAndUrl.values()) {
    if (group.length < 2) continue;

    const routeName = group[0].route;
    const dimsSet = new Set(
      group
        .filter(
          (o) => o.media?.width !== undefined && o.media?.height !== undefined,
        )
        .map((o) => `${o.media!.width}x${o.media!.height}`),
    );
    if (dimsSet.size > 1) {
      const reason = `Heuristic signal (not proof of DRM): image dimensions shifted across repeats on route "${routeName}" (${[...dimsSet].join(" vs ")})`;
      for (const obs of group) {
        if (obs.media) {
          addReason(obs.media, "scrambleOrTileRisk", reason);
        }
      }
    }

    const hashSet = new Set(
      group
        .map((o) => o.bodySha256)
        .filter((h): h is string => Boolean(h)),
    );
    if (hashSet.size > 1) {
      const sizes = group.map((o) => o.byteLength);
      const minSize = Math.min(...sizes);
      const maxSize = Math.max(...sizes);
      const sizeNote =
        maxSize !== minSize ? `, bytes ${minSize}..${maxSize}` : "";
      const reason = `Heuristic signal (not proof of DRM): image bodySha256 varied across repeats on route "${routeName}" (${hashSet.size} distinct hashes across ${group.length} samples${sizeNote})`;
      for (const obs of group) {
        if (obs.media) {
          addReason(obs.media, "scrambleOrTileRisk", reason);
        }
      }
    }
  }

  // 4. Same-host uniform small square tile pattern across distinct asset routes
  const byHostAndSquareDim = new Map<string, ProbeObservation[]>();
  for (const obs of validImageObs) {
    const media = obs.media!;
    if (
      media.width !== undefined &&
      media.height !== undefined &&
      media.width === media.height &&
      media.width >= 16 &&
      media.width <= 256
    ) {
      const key = `${getHostGroupKey(obs)}|${media.width}x${media.height}`;
      const list = byHostAndSquareDim.get(key) ?? [];
      list.push(obs);
      byHostAndSquareDim.set(key, list);
    }
  }

  for (const group of byHostAndSquareDim.values()) {
    const distinctRoutes = new Set(group.map((o) => `${o.route}:${o.url}`));
    const distinctHashes = new Set(
      group.map((o) => o.bodySha256).filter((h): h is string => Boolean(h)),
    );
    if (distinctRoutes.size >= 2 && distinctHashes.size >= 2) {
      const dim = `${group[0].media!.width}x${group[0].media!.height}`;
      const reason = `Heuristic signal (not proof of DRM): uniform small square tile dimensions (${dim}) across ${distinctRoutes.size} distinct asset routes`;
      for (const obs of group) {
        if (obs.media) {
          addReason(obs.media, "scrambleOrTileRisk", reason);
        }
      }
    }
  }
}
