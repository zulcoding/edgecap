/**
 * Media upload validation for the UMKM template (v1).
 *
 * Images only, <= 256 KiB: JPEG, PNG, WebP. No SVG (scriptable), no PDF,
 * no GIF/AVIF in v1. The declared MIME type is never trusted; the format
 * is sniffed from magic bytes and the header is parsed for dimensions,
 * with pixel caps so a tiny file cannot declare a decompression bomb.
 * Trailing-data polyglots are rejected: PNG must end exactly at IEND,
 * JPEG exactly at EOI, WebP RIFF size must equal the byte length.
 *
 * Honest boundary: this is header validation, not a full image decode.
 * A file with a valid header and corrupt scan data passes here and fails
 * in the browser's decoder; it cannot execute because blobs are served
 * with the sniffed Content-Type, `X-Content-Type-Options: nosniff`, and
 * a sandbox CSP, never inline on the platform origin.
 */

export const MAX_MEDIA_BYTES = 256 * 1024;
// CPU budget note (live spike 2026-12-26): at 203KiB the upload
// path measured 32-53ms CPU on CF vs the 10ms Free limit, almost
// all of it the generated validator re-encoding base64 to prove
// canonical form. That check is now O(1) padding-bits + native
// Uint8Array.fromBase64 in workerd; local Miniflare parse+decode+
// sha256 at 256KiB measures p50 ~1-2ms (indicative, shared VM).
// Cap stays 256KiB; re-measure on real Free before claiming fit.
/**
 * Wire budget for the media route: the generated Worker reads a JSON
 * body carrying base64 file data and enforces budget.maxBytes while
 * streaming BEFORE the validator decodes. The wire cap must therefore
 * cover the canonical base64 ceiling of a max-size file
 * (4*ceil(262144/3) = 349528 chars) plus a bounded JSON envelope
 * (file/name/type/data keys, name <=255 chars): 349528 + 4096.
 * The decoded limit stays MAX_MEDIA_BYTES (s.file max + validateMedia
 * + D1 CHECK); this constant only sizes the transport envelope so a
 * valid near-boundary image is not 413'd before validation.
 */
export const MEDIA_WIRE_MAX_BYTES = 349528 + 4096;
export const MAX_MEDIA_DIMENSION = 8192;
export const MAX_MEDIA_PIXELS = 16_777_216; // 4096 x 4096

export type MediaMime = "image/jpeg" | "image/png" | "image/webp";

export type MediaValidation =
  | {
      readonly ok: true;
      readonly mime: MediaMime;
      readonly width: number;
      readonly height: number;
      readonly byteSize: number;
    }
  | {
      readonly ok: false;
      /** 413 too large, 415 unsupported/corrupt media. */
      readonly status: 413 | 415;
      readonly code: string;
    };

function reject(code: string): MediaValidation {
  return { ok: false, status: 415, code };
}

function dimensionsOk(width: number, height: number): boolean {
  return (
    width > 0 &&
    height > 0 &&
    width <= MAX_MEDIA_DIMENSION &&
    height <= MAX_MEDIA_DIMENSION &&
    width * height <= MAX_MEDIA_PIXELS
  );
}

const PNG_SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

function parsePng(bytes: Uint8Array): MediaValidation {
  // Signature(8) + IHDR length(4)+type(4)+data(13)+CRC(4) minimum, plus IEND(12).
  if (bytes.length < 8 + 25 + 12) return reject("media_truncated");
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (view.getUint32(8) !== 13 || String.fromCharCode(...bytes.slice(12, 16)) !== "IHDR") {
    return reject("media_corrupt");
  }
  const width = view.getUint32(16);
  const height = view.getUint32(20);
  if (!dimensionsOk(width, height)) return reject("media_dimensions");
  // Walk chunks; the file must end exactly with a zero-length IEND.
  let offset = 8;
  let seenIdat = false;
  for (;;) {
    if (offset + 12 > bytes.length) return reject("media_truncated");
    // Manual big-endian u32: no member call inside the chunk loop
    // (checker safe mode cannot prove DataView methods per-item).
    const length =
      (((bytes[offset] as number) << 24) |
        ((bytes[offset + 1] as number) << 16) |
        ((bytes[offset + 2] as number) << 8) |
        (bytes[offset + 3] as number)) >>>
      0;
    const type = String.fromCharCode(...bytes.slice(offset + 4, offset + 8));
    const next = offset + 12 + length;
    if (next > bytes.length) return reject("media_truncated");
    if (type === "IDAT") seenIdat = true;
    if (type === "IEND") {
      if (!seenIdat) return reject("media_corrupt");
      if (length !== 0 || next !== bytes.length) return reject("media_trailing_data");
      return { ok: true, mime: "image/png", width, height, byteSize: bytes.length };
    }
    offset = next;
  }
}

function parseJpeg(bytes: Uint8Array): MediaValidation {
  if (bytes.length < 4) return reject("media_truncated");
  // Must end exactly at EOI; anything after it is a polyglot payload.
  if (bytes[bytes.length - 2] !== 0xff || bytes[bytes.length - 1] !== 0xd9) {
    return reject("media_trailing_data");
  }
  let offset = 2; // skip SOI
  while (offset + 4 <= bytes.length) {
    if (bytes[offset] !== 0xff) return reject("media_corrupt");
    let marker = bytes[offset + 1] as number;
    while (marker === 0xff) {
      // Padding bytes before a marker.
      offset++;
      if (offset + 2 > bytes.length) return reject("media_truncated");
      marker = bytes[offset + 1] as number;
    }
    if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      offset += 2; // standalone markers carry no length
      continue;
    }
    if (marker === 0xda) return reject("media_corrupt"); // SOS before any SOF
    const length = ((bytes[offset + 2] as number) << 8) | (bytes[offset + 3] as number);
    if (length < 2 || offset + 2 + length > bytes.length) return reject("media_truncated");
    const isSof =
      marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc;
    if (isSof) {
      if (length < 7) return reject("media_corrupt");
      const height = ((bytes[offset + 5] as number) << 8) | (bytes[offset + 6] as number);
      const width = ((bytes[offset + 7] as number) << 8) | (bytes[offset + 8] as number);
      if (!dimensionsOk(width, height)) return reject("media_dimensions");
      return { ok: true, mime: "image/jpeg", width, height, byteSize: bytes.length };
    }
    offset += 2 + length;
  }
  return reject("media_corrupt");
}

function parseWebp(bytes: Uint8Array): MediaValidation {
  if (bytes.length < 21) return reject("media_truncated");
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  // RIFF chunk size counts everything after its own 8-byte header.
  if (view.getUint32(4, true) !== bytes.length - 8) return reject("media_trailing_data");
  const kind = String.fromCharCode(...bytes.slice(12, 16));
  let width = 0;
  let height = 0;
  if (kind === "VP8X") {
    if (bytes.length < 30) return reject("media_truncated");
    width = 1 + (bytes[24] as number) + ((bytes[25] as number) << 8) + ((bytes[26] as number) << 16);
    height = 1 + (bytes[27] as number) + ((bytes[28] as number) << 8) + ((bytes[29] as number) << 16);
  } else if (kind === "VP8L") {
    if (bytes.length < 25 || bytes[20] !== 0x2f) return reject("media_corrupt");
    const bits = view.getUint32(21, true);
    width = 1 + (bits & 0x3fff);
    height = 1 + ((bits >> 14) & 0x3fff);
  } else if (kind === "VP8 ") {
    if (bytes.length < 30) return reject("media_truncated");
    // Frame tag(3) + start code 9d 01 2a, then 14-bit dims with scale bits.
    if (bytes[23] !== 0x9d || bytes[24] !== 0x01 || bytes[25] !== 0x2a) {
      return reject("media_corrupt");
    }
    width = view.getUint16(26, true) & 0x3fff;
    height = view.getUint16(28, true) & 0x3fff;
  } else {
    return reject("media_unsupported");
  }
  if (!dimensionsOk(width, height)) return reject("media_dimensions");
  return { ok: true, mime: "image/webp", width, height, byteSize: bytes.length };
}

/**
 * Validate an upload body. `declaredMime`, when given, must match the
 * sniffed format — a mismatch is how polyglot/content-type confusion
 * starts, so it rejects rather than trusting either side.
 */
export function validateMedia(bytes: Uint8Array, declaredMime?: string): MediaValidation {
  if (bytes.length === 0) return reject("media_empty");
  if (bytes.length > MAX_MEDIA_BYTES) {
    return { ok: false, status: 413, code: "media_too_large" };
  }
  let result: MediaValidation;
  if (PNG_SIGNATURE.every((byte, i) => bytes[i] === byte)) {
    result = parsePng(bytes);
  } else if (bytes[0] === 0xff && bytes[1] === 0xd8) {
    result = parseJpeg(bytes);
  } else if (
    String.fromCharCode(...bytes.slice(0, 4)) === "RIFF" &&
    String.fromCharCode(...bytes.slice(8, 12)) === "WEBP"
  ) {
    result = parseWebp(bytes);
  } else {
    // SVG, PDF, GIF, AVIF, HTML, scripts: all unsupported in v1.
    return reject("media_unsupported");
  }
  if (result.ok && declaredMime !== undefined && declaredMime !== result.mime) {
    return reject("media_type_mismatch");
  }
  return result;
}

/** SHA-256 hex of the blob; the media_blobs dedupe key. */
export async function mediaSha256(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes as BufferSource);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Headers for serving a stored blob; never inline on the platform origin. */
export function mediaResponseHeaders(mime: MediaMime): Readonly<Record<string, string>> {
  return Object.freeze({
    "Content-Type": mime,
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; sandbox",
    "Cache-Control": "public, max-age=31536000, immutable",
  });
}
