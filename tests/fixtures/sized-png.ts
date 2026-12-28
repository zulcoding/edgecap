import { deflateSync } from "node:zlib";
import { crc32 } from "../../packages/export/src/index.js";

function chunk(type: string, data: Buffer): Buffer {
  const payload = Buffer.concat([Buffer.from(type, "ascii"), data]);
  const bytes = Buffer.alloc(8 + payload.length);
  bytes.writeUInt32BE(data.length);
  payload.copy(bytes, 4);
  bytes.writeUInt32BE(crc32(payload), bytes.length - 4);
  return bytes;
}

/** Valid grayscale PNG with exact byte length; pad an ancillary tEXt chunk, not IDAT. */
export function pngOfSize(
  size: number, { width = 1, height = 1, pixel = 0 } = {},
): Buffer {
  const header = Buffer.alloc(13);
  header.writeUInt32BE(width, 0);
  header.writeUInt32BE(height, 4);
  header[8] = 8; // 8-bit grayscale, no interlace
  const scanlines = Buffer.alloc((width + 1) * height, pixel);
  for (let y = 0; y < height; y++) scanlines[y * (width + 1)] = 0; // no row filter
  const signature = Buffer.from("89504e470d0a1a0a", "hex");
  const ihdr = chunk("IHDR", header);
  const idat = chunk("IDAT", deflateSync(scanlines));
  const iend = chunk("IEND", Buffer.alloc(0));
  const keyword = Buffer.from("Comment\0", "ascii");
  const padding = size - signature.length - ihdr.length - idat.length - iend.length - 12;
  if (padding < keyword.length) throw new RangeError("PNG size too small for tEXt padding");
  const text = Buffer.alloc(padding, 0x78);
  keyword.copy(text);
  return Buffer.concat([signature, ihdr, idat, chunk("tEXt", text), iend]);
}
