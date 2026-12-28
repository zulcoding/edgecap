import { expect } from "vitest";
import type { DevHandle } from "../../packages/dev/src/index.js";

interface MediaRow {
  id: string;
  sha256: string;
  mime: string;
  byte_size: number;
  width: number;
  height: number;
  bytes_hex: string;
  created_at: number;
}

export async function mediaRows(dev: DevHandle) {
  // D1 transports BLOBs as number arrays. Hex keeps snapshots compact and lossless.
  return (await dev.db.prepare(`SELECT id, sha256, mime, byte_size, width, height,
    lower(hex(bytes)) AS bytes_hex, created_at FROM media_blobs ORDER BY id`).all<MediaRow>()).results;
}

export function expectMediaRowsUnchanged(actual: MediaRow[], before: MediaRow[]) {
  const metadata = ({ bytes_hex: _bytes, ...row }: MediaRow) => row;
  expect(actual.map(metadata)).toEqual(before.map(metadata));
  for (const [index, row] of actual.entries()) {
    expect(row.bytes_hex === before[index]!.bytes_hex, `stored bytes of ${row.id} changed`).toBe(true);
  }
}
