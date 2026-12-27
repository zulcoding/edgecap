import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const root = process.cwd();
const read = (p: string) => readFileSync(join(root, p), "utf8");
const docs = ["README.md", "docs/ARCHITECTURE.md", "docs/PRD.md"] as const;

describe("docs status truth", () => {
  it("does not claim implemented packages are stubs", () => {
    for (const p of docs) {
      const text = read(p);
      expect(text, p).not.toContain("package stubs only");
      expect(text, p).not.toContain("remaining packages are still stubs");
      expect(text, p).not.toContain("no checker/compiler/dev runtime");
    }
  });

  it("keeps deploy and publish behind owner approval", () => {
    for (const p of docs) {
      const text = read(p).toLowerCase().replace(/[>\s]+/g, " ");
      expect(text, p).toContain("pre-alpha");
      expect(text, p).toContain("no npm publish");
      expect(text, p).toContain("owner approval");
    }
  });

  it("lists the export package beside deploy", () => {
    expect(read("README.md")).toContain("export/");
    expect(read("docs/ARCHITECTURE.md")).toContain("@edgecap/export");
  });
});
