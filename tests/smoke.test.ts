import { describe, expect, it } from "vitest";
import { PACKAGE_NAME as p0 } from "../packages/contract/src/index.js";
import { PACKAGE_NAME as p1 } from "../packages/checker/src/index.js";
import { PACKAGE_NAME as p2 } from "../packages/compiler/src/index.js";
import { PACKAGE_NAME as p3 } from "../packages/dev/src/index.js";
import { PACKAGE_NAME as p4 } from "../packages/template-umkm/src/index.js";
import { PACKAGE_NAME as p5 } from "../packages/deploy/src/index.js";
import { PACKAGE_NAME as p6 } from "../packages/cli/src/index.js";

describe("workspace skeleton", () => {
  it("exposes every planned package stub", () => {
    expect([p0, p1, p2, p3, p4, p5, p6]).toEqual(["@edgecap/contract", "@edgecap/checker", "@edgecap/compiler", "@edgecap/dev", "@edgecap/template-umkm", "@edgecap/deploy", "@edgecap/cli"]);
  });
});
