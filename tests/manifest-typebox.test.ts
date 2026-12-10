import { describe, expect, it } from "bun:test";
import { Type } from "typebox";
import { Value } from "typebox/value";
import { manifest } from "../src/manifest";

describe("manifest schemas", () => {
  it("builds settings with typebox 1.x", () => {
    expect(Type.IsObject(manifest.settings)).toBe(true);
  });

  it("builds every tool input with typebox 1.x", () => {
    for (const [name, tool] of Object.entries(manifest.tools ?? {})) {
      expect({
        name,
        typebox: Type.IsObject(tool.input) || Type.IsUnion(tool.input),
      }).toEqual({ name, typebox: true });
    }
  });

  it("applies setting defaults", () => {
    expect(Value.Default(manifest.settings, {})).toEqual({
      maximumFrameBytes: 1572864,
      maximumFutureSkewMs: 300000,
      maximumMessageBytes: 1048576,
      maximumTtlMs: 86400000,
    });
  });
});
