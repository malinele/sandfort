import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { orgOrWarn } from "../src/audit-org.js";
import pkg from "../package.json";
import { PACKAGE_NAME, USER_AGENT, VERSION, buildInfo } from "../src/index.js";

const RELEASE = "0.3.0";

describe("release version", () => {
  it("package.json and VERSION both name the release", () => {
    expect(pkg.version).toBe(RELEASE);
    expect(VERSION).toBe(RELEASE);
  });

  it("package.json and VERSION agree", () => {
    expect(VERSION).toBe(pkg.version);
    expect(buildInfo()).toEqual({ name: PACKAGE_NAME, version: pkg.version });
  });

  it("the User-Agent carries the release", () => {
    expect(USER_AGENT).toBe(`sandfort-sdk-typescript/${RELEASE}`);
  });

  it("package-lock.json names the release twice, at the top and under packages", () => {
    const lock = JSON.parse(
      readFileSync(new URL("../package-lock.json", import.meta.url), "utf-8"),
    ) as { version: string; packages: Record<string, { version: string }> };
    expect(lock.version).toBe(RELEASE);
    expect(lock.packages[""]?.version).toBe(RELEASE);
  });

  it("a deprecation warning never promises a break in the release that is running", () => {
    const warn = vi.spyOn(process, "emitWarning").mockImplementation(() => undefined);
    try {
      orgOrWarn({}, "verifyHead");
      expect(warn).toHaveBeenCalledTimes(1);
      expect(String(warn.mock.calls[0]?.[0])).not.toContain(VERSION);
    } finally {
      warn.mockRestore();
    }
  });
});
