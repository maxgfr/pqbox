import { describe, expect, it } from "vitest";
import { createFrameOpener, createFrameSealer, FRAME_OVERHEAD, generateKey } from "../src/index.js";

const context = new TextEncoder().encode("test/v1/session/host-to-viewer");
const payload = new TextEncoder().encode("confidential application payload");

describe("application frame AEAD", () => {
  it("authenticates context and exact ordered counter", () => {
    const key = generateKey();
    const a = createFrameSealer(key, { context });
    const b = createFrameOpener(key, { context });
    const other = createFrameOpener(key, { context: new Uint8Array([1]) });
    const first = a.seal(payload);
    const next = a.seal(payload);
    expect(first.length).toBe(payload.length + FRAME_OVERHEAD);
    expect(new TextDecoder().decode(first)).not.toContain("confidential application payload");
    expect(() => b.open(next)).toThrow();
    expect(() => other.open(first)).toThrow();
    expect(b.open(first)).toEqual(payload);
    expect(() => b.open(first)).toThrow();
    expect(b.open(next)).toEqual(payload);
    b.close();
    expect(() => b.open(a.seal(payload))).toThrow();
  });

  it("allows bounded reordering without advancing on a forged frame", () => {
    const key = generateKey();
    const a = createFrameSealer(key, { context });
    const b = createFrameOpener(key, { context, reception: "window128" });
    const frames = Array.from({ length: 130 }, () => a.seal(payload));
    const last = frames.at(-1)!;
    const bad = last.slice();
    bad[bad.length - 1] = (bad[bad.length - 1] ?? 0) ^ 1;
    expect(() => b.open(bad)).toThrow();
    expect(b.open(frames[0]!)).toEqual(payload);
    expect(b.open(last)).toEqual(payload);
    expect(() => b.open(frames[1]!)).toThrow();
    expect(b.open(frames[2]!)).toEqual(payload);
    expect(() => b.open(frames[2]!)).toThrow();
  });

  it("rejects invalid limits and oversized frames", () => {
    const key = generateKey();
    expect(() => createFrameSealer(key, { context: new Uint8Array() })).toThrow();
    expect(() => createFrameSealer(key, { context, maxPayloadBytes: 0 })).toThrow();
    const a = createFrameSealer(key, { context, maxPayloadBytes: 8 });
    expect(() => a.seal(payload)).toThrow();
    const b = createFrameOpener(key, { context, maxPayloadBytes: 8 });
    expect(() => b.open(createFrameSealer(key, { context }).seal(payload))).toThrow();
    a.close();
    expect(() => a.seal(new Uint8Array(1))).toThrow();
  });
});
