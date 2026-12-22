import { runInNewContext } from "node:vm";
import { afterEach, describe, expect, it, vi } from "vitest";
import * as pqbox from "../src/index.js";

const text = (s: string): Uint8Array => new TextEncoder().encode(s);
const key = new Uint8Array(32).fill(7);
const salt = new Uint8Array(16).fill(9);
const cheap = { mCost: 8, tCost: 1 };
const kem = pqbox.kemKeygen();
const signer = pqbox.signKeygen();
const enc = pqbox.kemEncapsulate(kem.publicKey);
const box = pqbox.seal(kem.publicKey, text("m"));
const sig = pqbox.sign(signer.secretKey, text("m"));
const boxed = pqbox.encrypt(key, text("m"));
const tag = pqbox.hmacSha256(key, text("m"));
const phc = pqbox.passwordHash("pw", cheap);
const context = text("test/v1");

/** Every byte parameter of the public API, as a function of the value passed for it. */
const params: Record<string, (v: never) => unknown> = {
  "kemEncapsulate publicKey": (v) => pqbox.kemEncapsulate(v),
  "kemDecapsulate secretKey": (v) => pqbox.kemDecapsulate(v, enc.ciphertext),
  "kemDecapsulate ciphertext": (v) => pqbox.kemDecapsulate(kem.secretKey, v),
  "sign secretKey": (v) => pqbox.sign(v, text("m")),
  "sign message": (v) => pqbox.sign(signer.secretKey, v),
  "verify publicKey": (v) => pqbox.verify(v, text("m"), sig),
  "verify message": (v) => pqbox.verify(signer.publicKey, v, sig),
  "verify signature": (v) => pqbox.verify(signer.publicKey, text("m"), v),
  "seal publicKey": (v) => pqbox.seal(v, text("m")),
  "seal plaintext": (v) => pqbox.seal(kem.publicKey, v),
  "open secretKey": (v) => pqbox.open(v, box),
  "open sealed": (v) => pqbox.open(kem.secretKey, v),
  "encrypt key": (v) => pqbox.encrypt(v, text("m")),
  "encrypt plaintext": (v) => pqbox.encrypt(key, v),
  "encrypt aad": (v) => pqbox.encrypt(key, text("m"), { aad: v }),
  "decrypt key": (v) => pqbox.decrypt(v, boxed),
  "decrypt data": (v) => pqbox.decrypt(key, v),
  "decrypt aad": (v) => pqbox.decrypt(key, boxed, { aad: v }),
  "frame sealer key": (v) => pqbox.createFrameSealer(v, { context }),
  "frame sealer context": (v) => pqbox.createFrameSealer(key, { context: v }),
  "frame payload": (v) => pqbox.createFrameSealer(key, { context }).seal(v),
  "frame opener key": (v) => pqbox.createFrameOpener(v, { context }),
  "frame opener context": (v) => pqbox.createFrameOpener(key, { context: v }),
  frame: (v) => pqbox.createFrameOpener(key, { context }).open(v),
  "hkdf ikm": (v) => pqbox.hkdfSha256(v),
  "hkdf salt": (v) => pqbox.hkdfSha256(key, { salt: v }),
  "hkdf info": (v) => pqbox.hkdfSha256(key, { info: v }),
  "hmac key": (v) => pqbox.hmacSha256(v, text("m")),
  "hmac message": (v) => pqbox.hmacSha256(key, v),
  "hmacVerify key": (v) => pqbox.hmacSha256Verify(v, text("m"), tag),
  "hmacVerify message": (v) => pqbox.hmacSha256Verify(key, v, tag),
  "hmacVerify tag": (v) => pqbox.hmacSha256Verify(key, text("m"), v),
  sha256: (v) => pqbox.sha256(v),
  sha3_256: (v) => pqbox.sha3_256(v),
  blake3: (v) => pqbox.blake3(v),
  hash: (v) => pqbox.hash(v),
  "passwordDeriveKey salt": (v) => pqbox.passwordDeriveKey("pw", v, cheap),
};

/** The password parameters: a string is valid there. */
const passwords: Record<string, (v: never) => unknown> = {
  passwordHash: (v) => pqbox.passwordHash(v, cheap),
  passwordVerify: (v) => pqbox.passwordVerify(v, phc),
  passwordDeriveKey: (v) => pqbox.passwordDeriveKey(v, salt, cheap),
};

/** Values the WebAssembly glue would silently turn into zeros, truncated bytes or empty input. */
const wrong: Record<string, unknown> = {
  "a 32-character string": "correct-horse-battery-staple-key",
  "an ArrayBuffer": new Uint8Array(32).fill(1).buffer,
  "a DataView": new DataView(new ArrayBuffer(32)),
  "a Uint16Array": new Uint16Array(32).fill(256),
  "a Float64Array": new Float64Array(32).fill(0.5),
  "an array with a value above 255": [...new Uint8Array(31), 256],
  "an array with a negative value": [...new Uint8Array(31), -1],
  "an array of strings": Array.from({ length: 32 }, () => "x"),
  "an array of numeric strings": Array.from({ length: 32 }, () => "1"),
  "an array of booleans": Array.from({ length: 32 }, () => true),
  "a sparse array": new Array(32),
  "a Uint8Array that went through JSON": JSON.parse(JSON.stringify(key)),
  "an array-like object without elements": { length: 32 },
  "an array-like object of impossible length": { length: 2 ** 53, 0: 1 },
  "a number": 32,
};

describe("byte inputs", () => {
  const thrown = (f: () => unknown): unknown => {
    try {
      f();
    } catch (e) {
      return e;
    }
    return "nothing thrown";
  };

  describe.each(Object.entries(wrong))("refuses %s", (kind, value) => {
    it.each(Object.entries(params))("as %s", (_name, f) => {
      const e = thrown(() => f(value as never));
      expect(e).toBeInstanceOf(pqbox.PqboxError);
      expect(e).toMatchObject({ code: "InvalidParams", message: expect.stringMatching(/must be a Uint8Array$/) });
    });
    it.each(typeof value === "string" ? [] : Object.entries(passwords))("as the password of %s", (_name, f) => {
      expect(thrown(() => f(value as never)), kind).toMatchObject({ code: "InvalidParams" });
    });
  });

  it.each(Object.entries({ ...params, ...passwords }))("refuses null as %s", (name, f) => {
    // A null option means "not given", as before.
    if (/aad|hkdf salt|hkdf info/.test(name)) return;
    expect(thrown(() => f(null as never))).toMatchObject({ code: "InvalidParams" });
  });

  it("refuses associated data passed in place of the options object", () => {
    const aad = text("user-alice");
    const shared = new SharedArrayBuffer(4);
    const misplaced: Record<string, unknown> = {
      "Uint8Array": aad,
      "ArrayBuffer": aad.buffer,
      "ArrayBuffer of another realm": runInNewContext("new ArrayBuffer(4)"),
      "SharedArrayBuffer": shared,
      "DataView": new DataView(aad.buffer),
      "array": [...aad],
      "array-like object": { length: 2, 0: 1, 1: 2 },
      "proxy of a Uint8Array": new Proxy(aad, {}),
      "Uint8Array that went through JSON": JSON.parse(JSON.stringify(aad)),
      "Blob": new Blob([aad as BlobPart]),
      "Map": new Map([["aad", aad]]),
      "function": () => aad,
      "string": "user-alice",
      "number": 42,
      "null": null,
    };
    for (const [kind, value] of Object.entries(misplaced)) {
      const options = value as never;
      expect(thrown(() => pqbox.encrypt(key, text("m"), options)), kind).toMatchObject({ code: "InvalidParams" });
      expect(thrown(() => pqbox.decrypt(key, boxed, options)), kind).toMatchObject({ code: "InvalidParams" });
      expect(thrown(() => pqbox.hkdfSha256(key, options)), kind).toMatchObject({ code: "InvalidParams" });
    }
  });

  it("accepts every kind of options object", () => {
    const aad = text("user-alice");
    const withAad = pqbox.encrypt(key, text("m"), { aad });
    class Options {
      aad = aad;
    }
    const kinds: { aad: Uint8Array }[] = [
      new Options(),
      Object.assign(Object.create(null) as object, { aad }),
      Object.freeze({ aad }),
      runInNewContext("({ aad })", { aad }) as { aad: Uint8Array },
    ];
    for (const options of kinds) expect(pqbox.decrypt(key, withAad, options)).toEqual(text("m"));
  });

  it("does not repeat the value in the error", () => {
    const e = thrown(() => pqbox.encrypt("correct-horse-battery-staple-key" as never, text("m")));
    expect(String(e)).not.toContain("horse");
  });

  it("still accepts every representation that kept its bytes", () => {
    const argumentsOf = function (..._bytes: number[]) {
      return arguments;
    };
    const bytes = [0, 1, 127, 128, 255];
    const expected = pqbox.sha256(Uint8Array.from(bytes));
    const shared = new Uint8Array(new SharedArrayBuffer(5));
    shared.set(bytes);
    const same: unknown[] = [
      Buffer.from(bytes),
      Uint8Array.from([9, ...bytes, 9]).subarray(1, 6),
      Uint8ClampedArray.from(bytes),
      Int8Array.from(bytes),
      shared,
      bytes,
      new (class Bytes extends Uint8Array {})(bytes),
      runInNewContext("Uint8Array.from([0, 1, 127, 128, 255])"),
      Int16Array.from(bytes),
      Uint16Array.from(bytes),
      Int32Array.from(bytes),
      Uint32Array.from(bytes),
      Float32Array.from(bytes),
      Float64Array.from(bytes),
      { ...bytes, length: 5 },
      argumentsOf(...bytes),
      new Proxy(bytes, {}),
      new Proxy(Uint8Array.from(bytes), { get: (target, name) => Reflect.get(target, name) }),
    ];
    for (const value of same) expect(pqbox.sha256(value as Uint8Array)).toEqual(expected);
    const frames = pqbox.createFrameSealer(Buffer.from(key), { context: Buffer.from(context) });
    const opener = pqbox.createFrameOpener(key, { context });
    expect(opener.open(Buffer.from(frames.seal(Buffer.from("m"))))).toEqual(text("m"));
    const wide = pqbox.createFrameSealer(Uint16Array.from(key) as never, { context: [...context] as never });
    const frame = wide.seal([...text("m")] as never);
    expect(pqbox.createFrameOpener(key, { context }).open([...frame] as never)).toEqual(text("m"));
  });
});

describe("random source failure", () => {
  afterEach(() => vi.unstubAllGlobals());

  it.each<[string, () => unknown]>([
    ["generateKey", () => pqbox.generateKey()],
    ["kemKeygen", () => pqbox.kemKeygen()],
    ["kemEncapsulate", () => pqbox.kemEncapsulate(kem.publicKey)],
    ["signKeygen", () => pqbox.signKeygen()],
    ["sign", () => pqbox.sign(signer.secretKey, text("m"))],
    ["seal", () => pqbox.seal(kem.publicKey, text("m"))],
    ["encrypt", () => pqbox.encrypt(key, text("m"))],
    ["passwordHash", () => pqbox.passwordHash("pw", cheap)],
    ["passwordGenerateSalt", () => pqbox.passwordGenerateSalt()],
  ])("%s throws a PqboxError and the module still works afterwards", (_name, f) => {
    for (const crypto of [
      undefined,
      {
        getRandomValues() {
          throw new Error("no entropy");
        },
      },
    ]) {
      vi.stubGlobal("crypto", crypto);
      expect(f).toThrow(pqbox.PqboxError);
      vi.unstubAllGlobals();
      expect(pqbox.decrypt(key, boxed)).toEqual(text("m"));
      expect(f).not.toThrow();
    }
  });
});
