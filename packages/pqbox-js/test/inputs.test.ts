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
      "empty array": [],
      "array-like object": { length: 2, 0: 1, 1: 2 },
      "proxy of a Uint8Array": new Proxy(aad, {}),
      "Uint8Array that went through JSON": JSON.parse(JSON.stringify(aad)),
      "Buffer.toJSON()": Buffer.from(aad).toJSON(),
      "empty Buffer.toJSON()": Buffer.alloc(0).toJSON(),
      "Buffer that went through JSON": JSON.parse(JSON.stringify(Buffer.from(aad))),
      "Buffer as base64 JSON": { type: "Buffer", data: "base64:dXNlci1hbGljZQ==" },
      "Blob": new Blob([aad as BlobPart]),
      "Map": new Map([["aad", aad]]),
      "Set": new Set([aad]),
      "Promise": Promise.resolve({ aad }),
      "Date": new Date(0),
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
      // passwordDeriveKey("pw", salt, 64) derived 32 bytes, and a Uint8Array gave its own length.
      const derive = () => pqbox.passwordDeriveKey("pw", salt, options);
      expect(thrown(derive), kind).toMatchObject({ code: "InvalidParams" });
    }
  });

  it("rejects malformed options consistently across the public API", () => {
    const aad = text("user-alice");
    const misplaced: Record<string, unknown> = {
      "null": null,
      "number": 2,
      "string": "oops",
      "map": new Map(),
      "boolean": false,
      "Uint8Array": aad,
      "empty Uint8Array": new Uint8Array(),
      "Buffer": Buffer.from(aad),
      "ArrayBuffer": aad.buffer,
      "SharedArrayBuffer": new SharedArrayBuffer(4),
      "DataView": new DataView(aad.buffer),
      "Uint8Array of another realm": runInNewContext("Uint8Array.of(1, 2)"),
      "ArrayBuffer of another realm": runInNewContext("new ArrayBuffer(4)"),
      "array": [...aad],
      "empty array": [],
      "array-like object": { length: 2, 0: 1, 1: 2 },
      "Uint8Array that went through JSON": JSON.parse(JSON.stringify(aad)),
      "Buffer.toJSON()": Buffer.from(aad).toJSON(),
    };
    const calls: Record<string, (options: never) => unknown> = {
      frameSealer: (o) => pqbox.createFrameSealer(key, o),
      frameOpener: (o) => pqbox.createFrameOpener(key, o),
      kemEncapsulate: (o) => pqbox.kemEncapsulate(kem.publicKey, o),
      kemDecapsulate: (o) => pqbox.kemDecapsulate(kem.secretKey, enc.ciphertext, o),
      sign: (o) => pqbox.sign(signer.secretKey, text("m"), o),
      verify: (o) => pqbox.verify(signer.publicKey, text("m"), sig, o),
      seal: (o) => pqbox.seal(kem.publicKey, text("m"), o),
      open: (o) => pqbox.open(kem.secretKey, box, o),
      passwordHash: (o) => pqbox.passwordHash("pw", o),
      passwordVerify: (o) => pqbox.passwordVerify("pw", phc, o),
    };
    for (const [kind, value] of Object.entries(misplaced))
      for (const [name, f] of Object.entries(calls))
        expect(thrown(() => f(value as never)), `${name}: ${kind}`).toMatchObject({ code: "InvalidParams" });
  });

  it("reports invalid string arguments before WebAssembly conversion", () => {
    for (const value of [null, 1, {}, new Uint8Array()] as never[]) {
      for (const run of [
        () => pqbox.kemKeygen(value),
        () => pqbox.signKeygen(value),
        () => pqbox.hash(key, value),
        () => pqbox.encrypt(key, key, { algorithm: value }),
        () => pqbox.passwordVerify("pw", value),
      ]) expect(thrown(run)).toMatchObject({ code: "InvalidParams" });
    }
  });

  it("requires frame options and reads the reception mode once", () => {
    for (const create of [pqbox.createFrameOpener, pqbox.createFrameSealer])
      expect(thrown(() => create(key, undefined as never))).toMatchObject({ code: "InvalidParams" });
    let reads = 0;
    const opener = pqbox.createFrameOpener(key, {
      context,
      get reception() { return ++reads === 1 ? "ordered" as const : "window128" as const; },
    });
    const sealer = pqbox.createFrameSealer(key, { context });
    const first = sealer.seal(text("first"));
    const second = sealer.seal(text("second"));
    expect(thrown(() => opener.open(second))).toMatchObject({ code: "Decrypt" });
    expect(opener.open(first)).toEqual(text("first"));
    expect(reads).toBe(1);
  });

  it("accepts every kind of options object", () => {
    const aad = text("user-alice");
    const withAad = pqbox.encrypt(key, text("m"), { aad });
    class Options {
      aad = aad;
    }
    class Tagged extends Options {
      readonly [Symbol.toStringTag] = "Tagged";
    }
    class TaggedOnPrototype extends Options {
      get [Symbol.toStringTag]() {
        return "TaggedOnPrototype";
      }
    }
    // What `import * as options` gives.
    const namespace = Object.defineProperty(Object.assign(Object.create(null) as { aad: Uint8Array }, { aad }), Symbol.toStringTag, {
      value: "Module",
    });
    const kinds: { aad: Uint8Array }[] = [
      new Options(),
      new Tagged(),
      new TaggedOnPrototype(),
      namespace,
      Object.assign(Object.create(null) as object, { aad }),
      Object.freeze({ aad }),
      runInNewContext("({ aad })", { aad }) as { aad: Uint8Array },
    ];
    for (const options of kinds) expect(pqbox.decrypt(key, withAad, options)).toEqual(text("m"));
  });

  it("accepts the documented options of every function, and no options", () => {
    const allowSuites = Object.freeze(["xwing"] as const);
    for (const options of [undefined, {}, { allowSuites: [] }, { allowSuites }]) {
      expect(pqbox.open(kem.secretKey, pqbox.seal(kem.publicKey, text("m"), options), options)).toEqual(text("m"));
      expect(pqbox.verify(signer.publicKey, text("m"), pqbox.sign(signer.secretKey, text("m"), options), options)).toBe(true);
      const { ciphertext, sharedSecret } = pqbox.kemEncapsulate(kem.publicKey, options);
      expect(pqbox.kemDecapsulate(kem.secretKey, ciphertext, options)).toEqual(sharedSecret);
    }
    const legacy = pqbox.kemKeygen("xwing");
    expect(pqbox.open(legacy.secretKey, pqbox.seal(legacy.publicKey, text("m"), { allowSuites }), { allowSuites })).toEqual(
      text("m"),
    );
    expect(pqbox.hkdfSha256(key, { salt, info: context, length: 5 })).toHaveLength(5);
    expect(pqbox.hkdfSha256(key, {})).toEqual(pqbox.hkdfSha256(key));
    expect(pqbox.passwordDeriveKey("pw", salt, { ...cheap, length: 64 })).toHaveLength(64);
    // Unknown properties do not change the meaning of the known ones, and are left alone.
    const extra = { aad: context, type: "note", data: 1 } as object;
    expect(pqbox.decrypt(key, pqbox.encrypt(key, text("m"), extra), { aad: context })).toEqual(text("m"));
  });

  it("uses the value it checked", () => {
    // Read again after the check, the element was 256 and sha256 got a zero byte.
    const reads: number[] = [];
    const changing = (first: number, then: number) => ({
      length: 1,
      get 0() {
        reads.push(0);
        return reads.length === 1 ? first : then;
      },
    });
    expect(pqbox.sha256(changing(73, 256) as never)).toEqual(pqbox.sha256(Uint8Array.of(73)));
    expect(reads).toEqual([0]);
    reads.length = 0;
    expect(thrown(() => pqbox.sha256(changing(256, 73) as never))).toMatchObject({ code: "InvalidParams" });
    let lengths = 0;
    const shrinking = {
      get length() {
        return lengths++ === 0 ? 3 : 1;
      },
      0: 1,
      1: 2,
      2: 3,
    };
    expect(pqbox.sha256(shrinking as never)).toEqual(pqbox.sha256(Uint8Array.of(1, 2, 3)));
    // The names in allowSuites, too.
    let names = 0;
    const list = Object.defineProperty([""], 0, { get: () => (names++ === 0 ? "xwing" : 7) });
    expect(pqbox.seal(kem.publicKey, text("m"), { allowSuites: list as never })).toBeInstanceOf(Uint8Array);
    expect(names).toBe(1);
  });

  it("reads the real length of a typed array", () => {
    const expected = pqbox.sha256(Uint8Array.of(1, 2, 3));
    for (const length of [0, 1, 64]) {
      const fake = Object.defineProperty(Uint8Array.of(1, 2, 3), "length", { value: length });
      expect(pqbox.sha256(fake), `length ${length}`).toEqual(expected);
    }
  });

  it("copies long array-like values whole", () => {
    for (const n of [0, 1, 4095, 4096, 4097, 8192, 20000]) {
      const data = Uint8Array.from({ length: n }, (_, i) => i % 251);
      expect(pqbox.sha256([...data] as never), `${n}`).toEqual(pqbox.sha256(data));
      const wrongAtTheEnd = [...data, 256];
      expect(thrown(() => pqbox.sha256(wrongAtTheEnd as never))).toMatchObject({ code: "InvalidParams" });
    }
  });

  it("refuses an array whose buffer was transferred", () => {
    const moved = text("message");
    structuredClone(moved, { transfer: [moved.buffer] });
    expect(thrown(() => pqbox.sha256(moved))).toMatchObject({ code: "InvalidParams" });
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
