import { describe, expect, it } from "vitest";
import * as raw from "../src/generated/pqbox_wasm.js";
import {
  DEFAULT_SUITE,
  HKDF_MAX_LENGTH,
  PASSWORD_LIMITS,
  PASSWORD_MAX_KEY_LENGTH,
  PASSWORD_MIN_KEY_LENGTH,
  PASSWORD_MIN_SALT_LENGTH,
  PqboxError,
  SUITES,
  type Suite,
  blake3,
  decrypt,
  encrypt,
  generateKey,
  hash,
  hkdfSha256,
  hmacSha256,
  hmacSha256Verify,
  kemDecapsulate,
  kemEncapsulate,
  kemKeygen,
  open,
  passwordDeriveKey,
  passwordGenerateSalt,
  passwordHash,
  passwordVerify,
  seal,
  sha256,
  sha3_256,
  sign,
  signKeygen,
  verify,
  version,
} from "../src/index.js";

const hex = (s: string): Uint8Array => Uint8Array.from(s.match(/../g) ?? [], (b) => Number.parseInt(b, 16));
const toHex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const text = (s: string): Uint8Array => new TextEncoder().encode(s);
const flip = (b: Uint8Array, i: number): Uint8Array => {
  const c = b.slice();
  c[i] = (c[i] ?? 0) ^ 1;
  return c;
};

function codeOf(f: () => unknown): string {
  try {
    f();
  } catch (e) {
    expect(e).toBeInstanceOf(PqboxError);
    return (e as PqboxError).code;
  }
  throw new Error("expected a PqboxError");
}

// Only pqbox-max is accepted by default; these tests exercise every suite on purpose.
const all = { allowSuites: SUITES };

describe("metadata", () => {
  it("exposes suites and version", () => {
    expect(SUITES).toEqual(["xwing", "pqbox-max", "pqbox-paranoid", "pqbox-hqc"]);
    expect(DEFAULT_SUITE).toBe("pqbox-max");
    expect(version()).toMatch(/^\d+\.\d+\.\d+/);
  });
});

describe.each(SUITES.map((s) => [s] as [Suite]))("suite %s", (suite) => {
  it("KEM, sealed box and signature round trips", () => {
    const kem = kemKeygen(suite);
    expect(Array.from(kem.publicKey.slice(0, 6))).toEqual([0x50, 0x51, 0x42, 0x02, 0x01, SUITES.indexOf(suite) + 1]);
    const { ciphertext, sharedSecret } = kemEncapsulate(kem.publicKey, all);
    expect(sharedSecret.length).toBe(32);
    expect(toHex(kemDecapsulate(kem.secretKey, ciphertext, all))).toBe(toHex(sharedSecret));

    const msg = text("attack at dawn");
    const box = seal(kem.publicKey, msg, all);
    expect(open(kem.secretKey, box, all)).toEqual(msg);
    // Tamper: the last byte (tag) and a byte inside the KEM ciphertext.
    expect(codeOf(() => open(kem.secretKey, flip(box, box.length - 1), all))).toBe("Decrypt");
    expect(() => open(kem.secretKey, flip(box, 20), all)).toThrow(PqboxError);
    expect(codeOf(() => open(kem.secretKey, box.slice(0, 40), all))).toBe("InvalidLength");

    const sk = signKeygen(suite);
    const sig = sign(sk.secretKey, msg, all);
    expect(verify(sk.publicKey, msg, sig, all)).toBe(true);
    expect(verify(sk.publicKey, text("attack at dusk"), sig, all)).toBe(false);
    expect(verify(sk.publicKey, msg, flip(sig, 10), all)).toBe(false);
    expect(verify(sk.publicKey, msg, flip(sig, sig.length - 1), all)).toBe(false);
  });
});

describe("wrong keys and suites", () => {
  it("rejects a box for another key and another suite", () => {
    const a = kemKeygen("pqbox-max");
    const b = kemKeygen("pqbox-max");
    const x = kemKeygen("xwing");
    const box = seal(a.publicKey, text("secret"), all);
    expect(codeOf(() => open(b.secretKey, box, all))).toBe("Decrypt");
    expect(codeOf(() => open(x.secretKey, box, all))).toBe("SuiteMismatch");
    const { ciphertext } = kemEncapsulate(x.publicKey, all);
    expect(codeOf(() => kemDecapsulate(a.secretKey, ciphertext, all))).toBe("SuiteMismatch");
  });

  it("rejects signatures from another key or suite", () => {
    const a = signKeygen("pqbox-max");
    const b = signKeygen("pqbox-max");
    const x = signKeygen("xwing");
    const msg = text("hello");
    expect(verify(b.publicKey, msg, sign(a.secretKey, msg, all), all)).toBe(false);
    expect(codeOf(() => verify(a.publicKey, msg, sign(x.secretKey, msg, all), all))).toBe("SuiteMismatch");
  });

  it("reports parse errors with stable codes", () => {
    const a = kemKeygen();
    expect(codeOf(() => seal(text("not a key"), text("x")))).toBe("BadMagic");
    expect(codeOf(() => open(a.publicKey, text("x")))).toBe("WrongKind");
    const v3 = a.publicKey.slice();
    v3[3] = 3;
    expect(codeOf(() => seal(v3, text("x")))).toBe("UnsupportedVersion");
    const s9 = a.publicKey.slice();
    s9[5] = 9;
    expect(codeOf(() => seal(s9, text("x")))).toBe("UnknownSuite");
    expect(codeOf(() => kemKeygen("rsa" as Suite))).toBe("InvalidParams");
  });
});

describe("suite policy", () => {
  it.each(["xwing", "pqbox-paranoid", "pqbox-hqc"] as const)("reads %s objects only when allowed", (suite) => {
    const kem = kemKeygen(suite);
    const sk = signKeygen(suite);
    const allow = { allowSuites: [suite] };
    const box = seal(kem.publicKey, text("m"), allow);
    const { ciphertext } = kemEncapsulate(kem.publicKey, allow);
    const sig = sign(sk.secretKey, text("m"), allow);
    const calls: ((o?: { allowSuites?: readonly Suite[] }) => unknown)[] = [
      (o) => seal(kem.publicKey, text("m"), o),
      (o) => open(kem.secretKey, box, o),
      (o) => kemEncapsulate(kem.publicKey, o),
      (o) => kemDecapsulate(kem.secretKey, ciphertext, o),
      (o) => sign(sk.secretKey, text("m"), o),
      (o) => verify(sk.publicKey, text("m"), sig, o),
      (o) => raw.seal(kem.publicKey, text("m"), (o?.allowSuites ?? []) as string[]),
      (o) => raw.verify(sk.publicKey, text("m"), sig, (o?.allowSuites ?? []) as string[]),
    ];
    for (const f of calls) {
      for (const refused of [undefined, {}, { allowSuites: [] }, { allowSuites: ["pqbox-max"] as Suite[] }]) {
        expect(() => f(refused)).toThrow(`suite ${suite} is not allowed`);
      }
      f(allow);
    }
    expect(codeOf(() => open(kem.secretKey, box))).toBe("SuiteNotAllowed");
    expect(open(kem.secretKey, box, allow)).toEqual(text("m"));
    expect(verify(sk.publicKey, text("m"), sig, allow)).toBe(true);
  });

  it("checks the allowSuites option", () => {
    const kem = kemKeygen();
    expect(seal(kem.publicKey, text("m"), { allowSuites: ["xwing"] }).length).toBeGreaterThan(0);
    expect(codeOf(() => seal(kem.publicKey, text("m"), { allowSuites: ["rsa" as Suite] }))).toBe("InvalidParams");
    expect(codeOf(() => seal(kem.publicKey, text("m"), { allowSuites: "xwing" as unknown as Suite[] }))).toBe(
      "InvalidParams",
    );
  });
});

describe("AEAD", () => {
  it.each(["xchacha20poly1305", "aes256gcm"] as const)("%s round trip and tamper", (algorithm) => {
    const key = generateKey();
    expect(key.length).toBe(32);
    const aad = text("header");
    const ct = encrypt(key, text("hello"), { aad, algorithm });
    expect(decrypt(key, ct, { aad })).toEqual(text("hello"));
    expect(codeOf(() => decrypt(key, ct))).toBe("Decrypt");
    expect(codeOf(() => decrypt(key, flip(ct, ct.length - 1), { aad }))).toBe("Decrypt");
    expect(codeOf(() => decrypt(generateKey(), ct, { aad }))).toBe("Decrypt");
    expect(codeOf(() => encrypt(new Uint8Array(16), text("x")))).toBe("InvalidLength");
  });
});

describe("KDF and hashes (official vectors)", () => {
  it("HKDF-SHA-256, RFC 5869 test case 1", () => {
    const okm = hkdfSha256(new Uint8Array(22).fill(0x0b), {
      salt: hex("000102030405060708090a0b0c"),
      info: hex("f0f1f2f3f4f5f6f7f8f9"),
      length: 42,
    });
    expect(toHex(okm)).toBe("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
    expect(codeOf(() => hkdfSha256(text("k"), { length: 8161 }))).toBe("InvalidParams");
  });

  it("rejects out-of-range HKDF lengths before allocating (TypeScript and Rust checks)", () => {
    // Regression: -1 became 0xFFFFFFFF and trapped the module; large values grew its memory for good.
    for (const length of [-1, 8161, 0.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 32, 2 ** 53, 0x60000000]) {
      expect(codeOf(() => hkdfSha256(text("k"), { length })), `length ${length}`).toBe("InvalidParams");
      // The WebAssembly entry point checks on its own, for callers that bypass the wrapper.
      expect(() => raw.hkdfSha256(text("k"), new Uint8Array(), new Uint8Array(), length)).toThrow(/^InvalidParams: /);
    }
    expect(hkdfSha256(text("k"), { length: HKDF_MAX_LENGTH }).length).toBe(8160);
    expect(hkdfSha256(text("k"), { length: 0 }).length).toBe(0);
    expect(hkdfSha256(text("k")).length).toBe(32);
    expect(toHex(sha256(text("abc")))).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  });

  it("HMAC-SHA-256, RFC 4231 test case 2", () => {
    const tag = hmacSha256(text("Jefe"), text("what do ya want for nothing?"));
    expect(toHex(tag)).toBe("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    expect(hmacSha256Verify(text("Jefe"), text("what do ya want for nothing?"), tag)).toBe(true);
    expect(hmacSha256Verify(text("Jefe"), text("what do ya want for nothing!"), tag)).toBe(false);
  });

  it("SHA-256, SHA3-256 and BLAKE3", () => {
    expect(toHex(sha256(text("abc")))).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    expect(toHex(sha3_256(text("abc")))).toBe("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
    expect(toHex(blake3(new Uint8Array()))).toBe("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262");
    expect(hash(text("abc"), "sha3-256")).toEqual(sha3_256(text("abc")));
    expect(hash(text("abc"))).toEqual(sha256(text("abc")));
    expect(codeOf(() => hash(text("abc"), "md5" as "sha256"))).toBe("InvalidParams");
  });
});

describe("passwords", () => {
  it("Argon2id round trip", () => {
    const phc = passwordHash("correct horse", { mCost: 256, tCost: 1, pCost: 1 });
    expect(phc.startsWith("$argon2id$v=19$m=256,t=1,p=1$")).toBe(true);
    expect(passwordVerify("correct horse", phc)).toBe(true);
    expect(passwordVerify(text("wrong"), phc)).toBe(false);
    expect(codeOf(() => passwordVerify("x", "nope"))).toBe("InvalidPasswordHash");
  });

  const phcWith = (m: number, t: number, p: number): string =>
    `$argon2id$v=19$m=${m},t=${t},p=${p}$c29tZXNhbHRzb21lc2FsdA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA`;

  it("refuses PHC strings whose costs exceed the limits, before any work", () => {
    // Regression: m=4194304 (4 GiB) used to be attempted, growing the module memory until it failed.
    for (const [m, t, p] of [
      [4194304, 1, 1],
      [4194304, 64, 1],
      [262145, 1, 1],
      [1024, 11, 1],
      [1024, 1, 9],
    ] as const) {
      const start = Date.now();
      expect(codeOf(() => passwordVerify("x", phcWith(m, t, p))), `m=${m} t=${t} p=${p}`).toBe("InvalidPasswordHash");
      expect(Date.now() - start).toBeLessThan(1000);
    }
    expect(PASSWORD_LIMITS).toEqual({ maxMCost: 262144, maxTCost: 10, maxPCost: 8 });
  });

  it("raises the limits only on request and validates the numbers", () => {
    expect(passwordVerify("x", phcWith(1024, 11, 1), { maxTCost: 11 })).toBe(false);
    const phc = passwordHash("pw", { mCost: 256, tCost: 1 });
    expect(passwordVerify("pw", phc, { maxMCost: 256, maxTCost: 1, maxPCost: 1 })).toBe(true);
    expect(codeOf(() => passwordVerify("pw", phc, { maxMCost: 255 }))).toBe("InvalidPasswordHash");
    for (const bad of [-1, 0.5, Number.NaN, 2 ** 32]) {
      expect(codeOf(() => passwordVerify("pw", phc, { maxMCost: bad }))).toBe("InvalidParams");
      expect(codeOf(() => passwordHash("pw", { mCost: bad }))).toBe("InvalidParams");
      expect(() => raw.passwordHash(text("pw"), bad, 1, 1)).toThrow(/^InvalidParams: /);
    }
    expect(codeOf(() => passwordHash("pw", { mCost: 256, tCost: 11 }))).toBe("InvalidParams");
  });

  it("verifies the Argon2 reference PHC string", () => {
    const phc = "$argon2id$v=19$m=256,t=2,p=1$c29tZXNhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4";
    expect(passwordVerify("password", phc)).toBe(true);
  });
});

describe("password key derivation", () => {
  // The Rust and Python KATs, cross-checked with OpenSSL's Argon2id (Node's crypto.argon2Sync).
  const salt = Uint8Array.from({ length: 16 }, (_, i) => i);
  const fast = { mCost: 256, tCost: 1, pCost: 1 };

  it("matches the known answers", () => {
    const pw = "correct horse battery staple";
    expect(toHex(passwordDeriveKey(pw, salt, fast))).toBe(
      "8b34e4a5888ab048e962c074a314d5454f4f25bd88abe8e3d021388672c1d1a4",
    );
    expect(toHex(passwordDeriveKey(text(pw), salt, fast))).toBe(
      "8b34e4a5888ab048e962c074a314d5454f4f25bd88abe8e3d021388672c1d1a4",
    );
    expect(toHex(passwordDeriveKey(pw, salt))).toBe(
      "0d1a3c6523c8f06e4e0af9c515aa5b5448cfebd6838f2d52c3d8b6ef8ddc3c2e",
    );
    expect(toHex(passwordDeriveKey("pässwörd", new Uint8Array(32).fill(0xa5), { ...fast, length: 64 }))).toBe(
      "914828cf539677b4fd45fd184695a148aa8df256471ad940ae873426074e91c8" +
        "80ebdc5db5916dbcdc6f0d365eb21ee54acc19a3e53bc9ecfd60d6e80ff1c88b",
    );
  });

  it("is deterministic and bound to the password and the salt", () => {
    const s = passwordGenerateSalt();
    expect(s.length).toBe(PASSWORD_MIN_SALT_LENGTH);
    expect(toHex(passwordGenerateSalt())).not.toBe(toHex(s));
    const key = passwordDeriveKey("pw", s, fast);
    expect(key.length).toBe(32);
    expect(toHex(passwordDeriveKey("pw", s, fast))).toBe(toHex(key));
    expect(toHex(passwordDeriveKey("pW", s, fast))).not.toBe(toHex(key));
    expect(toHex(passwordDeriveKey("pw", passwordGenerateSalt(), fast))).not.toBe(toHex(key));
    expect(passwordDeriveKey("pw", s, { ...fast, length: 16 }).length).toBe(16);
  });

  it("refuses bad salts, lengths and costs before any work", () => {
    expect([PASSWORD_MIN_SALT_LENGTH, PASSWORD_MIN_KEY_LENGTH, PASSWORD_MAX_KEY_LENGTH]).toEqual([16, 16, 64]);
    const bad: Array<() => unknown> = [
      () => passwordDeriveKey("pw", new Uint8Array(15), fast),
      () => passwordDeriveKey("pw", salt, { ...fast, length: 15 }),
      () => passwordDeriveKey("pw", salt, { ...fast, length: 65 }),
      () => passwordDeriveKey("pw", salt, { ...fast, length: 32.5 }),
      () => passwordDeriveKey("pw", salt, { mCost: 1, tCost: 1 }),
      () => passwordDeriveKey("pw", salt, { mCost: -1 }),
      () => passwordDeriveKey("pw", salt, { mCost: 262145, tCost: 1 }),
      () => passwordDeriveKey("pw", salt, { ...fast, tCost: 11 }),
      () => passwordDeriveKey("pw", salt, { ...fast, pCost: 9 }),
    ];
    for (const f of bad) {
      const start = performance.now();
      expect(codeOf(f)).toBe("InvalidParams");
      expect(performance.now() - start).toBeLessThan(1000);
    }
    // Higher costs need the explicit opt-in.
    expect(passwordDeriveKey("pw", salt, { ...fast, tCost: 11, maxTCost: 11 }).length).toBe(32);
  });
});
