// Frozen pqbox known answers (crates/pqbox-core/tests/vectors/pqbox, generated once by
// `cargo run -p pqbox --example gen-kat --features paranoid,suite-hqc`), checked through the npm package
// without generating any key: decapsulation, sealed-box opening and signature verification must
// give the frozen results.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { PqboxError, SUITES, type Suite, kemDecapsulate, kemEncapsulate, open, sign, verify } from "../src/index.js";

const vectors = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "crates", "pqbox-core", "tests", "vectors", "pqbox");

interface Kat {
  suite: Suite;
  kem: {
    secret_key?: string;
    secret_key_file?: string;
    public_key?: string;
    ciphertext: string;
    shared_secret: string;
  };
  seal: { plaintext: string; sealed: string };
  sign: { secret_key: string; public_key: string; message: string; signature: string };
}

const kat = JSON.parse(readFileSync(join(vectors, "kat.json"), "utf8")) as { suites: Kat[] };
const hex = (s: string): Uint8Array => Uint8Array.from(s.match(/../g) ?? [], (b) => Number.parseInt(b, 16));
const toHex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const entry = (suite: Suite): Kat => {
  const v = kat.suites.find((s) => s.suite === suite);
  if (!v) throw new Error(`no vectors for ${suite}`);
  return v;
};
const kemSecretKey = (kem: Kat["kem"]): Uint8Array =>
  kem.secret_key_file ? new Uint8Array(readFileSync(join(vectors, kem.secret_key_file))) : hex(kem.secret_key ?? "");

describe("frozen known answers", () => {
  it("cover every suite", () => {
    expect(kat.suites.map((s) => s.suite).sort()).toEqual([...SUITES].sort());
  });

  describe.each(SUITES.map((s) => [s] as [Suite]))("%s", (suite) => {
    const v = entry(suite);
    const allow = { allowSuites: [suite] };

    it("KEM and sealed box", () => {
      const sk = kemSecretKey(v.kem);
      expect(toHex(kemDecapsulate(sk, hex(v.kem.ciphertext), allow))).toBe(v.kem.shared_secret);
      const box = hex(v.seal.sealed);
      expect(toHex(open(sk, box, allow))).toBe(v.seal.plaintext);
      const tampered = box.slice();
      tampered[tampered.length - 1] = (tampered[tampered.length - 1] ?? 0) ^ 1;
      expect(() => open(sk, tampered, allow)).toThrow(PqboxError);
      if (v.kem.public_key) {
        const { ciphertext, sharedSecret } = kemEncapsulate(hex(v.kem.public_key), allow);
        expect(toHex(kemDecapsulate(sk, ciphertext, allow))).toBe(toHex(sharedSecret));
      }
    });

    it("composite signature", () => {
      const pk = hex(v.sign.public_key);
      const msg = hex(v.sign.message);
      expect(verify(pk, msg, hex(v.sign.signature), allow)).toBe(true);
      expect(verify(pk, new Uint8Array([...msg, 0x21]), hex(v.sign.signature), allow)).toBe(false);
      expect(verify(pk, msg, sign(hex(v.sign.secret_key), msg, allow), allow)).toBe(true);
    });
  });
});
