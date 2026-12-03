#!/usr/bin/env node
// Interop helper over the built npm package (packages/pqbox-js/dist). Every file is raw bytes.
//
//   keygen kem|sign SUITE PREFIX   writes PREFIX.pub and PREFIX.sec
//   seal PUB IN OUT
//   open SEC IN OUT
//   sign SEC IN OUT
//   verify PUB IN SIG              exit 0 when valid, 1 otherwise
//   derive-key PASSWORD SALT_HEX M T P LEN   prints the Argon2id key in hex
//
// PQBOX_ALLOW_SUITES (comma-separated) lists the suites accepted besides pqbox-max.
import { readFileSync, writeFileSync } from "node:fs";
import * as pqbox from "../../packages/pqbox-js/dist/index.js";

const [cmd, ...args] = process.argv.slice(2);
const read = (p) => new Uint8Array(readFileSync(p));
const opts = { allowSuites: (process.env.PQBOX_ALLOW_SUITES ?? "").split(",").filter(Boolean) };

function usage() {
  console.error("usage: js_tool.mjs keygen kem|sign SUITE PREFIX | seal PUB IN OUT | open SEC IN OUT | sign SEC IN OUT | verify PUB IN SIG | derive-key PASSWORD SALT_HEX M T P LEN");
  process.exit(2);
}

try {
  switch (cmd) {
    case "keygen": {
      const [kind, suite, prefix] = args;
      if (!prefix || (kind !== "kem" && kind !== "sign")) usage();
      const kp = kind === "kem" ? pqbox.kemKeygen(suite) : pqbox.signKeygen(suite);
      writeFileSync(`${prefix}.pub`, kp.publicKey);
      writeFileSync(`${prefix}.sec`, kp.secretKey, { mode: 0o600 });
      break;
    }
    case "seal": {
      const [pub, input, output] = args;
      if (!output) usage();
      writeFileSync(output, pqbox.seal(read(pub), read(input), opts));
      break;
    }
    case "open": {
      const [sec, input, output] = args;
      if (!output) usage();
      writeFileSync(output, pqbox.open(read(sec), read(input), opts));
      break;
    }
    case "sign": {
      const [sec, input, output] = args;
      if (!output) usage();
      writeFileSync(output, pqbox.sign(read(sec), read(input), opts));
      break;
    }
    case "verify": {
      const [pub, input, sig] = args;
      if (!sig) usage();
      process.exit(pqbox.verify(read(pub), read(input), read(sig), opts) ? 0 : 1);
      break;
    }
    case "derive-key": {
      const [password, saltHex, m, t, p, length] = args;
      if (!length) usage();
      const salt = Uint8Array.from(saltHex.match(/../g) ?? [], (b) => Number.parseInt(b, 16));
      const key = pqbox.passwordDeriveKey(password, salt, {
        mCost: Number(m),
        tCost: Number(t),
        pCost: Number(p),
        length: Number(length),
      });
      console.log(Buffer.from(key).toString("hex"));
      break;
    }
    default:
      usage();
  }
} catch (e) {
  console.error(`js_tool: ${e instanceof pqbox.PqboxError ? `${e.code}: ${e.message}` : e}`);
  process.exit(1);
}
