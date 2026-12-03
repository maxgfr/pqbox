// Copies the generated WebAssembly glue next to the compiled TypeScript.
import { cpSync, mkdirSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const pkgDir = join(dirname(fileURLToPath(import.meta.url)), "..");
const from = join(pkgDir, "src", "generated");
const to = join(pkgDir, "dist", "generated");
mkdirSync(to, { recursive: true });
for (const f of readdirSync(from)) {
  if (f.endsWith(".js") || f.endsWith(".d.ts")) cpSync(join(from, f), join(to, f));
}
