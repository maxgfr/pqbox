// Copies the repository README and LICENSE into the package before `npm pack` / `npm publish`,
// so the npm tarball carries them. The copies are ignored by git.
import { copyFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const pkgDir = join(dirname(fileURLToPath(import.meta.url)), "..");
for (const file of ["README.md", "LICENSE"]) {
  copyFileSync(join(pkgDir, "..", "..", file), join(pkgDir, file));
}
