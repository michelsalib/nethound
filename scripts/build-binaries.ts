// The standalone binary for this machine, for the GitHub release: bun compile turns the TypeScript
// into machine code ahead of time (no JIT, no bundled bun CLI) and --trim drops the Bun and Node APIs
// nethound never calls. It can't cross-compile, so CI and the release build each binary on its own
// OS and CPU. x64 targets Bun's baseline build, which runs on CPUs without AVX2. The same source,
// Bun version and output path give the same bytes.
import { spawnSync } from "node:child_process";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { binaryName } from "../src/update.ts";

const file = binaryName();
if (!file) throw new Error(`no binary for ${process.platform}-${process.arch}`);
// nethound-linux-x64 → bun-linux-x64-baseline
const target = `${file.replace(/^nethound/, "bun").replace(/\.exe$/, "")}${process.arch === "x64" ? "-baseline" : ""}`;

const out = process.argv[2] ?? join("dist", "bin");
mkdirSync(out, { recursive: true });
const r = spawnSync(
  "bun",
  [
    "compile",
    "src/cli.ts",
    "--production",
    "--trim",
    `--target=${target}`,
    "--outfile",
    join(out, file),
  ],
  { stdio: "inherit" },
);
process.exit(r.status ?? 1);
