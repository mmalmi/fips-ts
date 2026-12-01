#!/usr/bin/env node
/**
 * Release automation for the six @fips/* runtime packages.
 *
 * Usage:
 *   node scripts/release.mjs bump [--tag runtime-v0.0.XX] [--dry-run]
 *   node scripts/release.mjs pack --out <dir>
 *   node scripts/release.mjs check [--out <dir>] [--skip-e2e]
 */

import { execFile as execFileCb } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFile = promisify(execFileCb);
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const TSC_BIN = join(REPO_ROOT, "node_modules/typescript/bin/tsc");
const RELEASES_BASE_URL = "https://github.com/mmalmi/fips-ts/releases/download";

const RUNTIME_PACKAGES = [
  { dir: "packages/core", slug: "fips-core", exportCheck: "FipsNode" },
  { dir: "packages/browser", slug: "fips-browser", exportCheck: "createBrowserFipsNode" },
  { dir: "packages/transport-ethernet", slug: "fips-transport-ethernet", exportCheck: "VirtualEthernetTransport" },
  { dir: "packages/transport-memory", slug: "fips-transport-memory", exportCheck: "MemoryTransport" },
  { dir: "packages/transport-webrtc", slug: "fips-transport-webrtc", exportCheck: "WebRtcTransport" },
  { dir: "packages/transport-websocket", slug: "fips-transport-websocket", exportCheck: "WebSocketTransport" },
];

const CORE_URL_PATTERN = new RegExp(
  `^${RELEASES_BASE_URL.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}/(runtime-v\\d+\\.\\d+\\.\\d+)/fips-core-(\\d+\\.\\d+\\.\\d+)\\.tgz$`,
);

function parseArgs(argv) {
  const [command, ...rest] = argv;
  const flags = new Map();
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i];
    if (arg === "--") continue;
    if (!arg.startsWith("--")) throw new Error(`unexpected argument: ${arg}`);
    const key = arg.slice(2);
    if (key === "dry-run" || key === "skip-e2e") {
      flags.set(key, true);
    } else {
      const value = rest[++i];
      if (!value || value.startsWith("--")) throw new Error(`missing value for --${key}`);
      flags.set(key, value);
    }
  }
  return { command, flags };
}

function readManifest(pkgDir) {
  const manifestPath = join(REPO_ROOT, pkgDir, "package.json");
  return {
    path: manifestPath,
    data: JSON.parse(readFileSync(manifestPath, "utf8")),
  };
}

function bumpPatch(version) {
  const match = /^(\d+)\.(\d+)\.(\d+)$/.exec(version);
  if (!match) throw new Error(`unsupported semver version: ${version}`);
  return `${match[1]}.${match[2]}.${Number(match[3]) + 1}`;
}

function bumpTag(tag) {
  const match = /^runtime-v(\d+)\.(\d+)\.(\d+)$/.exec(tag);
  if (!match) throw new Error(`unsupported release tag: ${tag}`);
  return `runtime-v${match[1]}.${match[2]}.${Number(match[3]) + 1}`;
}

function readCohort() {
  const manifests = RUNTIME_PACKAGES.map((pkg) => ({
    ...pkg,
    ...readManifest(pkg.dir),
  }));
  const core = manifests[0];
  const tags = new Set();
  for (const pkg of manifests.slice(1)) {
    const coreDep = pkg.data.dependencies?.["@fips/core"];
    if (typeof coreDep !== "string") {
      throw new Error(`${pkg.data.name} is missing dependencies["@fips/core"]`);
    }
    const match = CORE_URL_PATTERN.exec(coreDep);
    if (!match) {
      throw new Error(`${pkg.data.name} has unexpected @fips/core URL: ${coreDep}`);
    }
    const [, tag, linkedCoreVersion] = match;
    if (linkedCoreVersion !== core.data.version) {
      throw new Error(
        `${pkg.data.name} pins @fips/core ${linkedCoreVersion}, expected ${core.data.version}`,
      );
    }
    tags.add(tag);
  }
  if (tags.size !== 1) {
    throw new Error(`dependent packages disagree on release tag: ${[...tags].join(", ")}`);
  }
  return { tag: [...tags][0], coreVersion: core.data.version, manifests };
}

async function runCmd(cmd, args, cwd = REPO_ROOT) {
  try {
    return await execFile(cmd, args, { cwd, maxBuffer: 16 * 1024 * 1024 });
  } catch (error) {
    const stdout = error.stdout ? `\n${error.stdout}` : "";
    const stderr = error.stderr ? `\n${error.stderr}` : "";
    throw new Error(`command failed: ${cmd} ${args.join(" ")}${stdout}${stderr}`);
  }
}

async function buildRuntimePackages(force = false) {
  const args = [TSC_BIN, "-b", ...(force ? ["--force"] : []), ...RUNTIME_PACKAGES.map((p) => p.dir)];
  await runCmd(process.execPath, args);
}

function collectFiles(rootDir, baseDir = rootDir, out = []) {
  for (const entry of readdirSync(rootDir, { withFileTypes: true })) {
    const fullPath = join(rootDir, entry.name);
    if (entry.isDirectory()) {
      collectFiles(fullPath, baseDir, out);
    } else if (entry.isFile()) {
      out.push(relative(baseDir, fullPath).replaceAll("\\", "/"));
    }
  }
  return out.sort();
}

function sha256Buffer(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function sha256File(filePath) {
  return sha256Buffer(readFileSync(filePath));
}

function hashDistTree() {
  const hashes = new Map();
  for (const pkg of RUNTIME_PACKAGES) {
    const distDir = join(REPO_ROOT, pkg.dir, "dist");
    for (const rel of collectFiles(distDir)) {
      const key = `${pkg.dir}/dist/${rel}`;
      hashes.set(key, sha256File(join(distDir, rel)));
    }
  }
  return hashes;
}

function assertSafeArchiveEntry(entry) {
  if (
    entry.startsWith("/") ||
    entry.includes("\\") ||
    entry.split("/").includes("..") ||
    !entry.startsWith("package/")
  ) {
    throw new Error(`unsafe archive entry path: ${entry}`);
  }
  const rel = entry.slice("package/".length);
  const disallowed =
    rel.endsWith(".tsbuildinfo") ||
    rel.endsWith(".DS_Store") ||
    rel.endsWith(".key") ||
    rel.endsWith(".pem") ||
    rel === ".env" ||
    rel.startsWith("node_modules/") ||
    rel.startsWith("test/") ||
    rel.startsWith("work/");
  if (disallowed) {
    throw new Error(`disallowed archive entry: ${entry}`);
  }
  return rel;
}

function stableJson(value) {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`;
  if (value && typeof value === "object") {
    const keys = Object.keys(value).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${stableJson(value[k])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

async function verifyTarball(pkg, tgzPath) {
  const { stdout } = await runCmd("tar", ["-tzf", tgzPath]);
  const entries = stdout
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.endsWith("/"));

  const relEntries = new Set(entries.map(assertSafeArchiveEntry));
  const pkgRoot = join(REPO_ROOT, pkg.dir);

  const expectedFiles = new Set(["package.json"]);
  if (existsSync(join(pkgRoot, "LICENSE")) || existsSync(join(REPO_ROOT, "LICENSE"))) {
    expectedFiles.add("LICENSE");
  }
  if (existsSync(join(pkgRoot, "README.md"))) {
    expectedFiles.add("README.md");
  }
  for (const sub of ["dist", "src"]) {
    const subDir = join(pkgRoot, sub);
    if (!existsSync(subDir)) throw new Error(`${pkg.dir} is missing ${sub}/`);
    for (const rel of collectFiles(subDir)) {
      expectedFiles.add(`${sub}/${rel}`);
    }
  }

  for (const file of expectedFiles) {
    if (!relEntries.has(file)) throw new Error(`${tgzPath} is missing expected entry: ${file}`);
  }
  for (const file of relEntries) {
    if (!expectedFiles.has(file)) throw new Error(`${tgzPath} contains unexpected entry: ${file}`);
  }

  const requiredEntrypoints = [
    pkg.data.main,
    pkg.data.types,
    pkg.data.exports?.["."]?.import,
    pkg.data.exports?.["."]?.types,
  ]
    .filter(Boolean)
    .map((p) => p.replace(/^\.\//, ""));

  for (const ep of requiredEntrypoints) {
    if (!relEntries.has(ep)) throw new Error(`${tgzPath} is missing advertised entrypoint: ${ep}`);
  }

  const extractTmp = mkdtempSync(join(tmpdir(), "fips-verify-tar-"));
  try {
    await runCmd("tar", ["-xzf", tgzPath, "-C", extractTmp]);
    const extractedRoot = join(extractTmp, "package");
    for (const rel of relEntries) {
      const archivedPath = join(extractedRoot, rel);
      const sourcePath =
        rel === "LICENSE" && !existsSync(join(pkgRoot, rel))
          ? join(REPO_ROOT, rel)
          : join(pkgRoot, rel);
      if (rel === "package.json") {
        const archivedManifest = JSON.parse(readFileSync(archivedPath, "utf8"));
        if (stableJson(archivedManifest) !== stableJson(pkg.data)) {
          throw new Error(`${tgzPath} package.json content diverges from workspace manifest`);
        }
        continue;
      }
      if (!readFileSync(archivedPath).equals(readFileSync(sourcePath))) {
        throw new Error(`${tgzPath} member bytes diverge from workspace: ${rel}`);
      }
      if (rel.endsWith(".map")) {
        const map = JSON.parse(readFileSync(archivedPath, "utf8"));
        const mapDir = dirname(rel);
        for (const src of map.sources ?? []) {
          const target = relative(extractedRoot, resolve(extractedRoot, mapDir, src)).replaceAll("\\", "/");
          if (!relEntries.has(target)) {
            throw new Error(`${tgzPath} map ${rel} references missing source: ${src}`);
          }
        }
      }
    }
  } finally {
    rmSync(extractTmp, { recursive: true, force: true });
  }
}

async function verifyPackedImports(tarballs) {
  const scratch = mkdtempSync(join(tmpdir(), "fips-import-check-"));
  try {
    const scopeDir = join(scratch, "node_modules", "@fips");
    mkdirSync(scopeDir, { recursive: true });
    for (const depScope of ["@noble", "@scure"]) {
      const srcScope = join(REPO_ROOT, "packages/core/node_modules", depScope);
      const fallbackScope = join(REPO_ROOT, "node_modules", depScope);
      const target = existsSync(srcScope) ? srcScope : fallbackScope;
      if (existsSync(target)) {
        symlinkSync(target, join(scratch, "node_modules", depScope), "dir");
      }
    }

    await Promise.all(
      tarballs.map(async ({ pkg, tgzPath }) => {
        const shortName = pkg.data.name.replace(/^@fips\//, "");
        const dest = join(scopeDir, shortName);
        mkdirSync(dest, { recursive: true });
        await runCmd("tar", ["-xzf", tgzPath, "-C", dest, "--strip-components=1"]);
      }),
    );

    const checks = tarballs
      .map(
        ({ pkg }) =>
          `const m_${pkg.slug.replaceAll("-", "_")} = await import(${JSON.stringify(pkg.data.name)}); ` +
          `if (!m_${pkg.slug.replaceAll("-", "_")}[${JSON.stringify(pkg.exportCheck)}]) ` +
          `throw new Error("missing ${pkg.exportCheck} from ${pkg.data.name}");`,
      )
      .join("\n");
    writeFileSync(join(scratch, "check.mjs"), `${checks}\nconsole.log("all 6 packed imports ok");\n`);
    await runCmd(process.execPath, [join(scratch, "check.mjs")], scratch);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

function cmdBump(flags) {
  const { tag, manifests } = readCohort();
  const nextTag = flags.get("tag") ?? bumpTag(tag);
  if (!/^runtime-v\d+\.\d+\.\d+$/.test(nextTag)) {
    throw new Error(`invalid --tag ${nextTag}; expected runtime-v0.0.XX`);
  }
  const dryRun = Boolean(flags.get("dry-run"));
  const nextCoreVersion = bumpPatch(manifests[0].data.version);
  const nextCoreUrl = `${RELEASES_BASE_URL}/${nextTag}/fips-core-${nextCoreVersion}.tgz`;

  console.log(`${dryRun ? "[dry-run] " : ""}Cohort ${tag} -> ${nextTag}`);
  for (const pkg of manifests) {
    const prevVersion = pkg.data.version;
    const nextVersion = pkg === manifests[0] ? nextCoreVersion : bumpPatch(prevVersion);
    pkg.data.version = nextVersion;
    if (pkg !== manifests[0]) {
      pkg.data.dependencies["@fips/core"] = nextCoreUrl;
    }
    console.log(`  ${pkg.data.name.padEnd(26)} ${prevVersion} -> ${nextVersion}`);
    if (!dryRun) {
      writeFileSync(pkg.path, `${JSON.stringify(pkg.data, null, 2)}\n`);
    }
  }
  console.log(`  @fips/core release URL:    ${nextCoreUrl}`);
}

async function cmdPack(flags, { skipBuild = false } = {}) {
  const outArg = flags.get("out");
  if (!outArg) throw new Error("pack requires --out <directory>");
  const outDir = isAbsolute(outArg) ? outArg : resolve(process.cwd(), outArg);
  const relToRepo = relative(REPO_ROOT, outDir);
  if (relToRepo.startsWith("packages") || relToRepo.startsWith("apps")) {
    throw new Error(`refusing to pack inside workspace source tree: ${outDir}`);
  }
  mkdirSync(outDir, { recursive: true });

  const { tag, manifests } = readCohort();
  if (!skipBuild) {
    await buildRuntimePackages(false);
  }

  const tarballs = await Promise.all(
    manifests.map(async (pkg) => {
      const pkgAbs = join(REPO_ROOT, pkg.dir);
      const expectedName = `${pkg.slug}-${pkg.data.version}.tgz`;
      const tgzPath = join(outDir, expectedName);
      if (existsSync(tgzPath)) rmSync(tgzPath);
      await runCmd("pnpm", ["pack", "--pack-destination", outDir], pkgAbs);
      if (!existsSync(tgzPath)) {
        throw new Error(`pnpm pack did not produce expected archive: ${tgzPath}`);
      }
      await verifyTarball(pkg, tgzPath);
      return { pkg, name: expectedName, tgzPath, sha256: sha256File(tgzPath), bytes: statSync(tgzPath).size };
    }),
  );

  await verifyPackedImports(tarballs);

  const sums = tarballs
    .slice()
    .sort((a, b) => a.name.localeCompare(b.name))
    .map((item) => `${item.sha256}  ${item.name}`)
    .join("\n");
  writeFileSync(join(outDir, "SHA256SUMS.txt"), `${sums}\n`);

  console.log(`Packed and verified ${tarballs.length} archives for ${tag} in ${outDir}:`);
  for (const item of tarballs) {
    console.log(`  ${item.sha256.slice(0, 12)}  ${String(item.bytes).padStart(7)} B  ${item.name}`);
  }
  return tarballs;
}

async function cmdCheck(flags) {
  const startedAt = Date.now();
  const { tag } = readCohort();
  console.log(`Checking release cohort ${tag}...`);

  console.log("1/5 Typechecking...");
  await runCmd("pnpm", ["typecheck"]);

  console.log("2/5 Running unit tests...");
  await runCmd("pnpm", ["test:unit"]);

  console.log("3/5 Verifying deterministic compilation (two forced builds)...");
  await buildRuntimePackages(true);
  const firstHashes = hashDistTree();
  await buildRuntimePackages(true);
  const secondHashes = hashDistTree();
  if (firstHashes.size !== secondHashes.size) {
    throw new Error("deterministic build check failed: file count changed between builds");
  }
  for (const [file, hash] of firstHashes) {
    if (secondHashes.get(file) !== hash) {
      throw new Error(`deterministic build check failed: ${file} changed across repeat builds`);
    }
  }
  console.log(`    ${firstHashes.size} generated dist files byte-identical across repeat builds.`);

  if (!flags.get("skip-e2e")) {
    console.log("4/5 Running Playwright E2E suite...");
    await runCmd("pnpm", ["test:e2e"]);
  } else {
    console.log("4/5 Skipping Playwright E2E suite (--skip-e2e).");
  }

  console.log("5/5 Packing and verifying all 6 runtime archives + packed imports...");
  const explicitOut = flags.get("out");
  const packOut = explicitOut ?? mkdtempSync(join(tmpdir(), "fips-release-check-"));
  try {
    await cmdPack(new Map([["out", packOut]]), { skipBuild: true });
  } finally {
    if (!explicitOut) rmSync(packOut, { recursive: true, force: true });
  }

  const elapsed = ((Date.now() - startedAt) / 1000).toFixed(2);
  console.log(`Release check for ${tag} passed in ${elapsed}s.`);
}

async function main() {
  const { command, flags } = parseArgs(process.argv.slice(2));
  if (command === "bump") {
    cmdBump(flags);
    return;
  }
  if (command === "pack") {
    await cmdPack(flags);
    return;
  }
  if (command === "check") {
    await cmdCheck(flags);
    return;
  }
  console.error(
    "Usage:\n" +
      "  node scripts/release.mjs bump [--tag runtime-v0.0.XX] [--dry-run]\n" +
      "  node scripts/release.mjs pack --out <dir>\n" +
      "  node scripts/release.mjs check [--out <dir>] [--skip-e2e]",
  );
  process.exitCode = 1;
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
