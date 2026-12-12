import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, "..");
const srcDir = join(rootDir, "src");
const distDir = join(rootDir, "dist");
const publishDir = join(rootDir, "publish");

// Fixed deterministic UTC mtime (2026-01-01T00:00:00Z) for byte-identical reproducible .jpl archives.
const DETERMINISTIC_MTIME_SECONDS = 1_767_225_600;
const ALLOWED_BUILTIN_REQUIRES = new Set(["https"]);

/**
 * Writes a 512-byte IEEE Std 1003.1-1988 POSIX USTAR tar header for a regular file.
 */
function createUstarHeader(entryName, byteLength, mtimeSeconds) {
  if (typeof entryName !== "string" || entryName.length === 0 || entryName.length > 100) {
    throw new Error(`Invalid USTAR entry path length: ${entryName}`);
  }
  if (/[^\x20-\x7e]/.test(entryName) || entryName.startsWith("/") || entryName.includes("..")) {
    throw new Error(`Unsafe USTAR entry path: ${entryName}`);
  }

  const header = Buffer.alloc(512, 0);
  header.write(entryName, 0, 100, "ascii");
  header.write("0000644\0", 100, 8, "ascii");
  header.write("0000000\0", 108, 8, "ascii");
  header.write("0000000\0", 116, 8, "ascii");
  header.write(`${byteLength.toString(8).padStart(11, "0")}\0`, 124, 12, "ascii");
  header.write(`${mtimeSeconds.toString(8).padStart(11, "0")}\0`, 136, 12, "ascii");
  header.fill(0x20, 148, 156);
  header.write("0", 156, 1, "ascii");
  header.write("ustar\0", 257, 6, "ascii");
  header.write("00", 263, 2, "ascii");
  header.write("0000000\0", 329, 8, "ascii");
  header.write("0000000\0", 337, 8, "ascii");

  let checksum = 0;
  for (let i = 0; i < 512; i += 1) {
    checksum += header[i];
  }
  header.write(`${checksum.toString(8).padStart(6, "0")}\0 `, 148, 8, "ascii");
  return header;
}

/**
 * Builds a deterministic POSIX USTAR `.tar` archive from `{ name, data }` entries.
 */
function buildDeterministicUstarArchive(entries) {
  const chunks = [];
  for (const entry of entries) {
    const data = Buffer.from(entry.data);
    chunks.push(createUstarHeader(entry.name, data.byteLength, DETERMINISTIC_MTIME_SECONDS));
    chunks.push(data);
    const remainder = data.byteLength % 512;
    if (remainder !== 0) {
      chunks.push(Buffer.alloc(512 - remainder, 0));
    }
  }
  chunks.push(Buffer.alloc(1024, 0));
  return Buffer.concat(chunks);
}

/**
 * Verifies every require(...) call in the bundled plugin only references Node's built-in `https`.
 */
function assertOnlyAllowedBuiltins(sourceText) {
  const requireCallRe = /\b(?:__)?require\s*\(\s*(['"`])([^'"`]+)\1\s*\)/g;
  const matched = [];
  for (let match = requireCallRe.exec(sourceText); match !== null; match = requireCallRe.exec(sourceText)) {
    const specifier = match[2];
    matched.push(specifier);
    if (!ALLOWED_BUILTIN_REQUIRES.has(specifier)) {
      throw new Error(`Bundled dist/index.js contains forbidden require(${JSON.stringify(specifier)}).`);
    }
  }
  if (matched.length === 0) {
    throw new Error("Bundled dist/index.js is missing built-in https transport require.");
  }
  // Reject any dynamic non-literal require(expr) outside esbuild's __require shim itself.
  const withoutShim = sourceText.replace(/var __require =[\s\S]*?throw Error\([^\n]+\n\s*\}\);/, "");
  const dynamicRequireRe = /\b(?:__)?require\s*\(\s*(?!['"`])/g;
  if (dynamicRequireRe.test(withoutShim)) {
    throw new Error("Bundled dist/index.js contains a dynamic require() call.");
  }
}

async function main() {
  const pkg = JSON.parse(readFileSync(join(rootDir, "package.json"), "utf8"));
  const manifest = JSON.parse(readFileSync(join(srcDir, "manifest.json"), "utf8"));

  if (manifest.id !== "io.paymos.joplin") {
    throw new Error(`Unexpected manifest.id: ${manifest.id}`);
  }
  if (manifest.version !== pkg.version) {
    throw new Error(
      `manifest.json version (${manifest.version}) !== package.json version (${pkg.version})`,
    );
  }

  const iconRelPath = manifest.icons?.["48"];
  if (typeof iconRelPath !== "string" || iconRelPath !== "icons/paymos-48.png") {
    throw new Error(`Unexpected manifest.icons["48"]: ${String(iconRelPath)}`);
  }
  const iconSrcPath = join(rootDir, iconRelPath);

  rmSync(distDir, { recursive: true, force: true });
  mkdirSync(join(distDir, "icons"), { recursive: true });
  mkdirSync(publishDir, { recursive: true });

  const outIndexPath = join(distDir, "index.js");
  await build({
    entryPoints: [join(srcDir, "index.ts")],
    outfile: outIndexPath,
    bundle: true,
    format: "iife",
    platform: "node",
    target: ["es2022", "node20"],
    external: ["https"],
    sourcemap: false,
    minify: false,
    legalComments: "none",
    banner: {
      js: `/* ${pkg.name} v${pkg.version} (${manifest.id}) — Paymos Labs (MIT) */`,
    },
  });

  const bundledJs = readFileSync(outIndexPath, "utf8");
  assertOnlyAllowedBuiltins(bundledJs);
  if (!bundledJs.includes("plugins.register")) {
    throw new Error("Bundled dist/index.js is missing joplin.plugins.register wiring.");
  }

  const manifestJsonText = `${JSON.stringify(manifest, null, 2)}\n`;
  const iconBytes = readFileSync(iconSrcPath);

  writeFileSync(join(distDir, "manifest.json"), manifestJsonText, "utf8");
  writeFileSync(join(distDir, iconRelPath), iconBytes);

  const archiveEntries = [
    { name: "manifest.json", data: Buffer.from(manifestJsonText, "utf8") },
    { name: "index.js", data: Buffer.from(bundledJs, "utf8") },
    { name: iconRelPath, data: iconBytes },
  ];

  const jplBytes = buildDeterministicUstarArchive(archiveEntries);
  const jplPath = join(publishDir, `${manifest.id}.jpl`);
  const publishJsonPath = join(publishDir, `${manifest.id}.json`);

  writeFileSync(jplPath, jplBytes);

  const publishHash = `sha256:${createHash("sha256").update(jplBytes).digest("hex")}`;
  const publishManifest = {
    ...manifest,
    _publish_hash: publishHash,
  };
  writeFileSync(publishJsonPath, `${JSON.stringify(publishManifest, null, 2)}\n`, "utf8");

  console.log(`Built ${manifest.id}.jpl (${jplBytes.byteLength} bytes)`);
  console.log(`_publish_hash: ${publishHash}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
