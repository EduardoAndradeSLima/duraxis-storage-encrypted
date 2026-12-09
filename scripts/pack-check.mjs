import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const root = resolve(import.meta.dirname, "..");

function runPnpm(args, cwd) {
  if (process.platform === "win32") {
    return execFileSync(process.env.ComSpec ?? "cmd.exe", ["/d", "/c", "pnpm", ...args], {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
  }
  return execFileSync("pnpm", args, {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
}

const temp = mkdtempSync(join(tmpdir(), "duraxis-encrypted-pack-"));
try {
  const packDir = join(temp, "pack");
  const consumerDir = join(temp, "consumer");
  mkdirSync(packDir);
  mkdirSync(consumerDir);

  runPnpm(["pack", "--pack-destination", packDir], root);
  const tarballs = readdirSync(packDir).filter((file) => file.endsWith(".tgz"));
  assert.equal(tarballs.length, 1, "Expected exactly one packed tarball");
  const tarball = join(packDir, tarballs[0]);

  const entries = execFileSync("tar", ["-tzf", tarball], { encoding: "utf8" })
    .split(/\r?\n/)
    .filter(Boolean);
  assert.ok(entries.includes("package/dist/index.js"), "Missing dist/index.js in tarball");
  assert.ok(entries.includes("package/dist/index.d.ts"), "Missing dist/index.d.ts in tarball");
  assert.ok(
    !entries.some((entry) => entry.includes("__test__") || entry.startsWith("package/scripts/")),
    `Unexpected non-runtime files in tarball: ${entries.join(", ")}`,
  );

  const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  writeFileSync(
    join(consumerDir, "package.json"),
    JSON.stringify(
      {
        name: "pack-consumer",
        private: true,
        type: "module",
        dependencies: {
          "duraxis-storage-encrypted": `file:${tarball}`,
          "@duraxis/storage-memory": pkg.devDependencies["@duraxis/storage-memory"],
        },
        devDependencies: {
          "@types/node": pkg.devDependencies["@types/node"],
          typescript: pkg.devDependencies.typescript,
        },
      },
      null,
      2,
    ),
  );

  runPnpm(["install", "--no-lockfile"], consumerDir);

  writeFileSync(
    join(consumerDir, "tsconfig.json"),
    JSON.stringify(
      {
        compilerOptions: {
          target: "ES2023",
          module: "NodeNext",
          moduleResolution: "NodeNext",
          strict: true,
          noEmit: true,
          types: ["node"],
        },
        include: ["smoke.ts"],
      },
      null,
      2,
    ),
  );

  writeFileSync(
    join(consumerDir, "smoke.ts"),
    [
      'import assert from "node:assert/strict";',
      'import { randomBytes } from "node:crypto";',
      'import { MemoryStorageDriver } from "@duraxis/storage-memory";',
      'import { EncryptedStorageDriver, type EncryptedStorageOptions, type ReencryptResult } from "duraxis-storage-encrypted";',
      "const options: EncryptedStorageOptions = {",
      "  driver: new MemoryStorageDriver(),",
      "  keys: { k1: randomBytes(32) },",
      '  activeKeyId: "k1",',
      "};",
      "const driver = new EncryptedStorageDriver(options);",
      'await driver.put("k", new TextEncoder().encode("ok"), { condition: { type: "if-absent" } });',
      'const obj = await driver.get("k");',
      'assert.equal(new TextDecoder().decode(obj?.data), "ok");',
      'const rotated: ReencryptResult = await driver.reencrypt("k");',
      'assert.equal(rotated.status, "current");',
      "await driver.close();",
      "",
    ].join("\n"),
  );

  runPnpm(["exec", "tsc", "-p", "tsconfig.json"], consumerDir);

  writeFileSync(
    join(consumerDir, "smoke.mjs"),
    [
      'import assert from "node:assert/strict";',
      'import { randomBytes } from "node:crypto";',
      'import { MemoryStorageDriver } from "@duraxis/storage-memory";',
      'import { EncryptedStorageDriver } from "duraxis-storage-encrypted";',
      "const driver = new EncryptedStorageDriver({",
      "  driver: new MemoryStorageDriver(),",
      "  key: randomBytes(32),",
      "});",
      'await driver.put("k", new TextEncoder().encode("ok"), { condition: { type: "if-absent" } });',
      'const obj = await driver.get("k");',
      'assert.equal(new TextDecoder().decode(obj?.data), "ok");',
      "await driver.close();",
      "",
    ].join("\n"),
  );

  execFileSync(process.execPath, ["smoke.mjs"], { cwd: consumerDir, stdio: "inherit" });
  console.log(`pack:check passed (${tarballs[0]}, ${entries.length} files)`);
} finally {
  rmSync(temp, { recursive: true, force: true });
}
