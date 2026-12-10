import { randomBytes } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createDatabase, defineDuraxisConfig } from "@duraxis/core";
import { StorageError } from "@duraxis/storage";
import { AsyncDiskStorageDriver } from "@duraxis/storage-disk";
import { MemoryStorageDriver } from "@duraxis/storage-memory";
import { describe, expect, it } from "vitest";
import { EncryptedStorageDriver } from "../index.js";

const encode = (text: string) => new TextEncoder().encode(text);
const decode = (bytes: Uint8Array) => new TextDecoder().decode(bytes);

describe("EncryptedStorageDriver", () => {
  it("preserves the inner driver's cost profile and read attempts", () => {
    const inner = Object.assign(new MemoryStorageDriver(), {
      capabilities: {
        boundedReads: true,
        singleRuntime: false,
        costProfile: "s3" as const,
        maxReadAttempts: 3,
        authenticatedRanges: true,
      },
    });
    const driver = new EncryptedStorageDriver({ driver: inner, key: randomBytes(32) });

    expect(driver.capabilities).toEqual({
      boundedReads: true,
      singleRuntime: false,
      costProfile: "s3",
      maxReadAttempts: 3,
    });
  });

  it("encrypts payloads at rest and returns identical isolated plaintext", async () => {
    const inner = new MemoryStorageDriver();
    const key = randomBytes(32);
    const driver = new EncryptedStorageDriver({ driver: inner, key });

    const put = await driver.put("users/1", encode("segredo-do-usuario"), {
      condition: { type: "if-absent" },
    });
    expect(put.success).toBe(true);

    const raw = await inner.get("users/1");
    expect(raw).not.toBeNull();
    expect(decode(raw!.data)).not.toContain("segredo-do-usuario");

    const loaded = await driver.get("users/1");
    expect(loaded).not.toBeNull();
    expect(decode(loaded!.data)).toBe("segredo-do-usuario");

    loaded!.data[0] = 0;
    const second = await driver.get("users/1");
    expect(decode(second!.data)).toBe("segredo-do-usuario");
  });

  it("preserves CAS semantics under 100 concurrent writes", async () => {
    const driver = new EncryptedStorageDriver({
      driver: new MemoryStorageDriver(),
      key: randomBytes(32),
    });

    const creates = await Promise.all(
      Array.from({ length: 100 }, (_, i) =>
        driver.put("shared", encode(`v-${i}`), { condition: { type: "if-absent" } }),
      ),
    );
    const winner = creates.filter((r) => r.success);
    expect(winner).toHaveLength(1);

    const version = winner[0]!.version;
    const updates = await Promise.all(
      Array.from({ length: 100 }, (_, i) =>
        driver.put("shared", encode(`u-${i}`), { condition: { type: "if-version", version } }),
      ),
    );
    expect(updates.filter((r) => r.success)).toHaveLength(1);
  });

  it("detects bit tampering and key-swapping via GCM tag and AAD", async () => {
    const inner = new MemoryStorageDriver();
    const key = randomBytes(32);
    const driver = new EncryptedStorageDriver({ driver: inner, key });

    await driver.put("users/1", encode("alice"), { condition: { type: "if-absent" } });
    const raw = await inner.get("users/1");
    expect(raw).not.toBeNull();

    await inner.put("users/2", raw!.data, { condition: { type: "if-absent" } });
    await expect(driver.get("users/2")).rejects.toMatchObject({
      name: "StorageError",
      code: "CORRUPTION",
    });

    const tampered = new Uint8Array(raw!.data);
    tampered[tampered.byteLength - 1]! ^= 0x01;
    await inner.put("users/1", tampered, {
      condition: { type: "if-version", version: raw!.version },
    });
    await expect(driver.get("users/1")).rejects.toMatchObject({
      name: "StorageError",
      code: "CORRUPTION",
    });
  });

  it("rejects wrong keys, invalid key sizes, oversized reads and closed access", async () => {
    expect(
      () =>
        new EncryptedStorageDriver({
          driver: new MemoryStorageDriver(),
          key: new Uint8Array(16),
        }),
    ).toThrow(RangeError);

    const inner = new MemoryStorageDriver();
    const keyA = randomBytes(32);
    const keyB = randomBytes(32);
    const writer = new EncryptedStorageDriver({ driver: inner, key: keyA, closeInner: false });
    const readerWrongKey = new EncryptedStorageDriver({
      driver: inner,
      key: keyB,
      closeInner: false,
    });

    await writer.put("doc", encode("1234567890"), { condition: { type: "if-absent" } });
    await expect(readerWrongKey.get("doc")).rejects.toBeInstanceOf(StorageError);

    expect(decode((await writer.get("doc", { maxBytes: 10 }))!.data)).toBe("1234567890");
    await expect(writer.get("doc", { maxBytes: 9 })).rejects.toMatchObject({
      code: "RESOURCE_LIMIT",
    });

    await writer.close();
    await expect(writer.get("doc")).rejects.toMatchObject({ code: "CLOSED" });
  });

  it("runs a full DuraxisDatabase on Disk with encryption at rest across reopen", async () => {
    const dir = await mkdtemp(join(tmpdir(), "duraxis-encrypted-disk-"));
    const key = randomBytes(32);
    try {
      const openDb = () =>
        createDatabase(
          defineDuraxisConfig({
            driver: async () =>
              new EncryptedStorageDriver({
                driver: await AsyncDiskStorageDriver.open({ directory: dir }),
                key,
              }),
          }),
        );

      const db1 = await openDb();
      try {
        await db1.defineCollection({
          name: "secrets",
          fields: {
            id: { type: "string", primary: true },
            note: { type: "string", required: true },
          },
          indexes: [],
        });
        await db1.transaction(async (tx) => {
          await tx.insertDocument("secrets", { id: "s1", note: "dados-confidenciais" });
        });
      } finally {
        await db1.close();
      }

      const db2 = await openDb();
      try {
        const doc = await db2.getDocument("secrets", "s1");
        expect(doc).toEqual({ note: "dados-confidenciais" });
      } finally {
        await db2.close();
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("rotates keys with a keyring, supports v1 migration and reencrypts via CAS", async () => {
    const inner = new MemoryStorageDriver();
    const key1 = randomBytes(32);
    const key2 = randomBytes(32);

    const legacy = new EncryptedStorageDriver({ driver: inner, key: key1, closeInner: false });
    await legacy.put("legacy", encode("from-v1"), { condition: { type: "if-absent" } });
    expect(legacy.activeKeyId).toBeNull();

    const v1Writer = new EncryptedStorageDriver({
      driver: inner,
      keys: { k1: key1 },
      activeKeyId: "k1",
      closeInner: false,
    });
    expect(v1Writer.activeKeyId).toBe("k1");
    await v1Writer.put("doc-1", encode("alpha"), { condition: { type: "if-absent" } });
    await v1Writer.put("doc-2", encode("beta"), { condition: { type: "if-absent" } });

    const rotating = new EncryptedStorageDriver({
      driver: inner,
      keys: { k1: key1, k2: key2 },
      activeKeyId: "k2",
      closeInner: false,
    });

    expect(decode((await rotating.get("legacy"))!.data)).toBe("from-v1");
    expect(decode((await rotating.get("doc-1"))!.data)).toBe("alpha");

    expect(await rotating.reencrypt("missing")).toEqual({ status: "missing" });
    const rotatedLegacy = await rotating.reencrypt("legacy");
    expect(rotatedLegacy.status).toBe("rotated");
    const rotatedDoc1 = await rotating.reencrypt("doc-1");
    expect(rotatedDoc1.status).toBe("rotated");

    const writesBefore = inner.getMetrics().writes;
    const alreadyCurrent = await rotating.reencrypt("doc-1");
    expect(alreadyCurrent.status).toBe("current");
    expect(inner.getMetrics().writes).toBe(writesBefore);

    const k2Only = new EncryptedStorageDriver({
      driver: inner,
      keys: { k2: key2 },
      activeKeyId: "k2",
      closeInner: false,
    });
    expect(decode((await k2Only.get("legacy"))!.data)).toBe("from-v1");
    expect(decode((await k2Only.get("doc-1"))!.data)).toBe("alpha");
    await expect(k2Only.get("doc-2")).rejects.toMatchObject({
      name: "StorageError",
      code: "CORRUPTION",
    });

    await expect(legacy.get("doc-1")).rejects.toMatchObject({
      name: "StorageError",
      code: "CORRUPTION",
    });

    await legacy.close();
    await v1Writer.close();
    await rotating.close();
    await k2Only.close();
  });

  it("authenticates keyId in v2 AAD and rejects malformed v2 envelopes", async () => {
    const inner = new MemoryStorageDriver();
    const sharedMaterial = randomBytes(32);
    const driver = new EncryptedStorageDriver({
      driver: inner,
      keys: { k1: sharedMaterial, k2: sharedMaterial },
      activeKeyId: "k1",
      closeInner: false,
    });

    await driver.put("item", encode("secret"), { condition: { type: "if-absent" } });
    const raw = (await inner.get("item"))!;

    await inner.put("item-other-key", raw.data, { condition: { type: "if-absent" } });
    await expect(driver.get("item-other-key")).rejects.toMatchObject({ code: "CORRUPTION" });

    const swappedKeyId = new Uint8Array(raw.data);
    swappedKeyId[7] = "2".charCodeAt(0);
    await inner.put("item", swappedKeyId, {
      condition: { type: "if-version", version: raw.version },
    });
    await expect(driver.get("item")).rejects.toMatchObject({ code: "CORRUPTION" });

    const zeroKeyIdLen = new Uint8Array(raw.data);
    zeroKeyIdLen[5] = 0;
    await inner.put("zero-len", zeroKeyIdLen, { condition: { type: "if-absent" } });
    await expect(driver.get("zero-len")).rejects.toMatchObject({ code: "CORRUPTION" });

    const invalidUtf8 = new Uint8Array(raw.data);
    invalidUtf8[6] = 0xff;
    invalidUtf8[7] = 0xfe;
    await inner.put("bad-utf8", invalidUtf8, { condition: { type: "if-absent" } });
    await expect(driver.get("bad-utf8")).rejects.toMatchObject({ code: "CORRUPTION" });

    const unsupportedVersion = new Uint8Array(raw.data);
    unsupportedVersion[4] = 99;
    await inner.put("bad-ver", unsupportedVersion, { condition: { type: "if-absent" } });
    await expect(driver.get("bad-ver")).rejects.toMatchObject({ code: "CORRUPTION" });

    await inner.put("truncated", raw.data.subarray(0, 34), { condition: { type: "if-absent" } });
    await expect(driver.get("truncated")).rejects.toMatchObject({ code: "CORRUPTION" });
  });

  it("enforces exact plaintext maxBytes across keys with different keyId lengths", async () => {
    const inner = new MemoryStorageDriver();
    const keyShort = randomBytes(32);
    const keyLong = randomBytes(32);
    const shortId = "k1";
    const longId = "prod-2026-rotation-key-01";

    const w1 = new EncryptedStorageDriver({
      driver: inner,
      keys: { [shortId]: keyShort, [longId]: keyLong },
      activeKeyId: shortId,
      closeInner: false,
    });
    const w2 = new EncryptedStorageDriver({
      driver: inner,
      keys: { [shortId]: keyShort, [longId]: keyLong },
      activeKeyId: longId,
      closeInner: false,
    });

    await w1.put("short", encode("0123456789"), { condition: { type: "if-absent" } });
    await w2.put("long", encode("0123456789"), { condition: { type: "if-absent" } });

    expect(decode((await w1.get("short", { maxBytes: 10 }))!.data)).toBe("0123456789");
    expect(decode((await w1.get("long", { maxBytes: 10 }))!.data)).toBe("0123456789");
    await expect(w1.get("short", { maxBytes: 9 })).rejects.toMatchObject({
      code: "RESOURCE_LIMIT",
    });
    await expect(w1.get("long", { maxBytes: 9 })).rejects.toMatchObject({
      code: "RESOURCE_LIMIT",
    });
  });

  it("reports conflict on concurrent writes during reencrypt and validates keyring options", async () => {
    const inner = new MemoryStorageDriver();
    const key1 = randomBytes(32);
    const key2 = randomBytes(32);

    const k1Driver = new EncryptedStorageDriver({
      driver: inner,
      keys: { k1: key1 },
      activeKeyId: "k1",
      closeInner: false,
    });
    await k1Driver.put("race", encode("v1"), { condition: { type: "if-absent" } });

    const originalGet = inner.get.bind(inner);
    let intercepted = false;
    inner.get = async (key, options) => {
      const obj = await originalGet(key, options);
      if (!intercepted && key === "race" && obj) {
        intercepted = true;
        await k1Driver.put("race", encode("concurrent-v2"), {
          condition: { type: "if-version", version: obj.version },
        });
      }
      return obj;
    };

    const rotating = new EncryptedStorageDriver({
      driver: inner,
      keys: { k1: key1, k2: key2 },
      activeKeyId: "k2",
      closeInner: false,
    });
    const result = await rotating.reencrypt("race");
    expect(result.status).toBe("conflict");
    expect(decode((await rotating.get("race"))!.data)).toBe("concurrent-v2");

    const sourceKey = new Uint8Array(key1);
    const isolated = new EncryptedStorageDriver({
      driver: new MemoryStorageDriver(),
      keys: { k1: sourceKey },
      activeKeyId: "k1",
    });
    sourceKey.fill(0);
    await isolated.put("ok", encode("safe"), { condition: { type: "if-absent" } });
    expect(decode((await isolated.get("ok"))!.data)).toBe("safe");
    await isolated.close();
    await expect(isolated.reencrypt("ok")).rejects.toMatchObject({ code: "CLOSED" });

    expect(
      () =>
        new EncryptedStorageDriver({
          driver: new MemoryStorageDriver(),
          keys: {},
          activeKeyId: "k1",
        }),
    ).toThrow(RangeError);
    expect(
      () =>
        new EncryptedStorageDriver({
          driver: new MemoryStorageDriver(),
          keys: { k1: key1 },
          activeKeyId: "missing",
        }),
    ).toThrow(RangeError);
    expect(
      () =>
        new EncryptedStorageDriver({
          driver: new MemoryStorageDriver(),
          keys: { "": key1 },
          activeKeyId: "",
        }),
    ).toThrow(RangeError);
    expect(
      () =>
        new EncryptedStorageDriver({
          driver: new MemoryStorageDriver(),
          keys: { ["a".repeat(256)]: key1 },
          activeKeyId: "a".repeat(256),
        }),
    ).toThrow(RangeError);
    expect(
      () =>
        new EncryptedStorageDriver({
          driver: new MemoryStorageDriver(),
          key: key1,
          keys: { k1: key1 },
          activeKeyId: "k1",
        } as never),
    ).toThrow(TypeError);
  });

  it("rotates keys end-to-end for a full DuraxisDatabase on Disk", async () => {
    const dir = await mkdtemp(join(tmpdir(), "duraxis-encrypted-rotate-"));
    const key1 = randomBytes(32);
    const key2 = randomBytes(32);
    try {
      const db1 = await createDatabase(
        defineDuraxisConfig({
          driver: async () =>
            new EncryptedStorageDriver({
              driver: await AsyncDiskStorageDriver.open({ directory: dir }),
              keys: { k1: key1 },
              activeKeyId: "k1",
            }),
        }),
      );
      try {
        await db1.defineCollection({
          name: "tokens",
          fields: {
            id: { type: "string", primary: true },
            secret: { type: "string", required: true },
          },
          indexes: [],
        });
        await db1.transaction(async (tx) => {
          await tx.insertDocument("tokens", { id: "t1", secret: "oauth-token-1" });
        });
      } finally {
        await db1.close();
      }

      const rotator = new EncryptedStorageDriver({
        driver: await AsyncDiskStorageDriver.open({ directory: dir }),
        keys: { k1: key1, k2: key2 },
        activeKeyId: "k2",
      });
      try {
        const objects = await rotator.list("");
        expect(objects.length).toBeGreaterThan(0);
        for (const info of objects) {
          const res = await rotator.reencrypt(info.key);
          expect(res.status).toBe("rotated");
        }
      } finally {
        await rotator.close();
      }

      const db2 = await createDatabase(
        defineDuraxisConfig({
          driver: async () =>
            new EncryptedStorageDriver({
              driver: await AsyncDiskStorageDriver.open({ directory: dir }),
              keys: { k2: key2 },
              activeKeyId: "k2",
            }),
        }),
      );
      try {
        expect(await db2.getDocument("tokens", "t1")).toEqual({ secret: "oauth-token-1" });
      } finally {
        await db2.close();
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
