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
  it("encrypts payloads at rest and returns identical isolated plaintext", async () => {
    const inner = new MemoryStorageDriver();
    const key = randomBytes(32);
    const driver = new EncryptedStorageDriver({ driver: inner, key });

    const put = await driver.put("users/1", encode("segredo-do-usuario"), {
      condition: { type: "if-absent" },
    });
    expect(put.success).toBe(true);

    // Bytes gravados no driver interno nao podem conter o texto em claro.
    const raw = await inner.get("users/1");
    expect(raw).not.toBeNull();
    expect(decode(raw!.data)).not.toContain("segredo-do-usuario");

    const loaded = await driver.get("users/1");
    expect(loaded).not.toBeNull();
    expect(decode(loaded!.data)).toBe("segredo-do-usuario");

    // Mutar o buffer retornado nao pode afetar leituras futuras.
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

    // Key-swapping: copiar o envelope de users/1 para users/2 deve falhar na autenticacao AAD.
    await inner.put("users/2", raw!.data, { condition: { type: "if-absent" } });
    await expect(driver.get("users/2")).rejects.toMatchObject({
      name: "StorageError",
      code: "CORRUPTION",
    });

    // Adulteracao de 1 bit no ciphertext deve falhar com CORRUPTION.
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

    // maxBytes exato do plaintext passa; 1 byte abaixo falha com RESOURCE_LIMIT.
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
});
