import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import {
  StorageError,
  assertStorageKey,
  captureWriteCondition,
  storageDataView,
  type DeleteOptions,
  type DeleteResult,
  type StorageDriver,
  type StorageDriverMetrics,
  type StorageInventoryObjectInfo,
  type StorageIterationOptions,
  type StorageObject,
  type StorageObjectInfo,
  type StorageReadOptions,
  type WriteOptions,
  type WriteResult,
} from "@duraxis/storage";

const MAGIC = new Uint8Array([0x44, 0x58, 0x45, 0x43]); // "DXEC"
const FORMAT_VERSION = 1;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const HEADER_BYTES = MAGIC.byteLength + 1;
const ENVELOPE_OVERHEAD = HEADER_BYTES + IV_BYTES + TAG_BYTES;

export interface EncryptedStorageOptions {
  readonly driver: StorageDriver;
  /** 32-byte (256-bit) AES-GCM encryption key. */
  readonly key: Uint8Array;
  /** Whether closing this wrapper also closes the underlying driver (default: true). */
  readonly closeInner?: boolean;
}

export class EncryptedStorageDriver implements StorageDriver {
  public readonly capabilities: {
    readonly boundedReads: boolean;
    readonly singleRuntime?: boolean;
  };

  readonly #inner: StorageDriver;
  readonly #key: Uint8Array;
  readonly #closeInner: boolean;
  #closed = false;

  public constructor(options: EncryptedStorageOptions) {
    if (!options || typeof options !== "object" || !options.driver) {
      throw new TypeError("EncryptedStorageDriver requires an underlying StorageDriver");
    }

    const keyView = storageDataView(options.key);
    if (keyView.byteLength !== 32) {
      throw new RangeError("Encryption key must be exactly 32 bytes (AES-256-GCM)");
    }

    this.#inner = options.driver;
    this.#key = new Uint8Array(keyView);
    this.#closeInner = options.closeInner ?? true;
    this.capabilities = Object.freeze({
      boundedReads: options.driver.capabilities?.boundedReads === true,
      ...(options.driver.capabilities?.singleRuntime !== undefined
        ? { singleRuntime: options.driver.capabilities.singleRuntime }
        : {}),
    });
  }

  public async get(key: string, options: StorageReadOptions = {}): Promise<StorageObject | null> {
    this.#assertOpen();
    assertStorageKey(key);
    options.signal?.throwIfAborted();

    if (
      options.maxBytes !== undefined &&
      (!Number.isSafeInteger(options.maxBytes) || options.maxBytes < 0)
    ) {
      throw new RangeError("Invalid read byte limit");
    }

    const innerOptions: StorageReadOptions = {
      ...(options.signal ? { signal: options.signal } : {}),
      ...(options.maxBytes !== undefined
        ? { maxBytes: options.maxBytes + ENVELOPE_OVERHEAD }
        : {}),
    };

    const stored = await this.#inner.get(key, innerOptions);
    if (!stored) return null;

    const plaintext = this.#decrypt(key, stored.data);
    if (options.maxBytes !== undefined && plaintext.byteLength > options.maxBytes) {
      throw new StorageError("Storage read exceeds byte limit", "RESOURCE_LIMIT");
    }

    return { data: plaintext, version: stored.version };
  }

  public async put(key: string, data: Uint8Array, options: WriteOptions): Promise<WriteResult> {
    this.#assertOpen();
    assertStorageKey(key);

    const plaintext = storageDataView(data);
    const condition = captureWriteCondition(options?.condition);
    const envelope = this.#encrypt(key, plaintext);

    return this.#inner.put(key, envelope, { condition });
  }

  public async delete(key: string, options: DeleteOptions): Promise<DeleteResult> {
    this.#assertOpen();
    assertStorageKey(key);

    const condition = captureWriteCondition(options?.condition);
    return this.#inner.delete(key, { condition });
  }

  public async list(prefix: string): Promise<readonly StorageObjectInfo[]> {
    this.#assertOpen();
    return this.#inner.list(prefix);
  }

  public iterate(
    prefix: string,
    options?: StorageIterationOptions,
  ): AsyncIterable<StorageObjectInfo> {
    this.#assertOpen();
    if (this.#inner.iterate) return this.#inner.iterate(prefix, options);

    const listPromise = this.#inner.list(prefix);
    return {
      async *[Symbol.asyncIterator]() {
        for (const entry of await listPromise) {
          options?.signal?.throwIfAborted();
          yield entry;
        }
      },
    };
  }

  public iterateInventory(
    prefix: string,
    options?: StorageIterationOptions,
  ): AsyncIterable<StorageInventoryObjectInfo> {
    this.#assertOpen();
    if (this.#inner.iterateInventory) return this.#inner.iterateInventory(prefix, options);

    const iterator = this.iterate(prefix, options);
    return {
      async *[Symbol.asyncIterator]() {
        for await (const entry of iterator) {
          yield { ...entry, logicalState: "unverified" as const };
        }
      },
    };
  }

  public async verifyExclusiveOwnership(): Promise<void> {
    this.#assertOpen();
    await this.#inner.verifyExclusiveOwnership?.();
  }

  public getMetrics(): Readonly<StorageDriverMetrics> {
    if (!this.#inner.getMetrics) {
      return {
        reads: 0,
        writes: 0,
        deletes: 0,
        lists: 0,
        bytesRead: 0,
        bytesWritten: 0,
        synchronizationWaitMs: 0,
      };
    }
    return this.#inner.getMetrics();
  }

  public async close(): Promise<void> {
    if (this.#closed) return;
    this.#closed = true;
    this.#key.fill(0);
    if (this.#closeInner) {
      await this.#inner.close?.();
    }
  }

  #assertOpen(): void {
    if (this.#closed) {
      throw new StorageError("Encrypted storage driver is closed", "CLOSED");
    }
  }

  #aad(key: string): Buffer {
    return Buffer.from(`duraxis-encrypted:v${FORMAT_VERSION}:${key}`, "utf8");
  }

  #encrypt(key: string, plaintext: Uint8Array): Uint8Array {
    const iv = randomBytes(IV_BYTES);
    const cipher = createCipheriv("aes-256-gcm", this.#key, iv);
    cipher.setAAD(this.#aad(key));

    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();

    const envelope = new Uint8Array(ENVELOPE_OVERHEAD + ciphertext.byteLength);
    envelope.set(MAGIC, 0);
    envelope[MAGIC.byteLength] = FORMAT_VERSION;
    envelope.set(iv, HEADER_BYTES);
    envelope.set(tag, HEADER_BYTES + IV_BYTES);
    envelope.set(ciphertext, ENVELOPE_OVERHEAD);
    return envelope;
  }

  #decrypt(key: string, raw: Uint8Array): Uint8Array {
    if (raw.byteLength < ENVELOPE_OVERHEAD) {
      throw new StorageError("Encrypted storage object is truncated", "CORRUPTION");
    }

    for (let i = 0; i < MAGIC.byteLength; i++) {
      if (raw[i] !== MAGIC[i]) {
        throw new StorageError("Invalid encrypted storage envelope header", "CORRUPTION");
      }
    }

    if (raw[MAGIC.byteLength] !== FORMAT_VERSION) {
      throw new StorageError(
        `Unsupported encrypted storage format version: ${raw[MAGIC.byteLength]}`,
        "CORRUPTION",
      );
    }

    const iv = raw.subarray(HEADER_BYTES, HEADER_BYTES + IV_BYTES);
    const tag = raw.subarray(HEADER_BYTES + IV_BYTES, ENVELOPE_OVERHEAD);
    const ciphertext = raw.subarray(ENVELOPE_OVERHEAD);

    try {
      const decipher = createDecipheriv("aes-256-gcm", this.#key, iv);
      decipher.setAAD(this.#aad(key));
      decipher.setAuthTag(tag);
      const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
      return new Uint8Array(decrypted.buffer, decrypted.byteOffset, decrypted.byteLength);
    } catch (cause) {
      throw new StorageError("Encrypted storage object failed authentication", "CORRUPTION", {
        cause,
      });
    }
  }
}
