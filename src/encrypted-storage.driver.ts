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

const MAGIC = new Uint8Array([0x44, 0x58, 0x45, 0x43]);
const VERSION_V1 = 1;
const VERSION_V2 = 2;
const KEY_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const MAX_KEY_ID_BYTES = 255;
const HEADER_PREFIX_BYTES = MAGIC.byteLength + 1;
const V1_OVERHEAD = HEADER_PREFIX_BYTES + IV_BYTES + TAG_BYTES;
const V2_BASE_OVERHEAD = HEADER_PREFIX_BYTES + 1 + IV_BYTES + TAG_BYTES;
const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder("utf-8", { fatal: true });

export interface EncryptedStorageBaseOptions {
  readonly driver: StorageDriver;
  readonly closeInner?: boolean;
}

export interface SingleKeyEncryptedStorageOptions extends EncryptedStorageBaseOptions {
  readonly key: Uint8Array;
  readonly keys?: never;
  readonly activeKeyId?: never;
}

export interface KeyringEncryptedStorageOptions extends EncryptedStorageBaseOptions {
  readonly keys: Readonly<Record<string, Uint8Array>>;
  readonly activeKeyId: string;
  readonly key?: never;
}

export type EncryptedStorageOptions =
  SingleKeyEncryptedStorageOptions | KeyringEncryptedStorageOptions;

export type ReencryptResult =
  | { readonly status: "missing" }
  | { readonly status: "current"; readonly version: string }
  | { readonly status: "rotated"; readonly version: string }
  | { readonly status: "conflict" };

type EncryptedStorageCapabilities = Pick<
  NonNullable<StorageDriver["capabilities"]>,
  "boundedReads" | "singleRuntime"
> & {
  readonly costProfile?: "memory" | "disk" | "s3";
  readonly maxReadAttempts?: number;
};

interface ParsedEnvelope {
  readonly version: typeof VERSION_V1 | typeof VERSION_V2;
  readonly keyId: string | null;
  readonly keyIdLength: number;
  readonly iv: Uint8Array;
  readonly tag: Uint8Array;
  readonly ciphertext: Uint8Array;
}

function cloneKey(raw: Uint8Array): Uint8Array {
  const view = storageDataView(raw);
  if (view.byteLength !== KEY_BYTES) {
    throw new RangeError("Encryption key must be exactly 32 bytes (AES-256-GCM)");
  }
  return new Uint8Array(view);
}

function encodeKeyId(keyId: string): Uint8Array {
  if (typeof keyId !== "string" || keyId.length === 0) {
    throw new RangeError("Encryption key ID must be a non-empty string");
  }
  const encoded = TEXT_ENCODER.encode(keyId);
  if (encoded.byteLength > MAX_KEY_ID_BYTES) {
    throw new RangeError(`Encryption key ID must be at most ${MAX_KEY_ID_BYTES} UTF-8 bytes`);
  }
  return encoded;
}

function buildAad(
  version: typeof VERSION_V1 | typeof VERSION_V2,
  storageKey: string,
  keyId?: string,
  keyIdLength?: number,
): Buffer {
  if (version === VERSION_V1) {
    return Buffer.from(`duraxis-encrypted:v1:${storageKey}`, "utf8");
  }
  return Buffer.from(`duraxis-encrypted:v2:${keyIdLength}:${keyId}:${storageKey}`, "utf8");
}

function authError(cause: unknown): StorageError {
  return new StorageError("Encrypted storage object failed authentication", "CORRUPTION", {
    cause,
  });
}

function parseEnvelope(raw: Uint8Array): ParsedEnvelope {
  if (raw.byteLength < V1_OVERHEAD) {
    throw new StorageError("Encrypted storage object is truncated", "CORRUPTION");
  }

  for (let i = 0; i < MAGIC.byteLength; i++) {
    if (raw[i] !== MAGIC[i]) {
      throw new StorageError("Invalid encrypted storage envelope header", "CORRUPTION");
    }
  }

  const version = raw[MAGIC.byteLength];
  if (version === VERSION_V1) {
    return {
      version: VERSION_V1,
      keyId: null,
      keyIdLength: 0,
      iv: raw.subarray(HEADER_PREFIX_BYTES, HEADER_PREFIX_BYTES + IV_BYTES),
      tag: raw.subarray(HEADER_PREFIX_BYTES + IV_BYTES, V1_OVERHEAD),
      ciphertext: raw.subarray(V1_OVERHEAD),
    };
  }

  if (version === VERSION_V2) {
    const keyIdLength = raw[HEADER_PREFIX_BYTES]!;
    if (keyIdLength === 0) {
      throw new StorageError("Invalid encrypted storage key ID length", "CORRUPTION");
    }
    const overhead = V2_BASE_OVERHEAD + keyIdLength;
    if (raw.byteLength < overhead) {
      throw new StorageError("Encrypted storage object is truncated", "CORRUPTION");
    }
    const keyIdStart = HEADER_PREFIX_BYTES + 1;
    const ivStart = keyIdStart + keyIdLength;
    const tagStart = ivStart + IV_BYTES;
    let keyId: string;
    try {
      keyId = TEXT_DECODER.decode(raw.subarray(keyIdStart, ivStart));
    } catch (cause) {
      throw new StorageError("Invalid encrypted storage key ID encoding", "CORRUPTION", { cause });
    }
    return {
      version: VERSION_V2,
      keyId,
      keyIdLength,
      iv: raw.subarray(ivStart, tagStart),
      tag: raw.subarray(tagStart, overhead),
      ciphertext: raw.subarray(overhead),
    };
  }

  throw new StorageError(`Unsupported encrypted storage format version: ${version}`, "CORRUPTION");
}

function decryptWithKey(
  envelope: ParsedEnvelope,
  storageKey: string,
  material: Uint8Array,
): Uint8Array {
  const decipher = createDecipheriv("aes-256-gcm", material, envelope.iv);
  decipher.setAAD(
    envelope.version === VERSION_V1
      ? buildAad(VERSION_V1, storageKey)
      : buildAad(VERSION_V2, storageKey, envelope.keyId!, envelope.keyIdLength),
  );
  decipher.setAuthTag(envelope.tag);
  const decrypted = Buffer.concat([decipher.update(envelope.ciphertext), decipher.final()]);
  return new Uint8Array(decrypted.buffer, decrypted.byteOffset, decrypted.byteLength);
}

export class EncryptedStorageDriver implements StorageDriver {
  public readonly capabilities: EncryptedStorageCapabilities;

  readonly #inner: StorageDriver;
  readonly #closeInner: boolean;
  readonly #singleKey: Uint8Array | null;
  readonly #keys: Map<string, Uint8Array>;
  readonly #activeKeyId: string | null;
  readonly #activeKeyIdBytes: Uint8Array | null;
  readonly #maxEnvelopeOverhead: number;
  #closed = false;

  public constructor(options: EncryptedStorageOptions) {
    if (!options || typeof options !== "object" || !options.driver) {
      throw new TypeError("EncryptedStorageDriver requires an underlying StorageDriver");
    }

    const hasSingleKey = options.key !== undefined;
    const hasKeyring = options.keys !== undefined || options.activeKeyId !== undefined;
    if (hasSingleKey === hasKeyring) {
      throw new TypeError("EncryptedStorageDriver requires either key or keys with activeKeyId");
    }

    this.#inner = options.driver;
    this.#closeInner = options.closeInner ?? true;
    this.#keys = new Map();

    if (hasSingleKey) {
      this.#singleKey = cloneKey(options.key);
      this.#activeKeyId = null;
      this.#activeKeyIdBytes = null;
      this.#maxEnvelopeOverhead = V1_OVERHEAD;
    } else {
      if (!options.keys || typeof options.keys !== "object" || Array.isArray(options.keys)) {
        throw new TypeError("EncryptedStorageDriver keys must be a key-to-buffer record");
      }
      const entries = Object.entries(options.keys);
      if (entries.length === 0) {
        throw new RangeError("EncryptedStorageDriver keys must contain at least one key");
      }
      let maxOverhead = V1_OVERHEAD;
      try {
        for (const [id, material] of entries) {
          const idBytes = encodeKeyId(id);
          this.#keys.set(id, cloneKey(material));
          maxOverhead = Math.max(maxOverhead, V2_BASE_OVERHEAD + idBytes.byteLength);
        }
        if (typeof options.activeKeyId !== "string") {
          throw new TypeError("EncryptedStorageDriver requires a string activeKeyId");
        }
        const activeIdBytes = encodeKeyId(options.activeKeyId);
        if (!this.#keys.has(options.activeKeyId)) {
          throw new RangeError(`Active key ID "${options.activeKeyId}" was not found in keys`);
        }
        this.#singleKey = null;
        this.#activeKeyId = options.activeKeyId;
        this.#activeKeyIdBytes = activeIdBytes;
        this.#maxEnvelopeOverhead = maxOverhead;
      } catch (error) {
        for (const material of this.#keys.values()) material.fill(0);
        this.#keys.clear();
        throw error;
      }
    }

    const capabilities: EncryptedStorageCapabilities | undefined = options.driver.capabilities;
    this.capabilities = Object.freeze({
      boundedReads: capabilities?.boundedReads === true,
      ...(capabilities?.singleRuntime !== undefined
        ? { singleRuntime: capabilities.singleRuntime }
        : {}),
      ...(capabilities?.costProfile !== undefined ? { costProfile: capabilities.costProfile } : {}),
      ...(capabilities?.maxReadAttempts !== undefined
        ? { maxReadAttempts: capabilities.maxReadAttempts }
        : {}),
    });
  }

  public get activeKeyId(): string | null {
    return this.#activeKeyId;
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
        ? {
            maxBytes: Math.min(
              Number.MAX_SAFE_INTEGER,
              options.maxBytes + this.#maxEnvelopeOverhead,
            ),
          }
        : {}),
    };

    const stored = await this.#inner.get(key, innerOptions);
    this.#assertOpen();
    if (!stored) return null;

    const plaintext = this.#decrypt(key, parseEnvelope(stored.data));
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

  public async reencrypt(
    key: string,
    options: Pick<StorageReadOptions, "signal"> = {},
  ): Promise<ReencryptResult> {
    this.#assertOpen();
    assertStorageKey(key);
    options.signal?.throwIfAborted();

    const stored = await this.#inner.get(key, options.signal ? { signal: options.signal } : {});
    this.#assertOpen();
    if (!stored) return { status: "missing" };

    const parsed = parseEnvelope(stored.data);
    const plaintext = this.#decrypt(key, parsed);

    const isCurrent =
      this.#activeKeyId === null
        ? parsed.version === VERSION_V1
        : parsed.version === VERSION_V2 && parsed.keyId === this.#activeKeyId;
    if (isCurrent) {
      return { status: "current", version: stored.version };
    }

    const write = await this.#inner.put(key, this.#encrypt(key, plaintext), {
      condition: { type: "if-version", version: stored.version },
    });
    if (!write.success) {
      return { status: "conflict" };
    }
    return { status: "rotated", version: write.version };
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

    const self = this;
    return {
      async *[Symbol.asyncIterator]() {
        self.#assertOpen();
        options?.signal?.throwIfAborted();
        for (const entry of await self.#inner.list(prefix)) {
          self.#assertOpen();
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
    this.#singleKey?.fill(0);
    for (const key of this.#keys.values()) {
      key.fill(0);
    }
    this.#keys.clear();
    if (this.#closeInner) {
      await this.#inner.close?.();
    }
  }

  #assertOpen(): void {
    if (this.#closed) {
      throw new StorageError("Encrypted storage driver is closed", "CLOSED");
    }
  }

  #encrypt(storageKey: string, plaintext: Uint8Array): Uint8Array {
    const iv = randomBytes(IV_BYTES);
    const isV2 = this.#activeKeyId !== null;
    const material = isV2 ? this.#keys.get(this.#activeKeyId!)! : this.#singleKey!;
    const keyIdBytes = isV2 ? this.#activeKeyIdBytes! : null;

    const cipher = createCipheriv("aes-256-gcm", material, iv);
    cipher.setAAD(
      isV2
        ? buildAad(VERSION_V2, storageKey, this.#activeKeyId!, keyIdBytes!.byteLength)
        : buildAad(VERSION_V1, storageKey),
    );
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();

    const ivStart = isV2 ? HEADER_PREFIX_BYTES + 1 + keyIdBytes!.byteLength : HEADER_PREFIX_BYTES;
    const tagStart = ivStart + IV_BYTES;
    const payloadStart = tagStart + TAG_BYTES;
    const envelope = new Uint8Array(payloadStart + ciphertext.byteLength);
    envelope.set(MAGIC, 0);
    envelope[MAGIC.byteLength] = isV2 ? VERSION_V2 : VERSION_V1;
    if (isV2) {
      envelope[HEADER_PREFIX_BYTES] = keyIdBytes!.byteLength;
      envelope.set(keyIdBytes!, HEADER_PREFIX_BYTES + 1);
    }
    envelope.set(iv, ivStart);
    envelope.set(tag, tagStart);
    envelope.set(ciphertext, payloadStart);
    return envelope;
  }

  #decrypt(storageKey: string, envelope: ParsedEnvelope): Uint8Array {
    if (envelope.version === VERSION_V2) {
      if (this.#activeKeyId === null) {
        throw new StorageError("Encrypted storage object requires a keyring", "CORRUPTION");
      }
      const material = this.#keys.get(envelope.keyId!);
      if (!material) {
        throw new StorageError(`Unknown encryption key ID: ${envelope.keyId}`, "CORRUPTION");
      }
      try {
        return decryptWithKey(envelope, storageKey, material);
      } catch (cause) {
        throw authError(cause);
      }
    }

    if (this.#singleKey !== null) {
      try {
        return decryptWithKey(envelope, storageKey, this.#singleKey);
      } catch (cause) {
        throw authError(cause);
      }
    }

    let lastCause: unknown;
    const candidates = [this.#keys.get(this.#activeKeyId!)!];
    for (const [id, material] of this.#keys) {
      if (id !== this.#activeKeyId) candidates.push(material);
    }
    for (const material of candidates) {
      try {
        return decryptWithKey(envelope, storageKey, material);
      } catch (cause) {
        lastCause = cause;
      }
    }
    throw authError(lastCause);
  }
}
