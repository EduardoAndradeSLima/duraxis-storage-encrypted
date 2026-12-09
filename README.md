# duraxis-storage-encrypted

AES-256-GCM envelope encryption `StorageDriver` wrapper for [Duraxis](https://github.com/Joaopdiasventura/Duraxis).

## Features

- Wraps any `StorageDriver` (`MemoryStorageDriver`, `AsyncDiskStorageDriver`, `S3StorageDriver`, etc.).
- Unique 12-byte random IV per write with AES-256-GCM authentication tag.
- Binds the storage object key as AAD (`duraxis-encrypted:v1:<key>`) to detect key-swapping attacks.
- Preserves conditional writes (`if-absent`, `if-version`), `boundedReads` (`maxBytes`), and `AbortSignal`.
- Zeroes the in-memory key copy on `close()`.

## Usage

```ts
import { randomBytes } from "node:crypto";
import { createDatabase, defineDuraxisConfig } from "@duraxis/core";
import { AsyncDiskStorageDriver } from "@duraxis/storage-disk";
import { EncryptedStorageDriver } from "duraxis-storage-encrypted";

const key = randomBytes(32); // Load from a secret manager in production.

const db = await createDatabase(
  defineDuraxisConfig({
    driver: async () =>
      new EncryptedStorageDriver({
        driver: await AsyncDiskStorageDriver.open({ directory: "./data/encrypted" }),
        key,
      }),
  }),
);
```

## Development

```bash
pnpm install
pnpm typecheck
pnpm build
pnpm test
```
