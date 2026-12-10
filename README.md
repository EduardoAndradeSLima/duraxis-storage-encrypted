# duraxis-storage-encrypted

AES-256-GCM encryption for storage objects in [Duraxis](https://github.com/Joaopdiasventura/Duraxis).

## Features

- Wraps an existing `StorageDriver`, such as Memory, Disk or S3.
- Generates a random 12-byte IV for each write and binds the ciphertext to the storage object key.
- Preserves conditional writes (`if-absent`, `if-version`), `boundedReads` (`maxBytes`), and `AbortSignal`.
- Preserves the driver's cost profile and read attempt limit when available. Reads authenticate the whole object.
- Zeroes the in-memory key copy on `close()`.

## Usage

```ts
import { createDatabase, defineDuraxisConfig } from "@duraxis/core";
import { AsyncDiskStorageDriver } from "@duraxis/storage-disk";
import { EncryptedStorageDriver } from "duraxis-storage-encrypted";

const encodedKey = process.env.DURAXIS_ENCRYPTION_KEY;
if (!encodedKey) throw new Error("DURAXIS_ENCRYPTION_KEY is required");
const key = Buffer.from(encodedKey, "base64");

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

Set `DURAXIS_ENCRYPTION_KEY` to a base64-encoded 32-byte key from your secret store. Use the same key when reopening the database.

To rotate keys, open the wrapper with `keys` containing both the old and new keys and set `activeKeyId` to the new key ID. New writes use the active key. For a full database rotation, close the database, back it up, then run `reencrypt()` on each object. Retry any `conflict` before retiring the old key. Keep any keys still needed to restore backups.

## Development

```bash
pnpm install
pnpm typecheck
pnpm build
pnpm test
pnpm format:check
pnpm pack:check
```

Create a focused branch from `main` and open a pull request. Describe any impact on the storage contract or existing databases and include the checks you ran.

## Releases

Update `package.json` and the [changelog](CHANGELOG.md) in a pull request. After merging, push a `v<version>` tag on the release commit from `main`. CI checks the tag against the package version, runs the usual checks and attaches the package tarball to the [GitHub release](https://github.com/EduardoAndradeSLima/duraxis-storage-encrypted/releases).

To install a release, download the `.tgz` asset and run `pnpm add ./duraxis-storage-encrypted-0.1.0.tgz` with the filename you downloaded.
