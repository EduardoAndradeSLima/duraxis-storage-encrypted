# Changelog

## 0.1.0

- Encrypts Duraxis storage objects with AES-256-GCM before writing to the underlying driver.
- Supports reading legacy single-key objects and rotating them to a keyring with `reencrypt()`.
- Preserves the underlying driver's cost profile and read attempt limit when available.
