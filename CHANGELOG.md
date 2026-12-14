# Changelog

This fork starts from upstream Cloak 1.1.4. For changes up to that release,
see the [upstream changelog](https://github.com/danielberkompas/cloak/blob/v1.1.4/CHANGELOG.md).

To move an existing project from upstream Cloak, follow the
[migration guide](guides/how_to/migrate_from_upstream.md).

## Unreleased

### Breaking changes

- Require Elixir 1.20 or later.
- Remove `Cloak.Ciphers.AES.CTR`. AES in CTR mode does not detect tampering,
  so anyone who can write to the stored ciphertext can replace a known value
  with another of the same length
  ([CVE-2026-95105](https://cna.erlef.org/cves/CVE-2026-95105.html)).
  Re-encrypt AES.CTR data with `Cloak.Ciphers.AES.GCM` before upgrading.
- Remove `Cloak.Ciphers.Deprecated.AES.GCM` and
  `Cloak.Ciphers.Deprecated.AES.CTR`, which read ciphertext written by Cloak
  0.6.x and earlier.
- Remove the `:json_library` vault setting and the `json_library/0` vault
  function. Cloak does not encode JSON itself.
- `Cloak.Ciphers.AES.GCM.decrypt/2` and `MyApp.Vault.decrypt/1` return `:error`
  when the ciphertext fails authentication, for example because it was
  tampered with or encrypted with another key under the same tag. They used to
  return `{:ok, :error}`.
- `Cloak.Ciphers.AES.GCM` uses a 12-byte IV when `:iv_length` is not set. It
  used to use 16 bytes. The IV length is not stored in the ciphertext, so a
  cipher that relied on the old default must set `iv_length: 16` to keep
  reading its existing data.
- `MyApp.Vault.decrypt!/1` raises `Cloak.DecryptionError` when the ciphertext
  fails authentication. It used to return the atom `:error` as the plaintext.
- When every configured cipher is `Cloak.Ciphers.AES.GCM`, the vault picks the
  cipher by the ciphertext's tag alone. A ciphertext whose tag matches a cipher
  but is too short to hold an IV and authentication tag now makes
  `MyApp.Vault.decrypt/1` return `:error` and `decrypt!/1` raise
  `Cloak.DecryptionError`, instead of returning or raising
  `Cloak.MissingCipher`. If two such ciphers share a tag, the first one listed
  is always used.

### Added

- `Cloak.DecryptionError`.

### Fixed

- Decoding input shorter than two bytes returns `:error` instead of raising
  `MatchError`, so `can_decrypt?/2` returns `false` and `decrypt/2` returns
  `:error` for it.

### Performance

- When every configured cipher is `Cloak.Ciphers.AES.GCM`, the vault finds the
  cipher for a ciphertext with one map lookup on its tag instead of asking each
  cipher in turn. Decrypting with an older key no longer gets slower as more
  ciphers are configured: with 10 ciphers, decrypting with the oldest key went
  from about 1 µs to 0.6 µs.
- `Cloak.Ciphers.AES.GCM.decrypt/2` reads the ciphertext header once instead of
  twice and allocates about 40% less memory per call.
- Decoding a ciphertext's tag no longer copies the ciphertext into a list.
  Decoding takes about the same time and memory for any size of ciphertext;
  before, a 256 MiB ciphertext took about 2 seconds and 4 GB of memory.
- Encoding tags of 128 bytes or more is about 15% faster. The encoded bytes
  are unchanged.
- Vaults keep their configuration in `:persistent_term` instead of an ETS
  table, so each call reads it without copying it, keys included, onto the
  caller's heap. Reading the configuration of a vault with 3 ciphers went from
  about 220 ns and 1.6 KB to 20 ns and 48 bytes, and from about 2.7 µs to
  40 ns with one process per scheduler reading at once. Reading and then
  decrypting a 256-byte value with 10 ciphers went from about 1.2 µs to
  0.6 µs.

### Removed

- The optional `jason` dependency.
- The `MyApp.Vault.Config` ETS table. The configuration of a vault is no
  longer in ETS. A vault erases its configuration in `terminate/2`; if the
  vault is killed without running it, calls keep using the last configuration
  instead of returning `Cloak.VaultNotStarted` until the vault starts again.
  Starting or stopping a vault makes the runtime scan every process once.
- The guides for upgrading from Cloak 0.6.x through 0.9.x.
- The internal fallback to `:crypto.block_encrypt/4` and
  `:crypto.block_decrypt/4` for OTP releases before 22, which Elixir 1.20
  cannot run on.
