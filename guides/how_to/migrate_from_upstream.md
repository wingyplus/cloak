# Migrate From Upstream Cloak

This fork of [Cloak](https://github.com/danielberkompas/cloak) starts from
upstream Cloak 1.1.4. Ciphertext written by `Cloak.Ciphers.AES.GCM` has the
same format in both: upstream can read what this fork writes and the other
way around, so you can switch without re-encrypting AES.GCM data.

The fork removes ciphers and settings, and changes how decryption failures
are reported. Read through the changes below before you switch.

| Change                                                                            | What you need to do                                               |
| --------------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| Requires Elixir 1.20 or later                                                     | Upgrade Elixir first                                              |
| `Cloak.Ciphers.AES.CTR` removed                                                   | Re-encrypt AES.CTR data with AES.GCM **before** switching         |
| `Cloak.Ciphers.Deprecated.AES.GCM` and `Cloak.Ciphers.Deprecated.AES.CTR` removed | Re-encrypt data from Cloak 0.6.x and earlier **before** switching |
| `:json_library` setting and `json_library/0` removed                              | Remove the setting from your vault configuration                  |
| AES.GCM reports tampered ciphertext as an error                                   | Check how you handle decryption errors                            |
| `cloak_ecto` is not supported yet                                                 | Stay on upstream Cloak if you use `cloak_ecto`                    |

## 1. Upgrade Elixir

The fork requires Elixir 1.20 or later. Mix refuses to compile it on older
versions.

## 2. Move off AES.CTR and the deprecated ciphers

`Cloak.Ciphers.AES.CTR` does not detect tampering: someone who can write to
your encrypted data and knows or guesses a stored value can replace it with
another value of the same length without the key
([CVE-2026-95105](https://cna.erlef.org/cves/CVE-2026-95105.html)). The fork
removes it, together with `Cloak.Ciphers.Deprecated.AES.GCM` and
`Cloak.Ciphers.Deprecated.AES.CTR`, which read ciphertext written by Cloak
0.6.x and earlier.

The fork cannot read data encrypted with any of these ciphers. While you are
still on upstream Cloak, re-encrypt that data with AES.GCM:

1. Make AES.GCM the first cipher in your vault, so that new data is encrypted
   with it. Keep the old cipher in the list, so existing data can still be
   decrypted:

        config :my_app, MyApp.Vault,
          ciphers: [
            default: {Cloak.Ciphers.AES.GCM, tag: "AES.GCM.V1", key: <<...>>, iv_length: 12},
            retired: {Cloak.Ciphers.AES.CTR, tag: "AES.CTR.V1", key: <<...>>}
          ]

2. Decrypt and re-encrypt every stored value. Each value is encrypted again
   with the first cipher in the list.

3. Remove the old cipher from the list.

If a vault in the fork still lists a removed cipher, it starts normally, but
decrypting any value that reaches that cipher raises `UndefinedFunctionError`.

## 3. Switch the dependency

The fork is not published on Hex. Depend on it from GitHub, preferably pinned
to a commit:

    {:cloak, github: "wingyplus/cloak", ref: "<commit>"}

## 4. Remove `:json_library`

Cloak never encodes JSON itself, so the fork removes the `:json_library`
vault setting and the `json_library/0` function that `use Cloak.Vault`
defined. A `:json_library` key left in your configuration is ignored; remove
it to avoid confusion.

## 5. Check how you handle decryption errors

In upstream Cloak, when `Cloak.Ciphers.AES.GCM` decrypts a value that was
tampered with, or was encrypted with a different key under the same tag, the
failure is reported as success. The fork reports it as an error:

| Call                              | Upstream                                   | Fork                           |
| --------------------------------- | ------------------------------------------ | ------------------------------ |
| `Cloak.Ciphers.AES.GCM.decrypt/2` | `{:ok, :error}`                            | `:error`                       |
| `MyApp.Vault.decrypt/1`           | `{:ok, :error}`                            | `:error`                       |
| `MyApp.Vault.decrypt!/1`          | returns the atom `:error` as the plaintext | raises `Cloak.DecryptionError` |

Code that matches `{:ok, plaintext}` keeps working for valid data. Make sure
that code calling `decrypt/1` also handles a bare `:error`, and that code
calling `decrypt!/1` can handle `Cloak.DecryptionError`.

Input shorter than two bytes is also treated as invalid ciphertext instead of
raising `MatchError`: `can_decrypt?/2` returns `false`, and `decrypt/2`
returns `:error`.

## `cloak_ecto`

`cloak_ecto` does not support the fork yet. It requires Cloak `~> 1.1.1` and
uses the `json_library/0` function that the fork removes. If your project uses
`cloak_ecto`, stay on upstream Cloak for now.

## Other changes

These need no action:

- Decoding a ciphertext no longer copies it. Upstream Cloak builds a list of
  every byte of the ciphertext to read its tag, which uses about 16 bytes of
  memory per byte of ciphertext: about 4 GB for a 256 MiB value.
- Encoding tags of 128 bytes or more is faster. The encoded bytes are the
  same.

## Checking compatibility

`compat/run.sh` in this repository downloads upstream Cloak and checks that
both versions can read the tags and ciphertexts the other writes:

    compat/run.sh
