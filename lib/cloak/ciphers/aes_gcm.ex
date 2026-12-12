defmodule Cloak.Ciphers.AES.GCM do
  @moduledoc """
  A `Cloak.Cipher` which encrypts values with the AES cipher in GCM (block) mode.
  Internally relies on Erlang's `:crypto.crypto_one_time_aead/6,7`.

  The IV is 12 bytes unless you set the `:iv_length` option. The length is
  not stored in the ciphertext, so decrypting needs the same `:iv_length` that
  encrypting used.
  """

  @behaviour Cloak.Cipher

  alias Cloak.Tags.{Encoder, Decoder}

  @aad "AES256GCM"
  @default_iv_length 12
  @cipher :aes_256_gcm

  @doc """
  Callback implementation for `Cloak.Cipher`. Encrypts a value using
  AES in GCM mode.

  Generates a random IV for every encryption, and prepends the key tag, IV,
  and ciphertag to the beginning of the ciphertext. The format can be
  diagrammed like this:

      +----------------------------------------------------------+----------------------+
      |                          HEADER                          |         BODY         |
      +-------------------+---------------+----------------------+----------------------+
      | Key Tag (n bytes) | IV (n bytes)  | Ciphertag (16 bytes) | Ciphertext (n bytes) |
      +-------------------+---------------+----------------------+----------------------+
      |                   |_________________________________
      |                                                     |
      +---------------+-----------------+-------------------+
      | Type (1 byte) | Length (1 byte) | Key Tag (n bytes) |
      +---------------+-----------------+-------------------+

  The `Key Tag` component of the header breaks down into a `Type`, `Length`,
  and `Value` triplet for easy decoding.

  **Important**: Because a random IV is used for every encryption, `encrypt/2`
  will not produce the same ciphertext twice for the same value.
  """
  @impl true
  def encrypt(plaintext, opts) do
    key = Keyword.fetch!(opts, :key)
    tag = Keyword.fetch!(opts, :tag)
    iv_length = Keyword.get(opts, :iv_length, @default_iv_length)
    iv = :crypto.strong_rand_bytes(iv_length)

    {ciphertext, ciphertag} =
      :crypto.crypto_one_time_aead(@cipher, key, iv, plaintext, @aad, true)

    {:ok, Encoder.encode(tag) <> iv <> ciphertag <> ciphertext}
  end

  @doc """
  Callback implementation for `Cloak.Cipher`. Decrypts a value
  encrypted with AES in GCM mode.
  """
  @impl true
  def decrypt(ciphertext, opts) do
    tag = Keyword.fetch!(opts, :tag)
    iv_length = Keyword.get(opts, :iv_length, @default_iv_length)

    # Decode the header once. The tag is checked before the remainder is split,
    # so a ciphertext for another cipher is rejected without building the IV,
    # ciphertag and body sub-binaries.
    case Decoder.decode(ciphertext) do
      %{tag: ^tag, remainder: remainder} ->
        case remainder do
          <<iv::binary-size(^iv_length), ciphertag::binary-16, ciphertext::binary>> ->
            key = Keyword.fetch!(opts, :key)
            decrypt_aead(key, iv, ciphertext, ciphertag)

          _too_short ->
            :error
        end

      _other ->
        :error
    end
  end

  defp decrypt_aead(key, iv, ciphertext, ciphertag) do
    case :crypto.crypto_one_time_aead(@cipher, key, iv, ciphertext, @aad, ciphertag, false) do
      plaintext when is_binary(plaintext) -> {:ok, plaintext}
      :error -> :error
    end
  end

  @doc """
  Callback implementation for `Cloak.Cipher`. Determines whether this module
  can decrypt the given ciphertext.
  """
  @impl true
  def can_decrypt?(ciphertext, opts) do
    tag = Keyword.fetch!(opts, :tag)
    iv_length = Keyword.get(opts, :iv_length, @default_iv_length)

    case Decoder.decode(ciphertext) do
      %{tag: ^tag, remainder: remainder} ->
        byte_size(remainder) >= iv_length + 16

      _other ->
        false
    end
  end
end
