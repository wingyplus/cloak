defmodule Cloak.Crypto do
  @moduledoc false
  # Thin wrappers around Erlang's `:crypto` API.

  @doc """
  Alias for `:crypto.strong_rand_bytes/1`.
  """
  def strong_rand_bytes(num) do
    :crypto.strong_rand_bytes(num)
  end

  @doc """
  Alias for `:crypto.crypto_one_time_aead/6` with `EncFlag` set to `true`.
  """
  def encrypt_one_time_aead(cipher, key, iv, aad, plaintext) do
    :crypto.crypto_one_time_aead(cipher, key, iv, plaintext, aad, true)
  end

  @doc """
  Alias for `:crypto.crypto_one_time_aead/7` with `EncFlag` set to `false`.
  """
  def decrypt_one_time_aead(cipher, key, iv, aad, ciphertext, ciphertag) do
    :crypto.crypto_one_time_aead(cipher, key, iv, ciphertext, aad, ciphertag, false)
  end
end
