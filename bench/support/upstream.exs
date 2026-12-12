# Upstream Cloak's AES.GCM cipher, tag encoder/decoder and vault cipher lookup,
# copied from danielberkompas/cloak master (9a3d10c) and renamed to
# Upstream.* so they can be loaded next to this repository's modules.
#
# Only what the benchmarks call is kept. `Cloak.Crypto` is reduced to the
# OTP 22+ branch that runs on any OTP this repository supports.

defmodule Upstream.Tags.Encoder do
  @reserved <<1>>
  @byte_length 256
  @half_byte 128

  def encode(value) when byte_size(value) >= @half_byte do
    value |> byte_size() |> to_bitstring() |> encode(value)
  end

  def encode(value), do: @reserved <> <<byte_size(value)>> <> value

  def encode(bitstring, value) do
    @reserved <> <<@half_byte + byte_size(bitstring)>> <> bitstring <> value
  end

  defp to_bitstring(decimal) do
    decimal |> convert([]) |> Enum.map(fn num -> <<num>> end) |> Enum.join()
  end

  defp convert(0, list), do: list
  defp convert(d, list), do: convert(div(d, @byte_length), [rem(d, @byte_length) | list])
end

defmodule Upstream.Tags.Decoder do
  @offset 2
  @byte_length 256
  @half_byte 128

  def decode(message) do
    length = tag_length(message)

    case message do
      <<tlv::binary-size(^length), remainder::binary>> -> %{tag: tag(tlv), remainder: remainder}
      _other -> :error
    end
  end

  # Upstream converts the whole message to a list here, which costs 16 bytes
  # of heap per ciphertext byte.
  defp tag_length(message) do
    <<_type::size(8), len::size(8), rest::binary>> = message
    tag_length(len, :binary.bin_to_list(rest))
  end

  defp tag_length(num, list) when num >= @half_byte do
    @offset + num - @half_byte + value_bytes(list, num - @half_byte)
  end

  defp tag_length(num, _list), do: @offset + num

  defp tag(<<_type::size(8), len::size(8), rest::binary>>) when len >= @half_byte do
    size = len - @half_byte
    <<_value_bytes::binary-size(^size), tag::binary>> = rest
    tag
  end

  defp tag(<<_type::size(8), _len::size(8), tag::binary>>), do: tag

  defp value_bytes(list, num_bytes) do
    list
    |> Enum.take(num_bytes)
    |> Enum.reduce(0, fn value, acc -> acc * @byte_length + value end)
  end
end

defmodule Upstream.Crypto do
  def strong_rand_bytes(num), do: :crypto.strong_rand_bytes(num)

  def encrypt_one_time_aead(cipher, key, iv, aad, plaintext) do
    :crypto.crypto_one_time_aead(cipher, key, iv, plaintext, aad, true)
  end

  def decrypt_one_time_aead(cipher, key, iv, aad, ciphertext, ciphertag) do
    :crypto.crypto_one_time_aead(cipher, key, iv, ciphertext, aad, ciphertag, false)
  end
end

defmodule Upstream.AES.GCM do
  alias Upstream.Crypto
  alias Upstream.Tags.{Decoder, Encoder}

  @aad "AES256GCM"
  @default_iv_length 16
  @cipher :aes_256_gcm

  def encrypt(plaintext, opts) do
    key = Keyword.fetch!(opts, :key)
    tag = Keyword.fetch!(opts, :tag)
    iv_length = Keyword.get(opts, :iv_length, @default_iv_length)
    iv = Crypto.strong_rand_bytes(iv_length)
    {ciphertext, ciphertag} = Crypto.encrypt_one_time_aead(@cipher, key, iv, @aad, plaintext)

    {:ok, Encoder.encode(tag) <> iv <> ciphertag <> ciphertext}
  end

  def decrypt(ciphertext, opts) do
    if can_decrypt?(ciphertext, opts) do
      key = Keyword.fetch!(opts, :key)
      iv_length = Keyword.get(opts, :iv_length, @default_iv_length)

      %{remainder: <<iv::binary-size(^iv_length), ciphertag::binary-16, ciphertext::binary>>} =
        Decoder.decode(ciphertext)

      plaintext = Crypto.decrypt_one_time_aead(@cipher, key, iv, @aad, ciphertext, ciphertag)
      {:ok, plaintext}
    else
      :error
    end
  end

  def can_decrypt?(ciphertext, opts) do
    tag = Keyword.fetch!(opts, :tag)
    iv_length = Keyword.get(opts, :iv_length, @default_iv_length)

    case Decoder.decode(ciphertext) do
      %{
        tag: ^tag,
        remainder: <<_iv::binary-size(^iv_length), _ciphertag::binary-16, _ciphertext::binary>>
      } ->
        true

      _other ->
        false
    end
  end
end

defmodule Upstream.Vault do
  # Upstream's Cloak.Vault.decrypt/2: ask every cipher in turn.
  def decrypt(config, ciphertext) do
    case Enum.find(config[:ciphers], fn {_label, {module, opts}} ->
           module.can_decrypt?(ciphertext, opts)
         end) do
      nil -> {:error, :missing_cipher}
      {_label, {module, opts}} -> module.decrypt(ciphertext, opts)
    end
  end
end
