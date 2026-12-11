defmodule Cloak.Tags.Encoder do
  # An encoder that allows us to specify tags of arbitrary length.
  #
  # This scheme follows a Type, Length, Value triplet and is based on DER
  # encoding for certificates. https://en.wikipedia.org/wiki/X.690#DER_encoding
  #
  # If the value field (tag) is less than 128 bytes, the Length field only
  # requires 1 byte.
  #
  # If the Value field contains more than 127 bytes, bit 7 of the Length field
  # is one (1) and the remaining bits identify the number of bytes needed to
  # contain the length.
  #
  # Examples are shown in the following illustration.
  #
  #     +---+---+---+---+---+---+---+---+----------------+
  #     | 0 | 0 | 1 | 1 | 0 | 1 | 0 | 0 | 52 value bytes |
  #     +---+---+---+---+---+---+---+---+----------------+
  #     <===   Length Bytes == 52  ====>
  #
  #
  #     +---+---+---+---+---+---+---+---++---+---+---+---+---+---+---+---++---+---+---+---+---+---+---+---+------------------+
  #     | 1 | 0 | 0 | 0 | 0 | 0 | 1 | 0 || 0 | 0 | 0 | 1 | 0 | 0 | 1 | 1 || 0 | 1 | 0 | 0 | 0 | 1 | 1 | 0 | 4934 value bytes |
  #     +---+---+---+---+---+---+---+---++---+---+---+---+---+---+---+---++---+---+---+---+---+---+---+---+------------------+
  #     <===   Length Bytes == 2  ====>   <=====         Number of Value Bytes == 4934              =====>
  #
  # We reserve the first byte for potential use in the future, as it represents
  # the tag in the TLV triplet.

  # Exclude this module from public documentation as it should only be used
  # internally by Cloak
  @moduledoc false

  @reserved 1
  @half_byte 128

  def encode(value) when byte_size(value) < @half_byte do
    <<@reserved, byte_size(value), value::binary>>
  end

  # Lengths that fit in 1, 2 or 3 bytes are written directly as fixed-width
  # integers, which avoids building an intermediate binary for them.
  def encode(value) when byte_size(value) < 0x100 do
    <<@reserved, @half_byte + 1, byte_size(value), value::binary>>
  end

  def encode(value) when byte_size(value) < 0x10000 do
    <<@reserved, @half_byte + 2, byte_size(value)::16, value::binary>>
  end

  def encode(value) when byte_size(value) < 0x1000000 do
    <<@reserved, @half_byte + 3, byte_size(value)::24, value::binary>>
  end

  def encode(value) do
    value |> byte_size() |> :binary.encode_unsigned() |> encode(value)
  end

  def encode(length_bytes, value) do
    <<@reserved, @half_byte + byte_size(length_bytes), length_bytes::binary, value::binary>>
  end
end
