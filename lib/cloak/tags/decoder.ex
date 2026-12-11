defmodule Cloak.Tags.Decoder do
  # A decoder that will let us read tags specified in the Format specified by
  # the `Cloak.Tags.Encoder`
  #
  # This scheme follows a Type, Length, Value triplet and is based on DER
  # encoding for certificates https://en.wikipedia.org/wiki/X.690#DER_encoding
  #
  # It returns a map containing the tag and the remainder of the binary
  # which we can use to decode the ciphertext.

  # Exclude this module from public documentation as it should only be used
  # internally by Cloak
  @moduledoc false

  # Short form: the high bit of the length byte is 0 and the remaining 7 bits
  # are the tag length.
  #
  # Long form: the high bit of the length byte is 1 and the remaining 7 bits
  # are the number of bytes holding the big-endian tag length.
  #
  # Everything is matched directly on the binary, so the remainder is a
  # sub-binary of the message and the (possibly very large) ciphertext is
  # never copied or converted to a list.
  def decode(<<_type, 0::1, length::7, tag::binary-size(length), remainder::binary>>) do
    %{tag: tag, remainder: remainder}
  end

  def decode(
        <<_type, 1::1, length_bytes::7, length::big-unsigned-integer-unit(8)-size(length_bytes),
          tag::binary-size(length), remainder::binary>>
      ) do
    %{tag: tag, remainder: remainder}
  end

  def decode(_message), do: :error
end
