defmodule Cloak.Tags.DecoderTest do
  import Cloak.Tags.Decoder
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias Cloak.Tags.Encoder

  doctest Cloak.Tags.Decoder

  describe "Cloak.Tags.Encoder/1" do
    test "it returns a key_tag and remainder as a map" do
      assert decode(<<1, 4, 25, 13, 33, 41, 1, 2>>) == %{
               tag: <<25, 13, 33, 41>>,
               remainder: <<1, 2>>
             }
    end

    test "it can decode tags of arbitrary length" do
      tag = 1..4934 |> Enum.to_list() |> Enum.map(fn num -> <<num>> end) |> Enum.join()

      assert decode(<<1, 130, 19, 70>> <> tag <> <<20, 30, 12>>) == %{
               tag: tag,
               remainder: <<20, 30, 12>>
             }
    end

    test "it returns :error for messages shorter than the type and length bytes" do
      assert decode(<<>>) == :error

      for byte <- 0..255 do
        assert decode(<<byte>>) == :error
      end
    end

    test "it returns :error for malformed messages" do
      assert decode(<<1, 4, 25, 13>>) == :error
      assert decode(<<1, 130, 19>>) == :error
      assert decode(<<1, 130, 19, 70, 1, 2, 3>>) == :error
    end

    test "it decodes what Cloak.Tags.Encoder encodes" do
      for size <- [0, 1, 127, 128, 255, 256, 65_535, 65_536] do
        tag = :binary.copy(<<7>>, size)

        assert decode(Cloak.Tags.Encoder.encode(tag) <> "rest") == %{tag: tag, remainder: "rest"}
      end
    end
  end

  describe "properties" do
    property "decodes what the encoder encodes, followed by any remainder" do
      check all(tag <- tag(), remainder <- binary()) do
        assert decode(Encoder.encode(tag) <> remainder) == %{tag: tag, remainder: remainder}
      end
    end

    property "returns :error for every proper prefix of an encoded tag" do
      check all(
              tag <- tag(),
              encoded = Encoder.encode(tag),
              cut <- integer(0..(byte_size(encoded) - 1))
            ) do
        assert decode(binary_part(encoded, 0, cut)) == :error
      end
    end

    property "ignores the type byte and accepts non-minimal long-form lengths" do
      check all(
              type <- byte(),
              tag <- tag(),
              remainder <- binary(),
              leading_zeros <- integer(0..3)
            ) do
        length_field =
          :binary.copy(<<0>>, leading_zeros) <> :binary.encode_unsigned(byte_size(tag))

        message = <<type, 128 + byte_size(length_field)>> <> length_field <> tag <> remainder

        assert decode(message) == %{tag: tag, remainder: remainder}
      end
    end

    property "never raises, and a decoded message is header <> tag <> remainder" do
      check all(type <- byte(), length <- byte(), rest <- binary(max_length: 300)) do
        message = <<type, length>> <> rest

        case decode(message) do
          :error ->
            :ok

          %{tag: tag, remainder: remainder} ->
            header_size = byte_size(message) - byte_size(tag) - byte_size(remainder)

            assert binary_part(message, header_size, byte_size(message) - header_size) ==
                     tag <> remainder

            if length < 128 do
              assert header_size == 2
              assert length == byte_size(tag)
            else
              assert header_size == 2 + length - 128
              length_field = binary_part(message, 2, length - 128)
              assert :binary.decode_unsigned(length_field) == byte_size(tag)
            end
        end
      end
    end

    property "re-encoding a decoded message reproduces canonical input exactly" do
      check all(message <- decodable_message()) do
        %{tag: tag, remainder: remainder} = result = decode(message)
        reencoded = Encoder.encode(tag) <> remainder

        assert decode(reencoded) == result

        if canonical?(message, tag) do
          assert reencoded == message
        end
      end
    end

    property "returns :error or a result for arbitrary input" do
      check all(message <- binary()) do
        result = decode(message)
        assert result == :error or match?(%{tag: _, remainder: _}, result)
      end
    end
  end

  # Short-form and long-form tags, plus the sizes on each side of a change in
  # the number of length bytes, which random sizes would rarely hit.
  @boundary_sizes [127, 128, 255, 256, 257, 65_535, 65_536, 65_537]

  defp tag do
    one_of([
      binary(max_length: 127),
      binary(min_length: 128, max_length: 600),
      bind(member_of(@boundary_sizes), &binary(length: &1))
    ])
  end

  # Messages that decode, built without Cloak.Tags.Encoder: any type byte,
  # and lengths in short form, minimal long form or long form padded with
  # leading zero bytes.
  defp decodable_message do
    gen all(
          type <- one_of([constant(1), byte()]),
          tag <- tag(),
          remainder <- binary(),
          padded? <- boolean(),
          leading_zeros <- integer(1..3)
        ) do
      size = byte_size(tag)

      if size < 128 and not padded? do
        <<type, size>> <> tag <> remainder
      else
        zeros = if padded?, do: :binary.copy(<<0>>, leading_zeros), else: <<>>
        length_field = zeros <> :binary.encode_unsigned(size)
        <<type, 128 + byte_size(length_field)>> <> length_field <> tag <> remainder
      end
    end
  end

  # What Cloak.Tags.Encoder writes: type byte 1 and the shortest length field.
  defp canonical?(<<1, length, _rest::binary>>, _tag) when length < 128, do: true

  defp canonical?(<<1, length, rest::binary>>, tag) do
    {length_field, _} = :erlang.split_binary(rest, length - 128)
    byte_size(tag) >= 128 and :binary.first(length_field) != 0
  end

  defp canonical?(_message, _tag), do: false
end
