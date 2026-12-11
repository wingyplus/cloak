defmodule Cloak.Tags.EncoderTest do
  import Cloak.Tags.Encoder
  use ExUnit.Case, async: true
  use ExUnitProperties

  doctest Cloak.Tags.Encoder

  describe "Cloak.Tags.Encoder/1" do
    test "when byte_size(tag) < 128 it returns a bitstring with the length as second byte" do
      assert encode(<<25, 13, 33, 41>>) == <<1, 4, 25, 13, 33, 41>>
    end

    test "when byte_size(tag) >= 128 it returns a bitstring with the length of value as multiple bytes" do
      tag = 1..4934 |> Enum.to_list() |> Enum.map(fn num -> <<num>> end) |> Enum.join()
      assert encode(tag) == <<1, 130, 19, 70>> <> tag
    end

    test "uses the minimal number of length bytes at every boundary" do
      for size <- [127, 128, 255, 256, 65_535, 65_536, 16_777_215, 16_777_216] do
        tag = :binary.copy(<<7>>, size)
        length_bytes = :binary.encode_unsigned(size)

        expected =
          if size < 128,
            do: <<1, size>> <> tag,
            else: <<1, 128 + byte_size(length_bytes)>> <> length_bytes <> tag

        assert encode(tag) == expected
      end
    end
  end

  describe "properties" do
    property "writes the length in short form or minimal long form, then the tag" do
      check all(tag <- tag()) do
        size = byte_size(tag)

        case encode(tag) do
          <<1, 0::1, length::7, value::binary>> ->
            assert size < 128
            assert length == size
            assert value == tag

          <<1, 1::1, length_bytes::7, rest::binary>> ->
            {length_field, value} = :erlang.split_binary(rest, length_bytes)
            assert size >= 128
            assert :binary.first(length_field) != 0
            assert :binary.decode_unsigned(length_field) == size
            assert value == tag
        end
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
end
