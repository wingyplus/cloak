defmodule Cloak.Tags.DecoderTest do
  import Cloak.Tags.Decoder
  use ExUnit.Case, async: true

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
end
