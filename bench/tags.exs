# Benchmarks Cloak.Tags.Encoder / Cloak.Tags.Decoder against the previous
# implementations (kept below as Old.*).
#
# Run with: elixir bench/tags.exs

Mix.install([{:benchee, "~> 1.3"}])

Code.require_file("../lib/cloak/tags/encoder.ex", __DIR__)
Code.require_file("../lib/cloak/tags/decoder.ex", __DIR__)

defmodule Old.Encoder do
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

defmodule Old.Decoder do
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

short_tag = "AES.GCM.V1"
long_tag = :binary.copy("t", 300)

for {old, new} <- [
      {Old.Encoder.encode(short_tag), Cloak.Tags.Encoder.encode(short_tag)},
      {Old.Encoder.encode(long_tag), Cloak.Tags.Encoder.encode(long_tag)}
    ] do
  old == new || raise "encoder output mismatch"
end

Benchee.run(
  %{
    "old" => fn tag -> Old.Encoder.encode(tag) end,
    "new" => fn tag -> Cloak.Tags.Encoder.encode(tag) end
  },
  title: "Encoder",
  inputs: %{"short tag (10 B)" => short_tag, "long tag (300 B)" => long_tag},
  time: 3,
  print: [fast_warning: false]
)

payload = fn size -> Cloak.Tags.Encoder.encode(short_tag) <> :rand.bytes(size) end

decoder_inputs = %{
  "1 KB" => payload.(1_024),
  "1 MB" => payload.(1_048_576),
  "10 MB" => payload.(10_485_760),
  "256 MiB" => payload.(268_435_456),
  "long tag + 1 MB" => Cloak.Tags.Encoder.encode(long_tag) <> :rand.bytes(1_048_576)
}

for {_, msg} <- decoder_inputs do
  Old.Decoder.decode(msg) == Cloak.Tags.Decoder.decode(msg) || raise "decoder output mismatch"
end

Benchee.run(
  %{
    "old" => fn msg -> Old.Decoder.decode(msg) end,
    "new" => fn msg -> Cloak.Tags.Decoder.decode(msg) end
  },
  title: "Decoder",
  inputs: decoder_inputs,
  time: 3,
  print: [fast_warning: false]
)

# Benchee's memory measurement misses the list built by `:binary.bin_to_list/1`
# in the old decoder, so measure the peak heap size of a fresh process
# through GC tracing instead. When no GC is triggered, the call fit in the
# initial heap, so report the size of the result instead.
defmodule PeakHeap do
  def measure(fun) do
    parent = self()

    spawn(fn ->
      :erlang.trace(self(), true, [:garbage_collection, {:tracer, parent}])
      result = fun.()
      send(parent, {:done, :erts_debug.size(result)})
    end)

    collect(nil)
  end

  defp collect(peak) do
    receive do
      {:trace, _, event, info} when event in [:gc_minor_end, :gc_major_end] ->
        collect(max(peak || 0, info[:heap_size] + info[:old_heap_size] + info[:mbuf_size]))

      {:trace, _, _, _} ->
        collect(peak)

      {:done, result_words} ->
        if peak, do: {:peak_heap, words(peak)}, else: {:no_gc, words(result_words)}
    end
  end

  defp words(n), do: n * :erlang.system_info(:wordsize)
end

format = fn
  {:peak_heap, bytes} -> "peak heap #{Float.round(bytes / 1_048_576, 2)} MB"
  {:no_gc, bytes} -> "no GC triggered, result #{bytes} B"
end

IO.puts("\n*** Decoder memory ***")

for {name, msg} <- Enum.sort_by(decoder_inputs, fn {_, msg} -> byte_size(msg) end),
    {impl, mod} <- [old: Old.Decoder, new: Cloak.Tags.Decoder] do
  measurement = PeakHeap.measure(fn -> mod.decode(msg) end)
  IO.puts("#{String.pad_trailing(name, 16)} #{impl}: #{format.(measurement)}")
end
