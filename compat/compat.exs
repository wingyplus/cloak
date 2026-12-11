# Cross-version compatibility check for Cloak's tag encoding and ciphers.
#
# Run inside a Cloak checkout (any version), with:
#
#     mix run path/to/compat.exs write DIR
#     mix run path/to/compat.exs read DIR
#
# `write` uses the loaded Cloak to encode tags, encrypt payloads and decode
# malformed input, and saves the results to DIR. `read` loads DIR, written by
# the same or another Cloak version, and checks that the loaded Cloak decodes
# and decrypts every file to the expected value.
#
# compat/run.sh drives this between upstream and this checkout. Keep the
# syntax compatible with old Elixir versions, since it runs in both.

defmodule Cloak.Compat do
  alias Cloak.Tags.{Encoder, Decoder}

  @key Base.decode64!("nZqBx2TpKXU/c+SX54Ki65igNzqPO8JT8iUfUSkKV7g=")

  @tag_sizes Enum.to_list(0..300) ++ [65_535, 65_536, 65_537, 16_777_215, 16_777_216]

  @ciphers [
    {"aes_gcm_iv12", Cloak.Ciphers.AES.GCM, [tag: "AES.GCM.V1", key: @key, iv_length: 12]},
    {"aes_gcm_iv16", Cloak.Ciphers.AES.GCM, [tag: "AES.GCM.V1", key: @key, iv_length: 16]},
    {"aes_gcm_long_tag", Cloak.Ciphers.AES.GCM,
     [tag: String.duplicate("g", 300), key: @key, iv_length: 12]},
    {"aes_ctr", Cloak.Ciphers.AES.CTR, [tag: "AES.CTR.V1", key: @key]},
    {"aes_ctr_long_tag", Cloak.Ciphers.AES.CTR, [tag: String.duplicate("c", 300), key: @key]}
  ]

  def main(["write", dir]), do: write(dir)
  def main(["read", dir]), do: read(dir)

  def main(_) do
    IO.puts(:stderr, "usage: mix run compat.exs (write|read) DIR")
    System.halt(2)
  end

  ## Write

  defp write(dir) do
    File.mkdir_p!(dir)

    tags =
      for size <- @tag_sizes do
        tag = :crypto.strong_rand_bytes(size)
        remainder = :crypto.strong_rand_bytes(:rand.uniform(64) - 1)
        id = "tag_#{size}"
        File.write!(Path.join(dir, id <> ".tag"), tag)
        File.write!(Path.join(dir, id <> ".bin"), Encoder.encode(tag) <> remainder)
        %{id: id, tag_hash: hash(tag), remainder: remainder}
      end

    ciphers =
      for {name, cipher, opts} <- @ciphers,
          Code.ensure_loaded?(cipher),
          size <- plaintext_sizes() do
        plaintext = :crypto.strong_rand_bytes(size)
        {:ok, ciphertext} = cipher.encrypt(plaintext, opts)
        id = "#{name}_#{size}"
        File.write!(Path.join(dir, id <> ".bin"), ciphertext)
        %{id: id, cipher: name, plaintext_hash: hash(plaintext), plaintext_size: size}
      end

    malformed =
      Enum.map(malformed_inputs(), fn input -> %{input: input, outcome: decode_outcome(input)} end)

    manifest = %{
      writer: version_info(),
      tags: tags,
      ciphers: ciphers,
      malformed: malformed
    }

    File.write!(Path.join(dir, "manifest.etf"), :erlang.term_to_binary(manifest))

    IO.puts(
      "#{version_info()} wrote #{length(tags)} tag, #{length(ciphers)} ciphertext and " <>
        "#{length(malformed)} malformed-input cases to #{dir}"
    )
  end

  defp plaintext_sizes do
    base = [0, 5, 1_024, 1_048_576]
    if System.get_env("COMPAT_LARGE") in ["1", "true"], do: base ++ [268_435_456], else: base
  end

  # Inputs shorter than the tag header, truncated messages and random bytes.
  defp malformed_inputs do
    singles = for byte <- 0..255, do: <<byte>>

    random =
      Enum.flat_map(1..2_000, fn _ ->
        tag = :crypto.strong_rand_bytes(:rand.uniform(400) - 1)
        full = Encoder.encode(tag) <> :crypto.strong_rand_bytes(:rand.uniform(64) - 1)

        [
          :crypto.strong_rand_bytes(:rand.uniform(40) - 1),
          binary_part(full, 0, :rand.uniform(byte_size(full) + 1) - 1)
        ]
      end)

    [<<>>] ++ singles ++ random
  end

  ## Read

  defp read(dir) do
    manifest = dir |> Path.join("manifest.etf") |> File.read!() |> :erlang.binary_to_term()
    IO.puts("#{version_info()} reading files written by #{manifest.writer}")

    results = [
      check("tag decode", manifest.tags, fn c ->
        tag = File.read!(Path.join(dir, c.id <> ".tag"))
        encoded = File.read!(Path.join(dir, c.id <> ".bin"))

        hash(tag) == c.tag_hash and
          Decoder.decode(encoded) == %{tag: tag, remainder: c.remainder}
      end),
      check("tag encode is byte-identical", manifest.tags, fn c ->
        tag = File.read!(Path.join(dir, c.id <> ".tag"))
        encoded = File.read!(Path.join(dir, c.id <> ".bin"))
        Encoder.encode(tag) <> c.remainder == encoded
      end),
      check("decrypt", available_ciphers(manifest.ciphers), fn c ->
        {_, cipher, opts} = List.keyfind(@ciphers, c.cipher, 0)
        ciphertext = File.read!(Path.join(dir, c.id <> ".bin"))

        case cipher.can_decrypt?(ciphertext, opts) and cipher.decrypt(ciphertext, opts) do
          # AES.GCM in Cloak 1.1.4 and earlier returns {:ok, :error} when
          # authentication fails.
          {:ok, plaintext} when is_binary(plaintext) -> hash(plaintext) == c.plaintext_hash
          _ -> false
        end
      end),
      check_malformed(manifest.malformed)
    ]

    if Enum.all?(results) do
      IO.puts("COMPATIBLE")
    else
      IO.puts("INCOMPATIBLE")
      System.halt(1)
    end
  end

  # Ciphers removed from Cloak (AES.CTR, see CVE-2026-95105) cannot decrypt
  # data written by versions that still have them. Report those cases
  # instead of counting them as failures.
  defp available_ciphers(cases) do
    {available, missing} =
      Enum.split_with(cases, fn c ->
        {_, cipher, _} = List.keyfind(@ciphers, c.cipher, 0)
        Code.ensure_loaded?(cipher)
      end)

    missing
    |> Enum.group_by(fn c -> elem(List.keyfind(@ciphers, c.cipher, 0), 1) end)
    |> Enum.each(fn {cipher, cases} ->
      IO.puts("SKIP decrypt: #{length(cases)} cases, #{inspect(cipher)} is not in this version")
    end)

    available
  end

  defp check(name, cases, fun) do
    failures = Enum.reject(cases, fun)
    report(name, length(cases), failures, Enum.map(failures, & &1.id))
  end

  # Upstream raised MatchError on input shorter than 2 bytes; newer versions
  # return :error. Both mean "cannot decode", so count it separately rather
  # than as a failure.
  defp check_malformed(cases) do
    {failures, raised_vs_error} =
      Enum.reduce(cases, {[], 0}, fn c, {failures, raised_vs_error} ->
        mine = decode_outcome(c.input)

        cond do
          mine == c.outcome -> {failures, raised_vs_error}
          Enum.sort([mine, c.outcome]) == [:error, :raised] -> {failures, raised_vs_error + 1}
          true -> {[{c.input, c.outcome, mine} | failures], raised_vs_error}
        end
      end)

    if raised_vs_error > 0 do
      IO.puts(
        "     #{raised_vs_error} malformed inputs: one side raised, the other returned :error"
      )
    end

    report("decode of malformed input", length(cases), failures, failures)
  end

  defp report(name, count, [], _) do
    IO.puts("OK   #{name}: #{count} cases")
    true
  end

  defp report(name, count, failures, details) do
    IO.puts("FAIL #{name}: #{length(failures)} of #{count} cases")
    IO.inspect(Enum.take(details, 5), label: "     first failures", limit: 8)
    false
  end

  ## Helpers

  defp decode_outcome(input) do
    case Decoder.decode(input) do
      %{tag: tag, remainder: remainder} -> {:ok, tag, remainder}
      :error -> :error
    end
  rescue
    _ -> :raised
  end

  defp hash(binary), do: :crypto.hash(:sha256, binary)

  defp version_info do
    {rev, 0} = System.cmd("git", ["describe", "--always", "--dirty"], stderr_to_stdout: true)
    "Cloak #{Application.spec(:cloak, :vsn)} (#{String.trim(rev)}, Elixir #{System.version()})"
  rescue
    _ -> "Cloak #{Application.spec(:cloak, :vsn)} (Elixir #{System.version()})"
  end
end

Cloak.Compat.main(System.argv())
