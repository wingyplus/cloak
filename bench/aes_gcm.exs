# Benchmarks Cloak.Ciphers.AES.GCM against upstream Cloak's (kept in
# bench/support/upstream.exs as Upstream.AES.GCM): encrypt, decrypt, and
# decrypt with a tag that belongs to another cipher, from 32 B to 64 MiB.
#
# Both sides use `iv_length: 12` so they write the same format, and each
# decrypts the other's output before anything is timed.
#
# Run with: elixir bench/aes_gcm.exs
#
# Upstream needs about 2 GiB of heap to decrypt the 64 MiB input. For larger
# ciphertexts, use bench/large_decrypt.exs.

Mix.install([{:benchee, "~> 1.3"}])

for file <- ~w(cipher tags/encoder tags/decoder ciphers/aes_gcm) do
  Code.require_file("../lib/cloak/#{file}.ex", __DIR__)
end

Code.require_file("support/upstream.exs", __DIR__)
Code.require_file("support/allocations.exs", __DIR__)

alias Cloak.Ciphers.AES.GCM

opts = [key: :crypto.strong_rand_bytes(32), tag: "AES.GCM.V1", iv_length: 12]
wrong_tag = Keyword.put(opts, :tag, "AES.GCM.V2")

sizes = [
  {"32 B", 32},
  {"1 KiB", 1_024},
  {"64 KiB", 65_536},
  {"1 MiB", 1_048_576},
  {"10 MiB", 10_485_760},
  {"16 MiB", 16_777_216},
  {"32 MiB", 33_554_432},
  {"64 MiB", 67_108_864}
]

inputs =
  for {name, size} <- sizes, into: %{} do
    plaintext = :crypto.strong_rand_bytes(size)
    {:ok, ciphertext} = GCM.encrypt(plaintext, opts)
    {:ok, upstream_ciphertext} = Upstream.AES.GCM.encrypt(plaintext, opts)

    {:ok, ^plaintext} = GCM.decrypt(upstream_ciphertext, opts)
    {:ok, ^plaintext} = Upstream.AES.GCM.decrypt(ciphertext, opts)
    :error = GCM.decrypt(ciphertext, wrong_tag)
    :error = Upstream.AES.GCM.decrypt(ciphertext, wrong_tag)

    {name, {plaintext, ciphertext}}
  end

run = fn title, jobs ->
  Benchee.run(jobs,
    title: title,
    inputs: inputs,
    time: 2,
    warmup: 0.5,
    print: [configuration: false, fast_warning: false]
  )
end

run.("Encrypt", %{
  "upstream" => fn {plaintext, _} -> Upstream.AES.GCM.encrypt(plaintext, opts) end,
  "new" => fn {plaintext, _} -> GCM.encrypt(plaintext, opts) end
})

run.("Decrypt", %{
  "upstream" => fn {_, ciphertext} -> Upstream.AES.GCM.decrypt(ciphertext, opts) end,
  "new" => fn {_, ciphertext} -> GCM.decrypt(ciphertext, opts) end
})

run.("Decrypt with a wrong tag", %{
  "upstream" => fn {_, ciphertext} -> Upstream.AES.GCM.decrypt(ciphertext, wrong_tag) end,
  "new" => fn {_, ciphertext} -> GCM.decrypt(ciphertext, wrong_tag) end
})

IO.puts("\n*** Memory allocated by one call (tprof) ***")

for {label, call_opts} <- [{"decrypt", opts}, {"wrong tag", wrong_tag}],
    {name, _} <- sizes,
    {impl, mod} <- [upstream: Upstream.AES.GCM, new: GCM] do
  {_, ciphertext} = inputs[name]
  measurement = Allocations.measure(fn -> mod.decrypt(ciphertext, call_opts) end)

  IO.puts(
    "#{String.pad_trailing(label, 10)} #{String.pad_trailing(name, 7)} " <>
      "#{String.pad_trailing(to_string(impl), 9)} #{Allocations.format(measurement)}"
  )
end
