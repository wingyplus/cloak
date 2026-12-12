# Benchmarks how Cloak.Vault finds the cipher to decrypt with, against
# upstream Cloak's lookup (kept in bench/support/upstream.exs as
# Upstream.Vault), which asks every cipher with can_decrypt?/2.
#
# Ciphers are listed newest first, as after a key rotation. "newest key"
# decrypts a value written with the first cipher, "oldest key" one written
# with the last, which upstream reaches only after asking all the others.
#
# Run with: elixir bench/vault.exs

Mix.install([{:benchee, "~> 1.3"}])

for file <-
      ~w(cipher tags/encoder tags/decoder ciphers/aes_gcm
         exceptions/decryption_error exceptions/invalid_config
         exceptions/missing_cipher exceptions/vault_not_started vault) do
  Code.require_file("../lib/cloak/#{file}.ex", __DIR__)
end

Code.require_file("support/upstream.exs", __DIR__)
Code.require_file("support/allocations.exs", __DIR__)

alias Cloak.Ciphers.AES.GCM

setup = fn count, position ->
  keys =
    for i <- count..1//-1 do
      {:"v#{i}", [tag: "AES.GCM.V#{i}", key: :crypto.strong_rand_bytes(32), iv_length: 12]}
    end

  {_label, cipher_opts} = if position == :newest, do: hd(keys), else: List.last(keys)
  {:ok, ciphertext} = GCM.encrypt(:crypto.strong_rand_bytes(256), cipher_opts)

  # Save the config the way a running vault does, so Cloak.Vault.decrypt/2
  # sees whatever save_config/2 prepares.
  table = :"bench_vault_#{count}_#{position}"
  Cloak.Vault.save_config(table, vault: :bench, ciphers: for({l, o} <- keys, do: {l, {GCM, o}}))
  config = Cloak.Vault.read_config!(table)
  upstream_config = [ciphers: for({l, o} <- keys, do: {l, {Upstream.AES.GCM, o}})]

  {:ok, plaintext} = Cloak.Vault.decrypt(config, ciphertext)
  {:ok, ^plaintext} = Upstream.Vault.decrypt(upstream_config, ciphertext)

  {config, upstream_config, ciphertext}
end

inputs = %{
  "1 cipher" => setup.(1, :newest),
  "3 ciphers, newest key" => setup.(3, :newest),
  "3 ciphers, oldest key" => setup.(3, :oldest),
  "10 ciphers, newest key" => setup.(10, :newest),
  "10 ciphers, oldest key" => setup.(10, :oldest)
}

Benchee.run(
  %{
    "upstream" => fn {_, upstream_config, ct} -> Upstream.Vault.decrypt(upstream_config, ct) end,
    "new" => fn {config, _, ct} -> Cloak.Vault.decrypt(config, ct) end
  },
  title: "Vault decrypt (256-byte value)",
  inputs: inputs,
  time: 2,
  warmup: 0.5,
  print: [configuration: false, fast_warning: false]
)

IO.puts("\n*** Memory allocated by one call (tprof) ***")

for {name, {config, upstream_config, ct}} <- Enum.sort(inputs) do
  upstream = Allocations.measure(fn -> Upstream.Vault.decrypt(upstream_config, ct) end)
  new = Allocations.measure(fn -> Cloak.Vault.decrypt(config, ct) end)

  IO.puts(
    "#{String.pad_trailing(name, 23)} upstream: #{Allocations.format(upstream)}, " <>
      "new: #{Allocations.format(new)}"
  )
end
