# Benchmarks where a vault keeps its configuration: :persistent_term, which
# Cloak.Vault uses, against the ETS table it used before (kept below as
# Old.VaultConfig, with the same table options it had).
#
# ETS copies the whole configuration, keys included, onto the caller's heap on
# every lookup; :persistent_term returns it without copying. Every vault call
# reads the configuration once, so this runs both the read alone and the read
# followed by a decrypt, with 1, 3 and 10 ciphers, from one process and from
# one process per scheduler.
#
# Run with: elixir bench/vault_config.exs

Mix.install([{:benchee, "~> 1.3"}])

for file <-
      ~w(cipher tags/encoder tags/decoder ciphers/aes_gcm
         exceptions/decryption_error exceptions/invalid_config
         exceptions/missing_cipher exceptions/vault_not_started vault) do
  Code.require_file("../lib/cloak/#{file}.ex", __DIR__)
end

Code.require_file("support/allocations.exs", __DIR__)

defmodule Old.VaultConfig do
  # Cloak.Vault.save_config/2 and read_config/1 before the move to
  # :persistent_term. The config saved here is the one Cloak.Vault prepares,
  # so both sides decrypt with the same lookup.
  def save_config(table_name, config) do
    if :ets.info(table_name) == :undefined do
      :ets.new(table_name, [:named_table, :protected])
    end

    :ets.insert(table_name, {:config, config})
  end

  def read_config(table_name) do
    case :ets.lookup(table_name, :config) do
      [{:config, config} | _] -> {:ok, config}
      [] -> {:error, Cloak.VaultNotStarted.exception(table_name)}
    end
  rescue
    ArgumentError ->
      {:error, Cloak.VaultNotStarted.exception(table_name)}
  end
end

alias Cloak.Ciphers.AES.GCM

# The ETS table is :protected, so its owner must outlive the benchmark: the
# Benchee runner process (this one) creates it.
setup = fn count ->
  ciphers =
    for i <- count..1//-1 do
      {:"v#{i}", {GCM, tag: "AES.GCM.V#{i}", key: :crypto.strong_rand_bytes(32)}}
    end

  name = :"bench_vault_config_#{count}"
  Cloak.Vault.save_config(name, vault: :bench, ciphers: ciphers)
  {:ok, config} = Cloak.Vault.read_config(name)
  Old.VaultConfig.save_config(name, config)

  # Encrypt with the newest key, so the decrypt work is the same for every
  # cipher count and only the size of the configuration changes.
  {:ok, ciphertext} = Cloak.Vault.encrypt(config, :crypto.strong_rand_bytes(256))
  {:ok, plaintext} = Cloak.Vault.decrypt(config, ciphertext)
  {:ok, old_config} = Old.VaultConfig.read_config(name)
  {:ok, ^plaintext} = Cloak.Vault.decrypt(old_config, ciphertext)

  {name, ciphertext}
end

inputs = %{
  "1 cipher" => setup.(1),
  "3 ciphers" => setup.(3),
  "10 ciphers" => setup.(10)
}

read = %{
  "ets" => fn {name, _ct} -> Old.VaultConfig.read_config(name) end,
  "persistent_term" => fn {name, _ct} -> Cloak.Vault.read_config(name) end
}

read_and_decrypt = %{
  "ets" => fn {name, ct} ->
    {:ok, config} = Old.VaultConfig.read_config(name)
    Cloak.Vault.decrypt(config, ct)
  end,
  "persistent_term" => fn {name, ct} ->
    {:ok, config} = Cloak.Vault.read_config(name)
    Cloak.Vault.decrypt(config, ct)
  end
}

schedulers = System.schedulers_online()

for {title, jobs} <- [
      {"Read config", read},
      {"Read config, then decrypt a 256-byte value", read_and_decrypt}
    ],
    parallel <- [1, schedulers] do
  Benchee.run(jobs,
    title: "#{title} (#{parallel} process#{if parallel > 1, do: "es"})",
    inputs: inputs,
    parallel: parallel,
    time: 2,
    warmup: 0.5,
    print: [configuration: false, fast_warning: false]
  )
end

IO.puts("\n*** Memory allocated by one config read (tprof) ***")

for {input, {name, _ct}} <- Enum.sort(inputs) do
  ets = Allocations.measure(fn -> Old.VaultConfig.read_config(name) end)
  pt = Allocations.measure(fn -> Cloak.Vault.read_config(name) end)

  IO.puts(
    "#{String.pad_trailing(input, 10)} ets: #{Allocations.format(ets)}, " <>
      "persistent_term: #{Allocations.format(pt)}"
  )
end
