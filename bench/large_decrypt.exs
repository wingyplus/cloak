# Decrypts ciphertexts of 200 MiB and more with Cloak.Ciphers.AES.GCM and
# upstream Cloak's (bench/support/upstream.exs), timing a few calls each and
# measuring how much memory one call allocates (with :tprof).
#
# Run with: elixir bench/large_decrypt.exs [MIB ...]
#
#     elixir bench/large_decrypt.exs              # 200, 256, 512 and 1024 MiB
#     elixir bench/large_decrypt.exs 300 400
#
# Upstream turns the whole ciphertext into a list, 16 bytes of heap per byte,
# twice per decrypt: about 8 GiB for 256 MiB. It only runs for sizes up to
# UPSTREAM_MAX_MIB (default 256) so the machine doesn't run out of memory.
#
#     UPSTREAM_MAX_MIB=0 elixir bench/large_decrypt.exs 1024   # new code only

for file <- ~w(cipher tags/encoder tags/decoder ciphers/aes_gcm) do
  Code.require_file("../lib/cloak/#{file}.ex", __DIR__)
end

Code.require_file("support/upstream.exs", __DIR__)
Code.require_file("support/allocations.exs", __DIR__)

alias Cloak.Ciphers.AES.GCM

sizes_mib =
  case System.argv() do
    [] -> [200, 256, 512, 1024]
    args -> Enum.map(args, &String.to_integer/1)
  end

upstream_max_mib = String.to_integer(System.get_env("UPSTREAM_MAX_MIB", "256"))

opts = [key: :crypto.strong_rand_bytes(32), tag: "AES.GCM.V1", iv_length: 12]
wrong_tag = Keyword.put(opts, :tag, "AES.GCM.V2")

# Median wall time of `runs` calls, in a fresh process each so one call's
# garbage doesn't slow the next.
time = fn fun, runs ->
  for _ <- 1..runs do
    task = Task.async(fn -> :timer.tc(fun) end)
    {microseconds, _} = Task.await(task, :infinity)
    microseconds
  end
  |> Enum.sort()
  |> Enum.at(div(runs, 2))
end

format_time = fn
  us when us >= 1_000_000 -> "#{Float.round(us / 1_000_000, 2)} s"
  us when us >= 1_000 -> "#{Float.round(us / 1_000, 1)} ms"
  0 -> "< 1 µs"
  us -> "#{us} µs"
end

IO.puts("size      impl      case       median time  memory")

for mib <- sizes_mib do
  plaintext = :crypto.strong_rand_bytes(mib * 1_048_576)
  {:ok, ciphertext} = GCM.encrypt(plaintext, opts)

  impls =
    if mib <= upstream_max_mib,
      do: [upstream: Upstream.AES.GCM, new: GCM],
      else: [new: GCM]

  for {impl, mod} <- impls,
      {label, call_opts, expected, runs} <- [
        {"decrypt", opts, {:ok, plaintext}, if(impl == :upstream, do: 3, else: 7)},
        {"wrong tag", wrong_tag, :error, if(impl == :upstream, do: 3, else: 101)}
      ] do
    ^expected = mod.decrypt(ciphertext, call_opts)
    median = time.(fn -> mod.decrypt(ciphertext, call_opts) end, runs)
    memory = Allocations.measure(fn -> mod.decrypt(ciphertext, call_opts) end)

    IO.puts(
      "#{String.pad_trailing("#{mib} MiB", 9)} #{String.pad_trailing(to_string(impl), 9)} " <>
        "#{String.pad_trailing(label, 10)} #{String.pad_trailing(format_time.(median), 12)} " <>
        Allocations.format(memory)
    )
  end

  if mib > upstream_max_mib do
    IO.puts(
      "#{String.pad_trailing("#{mib} MiB", 9)} upstream  skipped (UPSTREAM_MAX_MIB=#{upstream_max_mib})"
    )
  end
end
