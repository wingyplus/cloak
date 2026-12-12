# Measures how much heap memory one call allocates with :tprof's call_memory
# mode (OTP 27+). Unlike Benchee's memory measurement, it counts everything
# the process allocates, including large lists built by BIFs such as the
# `:binary.bin_to_list/1` call in upstream's tag decoder, and attributes the
# allocation to the function that made it. Binaries larger than 64 bytes live
# outside the process heap and are not counted.
#
# Tracing slows every call down, so use Benchee, not this, for timings.
defmodule Allocations do
  # Returns {total_bytes, {top_function, its_bytes}}.
  def measure(fun) do
    {_result, {:call_memory, rows}} =
      :tprof.profile(fun, %{type: :call_memory, report: :return})

    per_function =
      for {module, function, arity, per_process} <- rows do
        {"#{inspect(module)}.#{function}/#{arity}",
         Enum.sum(for {_pid, _calls, words} <- per_process, do: words) * word_size()}
      end

    total = per_function |> Enum.map(&elem(&1, 1)) |> Enum.sum()
    top = Enum.max_by(per_function, &elem(&1, 1), fn -> {"-", 0} end)
    {total, top}
  end

  def format({total, {function, bytes}}) do
    "#{bytes(total)} (most in #{function}: #{bytes(bytes)})"
  end

  def bytes(b) when b >= 1_073_741_824, do: "#{Float.round(b / 1_073_741_824, 2)} GiB"
  def bytes(b) when b >= 1_048_576, do: "#{Float.round(b / 1_048_576, 1)} MiB"
  def bytes(b) when b >= 10_240, do: "#{Float.round(b / 1024, 1)} KiB"
  def bytes(b), do: "#{b} B"

  defp word_size, do: :erlang.system_info(:wordsize)
end
