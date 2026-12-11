defmodule Cloak.DecryptionError do
  @moduledoc """
  Indicates that a cipher could decrypt a ciphertext's format but not the
  ciphertext itself, for example because it was tampered with or was
  encrypted with a different key.
  """
  defexception [:message, :vault]

  def exception(opts) do
    vault = Keyword.get(opts, :vault)

    %__MODULE__{
      vault: vault,
      message: "Could not decrypt ciphertext with vault #{inspect(vault)}"
    }
  end
end
