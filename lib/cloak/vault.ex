defmodule Cloak.Vault do
  @moduledoc """
  Encrypts and decrypts data, using a configured cipher.

  ## Create Your Vault

  Define a module in your application that uses `Cloak.Vault`.

      defmodule MyApp.Vault do
        use Cloak.Vault, otp_app: :my_app
      end

  ## Configuration

  The `:otp_app` option should point to an OTP application that has the vault
  configuration.

  For example, the vault:

      defmodule MyApp.Vault do
        use Cloak.Vault, otp_app: :my_app
      end

  Could be configured with Mix configuration like so:

      config :my_app, MyApp.Vault,
        ciphers: [
          default: {Cloak.Ciphers.AES.GCM, tag: "AES.GCM.V1", key: <<...>>}
        ]

  The configuration options are:

  - :ciphers: a list of `Cloak.Cipher` modules the following format:

          {:label, {CipherModule, opts}}

    **The first configured cipher in the list is the default for encrypting
    all new data, regardless of its label.** This behaviour can be overridden
    on a field-by-field basis.

    The `opts` are specific to each cipher module. Check their
    codumentation for what each cipher requires.

      - `Cloak.Ciphers.AES.GCM`

  ### Runtime Configuration

  Because Vaults are GenServers, they can be configured at runtime using the
  `init/1` callback. This allows you to easily fetch values like environment
  variables in a reliable way.

  The configuration from the `:otp_app` is passed as the first argument to the
  callback, allowing you to append to or change it at will.

      defmodule MyApp.Vault do
        use Cloak.Vault, otp_app: :my_app

        @impl GenServer
        def init(config) do
          config =
            Keyword.put(config, :ciphers, [
              default: {Cloak.Ciphers.AES.GCM, tag: "AES.GCM.V1", key: decode_env!("CLOAK_KEY")}
            ])

          {:ok, config}
        end

        defp decode_env!(var) do
          var
          |> System.get_env()
          |> Base.decode64!()
        end
      end

  You can also pass configuration to vaults via `start_link/1`:

      MyApp.Vault.start_link(ciphers: [
        default: {Cloak.Ciphers.AES.GCM, tag: "AES.GCM.V1", key: key}
      ])

  ## Supervision

  Because Vaults are `GenServer`s, you'll need to add your vault to your
  supervision tree in `application.ex` or whichever supervisor you prefer.

      children = [
        MyApp.Vault
      ]

  If you want to pass in configuration values at runtime, you can do so:

      children = [
        {MyApp.Vault, ciphers: [...]}
      ]

  ## Usage

  You can use the vault directly by calling its functions.

      MyApp.Vault.encrypt("plaintext")
      # => {:ok, <<...>>}

      MyApp.Vault.decrypt(ciphertext)
      # => {:ok, "plaintext"}

  See the documented callbacks below for the functions you can call.

  ### Performance Notes

  Vaults are not bottlenecks. They simply store configuration in
  `:persistent_term`, under a key named after the Vault. All encryption and
  decryption is performed in your local process, reading the configuration
  without copying it.

  Starting or stopping a vault, or a hot code upgrade, updates that persistent
  term, which makes the runtime scan every process. Vaults are meant to start
  once and keep running, so this cost is paid rarely.

  The configuration is erased when the vault stops through `terminate/2`. If
  the vault is killed without running `terminate/2`, for example with
  `Process.exit(pid, :kill)`, the last configuration stays readable until the
  vault starts again.
  """

  @type plaintext :: binary
  @type ciphertext :: binary
  @type label :: atom

  @doc """
  Encrypts a binary using the first configured cipher in the vault's
  configured `:ciphers` list.
  """
  @callback encrypt(plaintext) :: {:ok, ciphertext} | {:error, Exception.t()}

  @doc """
  Like `encrypt/1`, but raises any errors.
  """
  @callback encrypt!(plaintext) :: ciphertext | no_return

  @doc """
  Encrypts a binary using the vault's configured cipher with the
  corresponding label.
  """
  @callback encrypt(plaintext, label) :: {:ok, ciphertext} | {:error, Exception.t()}

  @doc """
  Like `encrypt/2`, but raises any errors.
  """
  @callback encrypt!(plaintext, label) :: ciphertext | no_return

  @doc """
  Decrypts a binary with the configured cipher that generated the binary.
  Automatically detects which cipher to use, based on the ciphertext.
  """
  @callback decrypt(ciphertext) :: {:ok, plaintext} | {:error, Exception.t()}

  @doc """
  Like `decrypt/1`, but raises any errors.
  """
  @callback decrypt!(ciphertext) :: plaintext | no_return

  defmacro __using__(opts) do
    otp_app = Keyword.fetch!(opts, :otp_app)

    quote location: :keep do
      use GenServer

      @behaviour Cloak.Vault
      @otp_app unquote(otp_app)
      @table_name :"#{__MODULE__}.Config"

      ###
      # GenServer
      ###

      def start_link(config \\ []) do
        # Merge passed in configuration with otp_app configuration
        app_config = Application.get_env(@otp_app, __MODULE__, [])
        config = Keyword.merge(app_config, config)

        case GenServer.start_link(__MODULE__, config, name: __MODULE__) do
          {:ok, pid} ->
            # Ensure that the configuration is saved
            GenServer.call(pid, :save_config, 10_000)
            # Return the pid
            {:ok, pid}

          other ->
            other
        end
      end

      # Users can override init/1 to customize the configuration
      # of the vault during startup
      @impl GenServer
      def init(config) do
        {:ok, config}
      end

      # Cache the results of the `init` configuration callback in
      # the application configuration for this Vault.
      @impl GenServer
      def handle_call(:save_config, _from, config) do
        Cloak.Vault.save_config(@table_name, config)
        {:reply, :ok, config}
      end

      # Erase the configuration so calls made after the vault stops get
      # Cloak.VaultNotStarted instead of using stale configuration.
      @impl GenServer
      def terminate(_reason, _config) do
        Cloak.Vault.delete_config(@table_name)
      end

      # If a hot upgrade occurs, rerun the `init` callback to
      # refresh the configuration in case it changed
      @impl GenServer
      def code_change(_vsn, config, _extra) do
        config = init(config)
        Cloak.Vault.save_config(@table_name, config)
        {:ok, config}
      end

      ###
      # Encrypt/Decrypt functions
      ###

      @impl Cloak.Vault
      def encrypt(plaintext) do
        with {:ok, config} <- Cloak.Vault.read_config(@table_name) do
          Cloak.Vault.encrypt(config, plaintext)
        end
      end

      @impl Cloak.Vault
      def encrypt!(plaintext) do
        @table_name
        |> Cloak.Vault.read_config!()
        |> Cloak.Vault.encrypt!(plaintext)
      end

      @impl Cloak.Vault
      def encrypt(plaintext, label) do
        with {:ok, config} <- Cloak.Vault.read_config(@table_name) do
          Cloak.Vault.encrypt(config, plaintext, label)
        end
      end

      @impl Cloak.Vault
      def encrypt!(plaintext, label) do
        @table_name
        |> Cloak.Vault.read_config!()
        |> Cloak.Vault.encrypt!(plaintext, label)
      end

      @impl Cloak.Vault
      def decrypt(ciphertext) do
        with {:ok, config} <- Cloak.Vault.read_config(@table_name) do
          Cloak.Vault.decrypt(config, ciphertext)
        end
      end

      @impl Cloak.Vault
      def decrypt!(ciphertext) do
        @table_name
        |> Cloak.Vault.read_config!()
        |> Cloak.Vault.decrypt!(ciphertext)
      end

      defoverridable(Module.definitions_in(__MODULE__))
    end
  end

  @doc false
  def save_config(name, config) do
    :persistent_term.put(config_key(name), put_cipher_index(config))
  end

  @doc false
  def delete_config(name) do
    :persistent_term.erase(config_key(name))
    :ok
  end

  defp config_key(name), do: {__MODULE__, name}

  # Key under which `save_config/2` stores the tag index built by
  # `build_cipher_index/1`. It is internal and not part of the public config.
  @cipher_index :__cloak_cipher_index__

  # Ciphers whose `can_decrypt?/2` is known to accept only ciphertexts whose
  # `Cloak.Tags` header holds `opts[:tag]`. Only these can be indexed.
  @tagged_ciphers [Cloak.Ciphers.AES.GCM]

  defp put_cipher_index(config) when is_list(config) do
    case build_cipher_index(config[:ciphers]) do
      nil -> Keyword.delete(config, @cipher_index)
      index -> Keyword.put(config, @cipher_index, index)
    end
  end

  defp put_cipher_index(config), do: config

  # Maps each tag to the first cipher that carries it, so decrypting can jump
  # straight to that cipher instead of asking every cipher. Returns `nil` when
  # any cipher may not follow the tag convention, in which case decrypting
  # falls back to asking each cipher in turn with `can_decrypt?/2`.
  defp build_cipher_index(ciphers) when is_list(ciphers) and ciphers != [] do
    Enum.reduce_while(ciphers, %{}, fn
      {_label, {module, opts}} = cipher, index when module in @tagged_ciphers ->
        case Keyword.get(opts, :tag) do
          tag when is_binary(tag) -> {:cont, Map.put_new(index, tag, cipher)}
          _other -> {:halt, nil}
        end

      _other, _index ->
        {:halt, nil}
    end)
  end

  defp build_cipher_index(_ciphers), do: nil

  @doc false
  def read_config(name) do
    case :persistent_term.get(config_key(name), nil) do
      nil -> {:error, Cloak.VaultNotStarted.exception(name)}
      config -> {:ok, config}
    end
  end

  @doc false
  def read_config!(name) do
    case read_config(name) do
      {:ok, config} -> config
      {:error, error} -> raise error
    end
  end

  @doc false
  def encrypt(config, plaintext) do
    with [{_label, {module, opts}} | _ciphers] <- config[:ciphers] do
      module.encrypt(plaintext, opts)
    else
      _ ->
        {:error, Cloak.InvalidConfig.exception("could not encrypt due to missing configuration")}
    end
  end

  @doc false
  def encrypt!(config, plaintext) do
    case encrypt(config, plaintext) do
      {:ok, ciphertext} ->
        ciphertext

      {:error, error} ->
        raise error
    end
  end

  @doc false
  def encrypt(config, plaintext, label) do
    case config[:ciphers][label] do
      nil ->
        {:error, Cloak.MissingCipher.exception(vault: config[:vault], label: label)}

      {module, opts} ->
        module.encrypt(plaintext, opts)
    end
  end

  @doc false
  def encrypt!(config, plaintext, label) do
    case encrypt(config, plaintext, label) do
      {:ok, ciphertext} ->
        ciphertext

      {:error, error} ->
        raise error
    end
  end

  @doc false
  def decrypt(config, ciphertext) do
    case find_module_to_decrypt(config, ciphertext) do
      nil ->
        {:error, Cloak.MissingCipher.exception(vault: config[:vault], ciphertext: ciphertext)}

      {_label, {module, opts}} ->
        module.decrypt(ciphertext, opts)
    end
  end

  @doc false
  def decrypt!(config, ciphertext) do
    case decrypt(config, ciphertext) do
      {:ok, plaintext} ->
        plaintext

      {:error, error} ->
        raise error

      :error ->
        raise Cloak.DecryptionError, vault: config[:vault]
    end
  end

  defp find_module_to_decrypt(config, ciphertext) do
    case config[@cipher_index] do
      nil ->
        find_cipher(config[:ciphers], ciphertext)

      index ->
        # Every indexed cipher only accepts its own tag, so the tag alone picks
        # the cipher. The cipher's own decrypt/2 rejects a ciphertext that is
        # too short, so there is no need to ask can_decrypt?/2 first.
        case Cloak.Tags.Decoder.decode(ciphertext) do
          %{tag: tag} -> Map.get(index, tag)
          :error -> nil
        end
    end
  end

  defp find_cipher(ciphers, ciphertext) do
    Enum.find(ciphers, fn {_label, {module, opts}} ->
      module.can_decrypt?(ciphertext, opts)
    end)
  end
end
