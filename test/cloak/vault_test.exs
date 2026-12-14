defmodule Cloak.VaultTest do
  use ExUnit.Case

  alias Cloak.TestVault

  defmodule RuntimeVault do
    use Cloak.Vault, otp_app: :cloak
  end

  defmodule SupervisedVault do
    use Cloak.Vault, otp_app: :cloak
  end

  defmodule IgnoreVault do
    use Cloak.Vault, otp_app: :cloak

    # Simulate returning a different value than {:ok, pid}
    # from the init/1 function.
    # 
    # See https://github.com/danielberkompas/cloak/pull/123
    @impl GenServer
    def init(_config) do
      :ignore
    end
  end

  describe ".start_link/1" do
    test "allows configuration" do
      key = :crypto.strong_rand_bytes(32)

      {:ok, pid} =
        RuntimeVault.start_link(
          ciphers: [
            default: {Cloak.Ciphers.AES.GCM, tag: "AES.GCM.V1", key: key}
          ]
        )

      assert "plaintext" ==
               "plaintext"
               |> RuntimeVault.encrypt!()
               |> RuntimeVault.decrypt!()

      GenServer.stop(pid)
    end

    test "can be supervised" do
      assert {:ok, pid} = Supervisor.start_link([SupervisedVault], strategy: :one_for_one)
      GenServer.stop(pid)

      key = :crypto.strong_rand_bytes(32)

      assert {:ok, pid} =
               Supervisor.start_link(
                 [
                   {SupervisedVault,
                    ciphers: [default: {Cloak.Ciphers.AES.GCM, tag: "AES.GCM.V1", key: key}]}
                 ],
                 strategy: :one_for_one
               )

      assert "plaintext" ==
               "plaintext"
               |> SupervisedVault.encrypt!()
               |> SupervisedVault.decrypt!()

      GenServer.stop(pid)
    end

    test "can abort if init/1 returns something other than {:ok, pid}" do
      assert :ignore = IgnoreVault.start_link()
    end
  end

  describe ".init/1" do
    test "returns the given config" do
      assert {:ok, []} == TestVault.init([])
    end
  end

  describe ".encrypt/1" do
    test "encrypts ciphertext" do
      assert {:ok, ciphertext} = TestVault.encrypt("plaintext")
      assert ciphertext != "plaintext"
    end

    test "returns error if vault is not configured correctly" do
      {:ok, pid} = RuntimeVault.start_link()

      assert {:error, %Cloak.InvalidConfig{}} = RuntimeVault.encrypt("plaintext")

      GenServer.stop(pid)
    end

    test "returns helpful error if vault hasn't been started" do
      assert {:error, %Cloak.VaultNotStarted{}} = RuntimeVault.encrypt("plaintext")
    end
  end

  describe ".encrypt!/1" do
    test "encrypts ciphertext" do
      ciphertext = TestVault.encrypt!("plaintext")
      assert is_binary(ciphertext)
      assert ciphertext != "plaintext"
    end

    test "raises error if vault is not configured correctly" do
      {:ok, pid} = RuntimeVault.start_link()

      assert_raise Cloak.InvalidConfig, fn ->
        RuntimeVault.encrypt!("plaintext")
      end

      GenServer.stop(pid)
    end

    test "raises error if vault has not been started" do
      assert_raise Cloak.VaultNotStarted, fn ->
        RuntimeVault.encrypt!("plaintext")
      end
    end
  end

  describe ".encrypt/2" do
    test "encrypts ciphertext with the cipher associated with label" do
      assert {:ok, ciphertext} = TestVault.encrypt("plaintext", :secondary)
      assert ciphertext != "plaintext"
    end

    test "returns error if no cipher associated with label" do
      assert {:error, %Cloak.MissingCipher{}} = TestVault.encrypt("plaintext", :nonexistent)
    end

    test "returns error if vault has not been started" do
      assert {:error, %Cloak.VaultNotStarted{}} = RuntimeVault.encrypt("plaintext", :secondary)
    end
  end

  describe ".encrypt!/2" do
    test "encrypts ciphertext with cipher associated with label" do
      ciphertext = TestVault.encrypt!("plaintext", :secondary)
      assert is_binary(ciphertext)
      assert ciphertext != "plaintext"
    end

    test "raises error if no cipher associated with label" do
      assert_raise Cloak.MissingCipher, fn ->
        TestVault.encrypt!("plaintext", :nonexistent)
      end
    end

    test "raises error if vault has not been started" do
      assert_raise Cloak.VaultNotStarted, fn ->
        RuntimeVault.encrypt!("plaintext", :secondary)
      end
    end
  end

  describe ".decrypt/1" do
    test "decrypts ciphertext" do
      {:ok, ciphertext1} = TestVault.encrypt("plaintext")
      {:ok, ciphertext2} = TestVault.encrypt("plaintext", :secondary)

      assert {:ok, "plaintext"} = TestVault.decrypt(ciphertext1)
      assert {:ok, "plaintext"} = TestVault.decrypt(ciphertext2)
    end

    test "returns error if no module found to decrypt" do
      assert {:error, %Cloak.MissingCipher{}} = TestVault.decrypt(<<123, 123>>)
    end

    test "returns error if vault not started" do
      assert {:error, %Cloak.VaultNotStarted{}} = RuntimeVault.decrypt(<<123, 123>>)
    end

    test "returns error if ciphertext fails authentication" do
      tampered = flip_last_byte(TestVault.encrypt!("plaintext"))
      assert :error = TestVault.decrypt(tampered)
    end
  end

  describe ".decrypt!" do
    test "decrypts ciphertext" do
      ciphertext1 = TestVault.encrypt!("plaintext")
      ciphertext2 = TestVault.encrypt!("plaintext", :secondary)

      assert "plaintext" == TestVault.decrypt!(ciphertext1)
      assert "plaintext" == TestVault.decrypt!(ciphertext2)
    end

    test "raises error if no module found to decrypt" do
      assert_raise Cloak.MissingCipher, fn ->
        TestVault.decrypt!(<<123, 123>>)
      end
    end

    test "raises error if vault has not been started" do
      assert_raise Cloak.VaultNotStarted, fn ->
        RuntimeVault.decrypt!(<<123, 123>>)
      end
    end

    test "raises error if ciphertext fails authentication" do
      tampered = flip_last_byte(TestVault.encrypt!("plaintext"))

      assert_raise Cloak.DecryptionError, fn ->
        TestVault.decrypt!(tampered)
      end
    end
  end

  describe ".read_config/1" do
    test "returns error if no config was saved" do
      name = Cloak.VaultTest.NeverSaved

      assert {:error, %Cloak.VaultNotStarted{}} = Cloak.Vault.read_config(name)

      assert_raise Cloak.VaultNotStarted, fn ->
        Cloak.Vault.read_config!(name)
      end
    end

    test "returns error after the config is deleted" do
      name = Cloak.VaultTest.Deleted
      Cloak.Vault.save_config(name, ciphers: [])
      assert {:ok, _config} = Cloak.Vault.read_config(name)

      Cloak.Vault.delete_config(name)

      assert {:error, %Cloak.VaultNotStarted{}} = Cloak.Vault.read_config(name)
    end
  end

  describe "stopping a vault" do
    test "makes later calls return VaultNotStarted" do
      key = :crypto.strong_rand_bytes(32)

      {:ok, pid} =
        RuntimeVault.start_link(ciphers: [default: {Cloak.Ciphers.AES.GCM, tag: "V1", key: key}])

      assert {:ok, _ciphertext} = RuntimeVault.encrypt("plaintext")

      GenServer.stop(pid)

      assert {:error, %Cloak.VaultNotStarted{}} = RuntimeVault.encrypt("plaintext")
    end
  end

  describe "finding the cipher to decrypt with" do
    # A cipher outside Cloak that claims every ciphertext, so it doesn't follow
    # the tag convention the index relies on.
    defmodule ClaimAllCipher do
      @behaviour Cloak.Cipher
      @impl true
      def encrypt(plaintext, _opts), do: {:ok, plaintext}
      @impl true
      def decrypt(ciphertext, _opts), do: {:ok, "claimed:" <> ciphertext}
      @impl true
      def can_decrypt?(_ciphertext, _opts), do: true
    end

    defp gcm(tag, opts \\ []) do
      {Cloak.Ciphers.AES.GCM, Keyword.merge([tag: tag, key: :crypto.strong_rand_bytes(32)], opts)}
    end

    # Saves the config the way a vault does and reads it back, so decrypt
    # goes through whatever lookup `save_config/2` prepared.
    defp saved(ciphers) do
      name = :"#{__MODULE__}.#{System.unique_integer([:positive])}"
      Cloak.Vault.save_config(name, vault: __MODULE__, ciphers: ciphers)
      config = Cloak.Vault.read_config!(name)
      Cloak.Vault.delete_config(name)
      config
    end

    test "decrypts with an older key further down the list" do
      ciphers = for i <- 5..1//-1, do: {:"v#{i}", gcm("AES.GCM.V#{i}")}
      {:ok, ciphertext} = Cloak.Vault.encrypt([ciphers: ciphers], "old", :v1)

      assert {:ok, "old"} = Cloak.Vault.decrypt(saved(ciphers), ciphertext)
    end

    test "uses the first cipher with a matching tag" do
      first = gcm("AES.GCM.V1")
      {:ok, ciphertext} = Cloak.Vault.encrypt([ciphers: [a: first]], "plaintext", :a)
      config = saved(a: first, b: gcm("AES.GCM.V1"))

      assert {:ok, "plaintext"} = Cloak.Vault.decrypt(config, ciphertext)
    end

    test "returns :error when the tag matches but the ciphertext is too short" do
      config = saved(a: gcm("AES.GCM.V1"))
      ciphertext = Cloak.Tags.Encoder.encode("AES.GCM.V1") <> "short"

      assert :error = Cloak.Vault.decrypt(config, ciphertext)

      assert_raise Cloak.DecryptionError, fn ->
        Cloak.Vault.decrypt!(config, ciphertext)
      end
    end

    test "returns MissingCipher for an unknown tag or an undecodable header" do
      {:ok, ciphertext} = Cloak.Vault.encrypt([ciphers: [x: gcm("OTHER")]], "plaintext", :x)
      config = saved(a: gcm("AES.GCM.V1"))

      assert {:error, %Cloak.MissingCipher{}} = Cloak.Vault.decrypt(config, ciphertext)
      assert {:error, %Cloak.MissingCipher{}} = Cloak.Vault.decrypt(config, <<>>)
      assert {:error, %Cloak.MissingCipher{}} = Cloak.Vault.decrypt(config, <<1, 200>>)
    end

    test "asks every cipher in order when one doesn't follow the tag convention" do
      gcm_cipher = gcm("AES.GCM.V1")
      {:ok, ciphertext} = Cloak.Vault.encrypt([ciphers: [g: gcm_cipher]], "plaintext", :g)

      # The custom cipher comes first and claims everything, exactly as it
      # did before the index existed.
      config = saved(custom: {ClaimAllCipher, []}, g: gcm_cipher)
      assert {:ok, "claimed:" <> ^ciphertext} = Cloak.Vault.decrypt(config, ciphertext)

      config = saved(g: gcm_cipher, custom: {ClaimAllCipher, []})
      assert {:ok, "plaintext"} = Cloak.Vault.decrypt(config, ciphertext)
    end

    test "decrypts with a config that was never saved" do
      ciphers = [a: gcm("AES.GCM.V1"), b: gcm("AES.GCM.V2")]
      {:ok, ciphertext} = Cloak.Vault.encrypt([ciphers: ciphers], "plaintext", :b)

      assert {:ok, "plaintext"} = Cloak.Vault.decrypt([ciphers: ciphers], ciphertext)
    end
  end

  defp flip_last_byte(binary) do
    size = byte_size(binary) - 1
    <<last>> = binary_part(binary, size, 1)
    binary_part(binary, 0, size) <> <<:erlang.bxor(last, 1)>>
  end
end
