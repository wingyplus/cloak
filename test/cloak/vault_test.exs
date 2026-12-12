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
    test "returns error if the table holds no config" do
      table = :ets.new(Cloak.VaultTest.EmptyConfigTable, [:named_table, :protected])

      assert {:error, %Cloak.VaultNotStarted{}} = Cloak.Vault.read_config(table)

      assert_raise Cloak.VaultNotStarted, fn ->
        Cloak.Vault.read_config!(table)
      end
    end
  end

  defp flip_last_byte(binary) do
    size = byte_size(binary) - 1
    <<last>> = binary_part(binary, size, 1)
    binary_part(binary, 0, size) <> <<:erlang.bxor(last, 1)>>
  end
end
