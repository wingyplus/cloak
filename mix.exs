defmodule Cloak.Mixfile do
  use Mix.Project

  @source_url "https://github.com/danielberkompas/cloak"
  @version "1.1.4"

  def project do
    [
      app: :cloak,
      version: @version,
      elixir: "~> 1.20",
      build_embedded: Mix.env() == :prod,
      start_permanent: Mix.env() == :prod,
      package: package(),
      deps: deps(),
      docs: docs(),
      elixirc_paths: elixirc_paths(Mix.env())
    ]
  end

  def application do
    [extra_applications: [:logger, :crypto]]
  end

  defp deps do
    [
      {:stream_data, "~> 1.4", only: :test},
      {:ex_doc, ">= 0.0.0", only: [:dev, :docs]}
    ]
  end

  defp docs do
    [
      extras: [
        "CHANGELOG.md": [],
        "LICENSE.md": [title: "License"],
        "README.md": [title: "Overview"],
        "guides/how_to/install.md": [title: "Install Cloak"],
        "guides/how_to/generate_keys.md": [title: "Generate Encryption Keys"],
        "guides/how_to/migrate_from_upstream.md": [title: "Migrate From Upstream Cloak"],
        "guides/cheatsheets/cheatsheet.cheatmd": [title: "Cheatsheet"]
      ],
      main: "readme",
      source_url: @source_url,
      source_ref: "v#{@version}",
      formatters: ["html"],
      extra_section: "GUIDES",
      groups_for_extras: [
        Cheatsheets: ~r/cheatsheets/,
        "How To": ~r/how_to/
      ],
      groups_for_modules: [
        Behaviours: [
          Cloak.Cipher,
          Cloak.Vault
        ],
        Ciphers: ~r/Ciphers.AES/
      ]
    ]
  end

  defp package do
    [
      description: "Elixir encryption library",
      files: ["lib", "mix.exs", "README.md", "CHANGELOG.md", "LICENSE.md"],
      maintainers: ["Daniel Berkompas"],
      licenses: ["MIT"],
      links: %{
        "Changelog" => "https://hexdocs.pm/clock/changelog.html",
        "GitHub" => @source_url
      }
    ]
  end

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]
end
