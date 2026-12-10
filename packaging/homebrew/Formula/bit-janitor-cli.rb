class BitJanitorCli < Formula
  desc "Nix-first multi-OS disk-cleaning CLI for macOS (Homebrew, Xcode, APFS, Nix), NixOS, and Linux"
  homepage "https://github.com/jonatanlins/bit-janitor"
  url "https://github.com/jonatanlins/bit-janitor/archive/refs/tags/v0.1.0.tar.gz" # x-release-please-version
  sha256 "REPLACE_WITH_SOURCE_TARBALL_SHA256"
  license "MIT"
  head "https://github.com/jonatanlins/bit-janitor.git", branch: "main"

  depends_on "rust" => :build

  def install
    system "cargo", "install", "--locked", "--no-default-features", *std_cargo_args
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/bit-janitor --version")
    output = shell_output("#{bin}/bit-janitor scan --json")
    assert_match "total_reclaimable_bytes", output
  end
end
