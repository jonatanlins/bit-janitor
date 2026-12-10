cask "bit-janitor" do
  arch arm: "aarch64", intel: "x86_64"

  version "0.1.0" # x-release-please-version
  sha256 arm:   "REPLACE_WITH_ARM64_MACOS_ZIP_SHA256",
         intel: "REPLACE_WITH_X86_64_MACOS_ZIP_SHA256"

  url "https://github.com/jonatanlins/bit-janitor/releases/download/v#{version}/bit-janitor-v#{version}-#{arch}-macos.zip"
  name "BitJanitor"
  desc "Nix-first multi-OS disk cleaner for macOS (Homebrew, Xcode, APFS, Nix), NixOS, and Linux"
  homepage "https://github.com/jonatanlins/bit-janitor"

  depends_on macos: ">= :ventura"

  app "BitJanitor.app"
  binary "#{appdir}/BitJanitor.app/Contents/MacOS/bit-janitor"

  caveats <<~EOS
    If BitJanitor.app is distributed ad-hoc signed (not notarized with an Apple Developer ID),
    macOS Gatekeeper may block the first launch. Remove the quarantine attribute or allow it in
    System Settings -> Privacy & Security:
      xattr -dr com.apple.quarantine "#{appdir}/BitJanitor.app"

    To inspect and empty ~/.Trash from BitJanitor on macOS, grant Full Disk Access to
    BitJanitor.app (or your terminal) in System Settings -> Privacy & Security -> Full Disk Access.
  EOS
end
