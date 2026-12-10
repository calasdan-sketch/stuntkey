# TEMPLATE, not a formula yet: REPLACE_VERSION and the four REPLACE_SHA256_*
# values are filled from a release's SHA256SUMS by
#   python packaging/make_release.py --from-sums SHA256SUMS --out DIR
# which writes DIR/homebrew-tap/Formula/stuntkey.rb. Never publish this file as is.
class Stuntkey < Formula
  desc "Keeps API keys away from AI coding agents, and proves it with a benchmark"
  homepage "https://github.com/calasdan-sketch/stuntkey"
  version "REPLACE_VERSION"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/calasdan-sketch/stuntkey/releases/download/v#{version}/stuntkey-#{version}-macos-arm64.tar.gz"
      sha256 "REPLACE_SHA256_macos-arm64"
    end
    on_intel do
      url "https://github.com/calasdan-sketch/stuntkey/releases/download/v#{version}/stuntkey-#{version}-macos-x64.tar.gz"
      sha256 "REPLACE_SHA256_macos-x64"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/calasdan-sketch/stuntkey/releases/download/v#{version}/stuntkey-#{version}-linux-arm64.tar.gz"
      sha256 "REPLACE_SHA256_linux-arm64"
    end
    on_intel do
      url "https://github.com/calasdan-sketch/stuntkey/releases/download/v#{version}/stuntkey-#{version}-linux-x64.tar.gz"
      sha256 "REPLACE_SHA256_linux-x64"
    end
  end

  def install
    # The program and its private Python stay together in libexec; the link in
    # bin keeps the same path across upgrades, and `stuntkey hook install`
    # writes that path into Claude Code's settings.
    libexec.install Dir["*"]
    bin.install_symlink libexec/"stuntkey"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/stuntkey --version")
  end
end
