cask "agent-fuse" do
  version "0.6.8"
  sha256 "8dc6fe87942cf7372ede0373806ea84ec7c0000ceabf14655a94f2d46de825f0"

  url "https://github.com/topkyo/agent-fuse/releases/download/v#{version}/AgentFuse-#{version}-macos.dmg"
  name "AgentFuse Pro"
  desc "Millisecond-scale APFS CoW workspace time machine & runaway circuit breaker for AI agents"
  homepage "https://agentfuse.topkyo.dev/"

  depends_on macos: ">= :monterey"

  app "AgentFuse.app"
  binary "#{appdir}/AgentFuse.app/Contents/MacOS/afuse"

  # Pre-notarization install (Homebrew 7+):
  #   brew tap topkyo/tap && brew trust topkyo/tap && brew install --cask agent-fuse
  #   xattr -dr com.apple.quarantine /Applications/AgentFuse.app

  zap trash: [
    "~/Library/Application Support/AgentFuse",
    "~/Library/HTTPStorages/app.agentfuse.pro",
    "~/Library/LaunchAgents/app.agentfuse.pro.plist",
    "~/Library/Preferences/app.agentfuse.pro.plist",
    "~/Library/Saved Application State/app.agentfuse.pro.savedState",
    "~/.agent-fuse",
    "~/.cache/afuse-interactive-demo",
  ]
end
