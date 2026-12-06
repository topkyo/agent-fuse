cask "agent-fuse" do
  version "0.6.7"
  sha256 "aac8e6c8ec3030d089423681ee0ab3b5894c10a4b01133e15586d7178f1a3caa"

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
