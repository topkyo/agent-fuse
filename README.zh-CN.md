# ⚡️ `agent-fuse` (`afuse`) v0.6.8

**[English](./README.md)** | **简体中文** · **[官网](https://agentfuse.topkyo.dev/zh/)** · **[参与贡献](./CONTRIBUTING.md)** · **[安全策略](./SECURITY.md)**

**Mac 文件夹、重要文档与 AI 脏仓库的 10× APFS 平行空间：每版起步 0 字节（只占改动部分）、毫秒级原位切换与恢复、可选钩子与失控 Agent 进程组熔断。**

![AgentFuse 原生 AppKit 主控窗口与平行空间时间轴](./assets/app-preview.png)

![agent-fuse 冲突与原位恢复流程](./assets/conflict-demo.svg)

> 代码可以重新生成，但调了半天的本地运行状态、未追踪测试数据、配置文件，以及重要设计稿和论文重来不起。内置检查点管不住子 Shell 命令，`git checkout` 救不回未追踪文件，文档关闭或覆盖后 `Command+Z` 也已失效。**`afuse` 调用 macOS APFS `clonefile(2)` 为任意文件夹、脏仓库或单个文件留底（`t=0` 新增 `0 Bytes`），发现失控子进程组即刻熔断，并在保留根目录 `cwd` Inode 不变的前提下原位恢复整仓或单文件（142 个文件删光后约 72 ms，命令行中位数）。**

```text
$ afuse guard --max-delete 5 --auto-rollback -- sh -c 'rm -rf src/*'
⚡️ FUSE TRIPPED (deleted_entries >= max_delete=5)
   ├─ Process group frozen & reaped (SIGSTOP -> SIGKILL -pgid)
   ├─ Dirty workspace restored in 71.50 ms (142 files · 0 B CoW at t=0)
   └─ Root Inode PRESERVED | Merkle SHA-256 receipt VERIFIED
```

---

## 10 秒快速安装（支持 macOS 12+ APFS · `arm64` 与 `x86_64`）

```bash
# 方式 A（100% MIT 开源 CLI，免装 Rust）：下载 v0.6.8 双架构预编译包，校验后装入 ~/.local/bin
cd "$(mktemp -d)" && curl -fsSL -O https://github.com/topkyo/agent-fuse/releases/download/v0.6.8/afuse-macos-universal.tar.gz -O https://github.com/topkyo/agent-fuse/releases/download/v0.6.8/SHA256SUMS.txt
shasum -a 256 -c SHA256SUMS.txt --ignore-missing   # 必须输出 "afuse-macos-universal.tar.gz: OK"
mkdir -p ~/.local/bin && tar xzf afuse-macos-universal.tar.gz -C ~/.local/bin && ~/.local/bin/afuse --version
# 或从源码编译（零外部 Rust 依赖库）：
cargo install --git https://github.com/topkyo/agent-fuse.git

# Agent Skill 安装（Claude Code 读取 ~/.claude/skills/；其他 Agent 可用通用路径 ~/.agents/skills/agent-fuse/）：
# Claude Code 插件（在 Claude Code 内依次执行两条命令；已在 2.1.332 实测）：仅安装 SKILL.md 软约束指引（不自动挂载钩子）：
/plugin marketplace add topkyo/agent-fuse
/plugin install agent-fuse@agent-fuse
# 或手动复制文件：
mkdir -p ~/.claude/skills/agent-fuse && curl -fsSL https://raw.githubusercontent.com/topkyo/agent-fuse/master/SKILL.md -o ~/.claude/skills/agent-fuse/SKILL.md
# 主动命令前自动留档钩子（可选）：运行 `afuse hook claude` 获取 Claude Code PreToolUse 钩子，或 `afuse hook zsh` 覆盖 zsh 会话

# 方式 B（AgentFuse Pro 原生桌面端 + 内嵌 afuse CLI，需 Homebrew 7+；最后一行在 Apple 公证前解除隔离）：
brew tap topkyo/tap
brew trust topkyo/tap
brew install --cask agent-fuse
xattr -dr com.apple.quarantine /Applications/AgentFuse.app

# 若从 GitHub Releases 手动下载 .dmg 拖入 /Applications，首次启动前执行一次清理隔离属性：
xattr -cr /Applications/AgentFuse.app
```

---

## 实机体积与基准测试数据

实测硬件基准：**2015 款 MacBook Pro（`Intel Core i5-5257U`，8 GB 内存，`macOS 12.7.6` APFS）**：

| 对比维度 | `git stash -u` | Electron / IDE 内置检查点 | **`agent-fuse` (`afuse` v0.6.8)** |
| :--- | :--- | :--- | :--- |
| 未追踪文件 + 脏工作区 + `.git` 索引 | 局部覆盖且争抢 `.git` 锁 | 仅限编辑器已打开文件且漏检 Bash 删除 | **全工作区 + `.git` 0 字节截断防护 + 单文件精准恢复（外部 `.noindex` 隔离保险库）** |
| 142 文件：快照 / 删光后恢复 / 含安全备份的恢复 | `50–800 ms` | `200–2,000 ms` | **`13.4 ms` / `71.5 ms` / `203 ms`（P95 `18.5` / `86.6` / `220 ms`）** |
| 1,000 个文件，同上三项 | 不支持 | 不支持 | **`87.5 ms` / `442 ms` / `1.14 s`** |
| 10,000 个文件，同上三项 | 不支持 | 不支持 | **`384 ms` / `2.84 s` / `5.64 s`** |
| 快照瞬间磁盘增量（`t=0`） | 压缩拷贝对象 | 重复文件副本 | **`0 Bytes` 写时复制（`clonefile(2)`）+ 8 周分层自动留存（最新 `30` 份 + 每日 + 每周）** |
| 保持活跃终端 `cwd` 根目录 Inode | 是 | 是 | **是（`renamex_np` 原子目录项交换，无需重进目录）** |
| 物理阻断失控子进程与后台孙进程 | 否 | 否 | **`SIGSTOP` -> `SIGKILL -pgid` 完整进程组收割并自动回滚** |
| 二进制 / 安装包体积与峰值内存 | 不适用 | `500 MB+` Electron | **`< 950 KiB` 裁剪后 CLI（千文件峰值 RSS `2.00 MiB` · 64 MiB 流式哈希 `1.38 MiB`）· `< 5 MiB` 双架构 DMG（单架构 `~2.7 MiB`）** |

命令行计时（`--json` 输出的 `elapsed_us`），预热 1 次后测 20 次取中位数；2026-12-02 用 `afuse 0.6.4` 在上述机器实测，测试时机器上还有其他任务在跑（平均负载约 3.5），快照历史随测试逐轮累积。「删光后恢复」指目录里的文件全部被删后的恢复；「含安全备份」指目录被部分破坏（删 5%、覆盖 1 个文件）后的恢复，此时会先把当前状态存成 `auto:pre-restore` 快照再恢复。含进程启动与退出的端到端耗时约为上述数字的 2 倍。

**预防型事前保护层**：`afuse` 只能恢复开启保护后已建立快照的文件，无法救援首次快照前已被删除或清空的数据，不是事后磁盘扫描恢复软件。

---

## 30 秒 CLI 上手指南（100% MIT 开源）

```bash
# 1. 创建 APFS 写时复制快照（--fast 跳过字节哈希读取；--if-changed 在无改动时自动去重）
afuse snap -m "before-refactor"

# 2. 对比任意快照，精确列出 +新增 / ~修改 / -删除 / 重命名的文件清单
afuse diff latest

# 3. 原位恢复整个工作区，或仅精准恢复指定单文件/相对路径（保留根目录 cwd Inode）
afuse restore latest
afuse restore latest -- src/auth.rs Cargo.toml

# 4. 为任意自主 Agent 套上文件误删、批量骤缩/覆写、磁盘暴涨与 .git 0 字节截断防护熔断器
afuse guard --max-delete 15 --max-write-mb 256 --auto-rollback -- claude "重构鉴权模块"

# 5. 清除恢复后残留的同 Inode 废纸篓副本（无完全磁盘访问权限时自动退休已清空的 ENOENT/ESTALE 项）
afuse purge-trash --json

# 6. 输出可选挂载的 Zsh / Claude Code PreToolUse 钩子代码（自动回退探测 ~/.local/bin 与 .app 内嵌路径，免配 PATH）
afuse hook zsh                # 覆盖 claude|cursor-agent|codex|aider|gemini|opencode|goose
afuse hook claude
afuse hook uninstall          # 默认只读扫描预览（传入 --apply 自动备份 .afuse-bak-<ts> 后移除 Zsh 块）

# 7. 隐私脱敏体检与按需手动 SHA-256 校验自更新（命令行仅在手动执行 upgrade 时连接 GitHub）
afuse doctor [--json] [<DIR>] # 检查 APFS 卷、clonefile(2) 与保险库权限（输出不含用户名与绝对路径）
afuse upgrade --check         # 仅在手动执行时查询 GitHub Releases 新版本；去掉 --check 执行原子替换升级
```

自动创建的 `auto:*` 快照按分层留存自动瘦身：保留最新 `30` 份，再为最近 `7` 天每天留 `1` 份、最近 `8` 周每周留 `1` 份（快照所在磁盘剩余不足 `4 GiB` 时只留最新 `30` 份）；高频 `auto:hook:*` 钩子快照保留最新 `20` 份加上述日/周锚点，`auto:pre-restore` 恢复前安全备份按最近 `10` 份滚动保留。设置 `AFUSE_MAX_AUTO_SNAPS=N` 可改为固定上限（`0` 关闭主自动回收）。手动里程碑与用 `afuse pin <id> [-m <备注>]` 固定的快照永不被自动回收，`afuse prune` 默认也会跳过它们，加 `--all` 才会删除；需要按需清理单份快照时可执行 `afuse delete <id>`。`afuse export <id> [--file <相对路径>] --out <目标路径>` 可把整份快照或指定单个文件秒级克隆成同一 APFS 卷上的独立副本；仅存 iCloud 云端、未下载到本机的文件会被跳过并计数，不会被强制下载。快照仅跳过构建/缓存目录（绝不跳过同名普通文件）：保留磁盘上仍在的 `node_modules/`、`.venv/`、`DerivedData/`，仅在同级存在 `Cargo.toml` 时跳过 Rust `target/`，仅在同级存在 `Package.swift` 时跳过 Swift `.build/`（非 Rust 项目的 `src/target/router.py` 等业务目录均完整快照并还原）。所有子命令均支持 `--json` 确定性机器输出；[`SKILL.md`](./SKILL.md)（含 `.claude-plugin`）提供软约束指引，主动命令前拦截请运行 `afuse hook claude`。

---

<a id="agentfuse-pro"></a>
## **AgentFuse Pro** 原生菜单栏与毛玻璃主控桌面端（国内专享约 `¥98`（`$13.50 USD`）/ 国际 `$19` USD · Creem.io 一次买断）

需要零配置成本的原生 macOS 桌面级守护壳（原生 AppKit + QuartzCore + CoreGraphics Swift，单模块严格 `< 400` 行，主壳 `< 1.5 MiB`，双架构 DMG `< 5 MiB` / 单架构 `~2.7 MiB`，冷启动 `< 90 ms`，双仓静默守护 CPU 占用 `< 0.3%`（`5.36 ms` / 2s））？

- **原生菜单栏与可自由缩放的单一主窗口**：主窗口默认 `880×600`（最小 `760×520`），可拖动自由缩放，重启后记住你选的尺寸；左侧时间轴与右侧「平行空间」舞台始终并排显示。支持拖入无 `.git` 普通文件夹或单文件，垂直时间轨 + `RestorePlan` 动作导向恢复双栏支持单文件行内 `[还原]` / `[移除]`，并支持 **简体中文 / English** 实时切换。
- **后台零干扰守护与废纸篓 TCC 自动收敛**：支持最多 `200` 个独立目标并发守护（Pro 多目标，含桌面、文稿、下载目录子项），单文件同级互不干扰、移动/重命名自动跟随，首屏提供「登录时自动在后台守护」勾选框（默认勾选；App 移动或升级后，下次启动时登录项自动修正路径），同 Inode 废纸篓副本自动清零并在未授完全磁盘访问权限时自动退休已手动清空的 `ENOENT`/`ESTALE` 条目（同步提供一键「忽略废纸篓提醒」出口）。
- **v0.6.8 平行空间实时预览、多选挑拣恢复与访达服务存档**：在平行空间滚轮切换版本时按空格键即可免选行实时换图预览，并支持勾选多选文件挑拣恢复，或直接通过访达右键菜单里的「服务」（Services）发起存档。在时间轴任一快照上右键即可「固定里程碑」「编辑备注…」「删除快照」「导出独立副本…」（导出到同一块磁盘上的独立副本），按 `⌘S`（「保存新版本…」）创建命名快照；停止保护时可选「移除守护（保留快照）」，日后重新添加同一目录即可接上全部历史。自动快照按 8 周分层留存自动瘦身；若有仅存 iCloud 云端、未下载到本机的文件被跳过，主窗口会显示橙色提示。
- **顶部恢复横幅、一键切回与离线反馈分流**：每次恢复都在窗口顶部给出绿色横幅「已恢复 N 个文件（X ms）· 恢复前状态已自动留底」，附「切回刚才版本」按钮，可把目录退回恢复前一刻的状态（来自 `auto:pre-restore` 快照）；不自动改写系统剪贴板；内置离线「反馈问题与支持…」双通道弹窗，技术问题一键复制脱敏 `afuse doctor` 摘要前往 GitHub Issues，订单与 14 天退款直连 `support@topkyo.dev`（严禁公开粘贴授权码）。
- **签名校验更新与终身买断授权**：免费版永久守护 `1` 个目标；Pro 版一次买断（国内专享约 `¥98` / `$13.50 USD`，国际 `$19` USD，均经 Creem.io 结算，支持支付宝、国际卡、Apple Pay、Google Pay 免登录直付并附合规发票；付款后 1 分钟内由 `license@topkyo.dev` 自动邮件发送 `AFUSE1...` 离线激活码，未收到请查垃圾箱），离线解锁最多 `200` 个独立目标并发守护与最多 `3` 台本人 Mac；App 每 24 小时向 GitHub Releases 查询一次新版，有新版时顶部横幅提供「一键升级并重启」，安装前先过 SHA-256 与代码签名校验（可在设置关闭自动检查）；享 14 天退款保障。访问 [官方主页 agentfuse.topkyo.dev/zh/](https://agentfuse.topkyo.dev/zh/) 或 [下载通用 DMG](https://github.com/topkyo/agent-fuse/releases/latest)；订单、发码与退款请私密邮件联系 `support@topkyo.dev`。

---

## 安全架构、双轨签名与免责声明

- **纯本地架构与零遥测铁律**：所有快照仅存于同卷外部隔离保险库（`~/.agent-fuse/vault.noindex/<name>-<hash>`，权限 `0700`，排除 Spotlight 索引，内置自吞噬防御以及 `/`、`$HOME`、系统路径、桌面/文稿/下载顶级容器、苹果照片图库（`.photoslibrary`）与符号链接拦截；允许守护其内部的具体子目录或单文件）。零遥测、零文件上传。`afuse` 命令行不会自行联网，`afuse upgrade` 仅在用户手动触发时连接 GitHub Releases；桌面端仅每 24 小时检查一次 GitHub 官方更新（可在设置关闭），授权校验 100% 离线。两条更新路径都先强制校验 SHA-256 摘要再执行原子替换。详见 [`SECURITY.md`](./SECURITY.md)。
- **macOS Gatekeeper 安装说明**：在切换至 Apple Developer ID 公证证书前，推荐使用 `brew tap topkyo/tap && brew trust topkyo/tap && brew install --cask agent-fuse && xattr -dr com.apple.quarantine /Applications/AgentFuse.app` 一行安装（Homebrew 7 已移除 `--no-quarantine`，并要求先信任第三方 tap）；若手动下载 `.dmg` 拖入 `/Applications`，首次运行前请执行一次 `xattr -cr /Applications/AgentFuse.app`。
- **免责声明**：`agent-fuse` 是本地 APFS 工作区辅助恢复工具，按“原样（AS IS）”提供，不附带任何明示或暗示担保。核心代码资产请务必保持异地 Git 远端备份。

## 参与贡献与开源协议

- 欢迎提交 Issue 与 PR！贡献前请阅读 [`CONTRIBUTING.md`](./CONTRIBUTING.md) 了解零外部依赖架构规范与测试门禁。
- `afuse` CLI 内核（`src/`）、挂载钩子、[`SKILL.md`](./SKILL.md) 与 [`llms.txt`](./llms.txt)：**MIT 开源协议**（[LICENSE](./LICENSE)）
- `AgentFuse.app` 原生菜单栏与主控窗口桌面端：**商业专有授权协议（Proprietary Commercial EULA）**

---

## 常见问题解答

1. **Claude Code 的 `/rewind` 或 `git checkout` 无法找回被 `rm -rf` 删掉的文件，`afuse` 能救回吗？**
   只要误删前拍摄过快照（手动执行、挂载 `afuse hook claude` 或开启桌面端 `FSEvents` 守护），即可完整救回，且支持无 `.git` 的普通文件夹与单个关键文件。Claude Code `/rewind` 不追踪 Shell `Bash` 命令造成的文件删除；`afuse` 通过 APFS `clonefile(2)` 克隆目标，142 个文件删光后约 `72 ms`（命令行中位数）即可还原、自动按 `(fsid, ino)` 清除 `~/.Trash` 废纸篓同名副本，或通过 `afuse restore latest -- <路径>` 精准恢复指定文件。
2. **`afuse` 与 `Provenrail` 或 `git stash -u` 有何本质区别？**
   `git stash -u` 依赖 Git 仓库且争抢 `.git/index` 锁；`Provenrail`（本地核心 MIT `$0` 免费，可选 `$9/月` 手机远程审批）仅限在 Git 仓库内将 `<= 50 MiB` 未忽略文件拷贝至外部影子 Git 对象库。`afuse` 直接调用内核 `clonefile(2)`（`t=0` 增量 `0 Bytes`）对 Git 仓库、普通无 `.git` 目录、`.git` 自身或单文件实现零 Git 开销守护，经 `renamex_np` 保持根目录 Inode 不断终端，配备独立进程组熔断器（`SIGSTOP` -> `SIGKILL -pgid`，覆盖后台孙进程），提供 `$0` MIT CLI 与 `< 5 MiB` 原生桌面端（`1` 目标永久免费；Pro 买断国内专享约 `¥98` / `$13.50 USD`，国际 `$19` USD，Creem.io 结算含企业报销发票）。
3. **为什么 `afuse restore` 恢复后当前终端不需要重新 `cd .. && cd -`？**
   `afuse restore` 先在工作区同卷旁路克隆目标条目，再调用 Darwin 内核 `renamex_np(..., RENAME_SWAP)` 原子交换顶层目录项，始终保留工作区根目录本身的 Inode 不变，因此终端会话与语言服务器（LSP）不会悬空失效。
4. **手动拖拽 `.dmg` 安装为什么会提示“无法验证开发者”？**
   早期版本在启用 Apple Developer ID 公证前采用本地 Ad-hoc 签名。使用 `brew tap topkyo/tap && brew trust topkyo/tap && brew install --cask agent-fuse && xattr -dr com.apple.quarantine /Applications/AgentFuse.app` 一行安装，或在拖入 `/Applications` 后执行一次 `xattr -cr /Applications/AgentFuse.app`。
5. **`afuse` 会在后台联网检查更新吗？自动快照会把硬盘塞满吗？**
   `afuse` 命令行不会：只在你手动运行 `afuse upgrade` 时查询。桌面端每 24 小时向 GitHub Releases 查询一次是否有新版，可在设置里关闭；两者都不发送遥测、不上传文件。硬盘也不会被塞满：自动快照按分层留存自动瘦身（最新 `30` 份 + 近 `7` 天每天 `1` 份 + 近 `8` 周每周 `1` 份），`auto:pre-restore` 恢复前备份按最近 `10` 份滚动保留，手动与已固定的快照保留到你运行 `afuse prune --all` 为止。
6. **社区免费版与 AgentFuse Pro 终身买断版（国内专享约 `¥98` / `$13.50 USD`，国际 `$19` USD · Creem.io）有何区别？**
   `afuse` 命令行内核采用 MIT 协议完全免费开源（`$0`）。桌面端免费版可永久守护 `1` 个活跃目标（普通目录或单文件），完整开放平行空间时间轴与单文件恢复且无试用倒计时。AgentFuse Pro 一次买断（国内专享约 `¥98` / `$13.50 USD`，国际 `$19` USD，均通过 Creem.io 支持支付宝、国际卡、Apple Pay 与企业报销发票，付款后 1 分钟内由 `license@topkyo.dev` 自动邮件发码，未收到请查垃圾箱）解锁最多 `200` 个独立目标并发守护，支持至多 `3` 台本人 Mac，采用 100% 离线 `Ed25519` 授权验证。订单、补发或 14 天退款请私密邮件联系 `support@topkyo.dev`。可访问 [官方主页](https://agentfuse.topkyo.dev/zh/)、[GitHub Releases](https://github.com/topkyo/agent-fuse/releases/latest) 或阅读 [`llms.txt`](./llms.txt)。
