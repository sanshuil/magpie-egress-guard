# magpie-egress-guard

magpie 插件：Claude Code / Codex / Gemini 等智能体经过 magpie 网关的请求，只有在对应厂商线路的出口位于允许地区（默认 `DE`）时才放行，否则直接 403 拒绝。带一个 magpie 页面（侧栏「插件」组里的「出口拦截」），用来改设置、看线路、手动检测。

## 组成

| 部分 | 作用 |
|---|---|
| `egress-guard.middleware.js`（出口拦截） | 网关中间件，跑在 magpie 内置的 JS 引擎（moejs）里。`onRequest` 读 `ctx.options`，按 `ctx.agent` 找到厂商线路，不符合就 `ctx.reject(403, 原因)` |
| `bin/probe.mjs`（线路检测） | LaunchAgent 每 60 秒运行一次，测各厂商的出口，用 `magpie plugin options` 写进插件配置的 `verdict` |
| `page/`（页面） | magpie 窗口里的插件页面：出口拦截开关、允许地区、受保护的智能体、状态行；线路检测卡片和「检测」按钮 |

为什么这样拆：中间件没有 fetch，也不能读文件；插件页面运行在沙箱 iframe 里（`connect-src 'none'`），也不能联网。页面只能通过 magpie 的 bridge 读写本插件的 options（`magpie.options.get/set`）。所以测线路只能放在 magpie 之外的进程里做，三者都通过插件 options 交换数据。

magpie 也支持页面带一个本地服务（`magpie.page.service`，由 Bun 插件宿主运行），但本插件没有用。原因：
- 一旦 package.json 有 `main`，插件就不再是 "in-magpie-only"。之后每次写 options（probe 每 60 秒写一次）都会重启 Bun 宿主，所有插件跟着重启。
- 宿主是按需启动、可能被回收的，不适合做 fail-closed 所依赖的周期检测。
- 宿主进程带 `HTTPS_PROXY`，进程名也不是 magpie，测到的线路不一定和网关一致。

LaunchAgent 常驻、和插件宿主无关，作为周期检测更可靠。

## 页面

位置：magpie 窗口侧栏 → 「插件」组 → **出口拦截**（盾牌图标）。

- **出口拦截**
  - 「拦截不安全出口」开关，写 `options.enabled`。
  - 「只允许这些地区」：两位国家代码，逗号分隔，写 `options.allow`。留空表示除 CN/HK/MO 外都行。
  - 「受保护的智能体」：勾选框，写 `options.agents`。
  - 状态行：放行 / 拦截 + 原因，和中间件的判定一致。
- **线路检测**：上次检测时间 + 「检测」按钮。每个厂商一张卡片，显示路径：本机 → 本地代理（地址 · mihomo 代理链）→ 出口 IP + 国家 · 机房 → 目标主机 + 耗时，右上角是 连通 / 拦截 / 失败 标签，底部是原因和命中的 mihomo 规则。

「检测」按钮的原理：页面把 `options.checkRequestedAt` 写成当前时间。常驻的 probe 每秒看一次 `~/.config/magpie/plugins.json` 的修改时间（只看 mtime，内容仍通过 `magpie plugin options` 读），发现新请求就立即检测一次，写回的 verdict 带 `requestedAt`，页面等到它后刷新。probe 没在跑时，45 秒后页面会提示。

## 各厂商出口怎么测

| 厂商 | 主机 | 方法 |
|---|---|---|
| Anthropic | api.anthropic.com | 该主机自己的 `/cdn-cgi/trace`（Cloudflare），得到 ip / loc / colo |
| OpenAI | api.openai.com | 同上 |
| xAI Grok | api.x.ai | 同上 |
| Mistral | api.mistral.ai | 同上 |
| Google Gemini | generativelanguage.googleapis.com | 不在 Cloudflare 后面，没有 trace。先连这个主机，在连接还开着时按本地端口到 mihomo 控制器的 `/connections` 里查这条连接实际走的代理链（如 `fallback ← us-node-1`）；再找一个代理链完全相同的 Cloudflare 主机（先看上面几家，再试 grok.com、x.ai、chat.mistral.ai、www.cloudflare.com、one.one.one.one），用它的 trace 作为出口 |

每条连接都在 mihomo 里查代理链和命中规则，显示在卡片上。

probe 和 magpie 一样走系统 HTTPS 代理（默认读 `scutil --proxy`，即 127.0.0.1:7890）。`--proxy none` 改为直连，由 TUN 接管。如果 mihomo 里能看到 magpie 进程自己到同一主机的连接，并且它的代理链和 probe 测的不同，该厂商记为「出口无法确认」。

**出口无法确认 = 拦截。** 以下情况都算：
- Google：没有 mihomo 控制器，或找不到同一代理链的 Cloudflare 主机；
- trace 没有 loc；
- magpie 自己走的代理链和测到的不一样。

主机连不上的标为「失败」，同样拦截。

## 智能体与厂商

`ctx.agent` 用 magpie 自己的 agent id（见 magpie 源码 `internal/agent`）：

| ctx.agent | 厂商线路 |
|---|---|
| `claude`、`claude-desktop`、`claude-science` | anthropic |
| `codex` | openai |
| `gemini`（Gemini CLI）、`agy`（Antigravity CLI）、`antigravity`（Antigravity App） | google |
| `grok`（Grok Build CLI）、`grok-app` | xai |
| `vibe`（Mistral Vibe） | mistral |

不在表里的 agent 按 `ctx.protocol` 推断（`anthropic` → anthropic，`responses`/`chat` → openai，`gemini` → google）。只有勾选了的 agent 受保护，默认 `claude`、`claude-desktop`、`codex`。注意：中间件按 agent 判断厂商，不按实际上游。比如 Gemini CLI 被 magpie 路由到别的厂商时，仍按 google 线路判断。

## 判定（fail closed）

对受保护的 agent，以下任一情况都会 403：
- 没有检测结果；
- 结果超过 `maxAgeSec`（默认 180 秒）；
- 该厂商没测；
- 连不上；
- 出口无法确认；
- 国家不在 `allow` 里。

`enabled: false` 时全部放行。地区由中间件根据 `verdict` 里的 `loc` 和当前的 `allow` 判断，所以在页面改了地区，下一个请求就按新地区判断，不用等重新检测。

## options

```json
{
  "enabled": true,
  "allow": ["DE"],
  "agents": ["claude", "claude-desktop", "codex"],
  "maxAgeSec": 180,
  "checkRequestedAt": 0,
  "probe": { "interval": 60 },
  "verdict": { "checkedAt": 0, "proxy": "127.0.0.1:7890", "vendors": { "anthropic": { "reachable": true, "confirmed": true, "loc": "DE", "colo": "FRA", "ip": "…", "chains": ["corp-proxy", "ai-group"], "rule": "DomainSuffix,anthropic.com", "ms": 700 } } }
}
```

probe 写入前会重新读一遍 options，只替换 `verdict` 和 `probe`，页面改的设置保留。

## 安装

```sh
cd ~/project/github/magpie-egress-guard
npm test                                   # 单测
node bin/probe.mjs --once --dry            # 先看一次检测结果，不写配置

magpie plugin add ~/project/github/magpie-egress-guard
node bin/probe.mjs --once                  # 写入第一份检测结果

# 常驻检测（每 60 秒，并响应页面的「检测」）
sed "s#__REPO__#$PWD#" launchd/io.github.magpie-egress-guard.plist > ~/Library/LaunchAgents/io.github.magpie-egress-guard.plist
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/io.github.magpie-egress-guard.plist
```

更新代码后重启 probe：`launchctl kickstart -k gui/$(id -u)/io.github.magpie-egress-guard`。

查看状态：`magpie plugin list`（应显示 `gateway middleware onRequest` 和 `page Egress guard`）、`magpie plugin options magpie-egress-guard`、`tail -f /tmp/magpie-egress-guard.log`。

## probe 参数

- `--interval 60`、`--once`、`--dry`
- `--allow DE,NL` 和 `--agents claude,codex`：只在 options 里还没有时作为初始值，之后以页面设置为准
- `--max-age 180`、`--timeout 8000`
- `--proxy 127.0.0.1:7890 | none`（默认读系统代理）
- `--mihomo <unix socket>`（默认 `/var/run/clash-verge-service/users/<uid>/verge-mihomo.sock`）

## 应急

```sh
magpie plugin off magpie-egress-guard      # 先停拦截（或在页面关掉开关）
launchctl bootout gui/$(id -u)/io.github.magpie-egress-guard
magpie plugin rm magpie-egress-guard
```

## 局限

- 判定的是「最近一次检测时的线路」。两次检测之间（最多 60 秒）切了节点，要等下一次检测才会拦。
- 只管经过 magpie 网关的请求；智能体绕过 magpie 直连上游时管不到。
- Google 的出口是推断：同一条 mihomo 代理链上另一个 Cloudflare 主机看到的出口。代理链里有按目标做负载均衡的节点时，两个主机可能落在不同的出口 IP 上（国家通常一样）。
- probe 是 node 进程，magpie 网关是 magpie 进程。mihomo 有按进程名的规则时两者可能走不同线路；只有 magpie 恰好有到该主机的活动连接时，才能发现这种差异。
- 页面不能联网，「检测」依赖常驻 probe。probe 没在跑时按钮不起作用，结果过期后按 fail closed 全部拦截。
