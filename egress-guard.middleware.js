// magpie-egress-guard: refuse a provider's try when the line its traffic
// goes out on doesn't match that provider's vendor rule.
//
// The middleware runs in magpie's in-gateway JS engine, which has no fetch
// and no file access, so it cannot look at the network itself. The probe
// (bin/probe.mjs) measures each vendor's line and writes the result into
// this plugin's options with `magpie plugin options`; magpie hands those
// options to every request as ctx.options and picks up a change within a
// second. The plugin's page edits the rules in the same options.
//
// Judgement is by PROVIDER, not by the agent that sent the request:
//   - onRequest runs before a provider is picked, so it no longer rejects.
//   - onAccount runs before each try on a subscription account (including
//     plugin accounts such as Kiro). Returning {skip:true} passes that
//     account over: this is the hook that actually stops a wrong line.
//   - onProvider runs for every try, but magpie does not let a middleware
//     turn a try away there; it is used for diagnostics only. Key-provider
//     tries (no account) cannot be stopped by this plugin.
//
// options:
//   enabled      guard on or off                                       true
//   providerMode "provider" (actual upstream) or "agent" (legacy)  "provider"
//   providerMap  provider id/name -> vendor id (or "none"); overrides defaults
//   rules        one per vendor (anthropic, openai, google, xai, mistral):
//     enabled     guard this vendor's providers
//     regionMode  "allow" (only these) or "deny" (not these)
//     regions     country codes; [] = no region condition
//     ips         egress IPs or CIDRs (v4/v6) the line must leave from
//     nodes       proxy names, one of which the mihomo chain must contain
//     colos       Cloudflare data centres (FRA, …)
//     unknown     "block" or "pass" when the line can't be confirmed
//   probe     { interval, timeoutSec, retries }, read by the probe
//   verdict   written by the probe: { checkedAt, vendors: { <id>: {
//               reachable, confirmed, loc, colo, ip, chains, error } } }
//
// A condition that is set and doesn't match blocks. A condition that can't
// be evaluated makes the line "unknown", which follows the rule's unknown
// policy.

// ctx.agent ids as magpie names them, for the legacy "agent" mode
export const AGENT_VENDOR = {
  claude: "anthropic",
  "claude-desktop": "anthropic",
  "claude-science": "anthropic",
  codex: "openai",
  gemini: "google",
  agy: "google",
  antigravity: "google",
  grok: "xai",
  "grok-app": "xai",
  vibe: "mistral",
}

export const VENDOR_IDS = ["anthropic", "openai", "google", "xai", "mistral"]
export const UNMAPPED = "none"

// Built-in provider -> vendor map. Lowercase provider ids and names.
// A provider absent from the map is UNMAPPED: it isn't judged by this
// plugin. In particular a Kiro provider is not judged by Anthropic's rule
// just because it happens to serve a Claude model.
export const PROVIDER_VENDOR = {
  // Anthropic-compatible upstreams
  anthropic: "anthropic",
  claude: "anthropic",
  "claude-official": "anthropic",
  "claude-bridge": "anthropic",
  "claude-subscription": "anthropic",
  // OpenAI-compatible upstreams
  openai: "openai",
  codex: "openai",
  "openai-official": "openai",
  "azure-openai": "openai",
  // Google / Antigravity
  google: "google",
  gemini: "google",
  "google-gemini": "google",
  antigravity: "google",
  "agy-tui": "google",
  // xAI / Mistral
  xai: "xai",
  grok: "xai",
  "grok-app": "xai",
  mistral: "mistral",
  vibe: "mistral",
  // Plugin providers with their own transports: not another vendor's rule
  kiro: UNMAPPED,
  "trae-cn": UNMAPPED,
  "trae-global": UNMAPPED,
  "opencode-zen-free": UNMAPPED,
  workbuddy: UNMAPPED,
  "workbuddy-ai": UNMAPPED,
}

const STRICT = { enabled: true, regionMode: "allow", regions: ["DE"], ips: [], nodes: [], colos: [], unknown: "block" }
const LOOSE = { enabled: false, regionMode: "deny", regions: ["CN", "HK", "MO"], ips: [], nodes: [], colos: [], unknown: "block" }

export function defaultRule(id) {
  const r = id === "anthropic" || id === "openai" ? STRICT : LOOSE
  return JSON.parse(JSON.stringify(r))
}

export const DEFAULT_PROBE = { interval: 60, timeoutSec: 8, retries: 1, tls: "auto" }

// providerVendorOf picks a vendor for an actual provider. ctx.provider is
// { id, name, account, model, origin }; account is {provider,name,kind,model}.
// ctx.account is set on later hooks of the same try in magpie.
export function providerVendorOf(provider, options) {
  const p = provider || {}
  const map = (options && options.providerMap) || {}
  const keys = [p.id, p.name, p.kind && p.kind + ":" + p.id, p.origin]
    .filter(Boolean)
    .map((s) => String(s).toLowerCase())
  for (const k of keys) {
    if (Object.prototype.hasOwnProperty.call(map, k)) return map[k] || UNMAPPED
    if (Object.prototype.hasOwnProperty.call(PROVIDER_VENDOR, k)) return PROVIDER_VENDOR[k]
  }
  return UNMAPPED
}

export function vendorOf(agent, protocol) {
  if (AGENT_VENDOR[agent]) return AGENT_VENDOR[agent]
  if (protocol === "anthropic") return "anthropic"
  if (protocol === "responses" || protocol === "chat") return "openai"
  if (protocol === "gemini") return "google"
  return null
}

const list = (v, up) =>
  Array.isArray(v) ? v.map((s) => String(s).trim()).filter(Boolean).map((s) => (up ? s.toUpperCase() : s)) : []

// rulesOf gives every vendor's rule, filling in defaults and turning the
// old single setting (allow + agents) into per-vendor rules.
export function rulesOf(o) {
  o = o || {}
  const out = {}
  const legacyAgents = Array.isArray(o.agents) ? o.agents : null
  const legacyAllow = Array.isArray(o.allow) ? list(o.allow, true) : null
  for (const id of VENDOR_IDS) {
    const given = o.rules && typeof o.rules[id] === "object" && o.rules[id] ? o.rules[id] : null
    const r = defaultRule(id)
    if (given) {
      if (typeof given.enabled === "boolean") r.enabled = given.enabled
      if (given.regionMode === "allow" || given.regionMode === "deny") r.regionMode = given.regionMode
      if (Array.isArray(given.regions)) r.regions = list(given.regions, true)
      r.ips = list(given.ips)
      r.nodes = list(given.nodes)
      r.colos = list(given.colos, true)
      if (given.unknown === "pass" || given.unknown === "block") r.unknown = given.unknown
    } else {
      if (legacyAgents) r.enabled = legacyAgents.some((a) => AGENT_VENDOR[a] === id)
      if (legacyAllow) {
        if (legacyAllow.length) Object.assign(r, { regionMode: "allow", regions: legacyAllow })
        else Object.assign(r, { regionMode: "deny", regions: ["CN", "HK", "MO"] })
      }
    }
    out[id] = r
  }
  return out
}

export function probeOf(o) {
  const p = (o && o.probe) || {}
  const num = (v, d, lo, hi) => (Number.isFinite(v) ? Math.min(hi, Math.max(lo, v)) : d)
  return {
    interval: num(p.interval, DEFAULT_PROBE.interval, 10, 3600),
    timeoutSec: num(p.timeoutSec, DEFAULT_PROBE.timeoutSec, 3, 60),
    retries: num(p.retries, DEFAULT_PROBE.retries, 0, 5),
    tls: p.tls === "go" || p.tls === "node" ? p.tls : "auto",
  }
}

// maxAge: a check takes up to timeout x (retries + 1) on a slow line, so
// allow that for on top of two intervals.
export function maxAgeOf(o) {
  if (o && Number.isFinite(o.maxAgeSec) && o.maxAgeSec > 0) return o.maxAgeSec
  const p = probeOf(o)
  return Math.max(180, 2 * p.interval + p.timeoutSec * (p.retries + 1) + 30)
}

// ---- matching --------------------------------------------------------------

function v4(s) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s)
  if (!m) return null
  const b = m.slice(1).map(Number)
  return b.every((x) => x <= 255) ? b : null
}

function v6(s) {
  if (s.indexOf(":") < 0) return null
  let str = s.toLowerCase()
  const tail = /:(\d+\.\d+\.\d+\.\d+)$/.exec(str)
  if (tail) {
    const b = v4(tail[1])
    if (!b) return null
    str = str.slice(0, -tail[1].length) + ((b[0] << 8) | b[1]).toString(16) + ":" + ((b[2] << 8) | b[3]).toString(16)
  }
  const halves = str.split("::")
  if (halves.length > 2) return null
  const part = (h) => (h ? h.split(":") : [])
  const a = part(halves[0]), z = part(halves[1])
  const fill = halves.length === 2 ? 8 - a.length - z.length : 0
  if (fill < 0 || (halves.length === 1 && a.length !== 8)) return null
  const words = [...a, ...Array(fill).fill("0"), ...z]
  if (words.length !== 8) return null
  const out = []
  for (const w of words) {
    if (!/^[0-9a-f]{1,4}$/.test(w)) return null
    const n = parseInt(w, 16)
    out.push(n >> 8, n & 255)
  }
  return out
}

const bytesOf = (s) => v4(s) || v6(s)

export function ipMatches(ip, entry) {
  const a = bytesOf(String(ip || "").trim())
  if (!a) return false
  const [net, bitsStr] = String(entry).trim().split("/")
  const b = bytesOf(net)
  if (!b || a.length !== b.length) return false
  const bits = bitsStr === undefined ? a.length * 8 : Number(bitsStr)
  if (!Number.isInteger(bits) || bits < 0 || bits > a.length * 8) return false
  for (let i = 0; i < a.length; i++) {
    const left = bits - i * 8
    if (left <= 0) break
    const mask = left >= 8 ? 255 : (255 << (8 - left)) & 255
    if ((a[i] & mask) !== (b[i] & mask)) return false
  }
  return true
}

export function validIpEntry(entry) {
  const [net, bits] = String(entry).trim().split("/")
  const b = bytesOf(net)
  if (!b) return false
  if (bits === undefined) return true
  const n = Number(bits)
  return /^\d+$/.test(bits) && n >= 0 && n <= b.length * 8
}

export function nodeMatches(name, pattern) {
  const p = String(pattern).trim()
  if (p.indexOf("*") < 0) return name === p
  const re = new RegExp("^" + p.split("*").map((x) => x.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*") + "$")
  return re.test(name)
}

// ---- deciding --------------------------------------------------------------

export function check(rule, v, stale) {
  if (stale) return { state: "unknown", why: stale, failed: [] }
  if (!v) return { state: "unknown", why: "这条线路还没检测", failed: [] }
  if (!v.reachable) return { state: "unknown", why: "连不上" + (v.error ? "：" + v.error : ""), failed: [] }
  const bad = []
  const unsure = []
  const confirmed = v.confirmed !== false && !!v.loc

  if (rule.regions.length) {
    if (!confirmed) unsure.push("地区无法确认" + (v.error ? "：" + v.error : ""))
    else {
      const inList = rule.regions.indexOf(String(v.loc).toUpperCase()) >= 0
      if (rule.regionMode === "allow" && !inList) bad.push(["region", "出口 " + v.loc + " 不在允许地区 " + rule.regions.join(",")])
      if (rule.regionMode === "deny" && inList) bad.push(["region", "出口 " + v.loc + " 在禁止地区 " + rule.regions.join(",")])
    }
  }
  if (rule.ips.length) {
    if (!confirmed || !v.ip) unsure.push("出口 IP 无法确认")
    else if (!rule.ips.some((e) => ipMatches(v.ip, e))) bad.push(["ip", "出口 IP " + v.ip + " 不在 " + rule.ips.join(",")])
  }
  if (rule.colos.length) {
    if (!confirmed || !v.colo) unsure.push("机房无法确认")
    else if (rule.colos.indexOf(String(v.colo).toUpperCase()) < 0) bad.push(["colo", "机房 " + v.colo + " 不在 " + rule.colos.join(",")])
  }
  if (rule.nodes.length) {
    const chains = Array.isArray(v.chains) ? v.chains : []
    if (!chains.length) unsure.push("节点无法确认（没有 mihomo 记录）")
    else if (!chains.some((c) => rule.nodes.some((p) => nodeMatches(c, p)))) {
      bad.push(["node", "线路 " + chains.slice().reverse().join(" → ") + " 不经过 " + rule.nodes.join(",")])
    }
  }
  if (!rule.regions.length && !rule.ips.length && !rule.colos.length && !rule.nodes.length && !confirmed) {
    unsure.push("出口无法确认" + (v.error ? "：" + v.error : ""))
  }
  if (bad.length) return { state: "block", why: bad.map((b) => b[1]).join("；"), failed: bad.map((b) => b[0]) }
  if (unsure.length) return { state: "unknown", why: unsure.join("；"), failed: [] }
  return { state: "ok", why: "", failed: [] }
}

function staleOf(o, now, vendor) {
  const v = o.verdict
  let stale = ""
  if (!v || typeof v !== "object" || typeof v.checkedAt !== "number") stale = "还没有检测结果，后台检测在运行吗？"
  else {
    const age = Math.round((now - v.checkedAt) / 1000)
    const max = maxAgeOf(o)
    if (age > max) stale = "检测结果已过期（" + age + " 秒前，上限 " + max + " 秒），后台检测在运行吗？"
  }
  const line = v && v.vendors && vendor && v.vendors[vendor]
  if (!stale && line && line.carried && typeof line.checkedAt === "number") {
    const age = Math.round((now - line.checkedAt) / 1000)
    if (age > maxAgeOf(o)) stale = "最近 " + age + " 秒都没测通（" + (line.lastError || "连不上") + "）"
  }
  return stale
}

// decideVendor returns null to let a try through, or why it is refused.
export function decideVendor(options, vendor, now) {
  const o = options || {}
  if (o.enabled === false || !vendor || vendor === UNMAPPED) return null
  const rule = rulesOf(o)[vendor]
  if (!rule || !rule.enabled) return null
  const v = o.verdict
  const line = v && v.vendors && v.vendors[vendor]
  const r = check(rule, line, staleOf(o, now, vendor))
  if (r.state === "ok") return null
  if (r.state === "unknown" && rule.unknown === "pass") return null
  return vendor + " " + (r.state === "unknown" ? "线路无法确认：" : "线路不符合规则：") + r.why
}

// Legacy agent-based decision, kept for tests and providerMode="agent".
export function decide(options, agent, protocol, now) {
  const o = options || {}
  if (o.enabled === false || o.providerMode === "provider") return null
  const vendor = vendorOf(agent, protocol)
  if (!vendor || !agent || !AGENT_VENDOR[agent]) return null
  return decideVendor(o, vendor, now)
}

// onRequest runs before a provider is picked. In the default provider mode
// it must not reject: the request may end up on Kiro or another provider,
// not on the agent's usual vendor.
export function onRequest(body, ctx) {
  const why = decide(ctx.options, ctx.agent, ctx.protocol, Date.now())
  if (why) {
    console.log("egress-guard (agent mode): " + why)
    ctx.reject(403, "egress-guard (agent mode): " + why)
  }
  return undefined
}

// onAccount runs before each try on a subscription account. {skip:true}
// passes the account over, which is the way to actually stop a try.
export function onAccount(account, ctx) {
  const o = (ctx && ctx.options) || {}
  if (o.enabled === false || o.providerMode === "agent") return undefined
  const p = {
    id: account && (account.provider || account.id),
    name: account && account.name,
    kind: account && account.kind,
    model: account && account.model,
    origin: ctx.provider && ctx.provider.origin,
  }
  const vendor = providerVendorOf(p, o)
  if (vendor === UNMAPPED) return undefined
  const why = decideVendor(o, vendor, Date.now())
  if (!why) return undefined
  console.log("egress-guard: skip provider " + (p.id || "?") + " (" + vendor + "): " + why)
  return { skip: true }
}

// onProvider runs for every try, but magpie won't let a middleware turn a
// try away here. It is only a diagnostic: key providers (no account) can't
// be stopped by onAccount, and are reported as uncovered.
export function onProvider(provider, ctx) {
  const o = (ctx && ctx.options) || {}
  if (o.enabled === false || o.providerMode === "agent") return undefined
  const vendor = providerVendorOf(provider, o)
  if (vendor === UNMAPPED) return undefined
  const why = decideVendor(o, vendor, Date.now())
  if (!why) return undefined
  const state = (ctx && ctx.state) || (ctx && (ctx.state = {}))
  const key = String((provider && provider.id) || (provider && provider.name) || vendor)
  if (state && state["egress:" + key]) return undefined
  if (state) state["egress:" + key] = 1
  console.log("egress-guard: provider " + key + " (" + vendor + ") would be blocked: " + why + " (onProvider can't stop a try)")
  return undefined
}
