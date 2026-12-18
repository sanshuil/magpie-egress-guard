// magpie-egress-guard: refuse an agent's request when the line its vendor's
// traffic goes out on doesn't match that vendor's rule.
//
// The middleware runs in magpie's in-gateway JS engine, which has no fetch
// and no file access, so it cannot look at the network itself. The probe
// (bin/probe.mjs) measures each vendor's line and writes the result into
// this plugin's options with `magpie plugin options`; magpie hands those
// options to every request as ctx.options and picks up a change within a
// second. The plugin's page edits the rules in the same options.
//
// options:
//   enabled   guard on or off                                       true
//   rules     one per vendor (anthropic, openai, google, xai, mistral):
//     enabled     guard this vendor's agents
//     regionMode  "allow" (only these) or "deny" (not these)
//     regions     country codes; [] = no region condition
//     ips         egress IPs or CIDRs (v4/v6) the line must leave from; [] = any
//     nodes       proxy names, one of which the mihomo chain must contain
//                 (exact, or a glob with *); [] = any
//     colos       Cloudflare data centres (FRA, …); [] = any
//     unknown     "block" or "pass" when the line can't be confirmed
//   probe     { interval, timeoutSec, retries }, read by the probe
//   verdict   written by the probe: { checkedAt, vendors: { <id>: {
//               reachable, confirmed, loc, colo, ip, chains, error } } }
//
// A condition that is set and doesn't match blocks. A condition that can't
// be evaluated (no trace, no chain, a stale verdict) makes the line
// "unknown", which follows the rule's unknown policy.

// ctx.agent ids as magpie names them, and the vendor their requests go to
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

const STRICT = { enabled: true, regionMode: "allow", regions: ["DE"], ips: [], nodes: [], colos: [], unknown: "block" }
const LOOSE = { enabled: false, regionMode: "deny", regions: ["CN", "HK", "MO"], ips: [], nodes: [], colos: [], unknown: "block" }

export function defaultRule(id) {
  const r = id === "anthropic" || id === "openai" ? STRICT : LOOSE
  return JSON.parse(JSON.stringify(r))
}

export const DEFAULT_PROBE = { interval: 60, timeoutSec: 15, retries: 2 }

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
        // the old field: a list = only these, empty = anything but CN/HK/MO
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
  }
}

// maxAge: how old a verdict may be before it counts as unknown. A check
// takes up to timeout x (retries + 1) on a slow line, so that is allowed
// for on top of two intervals.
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

// ipMatches: ip equals entry, or is inside it when entry is a CIDR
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

// nodeMatches: name equals pattern, or matches it with * as a wildcard
export function nodeMatches(name, pattern) {
  const p = String(pattern).trim()
  if (p.indexOf("*") < 0) return name === p
  const re = new RegExp("^" + p.split("*").map((x) => x.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*") + "$")
  return re.test(name)
}

// ---- deciding --------------------------------------------------------------

// check measures one vendor's line against its rule:
//   { state: "ok" | "block" | "unknown", why, failed: [condition names] }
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

// decide returns null to let the request through, or why it is refused.
export function decide(options, agent, protocol, now) {
  const o = options || {}
  if (o.enabled === false) return null
  const vendor = vendorOf(agent, protocol)
  if (!vendor || !agent || !AGENT_VENDOR[agent]) return null
  const rule = rulesOf(o)[vendor]
  if (!rule.enabled) return null

  const v = o.verdict
  let stale = ""
  if (!v || typeof v !== "object" || typeof v.checkedAt !== "number") stale = "还没有检测结果，后台检测在运行吗？"
  else {
    const age = Math.round((now - v.checkedAt) / 1000)
    const max = maxAgeOf(o)
    if (age > max) stale = "检测结果已过期（" + age + " 秒前，上限 " + max + " 秒），后台检测在运行吗？"
  }
  const line = v && v.vendors && v.vendors[vendor]
  // a line the probe kept from an earlier check ages from that check
  if (!stale && line && line.carried && typeof line.checkedAt === "number") {
    const age = Math.round((now - line.checkedAt) / 1000)
    if (age > maxAgeOf(o)) stale = "最近 " + age + " 秒都没测通（" + (line.lastError || "连不上") + "）"
  }
  const r = check(rule, line, stale)
  if (r.state === "ok") return null
  if (r.state === "unknown" && rule.unknown === "pass") return null
  return "egress-guard: " + vendor + " " + (r.state === "unknown" ? "线路无法确认：" : "线路不符合规则：") + r.why
}

export function onRequest(body, ctx) {
  const why = decide(ctx.options, ctx.agent, ctx.protocol, Date.now())
  if (why) {
    console.log(why)
    ctx.reject(403, why)
  }
  return undefined
}
