// magpie-egress-guard: refuse an agent's request when the line it would go
// out on was not measured to leave from an allowed region.
//
// The middleware runs in magpie's in-gateway JS engine, which has no fetch
// and no file access, so it cannot look at the network itself. The probe
// (bin/probe.mjs) measures each vendor's egress and writes the result into
// this plugin's options with `magpie plugin options`; magpie hands those
// options to every request as ctx.options and picks up a change within a
// second. The plugin's page (page/index.html) edits the settings below in
// the same options.
//
// Fail closed: no verdict, a stale verdict, a vendor that was not measured,
// an egress that could not be confirmed or a region outside the list all
// reject the request.
//
// options:
//   enabled    guard on or off                                 true
//   allow      allowed country codes; [] = anything but CN/HK/MO
//   agents     which ctx.agent values are guarded
//   maxAgeSec  how old a verdict may be, in seconds             180
//   verdict    written by the probe:
//     { checkedAt: <unix ms>, vendors: { anthropic: { loc, colo, ip,
//       confirmed, error, ... }, openai: {...}, google: {...}, ... } }

// ctx.agent ids as magpie names them (internal/agent in magpie's source)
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

export const DEFAULT_AGENTS = ["claude", "claude-desktop", "codex"]
const DEFAULT_MAX_AGE = 180
const NEVER = ["CN", "HK", "MO"]

export function vendorOf(agent, protocol) {
  if (AGENT_VENDOR[agent]) return AGENT_VENDOR[agent]
  if (protocol === "anthropic") return "anthropic"
  if (protocol === "responses" || protocol === "chat") return "openai"
  if (protocol === "gemini") return "google"
  return null
}

// regionAllowed: an empty list means any region except mainland China,
// Hong Kong and Macau.
export function regionAllowed(loc, allow) {
  const l = String(loc || "").toUpperCase()
  if (!l) return false
  const list = Array.isArray(allow) ? allow.map((s) => String(s).trim().toUpperCase()).filter(Boolean) : []
  return list.length ? list.indexOf(l) >= 0 : NEVER.indexOf(l) < 0
}

export function allowOf(o) {
  if (Array.isArray(o.allow)) return o.allow
  if (o.verdict && Array.isArray(o.verdict.allow)) return o.verdict.allow
  return []
}

// decide is exported for the tests; it returns null to allow, or the reason
// a request is refused.
export function decide(options, agent, protocol, now) {
  const o = options || {}
  if (o.enabled === false) return null
  const agents = Array.isArray(o.agents) ? o.agents : DEFAULT_AGENTS
  if (!agent || agents.indexOf(agent) < 0) return null

  const vendor = vendorOf(agent, protocol)
  if (!vendor) return null

  const v = o.verdict
  if (!v || typeof v !== "object" || typeof v.checkedAt !== "number") {
    return "egress-guard: no line check yet, run the probe (magpie-egress-guard)"
  }
  const maxAge = Number.isFinite(o.maxAgeSec) && o.maxAgeSec > 0 ? o.maxAgeSec : DEFAULT_MAX_AGE
  const age = Math.round((now - v.checkedAt) / 1000)
  if (age > maxAge) {
    return "egress-guard: last line check is " + age + "s old (limit " + maxAge + "s), is the probe running?"
  }
  const r = v.vendors && v.vendors[vendor]
  if (!r) return "egress-guard: " + vendor + " line was not checked"
  const allow = allowOf(o)
  const where = (r.loc || "unknown") + (r.colo ? "/" + r.colo : "") + (r.ip ? " (" + r.ip + ")" : "")
  if (r.confirmed === false || !r.loc) {
    return "egress-guard: " + vendor + " egress could not be confirmed" + (r.error ? ": " + r.error : "")
  }
  if (!regionAllowed(r.loc, allow)) {
    return "egress-guard: " + vendor + " egress " + where + " is not in " +
      (allow.length ? allow.join(",") : "the allowed regions (anything but CN/HK/MO)")
  }
  return null
}

export function onRequest(body, ctx) {
  const why = decide(ctx.options, ctx.agent, ctx.protocol, Date.now())
  if (why) {
    console.log(why)
    ctx.reject(403, why)
  }
  return undefined
}
