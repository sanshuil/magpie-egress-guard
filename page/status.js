// What the page draws from the plugin's options: the guard's status line
// and each vendor's card. A classic script (the page's sandboxed frame has
// an opaque origin, so module scripts from the plugin's folder would need
// CORS), and loaded with node's vm by the tests. It mirrors decide() in
// egress-guard.middleware.js, which is what actually lets requests through.
var EgressStatus = (function () {
  var NEVER = ["CN", "HK", "MO"]
  var DEFAULT_AGENTS = ["claude", "claude-desktop", "codex"]
  var DEFAULT_MAX_AGE = 180

  var VENDORS = [
    { id: "anthropic", name: "Anthropic", host: "api.anthropic.com" },
    { id: "openai", name: "OpenAI", host: "api.openai.com" },
    { id: "google", name: "Google Gemini", host: "generativelanguage.googleapis.com" },
    { id: "xai", name: "xAI Grok", host: "api.x.ai" },
    { id: "mistral", name: "Mistral", host: "api.mistral.ai" },
  ]

  // ctx.agent ids, as in the middleware's AGENT_VENDOR
  var AGENTS = [
    { id: "claude", name: "Claude Code", vendor: "anthropic" },
    { id: "claude-desktop", name: "Claude Desktop", vendor: "anthropic" },
    { id: "claude-science", name: "Claude Science", vendor: "anthropic" },
    { id: "codex", name: "Codex", vendor: "openai" },
    { id: "gemini", name: "Gemini CLI", vendor: "google" },
    { id: "agy", name: "Antigravity CLI", vendor: "google" },
    { id: "antigravity", name: "Antigravity", vendor: "google" },
    { id: "grok", name: "Grok Build CLI", vendor: "xai" },
    { id: "grok-app", name: "Grok App", vendor: "xai" },
    { id: "vibe", name: "Mistral Vibe", vendor: "mistral" },
  ]

  function vendorName(id) {
    for (var i = 0; i < VENDORS.length; i++) if (VENDORS[i].id === id) return VENDORS[i].name
    return id
  }

  function agentsOf(o) {
    return Array.isArray(o.agents) ? o.agents : DEFAULT_AGENTS
  }

  function allowOf(o) {
    if (Array.isArray(o.allow)) return o.allow
    if (o.verdict && Array.isArray(o.verdict.allow)) return o.verdict.allow
    return []
  }

  function regionAllowed(loc, allow) {
    var l = String(loc || "").toUpperCase()
    if (!l) return false
    return allow.length ? allow.indexOf(l) >= 0 : NEVER.indexOf(l) < 0
  }

  // parseAllow reads the 只允许这些地区 field: two-letter codes, comma
  // separated. bad lists what isn't one.
  function parseAllow(text) {
    var codes = [], bad = []
    String(text || "").split(/[,，\s]+/).forEach(function (s) {
      var c = s.trim().toUpperCase()
      if (!c) return
      if (/^[A-Z]{2}$/.test(c)) { if (codes.indexOf(c) < 0) codes.push(c) } else bad.push(s.trim())
    })
    return { codes: codes, bad: bad }
  }

  var names = null
  function countryName(code) {
    if (!code) return ""
    try {
      if (!names) names = new Intl.DisplayNames(["zh-Hans"], { type: "region" })
      return names.of(code) || code
    } catch (e) {
      return code
    }
  }

  // vendorState: "ok" 连通, "block" 拦截 (reached, but the region is not
  // allowed or the egress is not confirmed), "fail" 失败 (not reached),
  // "none" 未检测.
  function vendorState(v, allow) {
    if (!v) return { state: "none", label: "未检测" }
    if (!v.reachable) return { state: "fail", label: "失败", why: v.error || "连不上" }
    if (v.confirmed === false || !v.loc) return { state: "block", label: "拦截", why: "出口无法确认" + (v.error ? "：" + v.error : "") }
    if (!regionAllowed(v.loc, allow)) return { state: "block", label: "拦截", why: "出口 " + countryName(v.loc) + " 不在允许地区" }
    return { state: "ok", label: "连通" }
  }

  // summary is the 出口拦截 status line.
  function summary(o, now) {
    o = o || {}
    if (o.enabled === false) return { state: "off", title: "未开启", detail: "不拦截任何请求" }
    var agents = agentsOf(o)
    var guarded = []
    AGENTS.forEach(function (a) {
      if (agents.indexOf(a.id) >= 0 && guarded.indexOf(a.vendor) < 0) guarded.push(a.vendor)
    })
    if (!guarded.length) return { state: "off", title: "未拦截", detail: "没有选择要保护的智能体" }
    var v = o.verdict
    if (!v || typeof v.checkedAt !== "number") return { state: "block", title: "拦截", detail: "还没有检测结果" }
    var maxAge = o.maxAgeSec > 0 ? o.maxAgeSec : DEFAULT_MAX_AGE
    var age = Math.round((now - v.checkedAt) / 1000)
    if (age > maxAge) return { state: "block", title: "拦截", detail: "检测结果已过期（" + age + " 秒前，上限 " + maxAge + " 秒），后台检测在运行吗？" }
    var allow = allowOf(o)
    var bad = []
    guarded.forEach(function (id) {
      var r = v.vendors && v.vendors[id]
      var s = vendorState(r, allow)
      if (s.state !== "ok") bad.push(vendorName(id) + " " + (s.why || s.label))
    })
    if (bad.length) return { state: "block", title: "拦截", detail: bad.join("；") }
    return { state: "pass", title: "放行", detail: "检测到的出口均符合地区设置" }
  }

  return {
    VENDORS: VENDORS,
    AGENTS: AGENTS,
    DEFAULT_AGENTS: DEFAULT_AGENTS,
    agentsOf: agentsOf,
    allowOf: allowOf,
    regionAllowed: regionAllowed,
    parseAllow: parseAllow,
    countryName: countryName,
    vendorState: vendorState,
    summary: summary,
  }
})()
