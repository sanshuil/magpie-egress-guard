// What the page draws from the plugin's options. A classic script (the
// page's sandboxed frame has an opaque origin, so module scripts would need
// CORS), loaded with node's vm by the tests. The judging itself is
// EgressRules (page/rules.js, generated from the middleware), so the page
// shows exactly what the middleware does.
var EgressStatus = (function () {
  var R = EgressRules

  var VENDORS = [
    { id: "anthropic", name: "Anthropic", host: "api.anthropic.com", agents: "Claude Code、Claude Desktop" },
    { id: "openai", name: "OpenAI", host: "api.openai.com", agents: "Codex" },
    { id: "google", name: "Google Gemini", host: "generativelanguage.googleapis.com", agents: "Gemini CLI、Antigravity" },
    { id: "xai", name: "xAI Grok", host: "api.x.ai", agents: "Grok" },
    { id: "mistral", name: "Mistral", host: "api.mistral.ai", agents: "Mistral Vibe" },
  ]

  function vendorName(id) {
    for (var i = 0; i < VENDORS.length; i++) if (VENDORS[i].id === id) return VENDORS[i].name
    return id
  }

  function split(text) {
    return String(text || "").split(/[,，\s]+/).map(function (s) { return s.trim() }).filter(Boolean)
  }

  // parse* read the page's fields; bad lists entries that aren't valid
  function parseRegions(text) {
    var codes = [], bad = []
    split(text).forEach(function (s) {
      var c = s.toUpperCase()
      if (/^[A-Z]{2}$/.test(c)) { if (codes.indexOf(c) < 0) codes.push(c) } else bad.push(s)
    })
    return { values: codes, bad: bad }
  }
  function parseIps(text) {
    var v = [], bad = []
    split(text).forEach(function (s) { if (R.validIpEntry(s)) { if (v.indexOf(s) < 0) v.push(s) } else bad.push(s) })
    return { values: v, bad: bad }
  }
  function parseNodes(text) {
    // node names may hold spaces and other characters: one per comma
    var v = []
    String(text || "").split(/[,，\n]+/).forEach(function (s) { s = s.trim(); if (s && v.indexOf(s) < 0) v.push(s) })
    return { values: v, bad: [] }
  }
  function parseColos(text) {
    var v = [], bad = []
    split(text).forEach(function (s) {
      var c = s.toUpperCase()
      if (/^[A-Z]{3}$/.test(c)) { if (v.indexOf(c) < 0) v.push(c) } else bad.push(s)
    })
    return { values: v, bad: bad }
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

  function staleOf(o, now) {
    var v = o.verdict
    if (!v || typeof v.checkedAt !== "number") return "还没有检测结果"
    var age = Math.round((now - v.checkedAt) / 1000)
    var max = R.maxAgeOf(o)
    if (age > max) return "检测结果已过期（" + age + " 秒前，上限 " + max + " 秒），后台检测在运行吗？"
    return ""
  }

  // vendorState is a card's badge: "ok" 连通, "block" 拦截, "warn" 无法确认
  // (passed by the rule's unknown policy), "fail" 失败, "off" 未保护,
  // "none" 未检测. guardOn is the page's main switch.
  function vendorState(o, id, now) {
    var rule = R.rulesOf(o)[id]
    var v = o.verdict && o.verdict.vendors && o.verdict.vendors[id]
    var r = R.check(rule, v, staleOf(o, now))
    var guarded = o.enabled !== false && rule.enabled
    if (!v && !guarded) return { state: "none", label: "未检测", why: "" }
    if (r.state === "ok") return { state: "ok", label: guarded ? "连通" : "连通 · 未保护", why: "" }
    if (!guarded) return { state: "off", label: r.state === "block" ? "不符合 · 未保护" : "无法确认 · 未保护", why: r.why }
    if (r.state === "block") return { state: "block", label: "拦截", why: r.why }
    if (rule.unknown === "pass") return { state: "warn", label: "无法确认 · 放行", why: r.why }
    return { state: v && !v.reachable ? "fail" : "block", label: v && !v.reachable ? "失败 · 拦截" : "无法确认 · 拦截", why: r.why }
  }

  // summary is the 出口拦截 status line.
  function summary(o, now) {
    o = o || {}
    if (o.enabled === false) return { state: "off", title: "未开启", detail: "不拦截任何请求" }
    var rules = R.rulesOf(o)
    var guarded = VENDORS.filter(function (s) { return rules[s.id].enabled })
    if (!guarded.length) return { state: "off", title: "未拦截", detail: "没有开启任何 AI 的规则" }
    var bad = []
    guarded.forEach(function (s) {
      var st = vendorState(o, s.id, now)
      if (st.state === "block" || st.state === "fail") bad.push(s.name + "：" + st.why)
    })
    if (bad.length) return { state: "block", title: "拦截", detail: bad.join("；") }
    return { state: "pass", title: "放行", detail: "受保护的 AI：" + guarded.map(function (s) { return s.name }).join("、") + "，线路均符合规则" }
  }

  return {
    VENDORS: VENDORS,
    vendorName: vendorName,
    parseRegions: parseRegions,
    parseIps: parseIps,
    parseNodes: parseNodes,
    parseColos: parseColos,
    countryName: countryName,
    vendorState: vendorState,
    summary: summary,
  }
})()
