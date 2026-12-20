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
    return id === R.UNMAPPED ? "不拦截" : id
  }

  function split(text) {
    return String(text || "").split(/[,，\s]+/).map(function (s) { return s.trim() }).filter(Boolean)
  }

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

  // In provider mode the status reports enabled vendor rules, not the
  // agents that happened to send the requests.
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
    if (bad.length) return { state: "block", title: "拦截", detail: bad.join("；") + "。按 provider 判断：订阅账号会被跳过。" }
    return { state: "pass", title: "放行", detail: "按 provider 判断；受保护的线路：" + guarded.map(function (s) { return s.name }).join("、") + "，均符合规则" }
  }

  // providerIds lists the ids shown in the provider -> vendor map editor
  function providerIds(o) {
    var ids = []
    var map = (o && o.providerMap) || {}
    for (var k in R.PROVIDER_VENDOR) if (ids.indexOf(k) < 0) ids.push(k)
    for (var j in map) if (ids.indexOf(j) < 0) ids.push(j)
    return ids.sort()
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
    providerIds: providerIds,
  }
})()
