// The plugin's page in magpie's window. Its frame is sandboxed with no
// network (connect-src 'none'), so the page measures nothing itself: it
// reads and writes the plugin's options through magpie's bridge. The
// probe (bin/probe.mjs, run in the background) writes the verdict there
// and watches for checkRequestedAt, which the 检测 button sets.
;(async () => {
  const S = EgressStatus
  const R = EgressRules
  const $ = (id) => document.getElementById(id)
  await magpie.ready

  let opts = (await magpie.options.get()) || {}
  let waitingFor = 0
  let editing = false // a field has focus: don't redraw under it

  // ---- writing options -----------------------------------------------------
  // options.set replaces them whole, so every write starts from a fresh
  // read (the probe writes the verdict meanwhile); magpie takes one write a
  // second per page
  let lastSet = 0
  let chain = Promise.resolve()
  function save(change) {
    chain = chain.then(async () => {
      const wait = lastSet + 1100 - Date.now()
      if (wait > 0) await new Promise((r) => setTimeout(r, wait))
      try {
        const cur = (await magpie.options.get()) || {}
        const next = change({ ...cur, rules: R.rulesOf(cur), probe: R.probeOf(cur) })
        delete next.allow
        delete next.agents
        lastSet = Date.now()
        opts = (await magpie.options.set(next)) || next
        note("已保存")
        setTimeout(() => note(""), 1500)
      } catch (e) {
        note("保存失败：" + (e?.message || e), true)
      }
      render()
    })
    return chain
  }
  const saveRule = (id, patch) => save((o) => ({ ...o, rules: { ...o.rules, [id]: { ...o.rules[id], ...patch } } }))
  function note(text, err) {
    const n = $("saveNote")
    n.textContent = text
    n.classList.toggle("err", !!err)
  }

  // ---- top controls --------------------------------------------------------
  const sw = $("enabled")
  sw.onclick = () => {
    const on = sw.getAttribute("aria-checked") !== "true"
    sw.setAttribute("aria-checked", String(on))
    save((o) => ({ ...o, enabled: on }))
  }
  for (const [id, lo, hi] of [["timeoutSec", 3, 60], ["retries", 0, 5], ["interval", 10, 3600]]) {
    const input = $(id)
    input.addEventListener("focus", () => (editing = true))
    input.addEventListener("blur", () => (editing = false))
    input.addEventListener("change", () => {
      const n = Math.round(Number(input.value))
      if (!Number.isFinite(n) || n < lo || n > hi) {
        note(`请输入 ${lo}～${hi} 之间的整数`, true)
        input.value = R.probeOf(opts)[id]
        return
      }
      save((o) => ({ ...o, probe: { ...o.probe, [id]: n } }))
    })
  }

  const tlsSel = $("tls")
  tlsSel.addEventListener("focus", () => (editing = true))
  tlsSel.addEventListener("blur", () => (editing = false))
  tlsSel.addEventListener("change", () => save((o) => ({ ...o, probe: { ...R.probeOf(o), tls: tlsSel.value } })))

  // provider -> vendor map. Changing one row rewrites only that provider.
  const providerBox = $("providerMap")
  function providerRow(id) {
    const mapped = R.providerVendorOf({ id }, opts)
    const label = el("label", "provider")
    label.append(el("span", "pid", id))
    const s = el("select")
    const choices = [[R.UNMAPPED, "不拦截"], ...S.VENDORS.map((v) => [v.id, v.name])]
    for (const [v, t] of choices) {
      const o = el("option", "", t)
      o.value = v
      s.append(o)
    }
    s.value = mapped
    s.addEventListener("focus", () => (editing = true))
    s.addEventListener("blur", () => (editing = false))
    s.addEventListener("change", () => save((o) => ({ ...o, providerMap: { ...o.providerMap, [id]: s.value } })))
    label.append(s)
    return label
  }

  $("check").onclick = () => {
    const at = Date.now()
    waitingFor = at
    render()
    save((o) => ({ ...o, checkRequestedAt: at }))
    const p = R.probeOf(opts)
    const until = at + Math.max(45e3, p.timeoutSec * (p.retries + 1) * 1000 * 2 + 10e3)
    const poll = async () => {
      if (waitingFor !== at) return
      try {
        opts = (await magpie.options.get()) || opts
      } catch {
        /* next time */
      }
      const v = opts.verdict
      if (v && (v.requestedAt >= at || v.checkedAt >= at)) {
        waitingFor = 0
        note("")
      } else if (Date.now() > until) {
        waitingFor = 0
        note("后台检测没有回应：node bin/install-agent.mjs 装过吗？", true)
      } else setTimeout(poll, 1000)
      render()
    }
    setTimeout(poll, 1500)
  }

  // ---- drawing -------------------------------------------------------------
  const el = (tag, cls, text) => {
    const e = document.createElement(tag)
    if (cls) e.className = cls
    if (text != null) e.textContent = text
    return e
  }
  const fmtTime = (ms) =>
    new Date(ms).toLocaleString("zh-CN", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false })

  function hop(mark, a, b, state, mono) {
    const h = el("div", "hop")
    if (state) h.dataset.state = state
    h.append(el("div", "dot", mark), el("div", "a" + (mono ? " mono" : ""), a), el("div", "b", b))
    h.title = a + (b ? "\n" + b : "")
    return h
  }

  // a text field bound to one list in a vendor's rule
  function listField(id, key, label, hint, value, parse, wide) {
    const row = el("label", "field" + (wide ? " wide" : ""))
    row.append(el("span", "k", label))
    const input = el("input")
    input.type = "text"
    input.spellcheck = false
    input.autocomplete = "off"
    input.placeholder = hint
    input.value = value.join(", ")
    input.addEventListener("focus", () => (editing = true))
    input.addEventListener("blur", () => (editing = false))
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") input.blur()
    })
    input.addEventListener("change", () => {
      const { values, bad } = parse(input.value)
      if (bad.length) {
        note(label + " 里有无效的值：" + bad.join("，"), true)
        input.classList.add("bad")
        return
      }
      input.classList.remove("bad")
      input.value = values.join(", ")
      saveRule(id, { [key]: values })
    })
    row.append(input)
    return row
  }

  function select(id, key, value, choices) {
    const s = el("select")
    for (const [v, t] of choices) {
      const o = el("option", "", t)
      o.value = v
      s.append(o)
    }
    s.value = value
    s.addEventListener("focus", () => (editing = true))
    s.addEventListener("blur", () => (editing = false))
    s.addEventListener("change", () => saveRule(id, { [key]: s.value }))
    return s
  }

  function card(spec) {
    const rule = R.rulesOf(opts)[spec.id]
    const v = opts.verdict?.vendors?.[spec.id]
    const st = S.vendorState(opts, spec.id, Date.now())
    const c = el("div", "card vendor")
    c.dataset.vendor = spec.id

    const top = el("div", "top")
    const name = el("div", "name", spec.name)
    name.append(el("span", "muted small", spec.agents))
    const right = el("div", "right")
    const badge = el("span", "badge", ({ ok: "✓ ", block: "✕ ", fail: "! ", warn: "? ", off: "", none: "" })[st.state] + st.label)
    badge.dataset.state = st.state
    const on = el("button", "switch small")
    on.type = "button"
    on.setAttribute("role", "switch")
    on.setAttribute("aria-checked", String(rule.enabled))
    on.setAttribute("aria-label", "保护 " + spec.name)
    on.title = "按这条规则拦截 " + spec.agents
    on.append(el("span"))
    on.onclick = () => saveRule(spec.id, { enabled: !rule.enabled })
    right.append(badge, on)
    top.append(name, right)

    // the line
    const path = el("div", "path")
    const proxy = opts.verdict?.proxy
    path.append(hop("⌂", "本机", proxy ? "系统代理" : "直连（TUN）"))
    const chainTxt = v?.chains?.length ? v.chains.slice().reverse().join(" → ") : ""
    path.append(hop("⇄", "本地代理", (proxy || "无") + (chainTxt ? " · " + chainTxt : "")))
    if (v && v.confirmed && v.loc) {
      const where = S.countryName(v.loc) + (v.colo ? " · " + v.colo : "")
      path.append(hop("◎", v.ip || "?", where + (v.via && v.via !== spec.host ? "（经 " + v.via + " 测得）" : ""), st.state === "ok" ? "ok" : st.state, true))
    } else {
      path.append(hop("?", "无法确认", v ? (v.reachable ? "出口未知" : "未测到") : "未检测", v ? "block" : "", false))
    }
    const lat = v ? (v.reachable ? v.ms + " ms" + (v.tries > 1 ? "（第 " + v.tries + " 次）" : "") : v.error || "失败") : ""
    path.append(hop(st.state === "ok" ? "✓" : st.state === "fail" ? "!" : st.state === "block" ? "✕" : "·", spec.host, lat, st.state === "none" || st.state === "off" ? "" : st.state))
    c.append(top, path)

    if (v?.carried) {
      const f = el("div", "foot")
      f.append(el("b", "", "最近一次没测通"), document.createTextNode((v.lastError || "连不上") + "，沿用 " + fmtTime(v.checkedAt) + " 测到的线路"))
      c.append(f)
    }
    if (st.why) {
      const f = el("div", "foot")
      f.append(el("b", "", "原因"), document.createTextNode(st.why))
      c.append(f)
    }

    // the rule
    const box = el("div", "rule")
    const region = el("label", "field")
    region.append(el("span", "k", "地区"))
    region.append(select(spec.id, "regionMode", rule.regionMode, [["allow", "只允许"], ["deny", "禁止"]]))
    const rin = listField(spec.id, "regions", "", "留空不限，例如 DE", rule.regions, S.parseRegions).querySelector("input")
    region.append(rin)
    box.append(
      region,
      listField(spec.id, "nodes", "节点", "线路须经过的代理名，例如 corp-proxy", rule.nodes, S.parseNodes, true),
      listField(spec.id, "ips", "出口 IP", "IP 或 CIDR，例如 203.0.113.0/24", rule.ips, S.parseIps, true),
      listField(spec.id, "colos", "机房", "Cloudflare 机房，例如 FRA", rule.colos, S.parseColos),
    )
    const unk = el("label", "field")
    unk.append(el("span", "k", "无法确认时"), select(spec.id, "unknown", rule.unknown, [["block", "拦截"], ["pass", "放行"]]))
    box.append(unk)
    // an AI that isn't guarded shows its line only, not a rule it doesn't use
    if (rule.enabled) c.append(box)
    return c
  }

  function render() {
    if (editing) return
    sw.setAttribute("aria-checked", String(opts.enabled !== false))
    const p = R.probeOf(opts)
    for (const k of ["timeoutSec", "retries", "interval"]) $(k).value = p[k]
    tlsSel.value = p.tls
    providerBox.replaceChildren(...S.providerIds(opts).map(providerRow))

    const sum = S.summary(opts, Date.now())
    const st = $("status")
    st.dataset.state = sum.state
    $("statusIc").textContent = sum.state === "pass" ? "✓" : sum.state === "block" ? "✕" : "–"
    $("statusTitle").textContent = sum.title
    $("statusDetail").textContent = sum.detail

    const v = opts.verdict
    $("checkedAt").textContent = v?.checkedAt ? fmtTime(v.checkedAt) : "未检测"
    const btn = $("check")
    btn.setAttribute("aria-busy", String(!!waitingFor))
    btn.disabled = !!waitingFor

    $("vendors").replaceChildren(...S.VENDORS.map(card))
  }

  render()
  let timer = setInterval(refresh, 5000)
  async function refresh() {
    if (waitingFor) return
    try {
      opts = (await magpie.options.get()) || opts
    } catch {
      return
    }
    render()
  }
  magpie.onVisibility((on) => {
    clearInterval(timer)
    if (on) {
      refresh()
      timer = setInterval(refresh, 5000)
    }
  })
})()
