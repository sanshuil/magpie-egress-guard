// The plugin's page in magpie's window. Its frame is sandboxed with no
// network (connect-src 'none'), so the page measures nothing itself: it
// reads and writes the plugin's options through magpie's bridge. The
// probe (bin/probe.mjs, run by the LaunchAgent) writes the verdict there
// and watches for checkRequestedAt, which the 检测 button sets.
;(async () => {
  const S = EgressStatus
  const $ = (id) => document.getElementById(id)
  await magpie.ready

  let opts = (await magpie.options.get()) || {}
  let waitingFor = 0 // checkRequestedAt we wait on

  // ---- writing options -----------------------------------------------------
  // options.set replaces them whole, so every write starts from a fresh
  // read (the probe writes the verdict meanwhile), and magpie takes one
  // write a second per page
  let lastSet = 0
  let chain = Promise.resolve()
  function save(change) {
    chain = chain.then(async () => {
      const wait = lastSet + 1100 - Date.now()
      if (wait > 0) await new Promise((r) => setTimeout(r, wait))
      try {
        const cur = (await magpie.options.get()) || {}
        const next = change({ ...cur })
        lastSet = Date.now()
        opts = (await magpie.options.set(next)) || next
        note("")
      } catch (e) {
        note("保存失败：" + (e?.message || e), true)
      }
      render()
    })
    return chain
  }
  function note(text, err) {
    const n = $("saveNote")
    n.textContent = text
    n.classList.toggle("err", !!err)
  }

  // ---- controls ------------------------------------------------------------
  const sw = $("enabled")
  sw.onclick = () => {
    const on = sw.getAttribute("aria-checked") !== "true"
    sw.setAttribute("aria-checked", String(on))
    save((o) => ({ ...o, enabled: on }))
  }

  const allowIn = $("allow")
  const commitAllow = () => {
    const { codes, bad } = S.parseAllow(allowIn.value)
    if (bad.length) {
      note("不是两位国家代码：" + bad.join("，"), true)
      return
    }
    const cur = S.allowOf(opts)
    if (codes.join(",") === cur.join(",")) {
      allowIn.value = codes.join(", ")
      return
    }
    allowIn.value = codes.join(", ")
    save((o) => ({ ...o, allow: codes }))
  }
  allowIn.addEventListener("change", commitAllow)
  allowIn.addEventListener("keydown", (e) => {
    if (e.key === "Enter") allowIn.blur()
  })

  const agentsBox = $("agents")
  for (const a of S.AGENTS) {
    const l = document.createElement("label")
    const c = document.createElement("input")
    c.type = "checkbox"
    c.value = a.id
    c.onchange = () => {
      const picked = [...agentsBox.querySelectorAll("input:checked")].map((x) => x.value)
      save((o) => {
        // keep ids the page doesn't list (set by hand) as they were
        const known = S.AGENTS.map((x) => x.id)
        const others = S.agentsOf(o).filter((id) => known.indexOf(id) < 0)
        return { ...o, agents: [...picked, ...others] }
      })
    }
    const v = S.VENDORS.find((x) => x.id === a.vendor)
    const tag = document.createElement("span")
    tag.className = "v"
    tag.textContent = v ? v.name.split(" ")[0] : a.vendor
    l.append(c, document.createTextNode(a.name), tag)
    l.title = "ctx.agent = " + a.id
    agentsBox.append(l)
  }

  $("check").onclick = () => {
    const at = Date.now()
    waitingFor = at
    render()
    save((o) => ({ ...o, checkRequestedAt: at }))
    const until = at + 45e3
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
        note("后台检测 45 秒内没有回应：LaunchAgent io.github.magpie-egress-guard 在运行吗？", true)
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

  function card(spec, v, verdict, allow, guardedBy) {
    const s = S.vendorState(v, allow)
    const c = el("div", "card vendor")
    const top = el("div", "top")
    const name = el("div", "name", spec.name)
    if (guardedBy.length) {
      const t = el("span", "tag", "保护中")
      t.title = guardedBy.join("、")
      name.append(t)
    }
    const badge = el("span", "badge", ({ ok: "✓ ", block: "✕ ", fail: "! ", none: "" })[s.state] + s.label)
    badge.dataset.state = s.state
    top.append(name, badge)

    const path = el("div", "path")
    const proxy = verdict?.proxy
    path.append(hop("⌂", "本机", proxy ? "系统代理" : "直连（TUN）"))
    const chain = v?.chains?.length ? v.chains.slice().reverse().join(" → ") : ""
    path.append(hop("⇄", "本地代理", (proxy || "无") + (chain ? " · " + chain : ""), "", false))
    if (v && v.confirmed && v.loc) {
      const where = S.countryName(v.loc) + (v.colo ? " · " + v.colo : "")
      path.append(hop("◎", v.ip || "?", where + (v.via && v.via !== spec.host ? "（经 " + v.via + " 测得）" : ""), S.regionAllowed(v.loc, allow) ? "ok" : "block", true))
    } else {
      path.append(hop("?", "无法确认", v ? (v.reachable ? "出口未知" : "未测到") : "未检测", v ? "block" : "", false))
    }
    path.append(hop(s.state === "ok" ? "✓" : s.state === "fail" ? "!" : s.state === "block" ? "✕" : "·", spec.host, v ? (v.reachable ? v.ms + " ms" : v.error || "失败") : "", s.state === "none" ? "" : s.state, false))

    c.append(top, path)
    const foot = []
    if (s.why && s.state !== "ok") foot.push(["原因", s.why])
    if (v?.rule) foot.push(["规则", v.rule])
    if (v?.magpieChains?.length) foot.push(["magpie 实际线路", v.magpieChains.map((x) => x.slice().reverse().join(" → ")).join(" / ")])
    if (foot.length) {
      const f = el("div", "foot")
      foot.forEach(([k, val], i) => {
        if (i) f.append(document.createTextNode("　"))
        f.append(el("b", "", k), document.createTextNode(val))
      })
      c.append(f)
    }
    return c
  }

  function render() {
    const enabled = opts.enabled !== false
    sw.setAttribute("aria-checked", String(enabled))
    if (document.activeElement !== allowIn) allowIn.value = S.allowOf(opts).join(", ")
    const agents = S.agentsOf(opts)
    for (const c of agentsBox.querySelectorAll("input")) c.checked = agents.indexOf(c.value) >= 0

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
    if (opts.probe?.interval > 0) $("interval").textContent = String(opts.probe.interval)

    const allow = S.allowOf(opts)
    const box = $("vendors")
    box.replaceChildren(
      ...S.VENDORS.map((spec) => {
        const by = S.AGENTS.filter((a) => a.vendor === spec.id && agents.indexOf(a.id) >= 0).map((a) => a.name)
        return card(spec, v?.vendors?.[spec.id], v, allow, enabled ? by : [])
      }),
    )
  }

  render()
  // the probe writes a new verdict every interval; read it while seen
  let timer = setInterval(refresh, 5000)
  async function refresh() {
    if (waitingFor) return
    try {
      opts = (await magpie.options.get()) || opts
    } catch {
      return
    }
    if (document.activeElement !== allowIn) render()
  }
  magpie.onVisibility((on) => {
    clearInterval(timer)
    if (on) {
      refresh()
      timer = setInterval(refresh, 5000)
    }
  })
})()
