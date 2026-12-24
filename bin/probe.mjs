#!/usr/bin/env node
// Line check for magpie-egress-guard.
//
// For each vendor it opens a connection to the vendor's API host the way
// magpie does (through the system's HTTP proxy when one is set, else
// straight out, where a TUN takes it) and:
//
//  - asks the mihomo controller which rule and proxy chain that very
//    connection got (matched by its local port in /connections);
//  - reads the egress IP, country (loc) and Cloudflare data centre (colo)
//    from the host's own /cdn-cgi/trace when the host is behind Cloudflare
//    (Anthropic, OpenAI, xAI, Mistral);
//  - for a host that is not (Google's generativelanguage.googleapis.com),
//    finds a Cloudflare host whose connection went out on the identical
//    proxy chain, at the same moment, and takes that trace as the egress.
//    With no controller, or no host on the same chain, the egress is
//    "not confirmed", which the middleware treats as blocked.
//
// It also looks for magpie's own live connections to each host in
// /connections; when magpie's chain differs from the probe's (a rule by
// process name, say) the egress is not confirmed either.
//
// The result goes into the plugin's options with `magpie plugin options`,
// where the middleware and the plugin's page read it. Settings the page
// writes (enabled, allow, agents) are kept. The page's 检测 button sets
// options.checkRequestedAt; a running probe notices (it watches the
// options file's mtime) and checks at once.
//
//   node bin/probe.mjs --once            check once and write
//   node bin/probe.mjs --interval 60     keep checking (what the LaunchAgent runs)
//   node bin/probe.mjs --once --dry      check and print, write nothing
//
// flags: --proxy host:port | none   (default: the macOS system HTTPS proxy)
//        --controller <unix path | http://host:port>   (default: found from
//        the running mihomo/clash core: -ext-ctl-unix, -ext-ctl and its
//        config's external-controller / secret; or EGRESS_GUARD_CONTROLLER)
//        --controller-secret <s>    (or EGRESS_GUARD_CONTROLLER_SECRET)
//        --mihomo <unix socket>     (old name of --controller)
//        --plugin magpie-egress-guard
//        --magpie <path to magpie>
//        --interval / --timeout (ms) seed options.probe the first time;
//        after that the page's settings (options.probe) are used

import { execFileSync } from "node:child_process"
import { existsSync, readFileSync, statSync } from "node:fs"
import http from "node:http"
import https from "node:https"
import net from "node:net"
import tls from "node:tls"
import os from "node:os"
import path from "node:path"
import { fileURLToPath } from "node:url"
import { rulesOf, probeOf, check, maxAgeOf } from "../egress-guard.middleware.js"

export const VENDORS = {
  anthropic: { name: "Anthropic", host: "api.anthropic.com", trace: true },
  openai: { name: "OpenAI", host: "api.openai.com", trace: true },
  google: { name: "Google Gemini", host: "generativelanguage.googleapis.com", trace: false },
  xai: { name: "xAI Grok", host: "api.x.ai", trace: true },
  mistral: { name: "Mistral", host: "api.mistral.ai", trace: true },
}

// Cloudflare hosts tried, after the vendors' own, to find one on the same
// chain as a vendor whose host has no trace.
export const EXTRA_TRACE_HOSTS = ["grok.com", "x.ai", "chat.mistral.ai", "www.cloudflare.com", "one.one.one.one"]


function args(argv) {
  const o = {
    interval: 0,
    once: false,
    dry: false,
    plugin: "magpie-egress-guard",
    magpie: "",
    proxy: "",
    mihomo: "",
    controller: "",
    controllerSecret: "",
    optionsFile: path.join(os.homedir(), ".config", "magpie", "plugins.json"),
    timeout: 0,
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    const next = () => argv[++i] ?? ""
    if (a === "--interval") o.interval = Number(next())
    else if (a === "--once") o.once = true
    else if (a === "--dry") o.dry = true
    else if (a === "--plugin") o.plugin = next()
    else if (a === "--magpie") o.magpie = next()
    else if (a === "--proxy") o.proxy = next()
    else if (a === "--mihomo") o.mihomo = next()
    else if (a === "--controller") o.controller = next()
    else if (a === "--controller-secret") o.controllerSecret = next()
    else if (a === "--options-file") o.optionsFile = next()
    else if (a === "--timeout") o.timeout = Number(next())
    else {
      console.error("unknown flag: " + a)
      process.exit(2)
    }
  }
  if (!o.once && !(o.interval > 0)) o.once = true
  return o
}


function magpieBin(given) {
  for (const p of [given, process.env.MAGPIE_BIN, "/Applications/magpie.app/Contents/MacOS/magpie"]) {
    if (p && existsSync(p)) return p
  }
  return "magpie"
}

export function parseTrace(text) {
  const kv = {}
  for (const line of String(text).split("\n")) {
    const i = line.indexOf("=")
    if (i > 0) kv[line.slice(0, i).trim()] = line.slice(i + 1).trim()
  }
  return kv
}

// ---- the local proxy and mihomo ------------------------------------------

// systemProxy is the macOS system HTTPS proxy ("127.0.0.1:7890"), or "".
export function parseScutil(text) {
  const kv = {}
  for (const m of String(text).matchAll(/^\s*(\w+)\s*:\s*(.*?)\s*$/gm)) kv[m[1]] = m[2]
  if (kv.HTTPSEnable === "1" && kv.HTTPSProxy && kv.HTTPSPort) return kv.HTTPSProxy + ":" + kv.HTTPSPort
  if (kv.HTTPEnable === "1" && kv.HTTPProxy && kv.HTTPPort) return kv.HTTPProxy + ":" + kv.HTTPPort
  return ""
}

function systemProxy() {
  try {
    return parseScutil(execFileSync("/usr/sbin/scutil", ["--proxy"], { encoding: "utf8", timeout: 3000 }))
  } catch {
    return ""
  }
}

// A mihomo/clash core exposes its external controller either on a unix
// socket (-ext-ctl-unix, external-controller-unix) or over HTTP
// (external-controller, optionally with a secret). Both forms are supported
// and both are found from the running core's own arguments and config, so
// any client (Clash Verge, Mlash, ...) works without configuration. A
// secret is read at check time and never written into the plugin's options
// or the verdict.

const unquote = (v) => String(v || "").replace(/^["']|["']$/g, "")

export function parseControllerSpec(spec, secret) {
  const s = String(spec || "").trim()
  if (!s) return null
  if (/^https?:\/\//i.test(s)) {
    let u
    try {
      u = new URL(s)
    } catch {
      return null
    }
    return { kind: "http", url: u.origin, secret: secret || u.searchParams.get("secret") || "" }
  }
  return { kind: "unix", path: s.startsWith("unix:") ? s.slice(5) : s }
}

// coreControllers reads `ps -axo command` for the endpoints a core was
// started with, and the config file it was told to use.
export function coreControllers(psText) {
  const out = []
  for (const line of String(psText || "").split("\n")) {
    if (!/\b(mihomo|clash|sing-box)\b/i.test(line)) continue
    if (!/-ext-ctl|external-controller/.test(line) && !/\s-(f|d)[= ]/.test(line)) continue
    const pick = (flag) => unquote((new RegExp("(?:^|\\s)" + flag + "[= ]+(\"[^\"]+\"|\\S+)").exec(line) || [])[1])
    out.push({ unix: pick("-ext-ctl-unix"), addr: pick("-ext-ctl"), config: pick("-f"), dir: pick("-d") })
  }
  return out
}

// controllerFromConfig reads external-controller, external-controller-unix
// and secret from a core's config.
export function controllerFromConfig(text) {
  const kv = {}
  for (const m of String(text || "").matchAll(/^[ \t]*(external-controller(?:-unix)?|secret)[ \t]*:[ \t]*(.*?)[ \t]*$/gm)) {
    kv[m[1]] = unquote(m[2])
  }
  return { addr: kv["external-controller"] || "", unix: kv["external-controller-unix"] || "", secret: kv["secret"] || "" }
}

// describeController is what goes into the verdict: never the secret.
export function describeController(c) {
  if (!c) return ""
  return c.kind === "http" ? c.url : "unix:" + c.path
}

function psOutput() {
  try {
    return execFileSync("/bin/ps", ["-axo", "command"], { encoding: "utf8", timeout: 3000, maxBuffer: 8 << 20 })
  } catch {
    return ""
  }
}

function readConfig(file) {
  try {
    return controllerFromConfig(readFileSync(file, "utf8"))
  } catch {
    return {}
  }
}

function httpController(addr, secret) {
  const a = String(addr || "").trim()
  if (!a) return null
  return { kind: "http", url: "http://" + (/:\d+$/.test(a) ? a : a + ":9090"), secret: secret || "" }
}

// discoverController: what was asked for, else what the running core uses,
// else the well-known Clash Verge socket.
export function discoverController(given, secretGiven, psText) {
  const secret = secretGiven || process.env.EGRESS_GUARD_CONTROLLER_SECRET || ""
  for (const spec of [given, process.env.EGRESS_GUARD_CONTROLLER, process.env.MIHOMO_SOCKET]) {
    const c = parseControllerSpec(spec, secret)
    if (c && (c.kind === "http" || existsSync(c.path))) return c
  }
  for (const core of coreControllers(psText === undefined ? psOutput() : psText)) {
    const cfg = core.config ? readConfig(core.config) : {}
    if (core.unix && existsSync(core.unix)) return { kind: "unix", path: core.unix }
    if (cfg.unix && existsSync(cfg.unix)) return { kind: "unix", path: cfg.unix }
    const http = httpController(core.addr || cfg.addr, secret || cfg.secret)
    if (http) return http
  }
  const uid = typeof process.getuid === "function" ? process.getuid() : 0
  for (const p of [`/var/run/clash-verge-service/users/${uid}/verge-mihomo.sock`, "/tmp/verge/verge-mihomo.sock"]) {
    if (existsSync(p)) return { kind: "unix", path: p }
  }
  return null
}

export async function controllerGet(ctl, p, timeout = 3000) {
  if (!ctl) throw new Error("no controller")
  if (ctl.kind === "http") {
    const r = await fetch(ctl.url + p, {
      headers: ctl.secret ? { authorization: "Bearer " + ctl.secret } : {},
      signal: AbortSignal.timeout(timeout),
    })
    if (!r.ok) throw new Error("controller " + r.status)
    return await r.json()
  }
  return new Promise((resolve, reject) => {
    const q = http.get({ socketPath: ctl.path, path: p, timeout }, (r) => {
      let b = ""
      r.setEncoding("utf8")
      r.on("data", (d) => (b += d))
      r.on("end", () => {
        try {
          resolve(JSON.parse(b))
        } catch (e) {
          reject(e)
        }
      })
    })
    q.on("timeout", () => q.destroy(new Error("controller timeout")))
    q.on("error", reject)
  })
}

// connOf is the connection in mihomo's /connections that our socket made:
// the one from our local port, to host.
export function connOf(connections, localPort, host) {
  const list = (connections && connections.connections) || []
  const c = list.find((c) => Number(c.metadata?.sourcePort) === localPort && (!host || c.metadata?.host === host))
  if (!c) return null
  return { chains: c.chains || [], rule: c.rule || "", payload: c.rulePayload || "" }
}

// magpieChains are the chains of magpie's own live connections to host.
export function magpieChainsOf(connections, host) {
  const seen = new Map()
  for (const c of (connections && connections.connections) || []) {
    const m = c.metadata || {}
    if (m.host !== host) continue
    if (!/^magpie(?:-bun)?$/.test(String(m.process || ""))) continue
    const k = (c.chains || []).join(" < ")
    if (!seen.has(k)) seen.set(k, c.chains || [])
  }
  return [...seen.values()]
}

export const sameChain = (a, b) => Array.isArray(a) && Array.isArray(b) && a.length > 0 && a.length === b.length && a.every((x, i) => x === b[i])

// ---- one request -----------------------------------------------------------

// tunnel opens a TLS connection to host:443, through proxy when given
// ("host:port"). onRaw(localPort) is called once the TCP leg (and the
// proxy's CONNECT) is up, before TLS, so the chain can be looked up even
// when the far end then resets the connection; the probe waits for it
// before starting TLS.
function tunnel(host, proxy, timeout, onRaw) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => fail(new Error("ETIMEDOUT")), timeout)
    let raw = null
    const fail = (e) => {
      clearTimeout(timer)
      raw?.destroy()
      reject(e)
    }
    const startTLS = async (socket, localPort) => {
      try {
        await onRaw?.(localPort)
      } catch {
        /* a lookup that fails changes nothing */
      }
      const t = tls.connect({ socket, servername: host, ALPNProtocols: ["http/1.1"] }, () => {
        clearTimeout(timer)
        resolve({ socket: t, localPort })
      })
      t.on("error", fail)
    }
    if (proxy) {
      const [ph, pp] = splitHostPort(proxy)
      const q = http.request({ host: ph, port: pp, method: "CONNECT", path: host + ":443", headers: { host: host + ":443" }, agent: false })
      q.on("connect", (res, socket) => {
        raw = socket
        if (res.statusCode !== 200) return fail(new Error("proxy CONNECT " + res.statusCode))
        startTLS(socket, socket.localPort)
      })
      q.on("error", fail)
      q.end()
    } else {
      raw = net.connect(443, host, () => startTLS(raw, raw.localPort))
      raw.on("error", fail)
    }
  })
}

function splitHostPort(s) {
  const i = s.lastIndexOf(":")
  return i > 0 ? [s.slice(0, i), Number(s.slice(i + 1))] : [s, 80]
}

// fetchOn makes one GET on host and, while the connection is still open,
// asks mihomo for its chain.
async function fetchOn(host, urlPath, ctx) {
  const started = Date.now()
  const out = { host, ms: 0, status: 0, body: "", chains: null, rule: "", payload: "", error: "" }
  const lookup = async (localPort) => {
    if (!ctx.controller) return
    // mihomo lists a connection once it has dialled out for it; with a
    // proxy's CONNECT answered that is already so, straight out (TUN) it
    // can lag a moment
    for (let i = 0; i < 4 && !out.chains; i++) {
      const c = connOf(await controllerGet(ctx.controller, "/connections"), localPort, host)
      if (c) Object.assign(out, c)
      else await new Promise((r) => setTimeout(r, 200))
    }
  }
  let conn
  try {
    conn = await tunnel(host, ctx.proxy, ctx.timeout, lookup)
  } catch (e) {
    out.ms = Date.now() - started
    out.error = errCode(e)
    return out
  }
  try {
    const res = await new Promise((resolve, reject) => {
      const q = https.request({ host, path: urlPath, method: "GET", agent: false, createConnection: () => conn.socket, headers: { "user-agent": "magpie-egress-guard", connection: "close" } }, (r) => {
        let b = ""
        r.setEncoding("utf8")
        r.on("data", (d) => {
          if (b.length < 4096) b += d
        })
        r.on("end", () => resolve({ status: r.statusCode, body: b }))
        r.on("error", reject)
      })
      q.setTimeout(ctx.timeout, () => q.destroy(new Error("ETIMEDOUT")))
      q.on("error", reject)
      q.end()
    })
    out.status = res.status
    out.body = res.body
    // not listed yet before TLS: it is by now, and the socket is still open
    if (!out.chains) await lookup(conn.localPort).catch(() => {})
  } catch (e) {
    out.error = errCode(e)
  } finally {
    conn.socket.destroy()
    out.ms = Date.now() - started
  }
  return out
}

const errCode = (e) => String(e?.code || e?.cause?.code || e?.message || e)

// ---- Go TLS probe (same TLS stack as magpie) -------------------------------
// Some corporate proxies classify TLS ClientHello and route Node's connections
// out of a different exit than Go's. bin/trace.go uses Go's crypto/tls so the
// probe measures the line magpie actually takes. It's compiled once into the
// user's cache; when Go isn't installed the probe falls back to Node TLS.

const BIN_DIR = path.dirname(fileURLToPath(import.meta.url))
const GO_SRC = path.join(BIN_DIR, "trace.go")
const GO_BIN = path.join(os.homedir(), ".cache", "magpie-egress-guard", "trace-go")
let goBuild = null

function goCompiler() {
  for (const p of [process.env.EGRESS_GUARD_GO, "/opt/homebrew/bin/go", "/usr/local/bin/go"]) {
    if (p && existsSync(p)) return p
  }
  for (const d of String(process.env.PATH || "").split(":")) {
    const p = path.join(d, "go")
    if (d && existsSync(p)) return p
  }
  return ""
}

function ensureGo() {
  if (!goCompiler() || !existsSync(GO_SRC)) return Promise.resolve("")
  if (goBuild) return goBuild
  goBuild = new Promise((resolve) => {
    try {
      const fresh = existsSync(GO_BIN) && statSync(GO_BIN).mtimeMs >= statSync(GO_SRC).mtimeMs
      if (!fresh) {
        import("node:fs").then(({ mkdirSync }) => {
          mkdirSync(path.dirname(GO_BIN), { recursive: true })
          execFileSync(goCompiler(), ["build", "-o", GO_BIN, GO_SRC], { cwd: BIN_DIR, timeout: 60000, stdio: "pipe" })
          resolve(GO_BIN)
        }).catch(() => resolve(""))
      } else resolve(GO_BIN)
    } catch {
      resolve("")
    }
  })
  return goBuild
}

// goFetchOn has the same shape as fetchOn: (host, urlPath, ctx) -> result
export async function goFetchOn(host, urlPath, ctx) {
  const bin = await ensureGo()
  if (!bin) return { host, ms: 0, status: 0, body: "", chains: null, rule: "", payload: "", error: "go helper unavailable" }
  const started = Date.now()
  const input = JSON.stringify({
    host,
    path: urlPath,
    proxy: ctx.proxy || "",
    controller: ctx.controller || null,
    mihomo: ctx.controller && ctx.controller.kind === "unix" ? ctx.controller.path : "",
    timeoutMs: ctx.timeout || 8000,
  })
  try {
    const out = execFileSync(bin, [], { input, encoding: "utf8", timeout: (ctx.timeout || 8000) + 3000, stdio: ["pipe", "pipe", "ignore"] })
    const r = JSON.parse(out)
    return {
      host,
      ms: Number(r.ms) || Date.now() - started,
      status: Number(r.status) || 0,
      body: String(r.body || ""),
      chains: Array.isArray(r.chains) && r.chains.length ? r.chains : null,
      rule: String(r.rule || ""),
      payload: String(r.payload || ""),
      error: String(r.error || ""),
    }
  } catch (e) {
    return { host, ms: Date.now() - started, status: 0, body: "", chains: null, rule: "", payload: "", error: errCode(e) }
  }
}

export async function autoFetchOn(host, urlPath, ctx) {
  const mode = ctx.tls || "auto"
  if (mode === "node") return fetchOn(host, urlPath, ctx)
  if (mode === "go" || (await ensureGo())) return goFetchOn(host, urlPath, ctx)
  return fetchOn(host, urlPath, ctx)
}

function traceOf(r) {
  const kv = parseTrace(r.body)
  return { loc: (kv.loc || "").toUpperCase(), colo: kv.colo || "", ip: kv.ip || "" }
}

// ---- measuring -------------------------------------------------------------

// measure checks every vendor and gives the verdict the middleware reads.
// fetcher is fetchOn, or a stand-in for the tests.
// withRetries asks again after a failure: a slow or flaky proxy is not a
// wrong line. Only the last try's failure counts.
export function withRetries(fetcher, retries, gapMs = 1000) {
  return async (host, p, ctx) => {
    let r
    for (let i = 0; i <= retries; i++) {
      if (i && gapMs) await new Promise((res) => setTimeout(res, gapMs))
      r = await fetcher(host, p, ctx)
      if (!r.error) return { ...r, tries: i + 1 }
    }
    return { ...r, tries: retries + 1 }
  }
}

export async function measure(opts = {}, rawFetcher = autoFetchOn) {
  const ctx = {
    proxy: opts.proxy || "",
    controller: opts.controller || (opts.sock ? { kind: "unix", path: opts.sock } : null),
    timeout: opts.timeout || 8000,
    tls: opts.tls || "auto",
  }
  const fetcher = withRetries(rawFetcher, Number.isInteger(opts.retries) ? opts.retries : 1, opts.retryGapMs ?? 1000)
  // Only enabled vendors need a check; disabled ones keep their previous
  // line in tick(), so a page 检测 doesn't wait on Google's extra hosts.
  const all = Object.keys(VENDORS)
  const names = Array.isArray(opts.vendors) && opts.vendors.length
    ? all.filter((n) => opts.vendors.includes(n))
    : all
  const first = await Promise.all(
    names.map((n) => fetcher(VENDORS[n].host, VENDORS[n].trace ? "/cdn-cgi/trace" : "/", ctx)),
  )
  const traced = [] // { host, chains, loc, colo, ip } of every good trace
  first.forEach((r, i) => {
    if (!VENDORS[names[i]].trace || r.error) return
    const t = traceOf(r)
    if (t.loc) traced.push({ host: r.host, chains: r.chains, ...t })
  })

  let connections = null
  if (ctx.controller) {
    try {
      connections = await controllerGet(ctx.controller, "/connections")
    } catch {
      /* none */
    }
  }

  const vendors = {}
  const extras = [...EXTRA_TRACE_HOSTS]
  for (let i = 0; i < names.length; i++) {
    const n = names[i]
    const spec = VENDORS[n]
    const r = first[i]
    const v = {
      name: spec.name,
      host: spec.host,
      reachable: !r.error,
      status: r.status,
      ms: r.ms,
      tries: r.tries || 1,
      chains: r.chains || [],
      rule: r.rule ? r.rule + (r.payload ? "," + r.payload : "") : "",
      confirmed: false,
      loc: "",
      colo: "",
      ip: "",
      via: "",
      error: r.error || "",
    }
    if (spec.trace && !r.error) {
      const t = traceOf(r)
      Object.assign(v, t)
      v.via = spec.host
      v.confirmed = !!t.loc
      if (!t.loc) v.error = "trace had no loc (HTTP " + r.status + ")"
    } else if (!spec.trace && !r.error) {
      // the same chain, measured on a Cloudflare host
      if (!r.chains || !r.chains.length) {
        v.error = ctx.controller ? "mihomo had no record of the connection" : "no mihomo controller to tell the line"
      } else {
        let hit = traced.find((t) => sameChain(t.chains, r.chains))
        if (!hit) {
          // up to three extra Cloudflare hosts, in parallel, so one slow
          // host can't hold a check for minutes
          const batch = extras.splice(0, 3)
          const got = await Promise.all(batch.map((h) => fetcher(h, "/cdn-cgi/trace", ctx)))
          got.forEach((x, j) => {
            if (x.error) return
            const t = traceOf(x)
            if (t.loc) traced.push({ host: batch[j], chains: x.chains, ...t })
          })
          hit = traced.find((t) => sameChain(t.chains, r.chains))
        }
        if (hit) {
          Object.assign(v, { loc: hit.loc, colo: hit.colo, ip: hit.ip, via: hit.host, confirmed: true })
        } else {
          v.error = "no Cloudflare host found on the same line (" + r.chains.join(" < ") + ")"
        }
      }
    }
    // what magpie itself goes out on, when it has a connection open
    const mine = connections ? magpieChainsOf(connections, spec.host) : []
    if (mine.length) {
      v.magpieChains = mine
      if (v.confirmed && v.chains.length && mine.some((c) => !sameChain(c, v.chains))) {
        v.confirmed = false
        v.error = "magpie goes out on " + mine.map((c) => c.join(" < ")).join(" / ") + ", not the checked " + v.chains.join(" < ")
      }
    }
    vendors[n] = v
  }
  const at = Date.now()
  for (const n of names) if (vendors[n].reachable) vendors[n].checkedAt = at
  const verdict = { checkedAt: at, proxy: ctx.proxy, controller: describeController(ctx.controller), vendors }
  // for the log only; the middleware decides with the rules it has then
  const rules = opts.rules || rulesOf({})
  for (const n of names) vendors[n].state = rules[n].enabled ? check(rules[n], vendors[n], "").state : "off"
  return verdict
}

// ---- options ---------------------------------------------------------------

function readOptions(o) {
  try {
    const out = execFileSync(magpieBin(o.magpie), ["plugin", "options", o.plugin], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 15000 })
    const j = JSON.parse(out)
    return j && typeof j === "object" ? j : {}
  } catch {
    return null
  }
}

// carryForward: a vendor this check couldn't reach keeps the line the last
// check confirmed for it, while that is younger than maxAge. A blip on a
// flaky proxy is not a wrong line; a reached line that is wrong replaces
// it at once. The middleware ages it by its own checkedAt.
export function carryForward(prev, verdict, maxAgeSec) {
  if (!prev || !prev.vendors) return verdict
  for (const [id, v] of Object.entries(verdict.vendors)) {
    if (v.reachable) continue
    const old = prev.vendors[id]
    if (!old || !old.reachable || !old.confirmed) continue
    const at = old.checkedAt || prev.checkedAt
    if (!(at > 0) || verdict.checkedAt - at > maxAgeSec * 1000) continue
    verdict.vendors[id] = { ...old, checkedAt: at, carried: true, lastError: v.error, tries: v.tries }
  }
  return verdict
}

// merged keeps what the page set, turns the old single setting into
// per-vendor rules once, and seeds what is missing.
export function merged(current, o, verdict) {
  const cur = current && typeof current === "object" ? current : {}
  const next = { ...cur }
  if (typeof next.enabled !== "boolean") next.enabled = true
  next.rules = rulesOf(cur)
  delete next.allow
  delete next.agents
  delete next.maxAgeSec
  const p = probeOf(cur)
  if (!cur.probe || !Number.isFinite(cur.probe.timeoutSec)) {
    if (o.timeout) p.timeoutSec = Math.round(o.timeout / 1000)
    if (o.interval > 0) p.interval = o.interval
  }
  next.probe = p
  if (verdict) next.verdict = verdict
  return next
}

function write(o, options) {
  execFileSync(magpieBin(o.magpie), ["plugin", "options", o.plugin, JSON.stringify(options)], { stdio: ["ignore", "ignore", "pipe"], timeout: 15000 })
}

function line(verdict) {
  const t = new Date(verdict.checkedAt).toISOString()
  const parts = Object.entries(verdict.vendors).map(([n, r]) =>
    `${n}=${({ ok: "PASS", block: "BLOCK", off: "off", unknown: r.reachable ? "UNSURE" : "FAIL" })[r.state] || "?"} ${r.loc || "?"}/${r.colo || "?"} ${r.ip || ""} ${r.ms}ms${r.tries > 1 ? " x" + r.tries : ""}` +
    (r.chains?.length ? " [" + r.chains.join("<") + "]" : "") + (r.via && r.via !== r.host ? " via " + r.via : "") + (r.carried ? " (kept last line; now " + r.lastError + ")" : "") + (r.rechecked ? " (rechecked " + (r.state === "ok" ? "ok" : "still bad") + ")" : "") + (r.error ? " " + r.error : ""))
  return `${t} proxy=${verdict.proxy || "none"} ctl=${verdict.controller || "none"} ${parts.join(" | ")}`
}

// recheckBad: a single bad sample on a line that was just good is often a
// brief upstream wobble (the corporate proxy answering from another exit
// for one connection). Ask that vendor once more before accepting a BLOCK;
// if the second sample is good, keep it. A genuinely wrong node or a
// sustained wrong region fails both samples and still blocks.
export async function recheckBad(prev, verdict, rules, measureFn, opts) {
  for (const [id, v] of Object.entries(verdict.vendors)) {
    if (!rules[id]?.enabled || v.state !== "block" || !VENDORS[id].trace) continue
    const again = await measureFn({ ...opts, vendors: [id] })
    const r = again.vendors[id]
    if (r && r.state === "ok") verdict.vendors[id] = { ...r, rechecked: true, previousError: v.error }
    else verdict.vendors[id] = { ...v, rechecked: true }
  }
  return verdict
}

async function tick(o, requestedAt) {
  const before = readOptions(o)
  const p = probeOf(before || {})
  const proxy = o.proxy === "none" ? "" : o.proxy || systemProxy()
  const timeout = before?.probe?.timeoutSec ? p.timeoutSec * 1000 : o.timeout || p.timeoutSec * 1000
  const rules = rulesOf(before || {})
  const controller = discoverController(o.controller || o.mihomo, o.controllerSecret)
  const opts = { rules, proxy, controller, timeout, retries: p.retries, tls: p.tls }
  const enabled = Object.keys(VENDORS).filter((n) => rules[n].enabled)
  let verdict = carryForward(before?.verdict, enabled.length ? await measure({ ...opts, vendors: enabled }) : { checkedAt: Date.now(), proxy, controller: describeController(controller), vendors: {} }, maxAgeOf(before || {}))
  verdict = await recheckBad(before?.verdict, verdict, rules, measure, opts)
  for (const n of Object.keys(VENDORS)) if (!rules[n].enabled) {
    const old = before?.verdict?.vendors?.[n]
    verdict.vendors[n] = old ? { ...old, state: "off" } : { state: "off", name: VENDORS[n].name, host: VENDORS[n].host }
  }
  if (requestedAt) verdict.requestedAt = requestedAt
  console.log(line(verdict))
  const fine = () => Object.values(verdict.vendors).every((r) => r.state !== "block")
  if (o.dry) return fine()
  try {
    // read again just before writing, so a change the page made while we
    // measured stands
    const now = readOptions(o) ?? before
    write(o, merged(now, o, verdict))
  } catch (e) {
    console.error("writing plugin options failed: " + (e.stderr?.toString().trim() || e.message))
    return false
  }
  return fine()
}

async function main() {
  const o = args(process.argv.slice(2))
  if (o.once) process.exit((await tick(o)) ? 0 : 1)

  let running = false
  let again = 0 // a 检测 that came while a check ran
  let handled = readOptions(o)?.checkRequestedAt || 0
  let nextAt = 0
  let mtime = 0
  const run = async (requestedAt) => {
    if (running) {
      again = Math.max(again, requestedAt || 0) || again || -1
      return
    }
    running = true
    try {
      await tick(o, requestedAt)
    } catch (e) {
      console.error("check failed: " + (e?.stack || e))
    }
    running = false
    const cur = readOptions(o)
    const every = cur?.probe?.interval ? probeOf(cur).interval : o.interval
    nextAt = Date.now() + every * 1000
    if (again) {
      const r = again > 0 ? again : 0
      again = 0
      run(r)
    }
  }
  for (;;) {
    // the page's 检测: options.checkRequestedAt newer than the last one seen
    let m = 0
    try {
      m = statSync(o.optionsFile).mtimeMs
    } catch {
      m = Math.floor(Date.now() / 5000) // no file to watch: ask every 5s
    }
    if (m !== mtime) {
      mtime = m
      const req = readOptions(o)?.checkRequestedAt || 0
      if (req > handled) {
        handled = req
        console.log(new Date().toISOString() + " check asked from the page")
        run(req)
      }
    }
    if (!running && Date.now() >= nextAt) run(0)
    await new Promise((r) => setTimeout(r, 1000))
  }
}

if (import.meta.url === `file://${process.argv[1]}`) main()
