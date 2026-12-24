import { test } from "node:test"
import assert from "node:assert/strict"
import { measure, connOf, magpieChainsOf, sameChain, merged, parseScutil, withRetries, carryForward, recheckBad, parseControllerSpec, coreControllers, controllerFromConfig, discoverController, controllerGet, describeController, VENDORS } from "../bin/probe.mjs"
import { fileURLToPath } from "node:url"
import http from "node:http"
import { rulesOf } from "../egress-guard.middleware.js"

const strictAll = rulesOf({ rules: Object.fromEntries(["anthropic", "openai", "google", "xai", "mistral"].map((id) => [id, { enabled: true, regionMode: "allow", regions: ["DE"] }])) })
const anyRegion = rulesOf({ rules: Object.fromEntries(["anthropic", "openai", "google", "xai", "mistral"].map((id) => [id, { enabled: true, regionMode: "deny", regions: [] }])) })

const trace = (loc, colo, ip) => `fl=1\nip=${ip}\ncolo=${colo}\nloc=${loc}\n`
const CC = ["corp-proxy", "ai-group"]
const AI = ["us-node-1", "fallback"]

// a stand-in for fetchOn: by host, what came back and the chain mihomo gave
function fake(table) {
  const asked = []
  const f = async (host, path) => {
    asked.push(host + path)
    const r = table[host]
    if (!r) return { host, ms: 1, status: 0, body: "", chains: null, error: "ENOTFOUND" }
    return { host, ms: 5, status: 200, body: "", rule: "", payload: "", error: "", ...r }
  }
  f.asked = asked
  return f
}

const base = {
  "api.anthropic.com": { body: trace("DE", "FRA", "203.0.113.10"), chains: CC, rule: "DomainSuffix", payload: "anthropic.com" },
  "api.openai.com": { body: trace("DE", "FRA", "203.0.113.20"), chains: CC },
  "generativelanguage.googleapis.com": { status: 404, chains: AI, rule: "DomainSuffix", payload: "googleapis.com" },
  "api.x.ai": { body: trace("US", "SJC", "2001:db8::1"), chains: AI },
  "api.mistral.ai": { body: trace("US", "SJC", "2001:db8::1"), chains: AI },
}

test("Cloudflare hosts take their own trace", async () => {
  const v = await measure({ rules: strictAll, retries: 0, sock: "x" }, fake(base))
  assert.equal(v.vendors.anthropic.confirmed, true)
  assert.equal(v.vendors.anthropic.state, "ok")
  assert.equal(v.vendors.anthropic.colo, "FRA")
  assert.equal(v.vendors.anthropic.rule, "DomainSuffix,anthropic.com")
  assert.equal(v.vendors.xai.state === "ok", false)
  assert.equal(v.vendors.xai.confirmed, true)
})

test("google takes the trace of a host on the identical chain", async () => {
  const v = await measure({ rules: strictAll, retries: 0, sock: "x" }, fake(base))
  const g = v.vendors.google
  assert.equal(g.confirmed, true)
  assert.equal(g.loc, "US")
  assert.equal(g.via, "api.x.ai")
  assert.deepEqual(g.chains, AI)
  assert.equal(g.state === "ok", false)
})

test("google is not confirmed when no host shares its chain", async () => {
  const t = { ...base, "generativelanguage.googleapis.com": { status: 404, chains: ["DIRECT"] } }
  const f = fake(t)
  const v = await measure({ rules: anyRegion, retries: 0, sock: "x" }, f)
  assert.equal(v.vendors.google.confirmed, false)
  assert.equal(v.vendors.google.state === "ok", false)
  assert.match(v.vendors.google.error, /no Cloudflare host found on the same line \(DIRECT\)/)
  // it tried the extra Cloudflare hosts before giving up
  assert.ok(f.asked.includes("x.ai/cdn-cgi/trace"))
})

test("google is not confirmed without a controller", async () => {
  const t = { ...base, "generativelanguage.googleapis.com": { status: 404, chains: null } }
  const v = await measure({ rules: anyRegion, retries: 0, sock: "" }, fake(t))
  assert.equal(v.vendors.google.confirmed, false)
  assert.match(v.vendors.google.error, /no mihomo controller/)
})

test("google uses an extra host when no vendor shares its chain", async () => {
  const t = {
    ...base,
    "generativelanguage.googleapis.com": { status: 404, chains: ["JP-01", "g"] },
    "grok.com": { body: trace("US", "SJC", "1.1.1.1"), chains: AI },
    "x.ai": { body: trace("JP", "NRT", "3.3.3.3"), chains: ["JP-01", "g"] },
  }
  const v = await measure({ rules: anyRegion, retries: 0, sock: "x" }, fake(t))
  assert.equal(v.vendors.google.via, "x.ai")
  assert.equal(v.vendors.google.loc, "JP")
  assert.equal(v.vendors.google.state, "ok")
})

test("an unreachable vendor fails, and is not ok", async () => {
  const t = { ...base }
  delete t["api.anthropic.com"]
  const v = await measure({ rules: strictAll, retries: 0, sock: "x" }, fake(t))
  assert.equal(v.vendors.anthropic.reachable, false)
  assert.equal(v.vendors.anthropic.state === "ok", false)
  assert.equal(v.vendors.anthropic.error, "ENOTFOUND")
})

test("a trace without loc is not confirmed", async () => {
  const t = { ...base, "api.openai.com": { status: 403, body: "denied", chains: CC } }
  const v = await measure({ rules: strictAll, retries: 0, sock: "x" }, fake(t))
  assert.equal(v.vendors.openai.confirmed, false)
  assert.match(v.vendors.openai.error, /no loc \(HTTP 403\)/)
})

test("every vendor the middleware maps has a probe entry", () => {
  for (const id of ["anthropic", "openai", "google", "xai", "mistral"]) assert.ok(VENDORS[id], id)
})

test("connOf finds our connection by local port and host", () => {
  const conns = { connections: [
    { metadata: { sourcePort: "50001", host: "api.anthropic.com" }, chains: ["x"], rule: "Match" },
    { metadata: { sourcePort: "50002", host: "api.anthropic.com" }, chains: CC, rule: "DomainSuffix", rulePayload: "anthropic.com" },
  ] }
  assert.deepEqual(connOf(conns, 50002, "api.anthropic.com"), { chains: CC, rule: "DomainSuffix", payload: "anthropic.com" })
  assert.equal(connOf(conns, 50003, "api.anthropic.com"), null)
  assert.equal(connOf({ connections: null }, 1, "h"), null)
})

test("magpieChainsOf lists magpie's own chains to a host", () => {
  const conns = { connections: [
    { metadata: { host: "api.openai.com", process: "magpie" }, chains: CC },
    { metadata: { host: "api.openai.com", process: "magpie-bun" }, chains: CC },
    { metadata: { host: "api.openai.com", process: "node" }, chains: AI },
    { metadata: { host: "api.anthropic.com", process: "magpie" }, chains: AI },
  ] }
  assert.deepEqual(magpieChainsOf(conns, "api.openai.com"), [CC])
})

test("sameChain", () => {
  assert.equal(sameChain(CC, ["corp-proxy", "ai-group"]), true)
  assert.equal(sameChain(CC, AI), false)
  assert.equal(sameChain([], []), false)
  assert.equal(sameChain(null, CC), false)
})

test("merged keeps the page's rules and turns the old setting into rules", () => {
  const verdict = { checkedAt: 1 }
  const m = merged({ enabled: false, allow: ["NL"], agents: ["gemini"], checkRequestedAt: 5 }, { interval: 60 }, verdict)
  assert.equal(m.enabled, false)
  assert.equal(m.checkRequestedAt, 5)
  assert.equal(m.allow, undefined)
  assert.equal(m.agents, undefined)
  assert.equal(m.rules.google.enabled, true)
  assert.equal(m.rules.anthropic.enabled, false)
  assert.deepEqual([m.rules.google.regionMode, m.rules.google.regions], ["allow", ["NL"]])
  assert.equal(m.probe.interval, 60)
  assert.equal(m.verdict, verdict)
  const kept = merged({ rules: { anthropic: { enabled: true, nodes: ["corp-proxy"] } }, probe: { timeoutSec: 30, retries: 1, interval: 120 } }, { interval: 60, timeout: 8000 }, verdict)
  assert.deepEqual(kept.rules.anthropic.nodes, ["corp-proxy"])
  assert.deepEqual(kept.probe, { interval: 120, timeoutSec: 30, retries: 1, tls: "auto" })
})

test("withRetries tries again after a failure and counts the tries", async () => {
  let n = 0
  const flaky = async (host) => (++n < 3 ? { host, error: "ECONNRESET" } : { host, error: "", body: "ok" })
  const r = await withRetries(flaky, 2, 0)("h", "/", {})
  assert.equal(r.error, "")
  assert.equal(r.tries, 3)
  n = 0
  const r2 = await withRetries(flaky, 1, 0)("h", "/", {})
  assert.equal(r2.error, "ECONNRESET")
  assert.equal(r2.tries, 2)
})

test("parseScutil reads the system HTTPS proxy", () => {
  const out = "<dictionary> {\n  HTTPEnable : 1\n  HTTPPort : 7890\n  HTTPProxy : 127.0.0.1\n  HTTPSEnable : 1\n  HTTPSPort : 7890\n  HTTPSProxy : 127.0.0.1\n}"
  assert.equal(parseScutil(out), "127.0.0.1:7890")
  assert.equal(parseScutil("<dictionary> {\n  HTTPSEnable : 0\n}"), "")
})

test("carryForward keeps the last confirmed line through a blip, not a wrong one", () => {
  const now = 1_800_000_000_000
  const good = { reachable: true, confirmed: true, loc: "DE", chains: CC, checkedAt: now - 60_000 }
  const prev = { checkedAt: now - 60_000, vendors: { anthropic: good, openai: good } }
  const cur = { checkedAt: now, vendors: { anthropic: { reachable: false, error: "ECONNRESET", tries: 3 }, openai: { reachable: true, confirmed: true, loc: "US", chains: AI, checkedAt: now } } }
  const v = carryForward(prev, cur, 180)
  assert.equal(v.vendors.anthropic.carried, true)
  assert.equal(v.vendors.anthropic.loc, "DE")
  assert.equal(v.vendors.anthropic.lastError, "ECONNRESET")
  assert.equal(v.vendors.openai.loc, "US") // reached and wrong: not covered up
  const old = carryForward({ ...prev, vendors: { anthropic: { ...good, checkedAt: now - 600_000 } } }, { checkedAt: now, vendors: { anthropic: { reachable: false } } }, 180)
  assert.equal(old.vendors.anthropic.carried, undefined)
})

test("recheckBad asks once more before accepting a single bad sample", async () => {
  const base = { checkedAt: 1_800_000_000_000, vendors: { anthropic: { state: "ok", reachable: true, confirmed: true, loc: "DE", chains: CC, checkedAt: 1_800_000_000_000 } } }
  const bad = { checkedAt: 1_800_000_005_000, vendors: { anthropic: { state: "block", reachable: true, confirmed: true, loc: "US", chains: CC } } }
  const rules = rulesOf({})
  let asks = 0
  const good = async () => {
    asks++
    return { vendors: { anthropic: { state: "ok", reachable: true, confirmed: true, loc: "DE", chains: CC } } }
  }
  const v = await recheckBad(base, JSON.parse(JSON.stringify(bad)), rules, good, {})
  assert.equal(asks, 1)
  assert.equal(v.vendors.anthropic.state, "ok")
  assert.equal(v.vendors.anthropic.rechecked, true)
  // a sustained bad line stays bad
  const still = await recheckBad(base, JSON.parse(JSON.stringify(bad)), rules, async () => ({ vendors: { anthropic: { state: "block", reachable: true, loc: "US", chains: CC } } }), {})
  assert.equal(still.vendors.anthropic.state, "block")
  assert.equal(still.vendors.anthropic.rechecked, true)
  // even with no previous good line, a single bad sample is rechecked
  const fresh = await recheckBad(null, JSON.parse(JSON.stringify(bad)), rules, good, {})
  assert.equal(fresh.vendors.anthropic.state, "ok")
})

// ---- controller discovery: unix socket and HTTP, any client ---------------

const realFile = fileURLToPath(new URL("../package.json", import.meta.url))

test("parseControllerSpec reads a unix path and an HTTP endpoint", () => {
  assert.deepEqual(parseControllerSpec("/run/x.sock"), { kind: "unix", path: "/run/x.sock" })
  assert.deepEqual(parseControllerSpec("unix:/run/x.sock"), { kind: "unix", path: "/run/x.sock" })
  assert.deepEqual(parseControllerSpec("http://127.0.0.1:9090", "s3cret"), { kind: "http", url: "http://127.0.0.1:9090", secret: "s3cret" })
  assert.deepEqual(parseControllerSpec("http://127.0.0.1:9090/?secret=abc"), { kind: "http", url: "http://127.0.0.1:9090", secret: "abc" })
  assert.equal(parseControllerSpec(""), null)
  assert.equal(parseControllerSpec("http://"), null)
})

test("coreControllers reads a running core's own arguments", () => {
  const ps = [
    "  808 /Applications/Clash Verge.app/Contents/MacOS/verge-mihomo -d /data -f /cfg/clash-verge.yaml -ext-ctl-unix /tmp/verge-mihomo.sock",
    "  900 /Library/Application Support/dev.mlash.helper/core/mihomo -d /run -f /run/runtime.yaml",
    "  950 /usr/bin/something-else --flag",
  ].join("\n")
  const cores = coreControllers(ps)
  assert.equal(cores.length, 2)
  assert.deepEqual([cores[0].unix, cores[0].config], ["/tmp/verge-mihomo.sock", "/cfg/clash-verge.yaml"])
  assert.deepEqual([cores[1].unix, cores[1].addr, cores[1].config], ["", "", "/run/runtime.yaml"])
})

test("controllerFromConfig reads external-controller, its unix form and the secret", () => {
  const cfg = controllerFromConfig("mode: rule\nmixed-port: 7890\nexternal-controller: 127.0.0.1:19090\nsecret: \"s3cret\"\ntun:\n  enable: false\n")
  assert.deepEqual(cfg, { addr: "127.0.0.1:19090", unix: "", secret: "s3cret" })
  const u = controllerFromConfig("external-controller-unix: /tmp/a.sock\nexternal-controller: ''\n")
  assert.deepEqual([u.unix, u.addr, u.secret], ["/tmp/a.sock", "", ""])
  assert.deepEqual(controllerFromConfig("mode: rule\n"), { addr: "", unix: "", secret: "" })
})

test("discoverController: what was asked for wins, then the running core, HTTP included", () => {
  const ps = "  808 mihomo -d /d -f /cfg.yaml -ext-ctl-unix " + realFile
  const asked = discoverController("http://127.0.0.1:19090", "s3cret", ps)
  assert.deepEqual(asked, { kind: "http", url: "http://127.0.0.1:19090", secret: "s3cret" })
  assert.deepEqual(discoverController("", "", ps), { kind: "unix", path: realFile })
  const http = discoverController("", "tok", "  900 mihomo -d /d -f /cfg.yaml -ext-ctl 127.0.0.1:19090")
  assert.deepEqual(http, { kind: "http", url: "http://127.0.0.1:19090", secret: "tok" })
  assert.equal(discoverController("", "", "  950 /usr/bin/true"), null)
})

test("describeController never carries the secret", () => {
  assert.equal(describeController({ kind: "http", url: "http://127.0.0.1:9090", secret: "s3cret" }), "http://127.0.0.1:9090")
  assert.equal(describeController({ kind: "unix", path: "/tmp/a.sock" }), "unix:/tmp/a.sock")
  assert.equal(describeController(null), "")
})

test("controllerGet talks to an HTTP controller that wants a bearer token", async () => {
  const seen = []
  const server = http.createServer((req, res) => {
    seen.push(req.headers.authorization || "")
    if (req.headers.authorization !== "Bearer s3cret") {
      res.writeHead(401)
      res.end("unauthorized")
      return
    }
    res.writeHead(200, { "content-type": "application/json" })
    res.end(JSON.stringify({ connections: [{ metadata: { sourcePort: "50002", host: "api.anthropic.com" }, chains: CC, rule: "DomainSuffix", rulePayload: "anthropic.com" }] }))
  })
  await new Promise((r) => server.listen(0, "127.0.0.1", r))
  const url = "http://127.0.0.1:" + server.address().port
  try {
    const data = await controllerGet(parseControllerSpec(url, "s3cret"), "/connections")
    assert.deepEqual(connOf(data, 50002, "api.anthropic.com"), { chains: CC, rule: "DomainSuffix", payload: "anthropic.com" })
    assert.deepEqual(seen, ["Bearer s3cret"])
    await assert.rejects(() => controllerGet(parseControllerSpec(url, "wrong"), "/connections"), /401/)
  } finally {
    server.close()
  }
})

test("measure uses a controller object and reports it without its secret", async () => {
  const v = await measure({ rules: strictAll, retries: 0, controller: { kind: "http", url: "http://127.0.0.1:9090", secret: "s3cret" } }, fake(base))
  assert.equal(v.controller, "http://127.0.0.1:9090")
  assert.equal(JSON.stringify(v).includes("s3cret"), false)
})
