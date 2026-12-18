import { test } from "node:test"
import assert from "node:assert/strict"
import { measure, connOf, magpieChainsOf, sameChain, merged, parseScutil, VENDORS } from "../bin/probe.mjs"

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
  const v = await measure({ allow: ["DE"], sock: "x" }, fake(base))
  assert.equal(v.vendors.anthropic.confirmed, true)
  assert.equal(v.vendors.anthropic.ok, true)
  assert.equal(v.vendors.anthropic.colo, "FRA")
  assert.equal(v.vendors.anthropic.rule, "DomainSuffix,anthropic.com")
  assert.equal(v.vendors.xai.ok, false)
  assert.equal(v.vendors.xai.confirmed, true)
})

test("google takes the trace of a host on the identical chain", async () => {
  const v = await measure({ allow: ["DE"], sock: "x" }, fake(base))
  const g = v.vendors.google
  assert.equal(g.confirmed, true)
  assert.equal(g.loc, "US")
  assert.equal(g.via, "api.x.ai")
  assert.deepEqual(g.chains, AI)
  assert.equal(g.ok, false)
})

test("google is not confirmed when no host shares its chain", async () => {
  const t = { ...base, "generativelanguage.googleapis.com": { status: 404, chains: ["DIRECT"] } }
  const f = fake(t)
  const v = await measure({ allow: [], sock: "x" }, f)
  assert.equal(v.vendors.google.confirmed, false)
  assert.equal(v.vendors.google.ok, false)
  assert.match(v.vendors.google.error, /no Cloudflare host found on the same line \(DIRECT\)/)
  // it tried the extra Cloudflare hosts before giving up
  assert.ok(f.asked.includes("www.cloudflare.com/cdn-cgi/trace"))
})

test("google is not confirmed without a controller", async () => {
  const t = { ...base, "generativelanguage.googleapis.com": { status: 404, chains: null } }
  const v = await measure({ allow: [], sock: "" }, fake(t))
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
  const v = await measure({ allow: [], sock: "x" }, fake(t))
  assert.equal(v.vendors.google.via, "x.ai")
  assert.equal(v.vendors.google.loc, "JP")
  assert.equal(v.vendors.google.ok, true)
})

test("an unreachable vendor fails, and is not ok", async () => {
  const t = { ...base }
  delete t["api.anthropic.com"]
  const v = await measure({ allow: ["DE"], sock: "x" }, fake(t))
  assert.equal(v.vendors.anthropic.reachable, false)
  assert.equal(v.vendors.anthropic.ok, false)
  assert.equal(v.vendors.anthropic.error, "ENOTFOUND")
})

test("a trace without loc is not confirmed", async () => {
  const t = { ...base, "api.openai.com": { status: 403, body: "denied", chains: CC } }
  const v = await measure({ allow: ["DE"], sock: "x" }, fake(t))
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

test("merged keeps the page's settings and seeds missing ones", () => {
  const verdict = { checkedAt: 1 }
  const m = merged({ enabled: false, allow: [], agents: ["gemini"], checkRequestedAt: 5 }, { allow: ["DE"], interval: 60 }, verdict)
  assert.deepEqual(m, { enabled: false, allow: [], agents: ["gemini"], checkRequestedAt: 5, maxAgeSec: 180, probe: { interval: 60 }, verdict })
  const s = merged({ verdict: { allow: ["NL"] } }, {}, verdict)
  assert.deepEqual([s.enabled, s.allow, s.agents], [true, ["NL"], ["claude", "claude-desktop", "codex"]])
})

test("parseScutil reads the system HTTPS proxy", () => {
  const out = "<dictionary> {\n  HTTPEnable : 1\n  HTTPPort : 7890\n  HTTPProxy : 127.0.0.1\n  HTTPSEnable : 1\n  HTTPSPort : 7890\n  HTTPSProxy : 127.0.0.1\n}"
  assert.equal(parseScutil(out), "127.0.0.1:7890")
  assert.equal(parseScutil("<dictionary> {\n  HTTPSEnable : 0\n}"), "")
})
