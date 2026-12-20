import { test } from "node:test"
import assert from "node:assert/strict"
import { decide, decideVendor, onRequest, onAccount, onProvider, providerVendorOf, PROVIDER_VENDOR, UNMAPPED, rulesOf, check, ipMatches, validIpEntry, nodeMatches, maxAgeOf, probeOf, defaultRule } from "../egress-guard.middleware.js"
import { parseTrace } from "../bin/probe.mjs"

const now = 1_800_000_000_000
const line = (extra = {}) => ({ reachable: true, confirmed: true, loc: "DE", colo: "FRA", ip: "203.0.113.20", chains: ["corp-proxy", "ai-group"], ...extra })
const verdict = (vendors, at = now - 5000) => ({ checkedAt: at, vendors })
const opts = (vendors, extra = {}) => ({ enabled: true, verdict: verdict(vendors), ...extra })
const rule = (patch) => ({ ...defaultRule("anthropic"), ...patch })

// ---- defaults and migration -------------------------------------------------

test("defaults: anthropic/openai allow DE and are on; others deny CN/HK/MO and are off", () => {
  const r = rulesOf({})
  for (const id of ["anthropic", "openai"]) assert.deepEqual([r[id].enabled, r[id].regionMode, r[id].regions, r[id].unknown], [true, "allow", ["DE"], "block"])
  for (const id of ["google", "xai", "mistral"]) assert.deepEqual([r[id].enabled, r[id].regionMode, r[id].regions], [false, "deny", ["CN", "HK", "MO"]])
})

test("the old single setting becomes per-vendor rules", () => {
  const r = rulesOf({ allow: ["de", "nl"], agents: ["claude", "gemini"] })
  assert.equal(r.anthropic.enabled, true)
  assert.equal(r.google.enabled, true)
  assert.equal(r.openai.enabled, false)
  assert.deepEqual([r.google.regionMode, r.google.regions], ["allow", ["DE", "NL"]])
  const any = rulesOf({ allow: [] })
  assert.deepEqual([any.anthropic.regionMode, any.anthropic.regions], ["deny", ["CN", "HK", "MO"]])
})

test("rules given win over the old setting and are cleaned", () => {
  const r = rulesOf({ allow: ["NL"], rules: { anthropic: { regions: [" de "], nodes: [" corp-proxy ", ""], unknown: "pass", regionMode: "x" } } })
  assert.deepEqual(r.anthropic.regions, ["DE"])
  assert.deepEqual(r.anthropic.nodes, ["corp-proxy"])
  assert.equal(r.anthropic.unknown, "pass")
  assert.equal(r.anthropic.regionMode, "allow")
})

// ---- conditions -------------------------------------------------------------

test("region allow / deny", () => {
  assert.equal(check(rule({}), line(), "").state, "ok")
  assert.match(check(rule({}), line({ loc: "US" }), "").why, /不在允许地区 DE/)
  const deny = rule({ regionMode: "deny", regions: ["CN", "HK", "MO"] })
  assert.equal(check(deny, line({ loc: "US" }), "").state, "ok")
  assert.equal(check(deny, line({ loc: "HK" }), "").state, "block")
  assert.equal(check(rule({ regions: [] }), line({ loc: "CN" }), "").state, "ok")
})

test("node: the chain must contain one of the names (exact or glob)", () => {
  assert.equal(check(rule({ nodes: ["corp-proxy"] }), line(), "").state, "ok")
  assert.equal(check(rule({ nodes: ["corp-*"] }), line(), "").state, "ok")
  const r = check(rule({ nodes: ["other-node"] }), line(), "")
  assert.equal(r.state, "block")
  assert.deepEqual(r.failed, ["node"])
  assert.match(r.why, /ai-group → corp-proxy 不经过 other-node/)
  // no chain recorded (no mihomo): unknown, not ok
  assert.equal(check(rule({ nodes: ["corp-proxy"] }), line({ chains: [] }), "").state, "unknown")
})

test("ip / CIDR, v4 and v6", () => {
  assert.equal(check(rule({ ips: ["203.0.113.0/24"] }), line(), "").state, "ok")
  assert.equal(check(rule({ ips: ["203.0.113.20"] }), line(), "").state, "ok")
  assert.equal(check(rule({ ips: ["198.51.100.0/24"] }), line(), "").state, "block")
  assert.equal(check(rule({ ips: ["2001:db8::/32"] }), line({ ip: "2001:db8:1::5" }), "").state, "ok")
  assert.equal(check(rule({ ips: ["2001:db8::/32"] }), line({ ip: "2001:dead::1" }), "").state, "block")
  assert.equal(ipMatches("203.0.113.20", "2001:db8::/32"), false)
  assert.equal(ipMatches("10.1.2.3", "10.0.0.0/8"), true)
  assert.equal(ipMatches("::ffff:10.1.2.3", "::ffff:10.0.0.0/104"), true)
  assert.equal(validIpEntry("203.0.113.0/24"), true)
  assert.equal(validIpEntry("203.0.113.0/33"), false)
  assert.equal(validIpEntry("example.com"), false)
})

test("colo", () => {
  assert.equal(check(rule({ colos: ["FRA"] }), line(), "").state, "ok")
  assert.equal(check(rule({ colos: ["AMS"] }), line(), "").state, "block")
})

test("every set condition must hold, and each failure is named", () => {
  const r = check(rule({ nodes: ["nope"], ips: ["198.51.100.0/24"] }), line({ loc: "US" }), "")
  assert.deepEqual(r.failed, ["region", "ip", "node"])
})

test("nodeMatches", () => {
  assert.equal(nodeMatches("DE-01 Frankfurt", "DE-*"), true)
  assert.equal(nodeMatches("a.b", "a.b"), true)
  assert.equal(nodeMatches("axb", "a.b"), false)
})

// ---- unknown policy, staleness, timing --------------------------------------

test("unreachable or unconfirmed lines follow the unknown policy", () => {
  const down = opts({ anthropic: { reachable: false, error: "ECONNRESET" } })
  assert.match(decide(down, "claude", "anthropic", now), /无法确认.*ECONNRESET/)
  const pass = { ...down, rules: { anthropic: { unknown: "pass" } } }
  assert.equal(decide(pass, "claude", "anthropic", now), null)
  // a set condition that fails still blocks with unknown: pass
  const wrong = opts({ anthropic: line({ loc: "US" }) }, { rules: { anthropic: { unknown: "pass" } } })
  assert.match(decide(wrong, "claude", "anthropic", now), /不符合规则/)
})

test("no verdict or a stale one is unknown", () => {
  assert.match(decide({}, "claude", "anthropic", now), /还没有检测结果/)
  const old = { verdict: verdict({ anthropic: line() }, now - 3_600_000) }
  assert.match(decide(old, "claude", "anthropic", now), /已过期/)
})

test("maxAge allows for slow checks with retries", () => {
  assert.equal(maxAgeOf({}), 2 * 60 + 15 * 3 + 30)
  assert.equal(maxAgeOf({ probe: { interval: 60, timeoutSec: 60, retries: 5 } }), 120 + 360 + 30)
  assert.equal(maxAgeOf({ maxAgeSec: 999 }), 999)
  assert.deepEqual(probeOf({ probe: { timeoutSec: 600, retries: -1 } }), { interval: 60, timeoutSec: 60, retries: 0 })
})

// ---- decide / onRequest -----------------------------------------------------

test("each vendor is judged by its own rule", () => {
  const o = opts({ anthropic: line(), openai: line(), google: line({ loc: "US" }) }, { rules: { google: { enabled: true } } })
  assert.equal(decide(o, "claude", "anthropic", now), null)
  assert.equal(decide(o, "codex", "responses", now), null)
  assert.equal(decide(o, "gemini", "gemini", now), null) // deny CN/HK/MO, US is fine
  const strict = { ...o, rules: { google: { enabled: true, regionMode: "allow", regions: ["DE"] } } }
  assert.match(decide(strict, "gemini", "gemini", now), /google 线路不符合规则/)
})

test("a vendor whose rule is off, unknown agents and the main switch let requests through", () => {
  const o = opts({})
  assert.equal(decide(o, "gemini", "gemini", now), null) // google off by default
  assert.equal(decide(o, "opencode", "chat", now), null)
  assert.equal(decide(o, undefined, "anthropic", now), null)
  assert.equal(decide({ ...o, enabled: false }, "claude", "anthropic", now), null)
})

test("onRequest does not reject in provider mode", () => {
  let got = null
  const ctx = { agent: "claude", protocol: "anthropic", options: { providerMode: "provider" }, reject: (s, m) => (got = [s, m]) }
  assert.equal(onRequest({ model: "x" }, ctx), undefined)
  assert.equal(got, null)
})

// ---- provider-based enforcement --------------------------------------------

test("providerVendorOf uses the actual provider, with page overrides", () => {
  assert.equal(providerVendorOf({ id: "kiro", name: "Kiro" }, {}), UNMAPPED)
  assert.equal(providerVendorOf({ id: "openai" }, {}), "openai")
  assert.equal(providerVendorOf({ id: "anthropic", name: "Kiro" }, {}), "anthropic")
  const o = { providerMap: { kiro: "openai", anthropic: UNMAPPED } }
  assert.equal(providerVendorOf({ id: "kiro" }, o), "openai")
  assert.equal(providerVendorOf({ id: "anthropic" }, o), UNMAPPED)
  assert.equal(providerVendorOf({ id: "mystery" }, o), UNMAPPED)
  assert.equal(PROVIDER_VENDOR.kiro, UNMAPPED)
})

test("onAccount skips a subscription account whose provider line fails", () => {
  const o = opts({ anthropic: line({ loc: "US" }) }, { rules: { anthropic: { nodes: ["corp-proxy"] } } })
  assert.deepEqual(onAccount({ provider: "anthropic", kind: "plugin", name: "Claude" }, { options: o }), { skip: true })
  const good = opts({ anthropic: line() })
  assert.equal(onAccount({ provider: "anthropic", kind: "plugin" }, { options: good }), undefined)
  // Kiro is not judged by Anthropic's rule
  assert.equal(onAccount({ provider: "kiro", kind: "plugin" }, { options: o }), undefined)
  // a vendor whose rule is off, and the main switch, are not skipped
  assert.equal(onAccount({ provider: "google", kind: "plugin" }, { options: o }), undefined)
  assert.equal(onAccount({ provider: "anthropic", kind: "plugin" }, { options: { ...o, enabled: false } }), undefined)
})

test("decideVendor and onProvider use the mapped vendor", () => {
  const o = opts({ anthropic: line({ loc: "US" }) })
  assert.match(decideVendor(o, "anthropic", now), /anthropic 线路不符合规则/)
  assert.equal(decideVendor(o, UNMAPPED, now), null)
  const ctx = { options: o, state: {}, provider: { id: "anthropic" } }
  assert.equal(onProvider({ id: "anthropic", name: "Claude" }, ctx), undefined)
  assert.equal(ctx.state["egress:anthropic"], 1)
})

test("parseTrace reads Cloudflare's trace", () => {
  const kv = parseTrace("fl=1\nip=203.0.113.20\ncolo=FRA\nloc=DE\n")
  assert.deepEqual([kv.ip, kv.colo, kv.loc], ["203.0.113.20", "FRA", "DE"])
})

test("a carried line ages from its own check", () => {
  const carried = (age) => opts({ anthropic: line({ carried: true, checkedAt: now - age * 1000, lastError: "ECONNRESET" }) })
  assert.equal(decide(carried(60), "claude", "anthropic", now), null)
  assert.match(decide(carried(3600), "claude", "anthropic", now), /都没测通.*ECONNRESET/)
})
