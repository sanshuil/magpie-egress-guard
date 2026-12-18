import { test } from "node:test"
import assert from "node:assert/strict"
import { decide, onRequest, vendorOf, regionAllowed } from "../egress-guard.middleware.js"
import { parseTrace } from "../bin/probe.mjs"

const now = 1_800_000_000_000
const de = (extra = {}) => ({ reachable: true, confirmed: true, ok: true, loc: "DE", colo: "FRA", ip: "203.0.113.20", ...extra })
const good = { anthropic: de(), openai: de(), google: de({ via: "api.x.ai" }) }
const opts = (verdict, extra = {}) => ({ agents: ["claude", "codex", "gemini"], allow: ["DE"], maxAgeSec: 180, verdict, ...extra })

test("allows a guarded agent on a fresh passing line", () => {
  assert.equal(decide(opts({ checkedAt: now - 5000, vendors: good }), "claude", "anthropic", now), null)
})

test("rejects with no verdict (fail closed)", () => {
  assert.match(decide(opts(null), "claude", "anthropic", now), /no line check/)
})

test("rejects a stale verdict", () => {
  assert.match(decide(opts({ checkedAt: now - 600_000, vendors: good }), "claude", "anthropic", now), /600s old/)
})

test("rejects a line outside the allowed regions", () => {
  const vendors = { ...good, anthropic: de({ loc: "US", colo: "LAX", ip: "1.2.3.4" }) }
  const why = decide(opts({ checkedAt: now, vendors }), "claude", "anthropic", now)
  assert.match(why, /anthropic egress US\/LAX \(1\.2\.3\.4\) is not in DE/)
})

test("codex is checked against the openai line", () => {
  const vendors = { ...good, openai: { reachable: false, confirmed: false, loc: "", error: "ETIMEDOUT" } }
  assert.match(decide(opts({ checkedAt: now, vendors }), "codex", "responses", now), /openai.*ETIMEDOUT/)
  assert.equal(decide(opts({ checkedAt: now, vendors }), "claude", "anthropic", now), null)
})

test("gemini is checked against the google line, and an unconfirmed egress blocks", () => {
  assert.equal(decide(opts({ checkedAt: now, vendors: good }), "gemini", "gemini", now), null)
  const vendors = { ...good, google: { reachable: true, confirmed: false, loc: "", error: "no Cloudflare host found on the same line" } }
  assert.match(decide(opts({ checkedAt: now, vendors }), "gemini", "gemini", now), /google egress could not be confirmed/)
})

test("a google line that was not measured blocks gemini", () => {
  const vendors = { anthropic: de(), openai: de() }
  assert.match(decide(opts({ checkedAt: now, vendors }), "gemini", "gemini", now), /google line was not checked/)
})

test("agents not in the list are not touched", () => {
  assert.equal(decide(opts(null), "opencode", "chat", now), null)
  assert.equal(decide(opts(null), undefined, "anthropic", now), null)
  assert.equal(decide(opts(null, { agents: ["claude"] }), "codex", "responses", now), null)
})

test("enabled:false lets everything through", () => {
  assert.equal(decide(opts(null, { enabled: false }), "claude", "anthropic", now), null)
})

test("allow comes from options, then the verdict, and [] means not CN/HK/MO", () => {
  const vendors = { ...good, anthropic: de({ loc: "US" }) }
  // options' allow wins over the verdict's
  assert.equal(decide(opts({ checkedAt: now, allow: ["DE"], vendors }, { allow: ["US"] }), "claude", "anthropic", now), null)
  // an older options with only the verdict's allow
  const o = opts({ checkedAt: now, allow: ["DE"], vendors })
  delete o.allow
  assert.match(decide(o, "claude", "anthropic", now), /not in DE/)
  // empty: anything but CN/HK/MO
  assert.equal(decide(opts({ checkedAt: now, vendors }, { allow: [] }), "claude", "anthropic", now), null)
  const hk = { ...good, anthropic: de({ loc: "HK", colo: "HKG" }) }
  assert.match(decide(opts({ checkedAt: now, vendors: hk }, { allow: [] }), "claude", "anthropic", now), /HK\/HKG.*anything but CN\/HK\/MO/)
})

test("the guard decides by region itself, not by the probe's ok", () => {
  // the probe measured with allow DE (ok true); the page then narrowed to NL
  assert.match(decide(opts({ checkedAt: now, vendors: good }, { allow: ["NL"] }), "claude", "anthropic", now), /not in NL/)
})

test("vendorOf maps magpie's agent ids", () => {
  assert.equal(vendorOf("claude-desktop"), "anthropic")
  assert.equal(vendorOf("agy"), "google")
  assert.equal(vendorOf("antigravity"), "google")
  assert.equal(vendorOf("grok"), "xai")
  assert.equal(vendorOf("vibe"), "mistral")
  assert.equal(vendorOf("someone", "gemini"), "google")
  assert.equal(vendorOf("someone", "other"), null)
})

test("regionAllowed", () => {
  assert.equal(regionAllowed("de", ["DE"]), true)
  assert.equal(regionAllowed("", []), false)
  assert.equal(regionAllowed("CN", []), false)
  assert.equal(regionAllowed("JP", []), true)
})

test("onRequest calls ctx.reject and keeps the body", () => {
  let got = null
  const ctx = { agent: "claude", protocol: "anthropic", options: opts(null), reject: (s, m) => (got = [s, m]) }
  assert.equal(onRequest({ model: "x" }, ctx), undefined)
  assert.equal(got[0], 403)
})

test("parseTrace reads Cloudflare's trace", () => {
  const kv = parseTrace("fl=1\nip=203.0.113.20\ncolo=FRA\nloc=DE\n")
  assert.deepEqual([kv.ip, kv.colo, kv.loc], ["203.0.113.20", "FRA", "DE"])
})
