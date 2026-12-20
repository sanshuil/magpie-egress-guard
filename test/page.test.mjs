import { test } from "node:test"
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import vm from "node:vm"
import { build } from "../scripts/build-page.mjs"
import { VENDOR_IDS } from "../egress-guard.middleware.js"

// page/rules.js and page/status.js are classic scripts for the sandboxed
// page; load them the same way
const load = (f) => readFileSync(new URL("../page/" + f, import.meta.url), "utf8")
const ctx = vm.createContext({ Intl, console })
vm.runInContext(load("rules.js") + "\n" + load("status.js") + "\nthis.R = EgressRules\nthis.S = EgressStatus", ctx)
const S = ctx.S
const plain = (x) => JSON.parse(JSON.stringify(x))

const now = 1_800_000_000_000
const de = { reachable: true, confirmed: true, loc: "DE", colo: "FRA", ip: "203.0.113.10", chains: ["corp-proxy"] }
const o = (vendors, extra = {}) => ({ verdict: { checkedAt: now - 1000, vendors }, ...extra })

test("page/rules.js is the middleware, regenerated", () => {
  assert.equal(load("rules.js"), build(), "run: node scripts/build-page.mjs")
})

test("the page has a card for every vendor the middleware has", () => {
  assert.deepEqual(plain(S.VENDORS.map((v) => v.id)), VENDOR_IDS)
})

test("parsers", () => {
  assert.deepEqual(plain(S.parseRegions("de, nl，de")), { values: ["DE", "NL"], bad: [] })
  assert.deepEqual(plain(S.parseRegions("DEU,x")).bad, ["DEU", "x"])
  assert.deepEqual(plain(S.parseIps("203.0.113.0/24 2001:db8::1, nope")), { values: ["203.0.113.0/24", "2001:db8::1"], bad: ["nope"] })
  assert.deepEqual(plain(S.parseNodes("DE-01 Frankfurt, corp-*")).values, ["DE-01 Frankfurt", "corp-*"])
  assert.deepEqual(plain(S.parseColos("fra, FRANK")), { values: ["FRA"], bad: ["FRANK"] })
})

test("vendorState badges", () => {
  assert.equal(S.vendorState(o({ anthropic: de }), "anthropic", now).label, "连通")
  assert.equal(S.vendorState(o({ anthropic: { ...de, loc: "US" } }), "anthropic", now).label, "拦截")
  assert.equal(S.vendorState(o({ anthropic: { reachable: false, error: "ECONNRESET" } }), "anthropic", now).label, "失败 · 拦截")
  const pass = o({ anthropic: { reachable: false } }, { rules: { anthropic: { unknown: "pass" } } })
  assert.equal(S.vendorState(pass, "anthropic", now).state, "warn")
  // google is off by default: shown, not guarded
  assert.equal(S.vendorState(o({ google: de }), "google", now).label, "连通 · 未保护")
  const node = o({ anthropic: de }, { rules: { anthropic: { nodes: ["other"] } } })
  assert.match(S.vendorState(node, "anthropic", now).why, /不经过 other/)
})

test("summary", () => {
  assert.equal(S.summary({ enabled: false }, now).title, "未开启")
  assert.equal(S.summary(o({ anthropic: de, openai: de }), now).title, "放行")
  const bad = S.summary(o({ anthropic: de, openai: { ...de, loc: "US" } }), now)
  assert.equal(bad.title, "拦截")
  assert.match(bad.detail, /OpenAI/)
  assert.equal(S.summary({ rules: { anthropic: { enabled: false }, openai: { enabled: false } } }, now).title, "未拦截")
})

test("provider map editor lists Kiro and unmaps it by default", () => {
  const ids = plain(S.providerIds({}))
  assert.ok(ids.includes("kiro"))
  assert.ok(ids.includes("anthropic"))
  assert.equal(ctx.R.providerVendorOf({ id: "kiro" }, {}), ctx.R.UNMAPPED)
  assert.equal(ctx.R.providerVendorOf({ id: "anthropic" }, {}), "anthropic")
})

test("summary says judgement is by provider", () => {
  assert.match(S.summary(o({ anthropic: de, openai: de }), now).detail, /按 provider 判断/)
})
