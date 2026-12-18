import { test } from "node:test"
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import vm from "node:vm"
import { AGENT_VENDOR, decide } from "../egress-guard.middleware.js"

// page/status.js is a classic script for the sandboxed page; load it the
// same way
const src = readFileSync(new URL("../page/status.js", import.meta.url), "utf8")
const ctx = vm.createContext({ Intl })
vm.runInContext(src + "\nthis.S = EgressStatus", ctx)
const S = ctx.S

const now = 1_800_000_000_000
const de = { reachable: true, confirmed: true, loc: "DE", colo: "FRA", ip: "203.0.113.10" }

test("the page lists the agents the middleware maps, to the same vendors", () => {
  for (const a of S.AGENTS) assert.equal(a.vendor, AGENT_VENDOR[a.id], a.id)
  assert.deepEqual([...S.AGENTS.map((a) => a.id)].sort(), Object.keys(AGENT_VENDOR).sort())
})

test("parseAllow", () => {
  assert.deepEqual(JSON.parse(JSON.stringify(S.parseAllow("de, nl，de"))), { codes: ["DE", "NL"], bad: [] })
  assert.deepEqual(JSON.parse(JSON.stringify(S.parseAllow(""))), { codes: [], bad: [] })
  assert.deepEqual(JSON.parse(JSON.stringify(S.parseAllow("DEU,x"))), { codes: [], bad: ["DEU", "x"] })
})

test("vendorState: 连通 / 拦截 / 失败", () => {
  assert.equal(S.vendorState(de, ["DE"]).label, "连通")
  assert.equal(S.vendorState({ ...de, loc: "US" }, ["DE"]).label, "拦截")
  const u = S.vendorState({ reachable: true, confirmed: false, loc: "", error: "x" }, [])
  assert.equal(u.label, "拦截")
  assert.match(u.why, /出口无法确认/)
  assert.equal(S.vendorState({ reachable: false, error: "ECONNRESET" }, []).label, "失败")
  assert.equal(S.vendorState(undefined, []).label, "未检测")
})

test("summary agrees with the middleware", () => {
  const cases = [
    { agents: ["claude"], allow: ["DE"], verdict: { checkedAt: now, vendors: { anthropic: de } } },
    { agents: ["claude", "gemini"], allow: ["DE"], verdict: { checkedAt: now, vendors: { anthropic: de } } },
    { agents: ["claude"], allow: ["DE"], verdict: { checkedAt: now - 999_000, vendors: { anthropic: de } } },
    { agents: ["claude"], allow: ["NL"], verdict: { checkedAt: now, vendors: { anthropic: de } } },
    { agents: ["claude"], allow: [], verdict: null },
    { agents: ["codex"], allow: [], verdict: { checkedAt: now, vendors: { openai: { reachable: false, error: "E" } } } },
  ]
  for (const o of cases) {
    const s = S.summary(o, now)
    const blocked = o.agents.some((a) => decide(o, a, "", now) !== null)
    assert.equal(s.state, blocked ? "block" : "pass", JSON.stringify(o))
  }
})

test("summary when off", () => {
  assert.equal(S.summary({ enabled: false }, now).state, "off")
  assert.equal(S.summary({ agents: [] }, now).state, "off")
})
