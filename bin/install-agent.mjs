#!/usr/bin/env node
// Installs (or with --uninstall removes) the background line check as a
// macOS LaunchAgent: bin/probe.mjs, run by this node, kept alive, started at
// login. On other systems run `node bin/probe.mjs --interval 60` yourself.
//
//   node bin/install-agent.mjs [--label io.github.magpie-egress-guard] [--log <file>] [--node <path>] [-- <probe flags>]
//   node bin/install-agent.mjs --uninstall [--label ...] [--also <old label>]
import { execFileSync } from "node:child_process"
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs"
import os from "node:os"
import path from "node:path"
import { fileURLToPath } from "node:url"

const argv = process.argv.slice(2)
const cut = argv.indexOf("--")
const own = cut < 0 ? argv : argv.slice(0, cut)
const probeArgs = cut < 0 ? [] : argv.slice(cut + 1)
const flag = (name, d) => {
  const i = own.indexOf(name)
  return i < 0 ? d : own[i + 1]
}
const label = flag("--label", process.env.EGRESS_GUARD_LABEL || "io.github.magpie-egress-guard")
const log = flag("--log", path.join(os.tmpdir(), "magpie-egress-guard.log"))
const also = flag("--also", "")

if (process.platform !== "darwin") {
  console.error("LaunchAgents are macOS only. Run the probe yourself: node bin/probe.mjs --interval 60")
  process.exit(2)
}
const uid = process.getuid()
const dir = path.join(os.homedir(), "Library", "LaunchAgents")
const plistOf = (l) => path.join(dir, l + ".plist")
const bootout = (l) => {
  try {
    execFileSync("launchctl", ["bootout", `gui/${uid}/${l}`], { stdio: "ignore" })
  } catch {
    /* not loaded */
  }
  rmSync(plistOf(l), { force: true })
}
const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")

for (const l of [label, also].filter(Boolean)) bootout(l)
if (own.includes("--uninstall")) {
  console.log("removed " + [label, also].filter(Boolean).join(", "))
  process.exit(0)
}

const probe = path.join(path.dirname(fileURLToPath(import.meta.url)), "probe.mjs")
if (!existsSync(probe)) throw new Error("missing " + probe)
// a stable path to node: the one on PATH (a Homebrew symlink survives
// upgrades, the versioned Cellar path process.execPath gives doesn't)
function nodeBin() {
  const given = flag("--node", process.env.EGRESS_GUARD_NODE)
  if (given) return given
  for (const d of String(process.env.PATH || "").split(":")) {
    const p = path.join(d, "node")
    if (d && existsSync(p)) return p
  }
  return process.execPath
}
const args = [nodeBin(), probe, "--interval", "60", ...probeArgs]
const plist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>${esc(label)}</string>
  <key>ProgramArguments</key>
  <array>
${args.map((a) => `    <string>${esc(a)}</string>`).join("\n")}
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>${esc(log)}</string>
  <key>StandardErrorPath</key><string>${esc(log)}</string>
</dict>
</plist>
`
mkdirSync(dir, { recursive: true })
writeFileSync(plistOf(label), plist)
// launchd finishes a bootout a moment after it returns: retry for a while
for (let i = 0; ; i++) {
  try {
    execFileSync("launchctl", ["bootstrap", `gui/${uid}`, plistOf(label)], { stdio: "pipe" })
    break
  } catch (e) {
    if (i >= 10) throw new Error("launchctl bootstrap failed: " + (e.stderr?.toString().trim() || e.message))
    execFileSync("sleep", ["0.5"])
  }
}
console.log(`installed ${label}\n  ${args.join(" ")}\n  log: ${log}`)
