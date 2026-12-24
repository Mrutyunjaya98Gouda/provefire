// Made-up data for the demo. It answers like the program does, touches no
// computer and sends nothing.
"use strict";
{
const STEPS = ["ran", "recorded", "shipped", "on-time", "parsed", "rule-ready", "matched", "alerted"];
const day = (n) => { const d = new Date(); d.setDate(d.getDate() + n); return [d.getFullYear(), String(d.getMonth() + 1).padStart(2, "0"), String(d.getDate()).padStart(2, "0")].join("-"); };

const sha = (c) => c.repeat(64).slice(0, 64);
const T = (id, title, about, command, rule, rule_name, state, print) => ({ id, title, about, command, rule, rule_name, state, sha256: sha(print), risk: "read-only", safe: "It only reads information.", why: "A copy of a test from the public library Atomic Red Team." });
const all = [
  T("accounts", "Listing the user accounts", "Intruders look for accounts that they can take over.", "sh -c\ngroups\nid", "user-discovery", "Account discovery", "approved", "3fa9"),
  T("passwords", "Reading the password rules", "Intruders read the password rules before they guess passwords.", "bash -c\ncat /etc/login.defs", "password-policy", "Password policy read", "approved", "81c0"),
  T("drivers", "Listing the hardware drivers", "Shows an intruder what the computer is and how to hide on it.", "bash -c\nlsmod", "driver-discovery", "Kernel module discovery", "approved", "d27e"),
  T("connections", "Listing the network connections", "Shows an intruder which other computers can be reached from here.", "sh -c\nif command -v ss; then ss; else lsof -i; fi", "network-discovery", "Network connection discovery", "approved", "55b1"),
  T("name", "Looking up the computer's name", "One of the first things that an intruder does on a new computer.", "sh -c\nhostname", "system-discovery", "System information discovery", "approved", "ae06"),
  T("services", "Listing the running services", "Shows an intruder which programs could have a weakness.", "bash -c\nsystemctl --type=service", "service-discovery", "Service discovery", "approved", "7d44"),
  T("shells", "Listing the command shells", "Shows an intruder which command programs are there.", "sh -c\ncat /etc/shells", "", "", "waiting", "c9e2"),
  T("language", "Reading the language settings", "Some malicious programs check the language before they start.", "sh -c\nlocale", "locale-discovery", "System language discovery", "changed", "10bf"),
];
const TECHNIQUES = { accounts: ["T1087"], passwords: ["T1201"], drivers: ["T1652"], connections: ["T1049"], name: ["T1082"], services: ["T1007"], shells: ["T1059"], language: ["T1614"] };
const RULES = [["user-discovery", "Account discovery"], ["password-policy", "Password policy read"], ["driver-discovery", "Kernel module discovery"], ["network-discovery", "Network connection discovery"], ["system-discovery", "System information discovery"], ["service-discovery", "Service discovery"], ["shell-discovery", "Command shell discovery"], ["locale-discovery", "System language discovery"]];

const FRONT = "front-desk", FILES = "file-server";
const start = (n, h, m) => { const d = new Date(); d.setDate(d.getDate() - n); d.setHours(h, m, 0, 0); return d; };

function result(target, id, status, o = {}) {
  const t = all.find((x) => x.id === id), chain = {}, at = STEPS.indexOf(o.cause || o.unsure);
  STEPS.forEach((s, i) => {
    if (at < 0 || i < at) chain[s] = { state: "ok" };
    else if (i === at) chain[s] = { state: o.cause ? "broken" : "unknown", detail: o.detail };
    else chain[s] = s === "alerted" && o.cause ? { state: "broken", detail: "no alert of this rule within 5m0s" } : { state: "unknown" };
  });
  if (o.cause === "matched") chain["rule-ready"] = { state: "ok" };
  chain.delivered = { state: "unknown", detail: "no place of delivery is set" };
  return { target, drill: id, name: t.title, techniques: TECHNIQUES[id], variant: o.lookalike ? "everyday" : "original", lookalike: o.lookalike, rule: t.rule, status, seconds_to_alert: o.seconds, chain, programs: o.programs, fixes: o.fixes,
    diagnosis: o.lookalike ? undefined : { verdict: status, cause: o.cause }, attempt: { command: t.command.split("\n"), exit: 0, cleanup: { ok: true } } };
}
const today = () => [
  result(FRONT, "accounts", "detected", { seconds: 38 }),
  result(FRONT, "passwords", "detected", { seconds: 41 }),
  result(FRONT, "drivers", "detected", { seconds: 36 }),
  result(FRONT, "connections", "missed", { cause: "matched", detail: "the query does not match the event", programs: ["/usr/bin/dash", "/usr/bin/lsof"], fixes: [{ title: 'Let the rule also accept process.name: "lsof".', before: 'process.name: "ss" and event.type: "start"', after: '(process.name: "ss" or process.name: "lsof") and event.type: "start"', tested: true, extra: 2 }] }),
  result(FILES, "accounts", "detected", { seconds: 44 }),
  result(FILES, "name", "missed", { cause: "recorded", detail: "nothing in the machine's own log" }),
  result(FILES, "services", "inconclusive", { unsure: "shipped", detail: "elasticsearch searched only a part of logs-*" }),
  result(FILES, "accounts", "quiet", { lookalike: true }),
];
const earlier = () => today().map((r) => (r.drill === "connections" ? result(FRONT, "connections", "detected", { seconds: 39 }) : r.drill === "passwords" ? result(FRONT, "passwords", "missed", { cause: "rule-ready", detail: "the rule is switched off" }) : r.drill === "services" ? result(FILES, "services", "detected", { seconds: 52 }) : r));
const report = (started, results) => ({ schema: 1, version: "demo", started: started.toISOString(), finished: new Date(+started + 34e4).toISOString(), approval: "Mara Lindt, practice manager for Larkfield Dental, until " + day(97), hosts: [{ target: FRONT, hostname: FRONT }, { target: FILES, hostname: FILES }], results });
const summary = (rs) => { const c = (s) => rs.filter((r) => r.status === s).length; return `${c("detected")} went off, ${c("missed")} did not, ${c("inconclusive")} without a clear answer`; };

const calm = () => earlier().map((r) => (r.drill === "passwords" || r.drill === "name" ? result(r.target, r.drill, "detected", { seconds: 42 }) : r));
const runs = [["run-9", report(new Date(Date.now() - 36e5), today())], ["run-8", report(start(1, 9, 2), earlier())], ["run-7", report(start(2, 9, 1), earlier())],
  ["run-6", report(start(3, 9, 0), earlier())], ["run-5", report(start(4, 9, 3), calm())], ["run-4", report(start(5, 9, 1), calm())], ["run-3", report(start(6, 9, 1), calm().filter((r) => r.target === FRONT))]];

// The same work as internal/history does, for the made-up runs.
const WORST = { missed: 0, "false-alarm": 0, inconclusive: 1 };
function past() {
  const rows = new Map();
  runs.forEach(([, rep], i) => rep.results.forEach((r) => {
    const key = [r.target, r.drill, r.variant].join("\n");
    if (!rows.has(key)) rows.set(key, { target: r.target, drill: r.drill, name: r.name, variant: r.variant, rule: r.rule, lookalike: r.lookalike, current: true, cells: runs.map(() => "") });
    rows.get(key).cells[i] = r.status;
  }));
  for (const r of rows.values()) {
    const now = r.cells.find(Boolean), other = r.cells.findIndex((s) => s && s !== now);
    r.since = runs[r.cells.findLastIndex((s, i) => s && (other < 0 || i < other))][0];
  }
  const rank = (r) => WORST[r.cells.find(Boolean)] ?? 2;
  return { runs: runs.map(([name, rep]) => ({ name, started: rep.started, readable: true })), rows: [...rows.values()].sort((a, b) => rank(a) - rank(b)) };
}
async function coverage() {
  const m = await (await fetch("demo-attack.json", { credentials: "omit" })).json(), rows = past().rows.filter((r) => !r.lookalike), seen = new Map();
  for (const c of m.tactics) for (const t of c.techniques) {
    const tests = all.filter((x) => TECHNIQUES[x.id].includes(t.id));
    if (!tests.length) continue;
    const states = rows.filter((r) => tests.some((x) => x.id === r.drill)).map((r) => r.cells.find(Boolean));
    t.state = !states.length ? "ready" : states.includes("missed") ? "missing" : states.includes("inconclusive") ? "unclear" : "working";
    t.tests = tests.map((x) => x.id);
    if (states.length) t.newest = runs[0][1].started;
    seen.set(t.id, t.state);
  }
  for (const s of ["working", "missing", "unclear", "ready"]) m[s] = [...seen.values()].filter((x) => x === s).length;
  return m;
}
let running = null, count = 9;

const ACTS = [["program", "Start a program", 'Starts "true", which does nothing.'], ["file", "Create a file in a temporary folder", "Writes one empty file into its own folder, which is removed afterwards."],
  ["system-file", "Create a file in a system folder", "Writes one empty file, which is removed at once. It has no content, so cron has nothing to start."], ["network", "Open a network connection inside the computer", "Connects to itself through the loopback address. Nothing leaves the computer and nothing is sent."]];
const NO = "the permission does not cover it";
const seenAs = (states) => ACTS.map(([kind, name], i) => ({ kind, drill: "watch-" + kind, name, state: states[i][0], detail: states[i][1] || "it arrived" }));
const look = (started, front, files) => ({ schema: "blind-spots/1", version: "demo", started: started.toISOString(), finished: started.toISOString(), approval: "Mara Lindt, practice manager for Larkfield Dental, until " + day(97), machines: [front, files],
  not_tried: ["signing in", "changing accounts", "loading kernel modules", "reading the memory of other programs", "connections to other computers"] });
const working = (...names) => ({ time: "x", sensors: names.map((name) => ({ id: name, name, state: "running" })) });
const partly = () => ({ target: FRONT, hostname: FRONT, state: "partly", detail: "not seen: create a file in a temporary folder", kinds: seenAs([["seen"], ["unseen", "it did not arrive, and it is not in the machine's own log"], ["not-permitted", NO], ["seen"]]), sensors_after: working("Linux audit", "Auditbeat") });
const fine = () => ({ target: FILES, hostname: FILES, state: "watching", detail: "everything that was tried arrived", kinds: seenAs([["seen"], ["seen"], ["not-permitted", NO], ["seen"]]), sensors_after: working("Linux audit", "Auditbeat") });
const LOST = ["lost", "it is in the machine's own log, but it did not arrive"];
const halted = () => ({ ...fine(), state: "stopped", detail: "Auditbeat: auditbeat.service should run, but it is failed", kinds: seenAs([LOST, LOST, ["not-permitted", NO], LOST]),
  sensors_after: { time: "x", sensors: [{ id: "auditd", name: "Linux audit", state: "running" }, { id: "auditbeat", name: "Auditbeat", state: "stopped", detail: "auditbeat.service should run, but it is failed" }] } });
const lookSummary = (r) => `${r.machines.filter((m) => m.state === "watching").length} of 2 computers are watched`;
const watches = [["look-2", look(new Date(Date.now() - 30e5), partly(), halted())], ["look-1", look(start(3, 9, 4), partly(), fine())]];

const state = () => ({
  version: "demo", folder: "A folder on your computer", problem: "", ready: true, local: false, plan: "demo", wait_seconds: 300,
  packs: [["A closer look at a Linux computer", "What intruders look up once they are in: versions, settings, shared folders and start scripts.", 8, "linux"],
    ["Disguise and hidden traces", "How intruders scramble commands and keep them out of the history. Everything happens in the test's own folder.", 6, "linux"],
    ["First look at a Windows computer", "The usual first steps of an intruder. They only read information.", 14, "windows"], ["PowerShell on Windows", "The same kind of look, done with PowerShell, and one disguised command.", 9, "windows"], ["Reading Windows settings", "What malicious programs read in the registry before they start.", 6, "windows"],
  ].map(([title, about, total, system], i) => ({ id: "pack-" + i, title, about, total, system, tried: true, fits: system === "linux", missing: total })),
  system: { kind: "elastic", needs_secret: true, has_secret: true, secret_name: "API key" },
  machines: [{ name: FRONT, system: "linux" }, { name: FILES, system: "linux" }],
  permission: { owner: "Larkfield Dental", approved_by: "Mara Lindt, practice manager", from: day(-30), until: day(97), days: 97, state: "active", hosts: [{ name: FRONT, id: "x" }, { name: FILES, id: "x" }] },
  tests: all.map((t) => ({ ...t })), setup: {},
  watches: watches.map(([name, r]) => ({ name, started: r.started, summary: lookSummary(r) })),
  activities: ACTS.map(([kind, title, safe]) => ({ id: "watch-" + kind, title, safe, why: "", permitted: kind !== "system-file" })),
  runs: runs.map(([name, r]) => ({ name, started: r.started, summary: summary(r.results) })),
});

const NOBODY = { server: "", from: "", to: "", user: "" };
let plan = { plan: { on: true, at: "09:00" }, email: { server: "smtp.larkfield.example:587", from: "provefire@larkfield.example", to: "it@larkfield.example", user: "provefire" }, slack: false, keeps: ["API key", "password of the mail account"], missing: [], last: start(0, 9, 0) < new Date() ? start(0, 9, 0).toISOString() : start(1, 9, 0).toISOString(), late: false, open: 3 };

function begin(ids) {
  // Six ticks for each computer: connect, two tests, two waits, explain.
  running = { ids, tick: 0 };
}
function step() {
  if (!running) return { running: false };
  const k = running.tick++, machine = k < 7 ? FRONT : FILES, at = k % 7;
  if (running.watch && (k >= 14 || running.stopping)) {
    const unknown = (m) => ({ ...m, state: "unknown", detail: "nothing was tried: the check was stopped", kinds: m.kinds.map((x) => ({ ...x, state: "unknown", detail: "it was not tried" })), sensors_after: undefined });
    watches.unshift(["look-" + ++count, running.stopping ? look(new Date(), unknown(partly()), unknown(fine())) : look(new Date(), partly(), halted())]);
    running = null;
    return { running: false };
  }
  if (k >= 14 || running.stopping) {
    let rs = today().filter((r) => running.ids.includes(r.drill));
    if (running.stopping) rs = rs.map((r) => ({ ...r, status: "inconclusive", chain: {}, diagnosis: undefined, note: "cancelled", seconds_to_alert: undefined }));
    // A test that was approved in the demo has no result of its own.
    for (const id of running.ids) if (!rs.some((r) => r.drill === id)) rs.push(result(FRONT, id, running.stopping ? "inconclusive" : "detected", running.stopping ? {} : { seconds: 40 }));
    runs.unshift(["run-" + ++count, report(new Date(), rs)]);
    running = null;
    return { running: false };
  }
  return { running: true, watch: running.watch, machine, stage: at === 0 ? "connect" : at < 3 ? "test" : at < 6 ? "wait" : "explain", test: running.ids[(k < 7 ? 0 : 2) + at - 1] || running.ids[0], done: k, total: 14,
    machines: [{ name: FRONT, state: k < 7 ? "now" : "done" }, { name: FILES, state: k < 7 ? "later" : "now" }] };
}

window.provefireDemo = async (method, path, body) => {
  await new Promise((r) => setTimeout(r, path === "connect" || path === "machine" ? 700 : 60));
  const t = body && all.find((x) => x.id === body.test);
  if (path === "state") return state();
  if (path === "daily" && method === "GET") return plan;
  if (path === "history") return past();
  if (path === "coverage") return coverage();
  if (path.startsWith("runs/")) return runs.find(([n]) => n === decodeURIComponent(path.slice(5)))[1];
  if (path.startsWith("blind-spots/")) return watches.find(([n]) => n === decodeURIComponent(path.slice(12)))[1];
  if (path === "run" && method === "GET") return step();
  switch (path) {
    case "daily": plan = { ...plan, plan: { on: true, at: body.at }, slack: body.slack, email: body.email ? { ...body.email, password: "" } : NOBODY }; break;
    case "daily/off": plan = { ...plan, plan: { on: false } }; break;
    case "daily/try": throw new Error("This demo sends nothing. ProveFire would send a short trial message now.");
    case "pack": throw new Error("This demo downloads nothing. In ProveFire, the tests now appear in the list above.");
    case "run": begin(body.tests); break;
    case "blind-spots": begin(["watch-program", "watch-file", "watch-program", "watch-file"]); running.watch = true; break;
    case "stop": running.stopping = true; break;
    case "approve": t.state = "approved"; break;
    case "revoke": t.state = "waiting"; break;
    case "rule": t.rule = body.rule; t.rule_name = RULES.find(([ref]) => ref === body.rule)[1]; break;
    case "rules": {
      const q = (body.search || "").toLowerCase(), near = { shells: "shell-discovery", accounts: "user-discovery", passwords: "password-policy", drivers: "driver-discovery", connections: "network-discovery", name: "system-discovery", services: "service-discovery", language: "locale-discovery" }[body.test];
      return { rules: RULES.filter(([ref, name]) => (q ? name.toLowerCase().includes(q) : ref === near)).map(([ref, name]) => ({ ref, name, enabled: true })) };
    }
    case "machine": { const name = (body.ssh.split("@")[1] || body.ssh || "this-computer").split(".")[0]; return { name, hostname: name, id: "x", ssh: body.ssh }; }
  }
  return {};
};
window.provefireDemo.setup = { kind: "elastic", login: "key", elasticsearch: "https://elastic.larkfield.example:9200", kibana: "https://kibana.larkfield.example", index: "logs-*,auditbeat-*", connected: true, owner: "Larkfield Dental", approved_by: "Mara Lindt, practice manager",
  machines: [{ name: FRONT, hostname: FRONT, id: "a", ssh: "provefire@front-desk.larkfield.example" }, { name: FILES, hostname: FILES, id: "b", ssh: "provefire@file-server.larkfield.example" }] };
}
