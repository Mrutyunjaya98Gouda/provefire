// The interface of ProveFire. Text from machines, rules and tests is not
// trusted: it only reaches the page as text, never as markup.
"use strict";
{
const demo = document.documentElement.dataset.mode === "demo";
const NS = "http://www.w3.org/2000/svg";

// h makes an element: h("a.btn", {href: "#/"}, "text", child, [more]).
function h(tag, attrs, ...kids) {
  const [name, ...classes] = tag.split(".");
  const e = document.createElement(name || "div");
  if (classes.length) e.className = classes.join(" ");
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v === true ? "" : v);
  }
  put(e, ...kids);
  return e;
}
// visible replaces characters that nobody sees, for example those that turn the
// direction of the text and so make it say something else.
const visible = (s) => String(s).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\u115F\u1160\u2800\u3164\uFFA0]|\p{Variation_Selector}|\u034F/gu, (c) => (c === "\n" || c === "\t" ? c : "\uFFFD"));
const put = (e, ...kids) => e.append(...kids.flat(9).filter((x) => x !== undefined && x !== null && x !== false).map((x) => (x instanceof Node ? x : visible(x))));
const PATHS = { tick: "M5 12.5l5 5L19 7", cross: "M6 6l12 12M18 6L6 18", ask: "M8.5 9a3.5 3.5 0 1 1 5 3.2c-1 .5-1.5 1.2-1.5 2.4M12 18.6v.1",
  bell: "M12 3a5.500 5.500 0 0 0-5.500 5.500v5L4.500 17h15l-2-3.500v-5A5.500 5.500 0 0 0 12 3zM9.700 18.500a2.300 2.300 0 0 0 4.600 0z" };
function icon(name) {
  const s = document.createElementNS(NS, "svg"), p = document.createElementNS(NS, "path");
  s.setAttribute("viewBox", "0 0 24 24");
  s.setAttribute("aria-hidden", "true");
  p.setAttribute("d", PATHS[name]);
  s.append(p);
  return s;
}

// ---- talking to the program -------------------------------------------------

// The secret comes in the part of the address after "#", which browsers do not
// send anywhere. It is kept for this tab only and goes out as a header, so
// another website cannot use it.
let secret = "";
if (!demo) {
  const m = /^#t=([0-9a-f]{64})$/.exec(location.hash);
  if (m) {
    sessionStorage.setItem("provefire", m[1]);
    history.replaceState(null, "", location.pathname + "#/");
  }
  secret = sessionStorage.getItem("provefire") || "";
}
let gone = "";

// After the end of ProveFire, a program of another user of this computer can
// answer at the same address. So the page first asks for something that only
// the real one can calculate, and sends its secret after that. Browsers have
// the calculation for pages of this computer. An old one without it goes on.
const hex = (bytes) => Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, "0")).join("");
let proofKey;
async function real() {
  if (!crypto.subtle) return true;
  const text = new TextEncoder(), nonce = hex(crypto.getRandomValues(new Uint8Array(32)));
  proofKey ||= crypto.subtle.importKey("raw", text.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const res = await fetch("hello?n=" + nonce, { cache: "no-store", credentials: "omit", redirect: "error" });
  const want = hex(await crypto.subtle.sign("HMAC", await proofKey, text.encode(`provefire ${location.host} ${nonce}`)));
  return (await res.json()).proof === want;
}
const lost = () => stop("This tab is not connected to ProveFire", "Use the tab that ProveFire opened, or the address that it shows in its window.");

async function api(method, path, body) {
  if (demo) return window.provefireDemo(method, path, body);
  if (gone) throw new Error(gone);
  let res, same;
  try {
    same = await real();
    if (same) res = await fetch("api/" + path, {
      method, cache: "no-store", credentials: "omit", redirect: "error",
      headers: { Authorization: "Bearer " + secret, ...(body ? { "Content-Type": "application/json" } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    // Something else could answer at this address later, so nothing more is sent.
    stop("ProveFire is not running any more", "Close this tab. To continue, start ProveFire again. A test that was running has been stopped and cleaned up.");
    throw new Error(gone);
  }
  if (!same || res.status === 401) {
    lost();
    throw new Error(gone);
  }
  const type = res.headers.get("Content-Type") || "";
  if (type.startsWith("text/html")) return res.text();
  const data = await res.json();
  if (!res.ok) throw Object.assign(new Error(data.error || "ProveFire could not do that."), { changed: res.status === 409 });
  return data;
}

function stop(title, text) {
  gone = title;
  sessionStorage.removeItem("provefire");
  document.getElementById("app").replaceChildren(h("main", { id: "main", tabindex: "-1" },
    h(".field", null, h(".page.stack", null, h("h1", null, title), h("p.lead", null, text)))));
}

let notice = null; // [title, text], shown once on top of the next page
let sayTimer = 0;
function say(text) {
  const s = document.getElementById("say");
  s.textContent = text;
  clearTimeout(sayTimer);
  sayTimer = setTimeout(() => { s.textContent = ""; }, 5000);
}

// ---- what a result means ----------------------------------------------------

const STATIONS = [["The test ran", ["ran"]], ["The computer noted it", ["recorded"]], ["The note arrived", ["shipped", "on-time", "parsed"]],
  ["The rule spotted it", ["rule-ready", "matched"]], ["The alarm went off", ["alerted", "delivered"]]];
const STEPS = { ran: "The test ran", recorded: "It is in the computer's own log", shipped: "It reached the alarm system", "on-time": "Its time is right and it was not late",
  parsed: "It has the details that the rule reads", "rule-ready": "The rule exists, is on and has no errors", matched: "The rule fits this event", alerted: "There is an alarm from this rule", delivered: "The alarm reached the place where people see it" };

// For each step: where it got lost, what that means, what to do.
const WHY = {
  ran: ["The test did not work on this computer", "The computer blocked the test or could not run it. Nothing was tested, so this says nothing about the alarm.", "Ask whether the program is missing on this computer, or whether a security program stopped it. Stopping it is good news, but the alarm is still untested."],
  recorded: ["The computer never noted it", "The test ran, but the computer's own activity log has nothing about it. The alarm system cannot react to something that was never written down.", "Check that activity recording is running on this computer, and that it records programs that are started."],
  shipped: ["The note never arrived", "The computer wrote it down, but nothing reached the alarm system.", "Check the program that sends this computer's logs to the alarm system, and the connection between them."],
  "on-time": ["The note came too late or with a wrong time", "The alarm rule only looks at the last few minutes. This note was outside that time.", "Check the clock and time zone of this computer, and how long its logs take to arrive."],
  parsed: ["The note arrived with a detail missing", "The alarm rule looks for a detail that the note does not contain, so the rule can never go off.", "Check how the logs are read in, or change the rule so that it uses a detail that is there."],
  "rule-ready": ["The alarm rule is not working", "The rule that should go off is missing, switched off or has an error.", "Open this rule in the alarm system, fix the error or switch it on."],
  matched: ["The rule looked for something else", "The note arrived complete, but the alarm rule is written for something different.", "Compare the rule with what really happened on the computer, and widen the rule."],
  alerted: ["The rule fits, but no alarm came", "Everything before it worked, and the rule fits when it is tested. The alarm still did not go off.", "Check how often the rule runs, and whether its alarms are muted."],
  delivered: ["The alarm went off, but reached nobody", "The alarm system raised the alarm. It never arrived at the place where people would see it.", "Check the connection that passes alarms on to people, such as email, chat or tickets."],
};
const UNSURE = ["ProveFire could not find out", "There was no clear answer, so nobody knows whether this alarm works. It does not count as working.", "Remove the reason, then run this test again."];
const MISTAKE = ["The alarm went off for normal work", "This was an everyday action that only looks similar. Alarms like this teach people to ignore them.", "Make the rule stricter, so that it leaves out this kind of normal work."];
const FINE = ["The alarm works", "The test ran, and the right alarm went off.", ""];
const QUIET = ["No alarm, as it should be", "This was an everyday action that only looks similar. The alarm stayed quiet.", ""];

const LABEL = { detected: "Went off", missed: "Did not go off", inconclusive: "No clear answer", quiet: "Stayed quiet, as it should", "false-alarm": "Went off by mistake" };
// A word that this version does not know is no answer.
const labelFor = (status) => (Object.hasOwn(LABEL, status) ? LABEL[status] : LABEL.inconclusive);

function meaning(r) {
  if (r.status === "detected") return FINE;
  if (r.status === "quiet") return QUIET;
  if (r.status === "false-alarm") return MISTAKE;
  return (r.diagnosis && WHY[r.diagnosis.cause]) || UNSURE;
}

// cells gives the look of each station. "unk" means that nobody knows, and is
// never drawn like a success.
function cells(r) {
  const state = (s) => ((r.chain || {})[s] || {}).state || "unknown";
  const has = (i, want) => STATIONS[i][1].some((s) => state(s) === want);
  const all = [0, 1, 2, 3, 4];
  if (r.status === "detected") return all.map((i) => (i === 4 ? "bell" : has(i, "ok") ? "ok" : "skip"));
  if (r.status === "false-alarm") return all.map((i) => (i === 4 ? "bad" : has(i, "ok") ? "ok" : "skip"));
  const d = r.diagnosis || {};
  const at = STATIONS.findIndex(([, steps]) => steps.includes(d.cause));
  if (at >= 0) return all.map((i) => (i === at ? "bad" : i < at ? (has(i, "ok") ? "ok" : "unk") : (d.also || []).some((s) => STATIONS[i][1].includes(s)) ? "bad" : "off"));
  const lost = all.findIndex((i) => i === 4 || !has(i, "ok"));
  return all.map((i) => (i < lost ? "ok" : i > lost || r.status === "quiet" ? "off" : "unk"));
}
const SPOKEN = { ok: "yes", bell: "yes", skip: "not checked", bad: "no", unk: "not known", off: "not reached" };
function track(r) {
  const cs = cells(r);
  return h(".track", { role: "img", "aria-label": cs.map((c, i) => STATIONS[i][0] + ": " + SPOKEN[c]).join(". ") },
    cs.map((c) => h("span.stop." + c, null, h("i", null, c === "bell" ? icon("bell") : c === "bad" ? icon("cross") : c === "unk" ? icon("ask") : null))));
}
const seconds = (s) => (s < 90 ? n(Math.max(0, Math.round(s)), "second") : n(Math.round(s / 60), "minute"));
function outcome(r) {
  const small = r.status === "detected" && r.seconds_to_alert != null ? "after " + seconds(r.seconds_to_alert)
    : r.known_gap ? "accepted for now" : "";
  return h("span.result." + (Object.hasOwn(LABEL, r.status) ? r.status : "inconclusive"), null, labelFor(r.status), small && h("small", null, small));
}
// evidence is what the engine saw, in its own words.
function evidence(r) {
  const d = r.diagnosis || {}, c = r.chain || {}, seen = (s) => (c[s] || {}).detail;
  const parts = [d.cause ? seen(d.cause) : seen("alerted") || seen(Object.keys(STEPS).find((s) => s !== "delivered" && (c[s] || {}).state === "unknown")), r.status === "missed" && d.cause !== "ran" && seen("ran"), r.note];
  if ((d.suspects || []).length) parts.push("It could also be this, which could not be checked: " + d.suspects.map((s) => STEPS[s].toLowerCase()).join(", "));
  if ((d.also || []).length) parts.push("Also not right: " + d.also.map((s) => STEPS[s].toLowerCase() + (seen(s) ? " (" + seen(s) + ")" : "")).join(", "));
  if (["matched", "parsed"].includes(d.cause) && (r.programs || []).length) parts.push("Programs that really started: " + r.programs.join(", "));
  if (r.known_gap) parts.push("Accepted for now: " + r.known_gap);
  return parts.filter(Boolean).map((x) => cap(x).replace(/\.$/, "")).join(". ");
}
// fixes shows changes of the rule. ProveFire makes none of them itself.
function fixes(r) {
  if (!(r.fixes || []).length) return null;
  return [h("h2", null, r.fixes.some((f) => f.tested) ? "A change that would help" : "A change that could help"), r.fixes.map((f) => {
    const b = h("button.quiet", { type: "button" }, "Copy the new version");
    b.addEventListener("click", () => copy(visible(f.after), b));
    return h(".fix.stack", null, h(".row", null, h("span.badge." + (f.tested ? "yes" : "ask"), null, f.tested ? "Tested, it works" : "Not tested")), h("p", null, h("strong", null, f.title)),
      f.before && h("details", null, h("summary", null, "The rule now"), h("pre", null, f.before)), f.after && [h("pre", null, f.after), h(".row", null, b)],
      f.wrong?.length > 0 && h(".alert", null, h("p", null, "Careful: with this change, the alarm would also go off for everyday actions: " + f.wrong.join(", "))),
      h("ul.plain", null, f.tested && h("li", null, `${systemName()} tried the changed rule on the recorded test. Your real rule is still the same.`),
        f.quiet?.length > 0 && h("li", null, "The alarm stays quiet for these everyday actions: " + f.quiet.join(", ")),
        f.extra != null && h("li", null, f.extra === 0 ? "In the last 24 hours it would have raised no other alarm." : `In the last 24 hours it would have raised ${f.extra}${f.many ? " or more" : ""} more ${f.extra === 1 ? "alarm" : "alarms"}, with those of this test.`),
        f.note && h("li", null, f.note + ".")));
  }), h("p.muted", null, "ProveFire never changes your alarm system. Ask the person who looks after the rules to make the change, then test this alarm again.")];
}
const isAttack = (r) => !r.lookalike;
const good = (r) => r.status === "detected" || r.status === "quiet";
const dirty = (r) => r.attempt && r.attempt.cleanup && !r.attempt.cleanup.ok;
const n = (k, one, many) => k + " " + (k === 1 ? one : many || one + "s");

function headline(rep) {
  const as = rep.results.filter(isAttack), count = (s) => rep.results.filter((r) => r.status === s).length;
  const missed = count("missed"), wrong = count("false-alarm"), on = count("detected"), still = count("quiet");
  const open = rep.results.length - missed - wrong - on - still, away = rep.hosts.filter((x) => x.error).length;
  let title;
  if (missed) title = missed === as.length ? (missed === 1 ? "The alarm did not go off" : "None of the alarms went off") : `${missed} of ${as.length} alarms did not go off`;
  else if (open) title = open === rep.results.length ? "There is no clear answer yet" : `${n(open, "test")} gave no clear answer`;
  else if (wrong) title = n(wrong, "alarm") + " went off by mistake";
  else if (away) title = n(away, "computer") + " could not be tested";
  else if (!as.length) title = "No alarm was tested";
  else title = as.length === 1 ? "The alarm went off" : `All ${as.length} alarms went off`;
  const more = [];
  if (on && (missed || open || wrong || away)) more.push(on === 1 ? "1 alarm works." : `${on} alarms work.`);
  if (missed && open) more.push(`${n(open, "test")} gave no clear answer, so ${open === 1 ? "it does" : "they do"} not count as working.`);
  if (missed + open && wrong) more.push(n(wrong, "alarm") + " went off by mistake.");
  if (still) more.push(`${n(still, "everyday action")} raised no alarm, as it should be.`);
  return [title, more.join(" ")];
}

// ---- small helpers ----------------------------------------------------------

const DAY = { day: "numeric", month: "long", year: "numeric" };
const day = (s) => (s ? new Date(s + "T12:00:00").toLocaleDateString("en-GB", DAY) : "");
function when(t) {
  const d = new Date(t), now = new Date(), clock = d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
  const back = Math.round((new Date(now.toDateString()) - new Date(d.toDateString())) / 864e5);
  return (back === 0 ? "today" : back === 1 ? "yesterday" : d.toLocaleDateString("en-GB", { day: "numeric", month: "long", ...(d.getFullYear() !== now.getFullYear() && { year: "numeric" }) })) + ", " + clock;
}
const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);
const link = (to, cls, ...text) => h("a" + cls, { href: "#/" + to }, ...text);
const titleOf = (id, fallback) => (S.tests.find((t) => t.id === id) || {}).title || fallback || id;
const labelOf = (r) => titleOf(r.drill, r.name) + (r.lookalike ? " (everyday action)" : r.variant !== "original" && r.variant !== "plain" ? ", version " + r.variant : "");
const keyOf = (r) => [r.target, r.drill, r.variant, r.rule].join("\n");
const systemName = () => ({ elastic: "Elastic", wazuh: "Wazuh", splunk: "Splunk", sentinel: "Microsoft Sentinel" }[S.system.kind] || "the alarm system");

async function copy(text, button) {
  const old = button.textContent;
  try {
    await navigator.clipboard.writeText(text);
    button.textContent = "Copied";
    say("Copied");
  } catch {
    button.textContent = "Select the text and copy it";
  }
  setTimeout(() => { button.textContent = old; }, 2500);
}

// busy runs work behind a button, and shows an error next to it.
function busy(label, cls, work) {
  const b = h("button" + cls, { type: "button" }, label), bad = h(".alert", { role: "alert", hidden: true });
  b.addEventListener("click", async () => {
    b.disabled = true;
    bad.hidden = true;
    try { await work(b); } catch (e) {
      // The page is out of date, so it is drawn again with the reason on top.
      if (e.changed) { notice = ["Nothing was done", e.message]; await show(); return; }
      bad.textContent = e.message;
      bad.hidden = Boolean(gone);
    }
    b.disabled = false;
  });
  return [b, bad];
}

function message(r, rep) {
  const [what, , todo] = meaning(r);
  return ["Hello,", "",
    `ProveFire tested the alarm for "${labelOf(r)}" on ${r.target} on ${new Date(rep.started).toLocaleString("en-GB", { dateStyle: "long", timeStyle: "short" })}.`, "",
    `Result: ${labelFor(r.status)}. ${what}.`,
    evidence(r) && `What ProveFire saw: ${evidence(r)}.`,
    `Alarm rule: ${r.rule}`, "",
    todo && "Next step: " + todo, ...(r.fixes || []).slice(0, 1).flatMap((f) => ["", (f.tested ? "This change worked when ProveFire tested it: " : "A proposal, not tested: ") + f.title, f.after || ""]), "", "Thank you"].filter((x) => typeof x === "string").map(visible).join("\n").replace(/\n{3,}/g, "\n\n");
}

// ---- pages ------------------------------------------------------------------

let S = null;          // the state that the program reported
const reports = new Map();    // finished runs never change
const report = async (name) => {
  // A name from the address must not become another path.
  if (!/^[\w-]+$/.test(name)) throw new Error("There is no such result.");
  const r = reports.get(name) || await api("GET", "runs/" + encodeURIComponent(name));
  reports.set(name, r);
  // An empty list can also arrive as null.
  r.results ||= [];
  r.hosts ||= [];
  return r;
};

const field = (...kids) => h(".field", null, h(".page", null, ...kids));
const body = (...kids) => h(".body.page", null, ...kids);

function board(rep, name) {
  return h("div.board", null,
    h(".lane.head", { "aria-hidden": "true" }, h("span", null, "What was tested"), h(".cols", null, STATIONS.map(([t]) => h("span", null, t))), h("span", null, "Alarm")),
    h("ul", null, rep.results.map((r, i) => h("li", null, link(`run/${name}/${i}`, ".lane", h("span", null, h("b", null, labelOf(r)), h("small", null, r.target)), track(r), outcome(r))))));
}

function warnings(rep) {
  const left = rep.results.filter(dirty);
  return [
    left.length > 0 && h(".alert", { role: "alert" }, h("h3", null, "A test left something behind"), h("p", null, "Ask your IT team to remove this. ProveFire starts nothing new on that computer until it is clean."),
      h("ul", null, left.map((r) => h("li", null, r.target + ": " + (r.attempt.cleanup.left || []).join(", "))))),
    rep.hosts.filter((x) => x.error).map((x) => h(".alert", null, h("h3", null, x.target + " could not be tested"), h("p", null, x.error))),
  ];
}

function changes(now, before) {
  const was = new Map(before.results.map((r) => [keyOf(r), r])), out = [];
  for (const r of now.results) {
    const old = was.get(keyOf(r));
    was.delete(keyOf(r));
    if (old && old.status !== r.status) out.push([good(old) ? "Worse" : good(r) ? "Better" : "Changed", labelOf(r) + ", " + r.target, labelFor(old.status).toLowerCase() + " before"]);
  }
  for (const r of was.values()) out.push(["Not tested", labelOf(r) + ", " + r.target, labelFor(r.status).toLowerCase() + " before"]);
  return out;
}

async function results(name) {
  if (!S.ready) return welcome();
  if (!S.runs.length) return firstSteps();
  const i = Math.max(0, S.runs.findIndex((x) => x.name === name)), run = S.runs[i], rep = await tryReport(run.name);
  if (!rep) return unreadable(run);
  const [title, more] = headline(rep);
  const bad = rep.results.map((r, k) => [r, k]).filter(([r]) => !good(r) && !r.known_gap);
  const older = S.runs[i + 1] && await tryReport(S.runs[i + 1].name), before = older && changes(rep, older);
  const all = S.tests.filter((t) => t.rule).length, ran = new Set(rep.results.map((r) => r.drill)).size;
  return [title, field(h("h1", null, title), h("p.lead", null, more), h("p.note", null, `${cap(when(rep.started))}. Tested by permission of ${rep.approval}.`,
    i === 0 && ran < all && ` ${ran} of your ${all} tests were part of this run.`), board(rep, run.name)),
  body(h(".stack", null, warnings(rep)), h(".split", null,
    h("section.stack", null, h("h2", null, bad.length ? "What to do next" : allTested(rep) ? "Nothing to fix" : "Not everything was tested"),
      bad.length ? h("ul.todo", null, bad.map(([r, k]) => {
        const [what, text, todo] = meaning(r), b = h("button.quiet", { type: "button" }, "Copy a message for IT");
        b.addEventListener("click", () => copy(message(r, rep), b));
        return h("li", null, h("h3", null, labelOf(r) + " on " + r.target), h("p", null, h("strong", null, what + ". "), text), r.status === "inconclusive" && evidence(r) && h("p", null, "Reason: " + evidence(r) + "."), h("p", null, todo), h(".row", null, b, link(`run/${run.name}/${k}`, "", r.fixes?.some((f) => f.tested) ? "See a tested change of the rule" : "See the details")));
      })) : h("p", null, !allTested(rep) ? "Remove the reason above, then run the check again." : "Alarms can break silently, for example after an update. Run the check again regularly.")),
    h("aside.stack", null,
      before && h(".side.stack.tight", null, h("h2", null, "Since the run before"),
        before.length ? h("ul", null, before.map(([w, a, b]) => h("li", null, h("strong", null, w + ": "), a + " ", h("span.muted", null, "(" + b + ")")))) : h("p", null, "Nothing changed.")),
      h(".side.stack.tight", null, h("h2", null, "Earlier runs"), runList()))))];
}
const runList = (count = 8) => h("ul", null, S.runs.slice(0, count).map((x) => h("li", null, link("results/" + x.name, "", cap(when(x.started))), h(".muted", null, x.summary))));
const allTested = (rep) => rep.results.length > 0 && !rep.hosts.some((x) => x.error);

// A file that is damaged must not hide the others or stop a new check.
const tryReport = (name) => report(name).catch(() => null);
function unreadable(run) {
  return ["This result cannot be read", field(h("h1", null, "This result cannot be read"), h("p.lead", null, `The file of the run from ${when(run.started)} is damaged or from another version. It says nothing about your alarms.`)),
    body(h(".stack", null, h("p", null, "The file is ", h("code", null, run.name + ".json"), " in the folder results of ", h("code", null, S.folder)), h(".row", null, link("check", ".btn", "Run a new check")), h("h2", null, "All runs"), runList()))];
}

async function alarm(name, k) {
  const rep = await report(name), r = rep.results[Number(k)];
  if (!r) return results();
  const [what, text, todo] = meaning(r), t = S.tests.find((x) => x.id === r.drill), msg = message(r, rep);
  const copyButton = h("button", { type: "button" }, "Copy the message");
  copyButton.addEventListener("click", () => copy(msg, copyButton));
  return [labelOf(r), field(h("p", null, link("results/" + name, "", "Back to the results")), h("h1", null, labelOf(r)), h("p.lead", null, `${labelFor(r.status)} on ${r.target}, ${when(rep.started)}`),
    h(".big", null, track(r), h(".cols", { "aria-hidden": "true" }, STATIONS.map(([x]) => h("span", null, x))))),
  body(h(".split", null, h(".stack", null, h("h2", null, what), h("p", null, text),
    evidence(r) && h(".alert.plain", null, h("h3", null, "What ProveFire saw"), h("p", null, evidence(r) + ".")),
    todo && [h("h2", null, "What to do"), h("p", null, todo), fixes(r), h("h3", null, "A message for your IT team"), h("pre", null, msg), h(".row", null, copyButton, S.ready && link("check/" + r.drill, ".btn.quiet", "Test this alarm again"))],
    h("details", null, h("summary", null, "Technical details"), h(".scroll", null, h("table", null, h("thead", null, h("tr", null, h("th", null, "Step"), h("th", null, "Answer"), h("th", null, "What was seen"))),
      h("tbody", null, Object.keys(STEPS).map((s) => { const f = (r.chain || {})[s] || {}; return h("tr", null, h("td", null, STEPS[s], h("br"), h("code", null, s)), h("td", null, { ok: "Yes", broken: "No" }[f.state] || "Not known"), h("td", null, f.detail || "")); })))),
    h("p", null, "Rule: ", h("code", null, r.rule)), r.attempt && h("p", null, "Command: ", h("code", null, r.attempt.command.join(" "))), h("p", null, "Techniques: " + (r.techniques || []).join(", ")))),
  h("aside.side.stack.tight", null, h("h2", null, "About this test"), h("p", null, t ? t.about : r.name), dirty(r) ? h("p", null, "Something was left behind on the computer.") : r.attempt ? h("p", null, "Everything the test used was removed afterwards, and that was checked.") : null)))];
}

function welcome() {
  return ["Welcome", field(h(".hero", null, h(".stack", null, h("h1", null, "Would your security alarms really go off?"),
    h("p.lead", null, "ProveFire runs a small, harmless test on your computer and waits for the alarm. If none comes, it shows where it got lost and what to do."),
    h(".row", null, link("setup", ".btn", "Set up ProveFire"), !demo && h("a.btn.quiet", { href: "demo/" }, "Look around with sample data"))),
  h(".big", null, track({ status: "missed", diagnosis: { cause: "shipped" }, chain: { ran: { state: "ok" }, recorded: { state: "ok" } } }), h(".cols", null, STATIONS.map(([x]) => h("span", null, x)))))),
  body(h(".stack", null, h("h2", null, "What you need for the setup"), h("ul.list", null,
    [["Your alarm system", "Elastic Security, Wazuh, Splunk or Microsoft Sentinel, with an account that ProveFire may use. Your IT team can give you both."],
      ["A computer to test", "With Linux or Windows. Windows computers need Sysmon, a free part of Microsoft's tools, or a sensor that notes the same."],
      ["Permission", "The name of the person who allows these tests, and the day on which that ends."]].map(([a, b]) => h("li.item", null, h("div", null, h("h3", null, a), h("p", null, b)))))))];
}

function firstSteps() {
  const approved = S.tests.filter((t) => t.state === "approved"), rules = S.tests.filter((t) => t.rule);
  const steps = [[true, "Set up the alarm system, the computers and the permission", "setup", "Change the setup"],
    [approved.length > 0, "Read the tests and approve the ones you want", "tests", "Go to the tests"],
    [rules.length > 0, "Choose which alarm each test should set off", "tests", "Choose the alarms"],
    [false, "Run the first check", "check", "Run a check"]];
  const next = steps.findIndex(([done]) => !done);
  return ["Getting started", field(h("h1", null, next === 3 ? "Ready for the first check" : "Almost ready"), h("p.lead", null, "No alarm has been tested yet.")),
    body(h("ol.list", null, steps.map(([done, text, to, go], i) => h("li.item", null, h("h3", null, text), done ? h("span.badge.yes", null, "Done") : h("span"), link(to, i === next ? ".btn" : "", go)))))];
}

// ---- blind spots ----

const KINDS = [["program", "Programs that start"], ["file", "New files in temporary folders"], ["system-file", "New files in system folders"], ["network", "Network connections"]];
const KIND = { seen: ["ok", "seen"], unseen: ["bad", "not seen"], lost: ["bad", "noted on the computer, but did not arrive"], unknown: ["unk", "not known"], "not-permitted": ["off", "not tried, the permission does not cover it"] };
const kindOf = (k) => (k && Object.hasOwn(KIND, k.state) ? KIND[k.state] : KIND.unknown);
// For each state of a computer: a label, what it means, what to do.
const WATCH = {
  watching: ["Sees what was tried", "Everything that was tried reached the alarm system.", ""],
  partly: ["Has blind spots", "The security software works, but some activity on this computer never reaches the alarm system. No alarm can go off for it.", "Decide whether this activity should be recorded. If so, change the settings of the security software, and look again."],
  silent: ["Nothing arrives", "Nothing of what was tried reached the alarm system. Alarms for this computer cannot go off.", "Check the program that sends this computer's logs, its settings, and the connection to the alarm system."],
  stopped: ["Sensor not working", "A security program on this computer does not run, is paused, or gets nothing to record.", "Start the program again, and find out why it stopped. If nobody did it on purpose, treat it as a possible attack."],
  unknown: ["No clear answer", "ProveFire could not find out everything, so this does not count as good.", "Remove the reason, then look again."],
};
const watchOf = (m) => (Object.hasOwn(WATCH, m.state) ? m.state : "unknown");
const SENSOR = { running: ["yes", "Runs"], stopped: ["stop-it", "Does not work"], paused: ["stop-it", "Paused"], off: ["ask", "Switched off"] };
const sensorOf = (s) => (Object.hasOwn(SENSOR, s.state) ? SENSOR[s.state] : ["ask", "Not known"]);

const EYE = { ok: "tick", bad: "cross", unk: "ask" };
function eyes(m) {
  const cs = KINDS.map(([id, name]) => [name, kindOf((m.kinds || []).find((k) => k.kind === id))]);
  return h(".eyes", { role: "img", "aria-label": cs.map(([name, [, word]]) => name + ": " + word).join(". ") },
    cs.map(([, [c]]) => h("span.stop." + c, null, h("i", null, EYE[c] && icon(EYE[c])))));
}

function watchHeadline(rep) {
  const ms = rep.machines, is = (s) => ms.filter((m) => watchOf(m) === s).length, bad = is("partly") + is("silent") + is("stopped");
  if (!ms.length) return "No computer was looked at";
  if (bad && ms.length === 1) return "This computer is not fully watched";
  if (bad === ms.length) return `None of the ${bad} computers is fully watched`;
  if (bad) return `${bad} of ${ms.length} computers ${bad === 1 ? "is" : "are"} not fully watched`;
  if (is("unknown")) return is("unknown") === ms.length ? "There is no clear answer yet" : `${n(is("unknown"), "computer")} gave no clear answer`;
  return ms.length === 1 ? "No blind spot found in what was tried" : `No blind spot found on ${ms.length} computers`;
}

function watchMessage(m, rep) {
  const [label, text, todo] = WATCH[watchOf(m)], bad = (m.kinds || []).filter((k) => k.state !== "seen");
  return ["Hello,", "", `ProveFire checked on ${new Date(rep.started).toLocaleString("en-GB", { dateStyle: "long", timeStyle: "short" })} what the security software on ${m.target} sees.`, "",
    `Result: ${label}. ${text}`, `What ProveFire saw: ${cap(m.detail)}.`, ...bad.map((k) => `- ${k.name}: ${k.detail}`), "", todo && "Next step: " + todo, "", "Thank you"].filter((x) => typeof x === "string").map(visible).join("\n").replace(/\n{3,}/g, "\n\n");
}

function watchedMachine(m, rep) {
  const [label, text, todo] = WATCH[watchOf(m)], after = m.sensors_after || {}, sensors = after.sensors || [];
  const b = h("button.quiet", { type: "button" }, "Copy a message for IT");
  b.addEventListener("click", () => copy(watchMessage(m, rep), b));
  const left = (m.kinds || []).filter((k) => k.attempt?.cleanup && !k.attempt.cleanup.ok);
  return h("li", null, h("h3", null, `${m.target}: ${label.toLowerCase()}`), h("p", null, text), left.length > 0 && h(".alert", { role: "alert" }, h("p", null, "Something was left behind on this computer. Ask your IT team to remove it: " + left.flatMap((k) => k.attempt.cleanup.left || []).join(", "))),
    h("p", null, h("strong", null, "What ProveFire saw: "), cap(m.detail) + "."), todo && h("p", null, h("strong", null, "What to do: "), todo), todo && h(".row", null, b),
    h("details", { open: watchOf(m) !== "watching" }, h("summary", null, "What was tried, and which security programs run"),
      h(".stack", null, h("ul.list", null, (m.kinds || []).map((k) => h("li.item", null, h("div", null, h("b", null, k.name), h(".muted", null, cap(k.detail || ""), k.known_gap && ". Accepted for now: " + k.known_gap)), h("span.badge." + { ok: "yes", bad: "stop-it", unk: "ask", off: "ask" }[kindOf(k)[0]], null, { ok: "Seen", bad: "Not seen", unk: "Not known", off: "Not tried" }[kindOf(k)[0]])))),
        h("h4", null, "Security programs"), sensors.length ? h("ul.list", null, sensors.map((s) => h("li.item", null, h("div", null, h("b", null, s.name), s.detail && h(".muted", null, s.detail)), h("span.badge." + sensorOf(s)[0], null, sensorOf(s)[1])))) : h("p", null, "ProveFire found no security program that it knows by name on this computer."),
        after.incomplete && h("p", null, "This list may be incomplete: " + after.incomplete + "."))));
}

async function blind(name) {
  if (!S.ready) return welcome();
  progress = await api("GET", "run");
  if (progress.running) return running();
  const list = S.watches || [], i = Math.max(0, list.findIndex((x) => x.name === name)), look = list[i];
  const rep = look && await watchReport(look.name).catch(() => null);
  const permitted = S.permission.state === "active", secretOK = !S.system.needs_secret || S.system.has_secret;
  const go = busy(`Look for blind spots on ${n(S.machines.length, "computer")}`, "", async () => { await api("POST", "blind-spots", { plan: S.plan }); await show(); });
  if (!permitted || !secretOK) go[0].disabled = true;
  const acts = S.activities || [], mixed = new Set(acts.map((a) => a.system)).size > 1;
  const start = h("section.stack", null, h("h2", null, look ? "Look again" : "Before you start"),
    !permitted && h(".alert", { role: "alert" }, h("h3", null, "The permission is not valid today"), h("p", null, permissionText()), link("setup/3", "", "Write a new permission")),
    !secretOK && secretForm(),
    h("p", null, "ProveFire does a few harmless everyday things on each computer and looks whether the alarm system hears of them. It also reads which security programs run. It never stops or changes one."),
    h("ul.list", null, acts.map((a) => h("li.item", null, h("div", null, h("b", null, a.title, mixed && (a.system === "windows" ? " (Windows)" : " (Linux)")), h(".muted", null, a.safe)), h("span.badge" + (a.permitted ? ".yes" : ".ask"), null, a.permitted ? "Will be tried" : "Not permitted")))),
    h("p.muted", null, `This takes up to ${seconds(S.wait_seconds)} for each computer.`), h(".row", null, go[0]), go[1]);
  const never = (rep?.not_tried || []).join(", ");
  const top = rep ? [h("h1", null, watchHeadline(rep)), h("p.lead", null, "This shows what your security software sees on each computer, and where it looks away."), h("p.note", null, `${cap(when(rep.started))}. Checked by permission of ${rep.approval}.`),
    h("div.board.sight", null, h(".lane.head", { "aria-hidden": "true" }, h("span", null, "Computer"), h(".eyes", null, KINDS.map(([, t]) => h("span", null, t))), h("span", null, "Result")),
      h("ul", null, rep.machines.map((m) => h("li.lane", null, h("span", null, h("b", null, m.target)), eyes(m), h("span.result." + ({ watching: "detected", unknown: "inconclusive" }[watchOf(m)] || "missed"), null, WATCH[watchOf(m)][0])))))]
    : look ? [h("h1", null, "This result cannot be read"), h("p.lead", null, "Its file is damaged or from another version. It says nothing about your computers.")]
      : [h("h1", null, "Does your security software see everything?"), h("p.lead", null, "Security software can stop, lose its connection, or be told to leave things out. Nobody notices, because it is simply quiet.")];
  return [rep ? watchHeadline(rep) : "Blind spots", field(...top), body(h(".split", null, h(".stack", null, rep && [h("h2", null, "Each computer"), h("ul.todo", null, rep.machines.map((m) => watchedMachine(m, rep)))], start),
    h("aside.stack", null, h(".side.stack.tight", null, h("h2", null, "What this does not show"), h("p", null, never ? `ProveFire never tries these: ${never}. Whether they are seen is not known.` : "ProveFire only tries a few harmless things. Whether other activity is seen stays unknown."), h("p", null, "It tries them as one account. Settings that cover only some people, services or folders can still leave others out."), h("p", null, "That activity is seen does not mean that an alarm goes off for it. ", link("check", "", "Test the alarms"))),
      list.length > 0 && h(".side.stack.tight", null, h("h2", null, "Earlier looks"), h("ul", null, list.slice(0, 8).map((x) => h("li", null, link("blind/" + x.name, "", cap(when(x.started))), h(".muted", null, x.summary))))))))];
}
const looks = new Map();
async function watchReport(name) {
  if (!/^[\w-]+$/.test(name)) throw new Error("There is no such result.");
  const r = looks.get(name) || await api("GET", "blind-spots/" + encodeURIComponent(name));
  looks.set(name, r);
  r.machines ||= [];
  return r;
}

// ---- history ----

const MARK = { detected: ["ok", "tick"], quiet: ["ok", "tick"], missed: ["bad", "cross"], "false-alarm": ["bad", "cross"], inconclusive: ["unk", "ask"] };
const markOf = (status) => (status ? (Object.hasOwn(MARK, status) ? MARK[status] : MARK.inconclusive) : ["off", ""]);
const shortDay = (t) => new Date(t).toLocaleDateString("en-GB", { day: "numeric", month: "short" }).replace(" ", "\u00a0");

async function past() {
  if (!S.ready) return welcome();
  const { runs, rows } = await api("GET", "history");
  if (!runs.length) return ["History", field(h("h1", null, "History"), h("p.lead", null, "After a few runs, this page shows since when an alarm works, and when one stopped.")), body(h(".row", null, link("check", ".btn", "Run a check")))];
  // The newest run is on the right, as in a calendar.
  const shown = runs.slice(0, 10).map((r, i) => [r, i]).reverse(), at = new Map(runs.map((r) => [r.name, r.started]));
  const now = (r) => r.cells.find(Boolean), mine = rows.filter((r) => r.current), broken = mine.filter((r) => markOf(now(r))[0] === "bad"), open = mine.filter((r) => markOf(now(r))[0] === "unk");
  const since = (r) => {
    const t = shortDay(at.get(r.since)), k = markOf(now(r))[0], late = !r.cells[0] && "Not in the newest run";
    return h("span.result." + ({ ok: "detected", bad: "missed" }[k] || "inconclusive"), null, { ok: "Works since ", bad: r.lookalike ? "Goes off by mistake since " : "Not working since ", unk: "No clear answer since " }[k] + t, late && h("small", null, late));
  };
  const title = broken.length ? `${n(broken.length, "alarm")} ${broken.length === 1 ? "does" : "do"} not work` : open.length ? `${n(open.length, "alarm")} ${open.length === 1 ? "has" : "have"} no clear answer` : mine.length ? "All tested alarms worked last time" : "None of these alarms is tested any more";
  const lane = (r) => h("li.lane", null, h("span", null, h("b", null, labelOf(r)), h("small", null, r.target)),
    h(".past", { role: "img", "aria-label": shown.map(([x, i]) => shortDay(x.started) + ": " + (r.cells[i] ? labelFor(r.cells[i]).toLowerCase() : "not tested")).join(". ") }, shown.map(([, i]) => { const [c, sign] = markOf(r.cells[i]); return h("span.stop." + c, null, h("i", null, sign && icon(sign))); })), since(r));
  const old = rows.filter((r) => !r.current), damaged = runs.filter((r) => !r.readable);
  return ["History", field(h("h1", null, title), h("p.lead", null, `The last ${n(shown.length, "run")}, the newest on the right. A mark shows what one alarm did in one run.`),
    h("div.board", null, h(".lane.head", { "aria-hidden": "true" }, h("span", null, "Alarm"), h(".past", null, shown.map(([r], i) => h("span", null, (i === 0 || i === shown.length - 1 || shown.length < 6) && shortDay(r.started)))), h("span", null, "Now")), h("ul", null, mine.map(lane)))),
  body(h(".split", null, h(".stack", null,
    h("h2", null, "What the marks mean"), h("ul.key", null, [["ok", "The alarm worked"], ["bad", "It did not work, or went off by mistake"], ["unk", "No clear answer, which never counts as working"], ["off", "Not tested in this run"]].map(([c, text]) => h("li", null, h("span.stop." + c, { "aria-hidden": "true" }, h("i", null, EYE[c] && icon(EYE[c]))), text))),
    damaged.length > 0 && h(".alert", null, h("p", null, `${n(damaged.length, "result")} cannot be read and ${damaged.length === 1 ? "is" : "are"} left out: ${damaged.map((r) => when(r.started)).join("; ")}.`)),
    old.length > 0 && h("details", null, h("summary", null, `${n(old.length, "alarm")} not tested any more`), h("ul.list", null, old.map((r) => h("li.item", null, h("div", null, h("b", null, labelOf(r)), h(".muted", null, r.target)), h("span.badge", null, `${labelFor(now(r))}, ${shortDay(at.get(r.since))}`)))))),
  h("aside.side.stack.tight", null, h("h2", null, "All runs"), runList(S.runs.length))))];
}

// ---- daily check ----

async function daily() {
  if (!S.ready) return welcome();
  const d = await api("GET", "daily"), on = d.plan.on, form = h("form", null), bad = h(".alert", { role: "alert", hidden: true });
  const f = (id, label, o = {}) => { const i = h("input", { id: "d-" + id, type: o.type || "text", placeholder: o.placeholder, autocomplete: "off", spellcheck: "false" }); i.value = o.value || ""; return [i, h(".f", null, h("label", { for: "d-" + id }, label), i, o.help && h("small", null, o.help))]; };
  const part = (checked, title, text, inner) => {
    const box = h("input", { type: "checkbox", checked }), more = h(".stack.inset", { hidden: !checked }, inner);
    box.addEventListener("change", () => { more.hidden = !box.checked; });
    return [box, h(".stack", null, h("label.agree", null, box, h("span", null, h("b", null, title), h("br"), h("span.muted", null, text))), more)];
  };
  const [at, atField] = f("at", "Time of the check", { type: "time", value: d.plan.at || "07:00", help: "By the clock of this computer. If it is switched off at that time, the check runs when it is on again, where the system supports that." });
  const [server, serverField] = f("server", "Mail server", { value: d.email.server, placeholder: "smtp.example.com:587", help: "Name and port. The connection must be encrypted." });
  const [from, fromField] = f("from", "Sender", { value: d.email.from, placeholder: "provefire@example.com" });
  const [to, toField] = f("to", "Who gets the message?", { value: d.email.to, placeholder: "it@example.com, boss@example.com" });
  const [user, userField] = f("user", "User name at the mail server", { value: d.email.user, help: "Leave it empty if the server needs no sign-in." });
  const hold = (k) => d.keeps.includes(k) && !d.missing.includes(k);
  const [password, passwordField] = f("password", "Password of the mail account", { type: "password", help: hold("password of the mail account") ? "Leave it empty to keep the one you entered before." : "" });
  const [hook, hookField] = f("hook", "Address of the Slack webhook", { type: "password", placeholder: "https://hooks.slack.com/services/...", help: (d.slack && hold("address of the Slack webhook") ? "Leave it empty to keep the one you entered before. " : "") + "Your Slack administrator can make one. It is a secret, like a password." });
  const [mail, mailPart] = part(Boolean(d.email.server), "By email", "Through your company's mail server", [h(".two", null, serverField, fromField), toField, h(".two", null, userField, passwordField)]);
  const [slack, slackPart] = part(d.slack, "By Slack", "Into one channel", [hookField]);
  const keep = h("input", { type: "checkbox", id: "d-keep", checked: on });
  const save = h("button", null, on ? "Save the changes" : d.cron ? "Save" : "Start the daily check");
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    save.disabled = true;
    bad.hidden = true;
    try {
      await api("POST", "daily", { at: at.value, slack: slack.checked, webhook: slack.checked ? hook.value : "", keep: keep.checked, plan: S.plan,
        ...(mail.checked && { email: { server: server.value, from: from.value, to: to.value, user: user.value, password: password.value } }) });
      say("Saved");
      await show();
    } catch (x) {
      if (x.changed) { notice = ["Nothing was saved", x.message]; await show(); return; }
      bad.textContent = cap(x.message);
      bad.hidden = Boolean(gone);
    }
    save.disabled = false;
  });
  const off = busy("Stop the daily check", ".quiet", async () => { await api("POST", "daily/off", {}); say("The daily check is off"); await show(); });
  const trial = busy("Send a trial message", ".quiet", async () => { await api("POST", "daily/try", {}); say("Sent. Look whether it arrived."); });
  put(form, h("h2", null, on ? "Settings" : "Set it up"), !d.cron && atField, h("fieldset.stack", null, h("legend", null, "Who hears of a problem?"), mailPart, slackPart),
    S.system.needs_secret && !S.system.has_secret ? secretForm()
      : h("label.agree", null, keep, h("span", null, "ProveFire may keep what it needs to work without me, in a file that only this account can read: ", h("b", null, "the passwords and keys of the alarm system and of the messages"), ". Stopping the daily check deletes this file.")),
    h(".row", null, save), bad);
  const title = on ? `Checked every day at ${d.plan.at}` : d.last && d.cron ? "The daily check" : "No daily check is planned";
  const facts = [d.last ? `The last one was ${when(d.last)}.` : on && "It has not run yet.", d.open > 0 && `${n(d.open, "problem")} ${d.open === 1 ? "is" : "are"} open.`, on && !d.email.server && !d.slack && "Nobody gets a message, so look here now and then."].filter(Boolean).join(" ");
  return ["Daily check", field(h("h1", null, title), h("p.lead", null, "Alarms break silently. The daily check tests them every day, and you only hear from it when something stops working."), facts && h("p.note", null, facts)),
    body(h(".split", null, h(".stack", null,
      d.late && h(".alert", { role: "alert" }, h("h3", null, "The daily check did not run"), h("p", null, (d.last ? "It is planned, but the last one is more than a day ago." : "It was planned more than a day ago, and none has run yet.") + " Was this computer switched off?")),
      d.undelivered && h(".alert", { role: "alert" }, h("h3", null, "The last message did not arrive"), h("p", null, d.undelivered)),
      d.other && h(".alert", null, h("p", null, "This computer already checks other settings each day: ", h("code", null, d.plan.suite), ". If you start it here, these take their place.")),
      d.plan.note && h(".alert.plain", null, h("p", null, d.plan.note)),
      d.cron && h(".alert.plain.stack", null, h("h3", null, "This system needs one step by hand"), h("p", null, "ProveFire cannot plan the start here by itself. Save the settings below, then add this line to the plan of your computer (crontab):"), h("pre", null, d.cron)),
      form, h(".row", null, (d.email.server || d.slack) && trial[0], on && off[0]), trial[1], off[1]),
    h("aside.side.stack", null, h("h2", null, "What a message says"), h("p", null, "Only which test, which computer and what kind of problem. No commands, no error texts and no passwords, because others could read it."),
      h("p", null, "You get one when something breaks or could not be tested, one when all of it works again, and a reminder each week as long as a problem is open."), h("h2", null, "What it may do"), h("p", null, "The same as you: only approved tests, only on permitted computers, and only until the permission ends. You hear of that a week before."))))];
}

// ---- coverage ----

const TACTIC = { "initial-access": "Getting in", execution: "Running programs", persistence: "Staying in", "privilege-escalation": "Getting more rights", stealth: "Hiding", "defense-impairment": "Weakening the defense", "credential-access": "Stealing passwords", discovery: "Looking around",
  "lateral-movement": "Moving to other computers", collection: "Collecting data", "command-and-control": "Remote control", exfiltration: "Taking data out", impact: "Causing damage" };
// For each state: its mark, its name, and what it means.
const COVER = { missing: ["stop-it", "Alarm did not work", "The last test of this method raised no alarm."], unclear: ["ask", "No clear answer", "The last test did not show whether the alarm works."],
  working: ["yes", "Alarm works", "Each test that you have for it raised its alarm."], ready: ["", "Not run yet", "There is a test, but it has not run with the present alarm."], none: ["", "No test", "Nothing is known about it."] };
const coverOf = (t) => (Object.hasOwn(COVER, t.state) ? t.state : "unclear");

async function coverage() {
  if (!S.ready) return welcome();
  const m = await api("GET", "coverage"), names = [...new Set(S.machines.map((x) => ({ windows: "Windows", linux: "Linux" }[x.system] || "Linux")))].join(" and ");
  const once = new Map(m.tactics.flatMap((c) => c.techniques).map((t) => [t.id, t]));
  const row = (c) => {
    const count = (s) => c.techniques.filter((t) => coverOf(t) === s).length, sorted = Object.keys(COVER).sort((a, b) => (a === "working" ? -1 : b === "working" ? 1 : 0)).flatMap((s) => c.techniques.filter((t) => coverOf(t) === s));
    const text = Object.keys(COVER).filter((s) => count(s)).map((s) => `${COVER[s][1]}: ${count(s)}`).join(", ");
    return h("li.lane.cover", null, h("span", null, h("b", null, TACTIC[c.short] || c.name), h("small", null, c.name)), h(".tiles", { role: "img", "aria-label": text }, sorted.map((t) => h("i." + coverOf(t)))), h("span.result.inconclusive", null, `${count("working")} of ${c.techniques.length}`));
  };
  const group = (s) => { const all = [...once.values()].filter((t) => coverOf(t) === s); return all.length > 0 && h("section.stack", null, h("h2", null, `${COVER[s][1]} (${all.length})`), h("p", null, COVER[s][2]),
    h("ul.list", null, all.map((t) => h("li.item", null, h("div", null, h("b", null, t.name), h(".muted", null, t.id + ". Tested with: " + (t.tests || []).map((id) => titleOf(id)).join(", "))), t.newest && h("span.muted", null, shortDay(t.newest)))))); };
  const some = m.working + m.missing + m.unclear + m.ready > 0;
  return ["Coverage", field(h("h1", null, m.working ? `Working alarms for ${m.working} of ${m.total} attack methods` : "No attack method has a proven alarm yet"),
    h("p.lead", null, `Every square is a method that attackers are known to use against ${names} computers, from the public list MITRE ATT&CK. Nobody needs to fill the whole map.`),
    h("ul.key", null, ["working", "missing", "unclear", "ready", "none"].map((s) => h("li", null, h("span.tiles", { "aria-hidden": "true" }, h("i." + s)), COVER[s][1]))),
    h("div.board", null, h(".lane.head", { "aria-hidden": "true" }, h("span", null, "What attackers want"), h("span", null, "Methods"), h("span", null, "Alarm works")), h("ul", null, m.tactics.map(row)))),
  body(h(".split", null, h(".stack", null, some ? ["missing", "unclear", "working", "ready"].map(group) : h("p", null, "Add tests to fill this map. ", link("tests", "", "Go to the tests")),
    h("details", null, h("summary", null, "Methods without a test"), h(".stack", null, m.tactics.map((c) => h(".stack.tight", null, h("h3", null, TACTIC[c.short] || c.name), h("p", null, c.techniques.filter((t) => t.state === "none").map((t) => `${t.name} (${t.id})`).join(", ") || "None"))))),
    m.outside.length > 0 && h("p.muted", null, "These numbers in your tests are not in this list: " + m.outside.join(", "))),
  h("aside.side.stack.tight", null, h("h2", null, "How to read this"), h("p", null, "A method can be used in many ways. A working alarm means that your tests of it were noticed, not that every way would be."), h("p", null, "One method can serve several goals, so it can appear in several rows."), h("p", null, `List: MITRE ATT&CK ${m.version}, without the variants of each method.`))))];
}

// ---- running a check ----

let progress = null;
async function check(only) {
  if (!S.ready) return welcome();
  progress = await api("GET", "run");
  if (progress.running) return running();
  const can = S.tests.filter((t) => t.state === "approved" && t.rule), cannot = S.tests.filter((t) => !can.includes(t));
  const last = S.runs.length ? await tryReport(S.runs[0].name) : null;
  const failed = new Set(last ? last.results.filter((r) => !good(r)).map((r) => r.drill) : []);
  const chosen = new Set(can.filter((t) => !only || only === t.id || (only === "again" && failed.has(t.id))).map((t) => t.id));
  const permitted = S.permission.state === "active", secretOK = !S.system.needs_secret || S.system.has_secret;
  const go = busy("", "", async () => {
    await api("POST", "run", { tests: [...chosen], plan: S.plan });
    await show();
  });
  const where = h("dd");
  const text = () => {
    // A test can be meant for some of the computers only.
    const names = S.machines.map((m) => m.name).filter((m) => can.some((t) => chosen.has(t.id) && (!t.machines || t.machines.includes(m))));
    go[0].textContent = chosen.size ? `Run ${n(chosen.size, "test")} on ${n(names.length, "computer")}` : "Choose at least one test";
    where.textContent = names.join(", ") || "Nowhere yet";
    go[0].disabled = !chosen.size || !permitted || !secretOK;
  };
  const list = h("ul.list", null, can.map((t) => {
    const box = h("input", { type: "checkbox", checked: chosen.has(t.id) });
    box.addEventListener("change", () => { box.checked ? chosen.add(t.id) : chosen.delete(t.id); text(); });
    return h("li", null, h("label.item", null, box, h("span", null, h("b", null, t.title), h("br"), h("span.muted", null, t.about)), failed.has(t.id) && h("span.badge.stop-it", null, "Not fine last time")));
  }));
  text();
  return ["Run a check", field(h("h1", null, "Run a check"), h("p.lead", null, "Each test runs once on each computer that it is for. Then ProveFire waits for the alarm, cleans up and explains the result.")),
    body(h(".split", null, h(".stack", null,
      !permitted && h(".alert", { role: "alert" }, h("h3", null, "The permission is not valid today"), h("p", null, permissionText()), link("setup/3", "", "Write a new permission")),
      !secretOK && secretForm(),
      h("h2", null, "Tests in this run"), can.length ? list : h("p", null, "No test is ready yet. ", link("tests", "", "Approve a test and choose its alarm")),
      cannot.length > 0 && h("p.muted", null, `${n(cannot.length, "test")} ${cannot.length === 1 ? "is" : "are"} not ready, so ${cannot.length === 1 ? "it" : "they"} cannot run. `, link("tests", "", "See why")),
      h(".row", null, go[0], failed.size > 0 && only !== "again" && link("check/again", ".btn.quiet", "Choose only what was not fine")), go[1]),
    h("aside.side.stack", null, h("h2", null, "What will happen"),
      h("dl.facts", null, h("dt", null, "Where"), where, h("dt", null, "Allowed by"), h("dd", null, S.permission.approved_by), h("dt", null, "Longest wait"), h("dd", null, seconds(S.wait_seconds) + " for each computer")),
      h("p", null, "Your colleagues may see the alarms. Tell them before you start."),
      h("details", null, h("summary", null, "Show every command"), h("div.stack", null, can.map((t) => h("div.stack.tight", null, h("h3", null, t.title), h("pre", null, t.command))))))))];
}

function secretForm() {
  const key = h("input", { id: "secret", type: "password", autocomplete: "off", spellcheck: "false" });
  const save = busy("Use it", "", async () => { await api("POST", "secret", { secret: key.value, plan: S.plan }); say("Connected"); await show(); });
  return h(".alert.plain.stack", null, h("h3", null, `${systemName()} needs your ${S.system.secret_name}`), h("p", null, "It goes only to ", h("strong", null, (S.system.goes || []).join(" and ") || systemName()), ". ProveFire forgets it when it closes and never writes it to a file."),
    h(".f", null, h("label", { for: "secret" }, cap(S.system.secret_name)), key), h(".row", null, save[0]), save[1]);
}

let ticking = 0;
function running() {
  const bar = h("i"), what = h("h1"), detail = h("p.lead"), list = h("ul.list");
  let shown = "";
  const watch = progress.watch;
  const paint = () => {
    const p = progress, title = p.test ? titleOf(p.test, S.activities.find((a) => a.id === p.test)?.title) : "", goal = p.watch ? "the events" : "the alarms";
    const texts = { connect: ["Connecting to " + p.machine, "No test has started yet."], test: [(p.watch ? "Trying: " : "Testing: ") + title, "On " + p.machine], wait: ["Waiting for " + goal, `On ${p.machine}. This takes up to ${seconds(S.wait_seconds)}, ${seconds(p.seconds || 0)} so far.`], explain: ["Working out the results", "On " + p.machine] };
    const [a, b] = p.stopping ? ["Stopping", "ProveFire is cleaning up."] : texts[p.stage] || ["Starting", ""];
    if (shown !== a) { what.textContent = a; say(a); shown = a; }
    detail.textContent = b;
    bar.style.width = 100 * Math.max(.03, p.total ? p.done / p.total : 0) + "%";
    list.replaceChildren(...(p.machines || []).map((m) => h("li.item", null, h("h3", null, m.name), h("span.badge" + (m.state === "done" ? ".yes" : ""), null, { done: "Finished", now: "Working", later: "Not started" }[m.state]))));
  };
  paint();
  clearInterval(ticking);
  ticking = setInterval(async () => {
    try { progress = await api("GET", "run"); } catch { clearInterval(ticking); return; }
    if (progress.running) return paint();
    clearInterval(ticking);
    await load();
    const to = watch ? "#/blind" : "#/results";
    if (progress.error) notice = ["The check ended early", cap(progress.error)];
    location.hash = to;
    void show();
  }, demo ? 500 : 1000);
  const end = busy("Stop and clean up", ".quiet", async () => { await api("POST", "stop", {}); });
  return ["Check is running", field(what, detail, h(".bar", null, bar), h(".row.top-gap", null, end[0]), end[1]), body(h(".stack", null, h("h2", null, "Computers"), list, h("p.muted", null, "You can close this tab. The check goes on as long as ProveFire is open.")))];
}

// ---- tests ----

const TEST_STATE = { approved: ["yes", "Approved"], waiting: ["ask", "Needs your approval"], changed: ["stop-it", "Changed, approve again"], blocked: ["stop-it", "Not allowed"] };
function tests() {
  if (!S.ready) return welcome();
  const open = S.tests.filter((t) => t.state === "waiting" || t.state === "changed");
  const pack = (p, i) => {
    const get = busy(p.missing < p.total ? `Get the other ${p.missing}` : `Get ${n(p.total, "test")}`, i || S.tests.length ? ".quiet" : "", async () => { const r = await api("POST", "pack", { pack: p.id }); await load(); say(n(r.added, "test") + " added"); await show(); });
    return h("li.item", null, h("div", null, h("h3", null, p.title), h("p", null, p.about), !p.tried && h("p.muted", null, "Not tried in ProveFire's own lab yet."), get[1]), p.missing ? get[0] : h("span.badge.yes", null, "Added"));
  };
  const packs = (S.packs || []).filter((p) => p.fits), other = (S.packs || []).filter((p) => !p.fits);
  return ["Tests", field(h("h1", null, "Tests"), h("p.lead", null, "A test runs only after you have read it and approved it. If its file changes later, the approval no longer counts.")),
    body(h(".stack", null, open.length > 0 && h(".row", null, h("p", null, h("strong", null, `${n(open.length, "test")} ${open.length === 1 ? "waits" : "wait"} for your approval.`)), link("test/" + open[0].id, ".btn", "Read the first one")),
      S.tests.length ? h("h2", null, "Your tests") : null, S.tests.length ? h("ul.list", null, S.tests.map((t) => h("li.item", null, h("div", null, h("h3", null, link("test/" + t.id, "", t.title)), h("p.muted", null, t.rule ? "Should set off: " + (t.rule_name || t.rule) : "No alarm chosen yet")),
        h("span.badge." + TEST_STATE[t.state][0], null, TEST_STATE[t.state][1]), t.state === "approved" && !t.rule ? link("test/" + t.id, "", "Choose the alarm") : null))) : h("p", null, "There are no tests yet."),
      h("h2", null, "Get more tests"), h("p", null, "Harmless tests from the public library Atomic Red Team. ProveFire downloads them from GitHub and checks that they are exactly the known ones. Nothing runs, and each one still needs your approval."), h("ul.list", null, packs.map(pack)),
      other.length > 0 && h("p.muted", null, `There are ${other.reduce((k, p) => k + p.total, 0)} more for ${other[0].system === "windows" ? "Windows" : "Linux"}. They appear here once the setup has such a computer.`)))];
}

function test(id) {
  const t = S.tests.find((x) => x.id === id);
  if (!t) return tests();
  const next = S.tests.find((x) => x.id !== id && (x.state === "waiting" || x.state === "changed"));
  const approve = busy("Approve this test", "", async () => { await api("POST", "approve", { test: t.id, sha256: t.sha256 }); await load(); say("Approved: " + t.title); await show(); });
  const revoke = busy("Take back the approval", ".quiet", async () => { await api("POST", "revoke", { test: t.id }); await load(); say("The approval is gone"); await show(); });
  return [t.title, field(h("p", null, link("tests", "", "Back to the tests")), h("h1", null, t.title), h("p.lead", null, t.about)),
    body(h(".split", null, h(".stack", null,
      h("h2", null, "This is exactly what it does"), h("pre", null, t.command), t.extra && t.extra.length > 0 && h("ul", null, t.extra.map((x) => h("li", null, x))),
      h("p", null, "It runs with the rights of the account that ProveFire uses on the tested computer. ", t.risk === "system-file" ? "It creates files in system folders and removes them." : "ProveFire keeps no output, removes the folder of the test and checks that nothing is left."),
      t.state === "changed" && h(".alert", null, h("p", null, "The file of this test is not the one you approved. Read it again before you approve it.")),
      t.state === "blocked" && h(".alert", null, h("p", null, t.reason)),
      t.state === "approved" ? h(".stack", null, h(".row", null, h("span.badge.yes", null, "Approved"), next && link("test/" + next.id, "", "Read the next test"), h("span.push", null, revoke[0])), revoke[1])
        : t.state !== "blocked" && h(".stack", null, h(".row", null, approve[0], next && link("test/" + next.id, ".btn.quiet", "Not now, next test")), approve[1]),
      t.state === "approved" && chooseRule(t)),
    h("aside.side.stack", null, h("h2", null, "Where it runs"), h("p", null, t.system === "windows" ? "Only on Windows computers." : "Only on Linux computers."), h("h2", null, "Where it comes from"), h("p", null, t.why), h("p", null, h("strong", null, "Is it safe? "), t.safe), h("details", null, h("summary", null, "Fingerprint of the file"), h("p", null, "Your approval counts only for a file with this SHA-256:"), h("code", null, t.sha256)))))];
}

function chooseRule(t) {
  const box = h(".stack", null), wrap = h("section.stack", null, h("h2", null, "Which alarm should go off?"), box);
  if (S.system.kind === "files") { box.append(h("p", null, t.rule ? "Chosen: " : "None. ", h("strong", null, t.rule), " This alarm system has no list of rules, so the rule is written in the suite file.")); return wrap; }
  if (S.system.needs_secret && !S.system.has_secret) { box.append(secretForm()); return wrap; }
  const search = h("input", { id: "rules", type: "search", autocomplete: "off" }), found = h("ul.list", null), info = h("p.muted", { role: "status" });
  let asked = 0;
  const look = async () => {
    const mine = ++asked; // an older question can be answered later
    info.textContent = "Looking in " + systemName();
    try {
      const { rules } = await api("POST", "rules", { test: t.id, search: search.value });
      if (mine !== asked) return;
      info.textContent = search.value ? n(rules.length, "rule") + " found" : rules.length ? "These rules say that they watch for this kind of activity." : "No rule says that it watches for this. Search by name, or ask your IT team for the rule.";
      found.replaceChildren(...rules.map((r) => {
        const b = busy(t.rule === r.ref ? "Chosen" : "Choose", t.rule === r.ref ? "" : ".quiet", async () => { await api("POST", "rule", { test: t.id, rule: r.ref }); await load(); say("Alarm chosen"); await show(); });
        return h("li.item", null, h("div", null, h("b", null, r.name || r.ref), h(".muted", null, h("code", null, r.ref)), b[1]), !r.enabled && h("span.badge.stop-it", null, "Switched off"), b[0]);
      }));
    } catch (e) { if (mine === asked) info.textContent = e.message; }
  };
  const f = h("form", null, h(".f", null, h("label", { for: "rules" }, "Search for a rule"), search), h(".row", null, h("button.quiet", null, "Search")));
  f.addEventListener("submit", (e) => { e.preventDefault(); void look(); });
  if (t.rule) box.append(h("p", null, "Chosen: ", h("strong", null, t.rule_name || t.rule)));
  box.append(f, info, found);
  void look();
  return wrap;
}

// ---- permission ----

function permissionText() {
  const p = S.permission;
  return { active: `Valid until ${day(p.until)}, ${n(p.days, "more day")}.`, ended: `It ended on ${day(p.until)}. No test can run.`, "not-yet": `It starts on ${day(p.from)}. No test can run before.` }[p.state] || "";
}
function permission() {
  if (!S.ready) return welcome();
  const p = S.permission;
  return ["Permission", field(h("h1", null, "Permission"), h("p.lead", null, "ProveFire tests only the computers named here, and only until the last day. Each computer reports its own name before anything runs.")),
    body(h(".split", null, h(".stack", null, h(".row", null, h("span.badge." + (p.state === "active" ? "yes" : "stop-it"), null, p.state === "active" ? "Valid" : "Not valid"), h("span", null, permissionText())),
      h("dl.facts", null, h("dt", null, "Given by"), h("dd", null, p.approved_by), h("dt", null, "Computers belong to"), h("dd", null, p.owner), h("dt", null, "From"), h("dd", null, day(p.from)), h("dt", null, "Last day"), h("dd", null, day(p.until)),
        h("dt", null, "Computers"), h("dd", null, p.hosts.map((x) => h("div", null, x.name, x.id ? "" : " (by name only)"))), h("dt", null, "Approved tests"), h("dd", null, String(S.tests.filter((t) => t.state === "approved").length))),
      h(".row", null, link("setup/3", ".btn.quiet", "Write a new permission"))),
    h("aside.side.stack", null, h("h2", null, "Where this is kept"), h("p", null, "In a file that ProveFire reads before every run:"), h("code", null, S.folder), h("p", null, "The command line uses the same files."))))];
}

// ---- setup ----

const draft = { step: 1, kind: "elastic", login: "key", machines: [] };
const STEP_NAMES = ["Alarm system", "Computers", "Permission", "Check"];
function input(key, label, o = {}) {
  const i = h("input", { id: "f-" + key, name: key, type: o.type || "text", value: o.type === "password" ? "" : draft[key] || o.value || "", placeholder: o.placeholder, required: !o.optional && !o.keep, autocomplete: "off", spellcheck: "false", min: o.min, max: o.max });
  if (o.type === "password") i.value = draft[key] || ""; // not as an attribute of the page
  i.addEventListener("input", () => {
    draft[key] = i.value;
    // A confirmed fingerprint belongs to one server only.
    if (ADDRESSES.has(key)) draft.pin = draft.offer = "";
    if (ADDRESSES.has(key) || key === "user") draft.connected = false; // the key was for another address
  });
  if (o.value && !draft[key]) draft[key] = o.value;
  return h(".f", null, h("label", { for: "f-" + key }, label + (o.optional ? " (optional)" : "")), i, o.help && h("small", null, o.help));
}
function radios(key, label, options) {
  return h("fieldset", null, h("legend", null, label), h(".pick", null, options.map(([v, a, b]) => {
    const i = h("input", { type: "radio", name: key, value: v, checked: draft[key] === v });
    i.addEventListener("change", () => { draft[key] = v; if (key === "kind" || key === "login") draft.connected = draft.offer = ""; void show(); });
    return h("label", null, i, h("span", null, h("b", null, a), h("br"), h("span.muted", null, b)));
  })));
}
const LOGS = { linux: "/var/log/audit/audit.log", windows: "Microsoft-Windows-Sysmon/Operational" };
const FIELDS = ["kind", "elasticsearch", "kibana", "index", "space", "login", "user", "api", "alerts_ssh", "splunk", "splunk_index", "alerts_index", "tenant", "client", "subscription", "resource_group", "workspace", "workspace_id", "tables", "ca_file", "pin", "owner", "approved_by", "until", "seen"];
const settings = (more) => ({ ...Object.fromEntries(FIELDS.map((k) => [k, draft[k] || ""])), ...more });
const ADDRESSES = new Set(["elasticsearch", "kibana", "api", "splunk", "tenant", "client", "ca_file"]);
const iso = (d) => [d.getFullYear(), String(d.getMonth() + 1).padStart(2, "0"), String(d.getDate()).padStart(2, "0")].join("-");
const later = (days) => { const d = new Date(); d.setDate(d.getDate() + days); return iso(d); };

function prefill() {
  if (draft.filled || !S) return;
  draft.filled = true;
  if (S.ready) Object.assign(draft, S.setup, { machines: S.setup.machines || [], other_hosts: S.setup.other_hosts || [] });
  if (demo) Object.assign(draft, window.provefireDemo.setup);
}

// consent is what the person agrees to with the tick in step 3. If something of
// it changes, they are asked again, also after the back button of the browser.
const covered = () => [...draft.machines.map((m) => m.name), ...(draft.other_hosts || [])];
const consent = () => JSON.stringify([covered(), draft.owner, draft.approved_by, draft.until]);
const CERTIFICATE = { unknown: "Its certificate is not from a public authority, which is normal for a company's own server.",
  name: "Its certificate is made out for another address. Some company servers are set up like this, but it can also mean that this is another server.",
  expired: "Its certificate is not valid today. Ask your IT team to renew it. Continue only if they tell you to." };

function setup(step) {
  prefill();
  if (step) draft.step = Math.min(4, Math.max(1, Number(step) || 1));
  if (draft.step === 4 && draft.agreed !== consent()) {
    draft.step = 3;
    history.replaceState(null, "", "#/setup/3"); // "Continue" then leads to a new address
  }
  const to = (k) => { draft.step = k; location.hash = "#/setup/" + k; };
  const form = h("form", null), bad = h(".alert", { role: "alert", hidden: true });
  const fail = (text) => { bad.textContent = text; bad.hidden = !text; };
  const submit = (label, work) => {
    const b = h("button", null, label);
    form.addEventListener("submit", async (e) => { e.preventDefault(); b.disabled = true; fail(""); try { await work(); } catch (x) {
      if (x.changed) { draft.filled = false; draft.step = 1; draft.agreed = ""; notice = ["Nothing was saved", x.message]; location.hash = "#/setup/1"; await show(); return; }
      fail(x.message);
    } b.disabled = false; });
    return h(".row", null, b, draft.step > 1 && h("button.link", { type: "button", onclick: () => to(draft.step - 1) }, "Back"));
  };
  let intro = "";
  if (draft.step === 1) {
    intro = "ProveFire asks this system whether an alarm went off. Your IT team knows these answers.";
    const elastic = draft.kind === "elastic", splunk = draft.kind === "splunk", sentinel = draft.kind === "sentinel";
    put(form, radios("kind", "Which alarm system do you use?", [["elastic", "Elastic Security", "Version 9"], ["wazuh", "Wazuh", "Version 4"], ["splunk", "Splunk", "Enterprise 10. Cloud was not tried"], ["sentinel", "Microsoft Sentinel", "Never tried with a real one"]]));
    if (elastic) put(form, h(".two", null, input("elasticsearch", "Address of Elasticsearch", { placeholder: "https://elastic.example.com:9200" }), input("kibana", "Address of Kibana", { placeholder: "https://kibana.example.com" })),
      input("index", "Where the computers' logs are stored", { value: "logs-*,auditbeat-*", help: "The name of the index. The suggested one fits most systems." }),
      radios("login", "How does ProveFire sign in?", [["key", "With an API key", "Recommended"], ["password", "With a name and password", ""]]),
      draft.login === "password" && input("user", "User name"));
    else if (splunk) put(form, input("splunk", "Address of Splunk", { placeholder: "https://splunk.example.com:8089", help: "The address for programs. It usually ends in 8089 and is not the one of the web page." }),
      input("splunk_index", "Where the computers' logs are stored", { value: "main", help: "The names of the indexes, with commas between them." }),
      radios("login", "How does ProveFire sign in?", [["key", "With a token", "Recommended"], ["password", "With a name and password", ""]]),
      draft.login === "password" && input("user", "User name"));
    else if (sentinel) put(form, h(".alert.plain", null, h("p", null, "ProveFire's part for Microsoft Sentinel was built from Microsoft's documents. It has not been tried with a real one yet, so check its first results by hand.")),
      h(".two", null, input("tenant", "Tenant ID", { placeholder: "00000000-0000-0000-0000-000000000000" }), input("client", "Client ID", { placeholder: "00000000-0000-0000-0000-000000000000" })),
      h(".two", null, input("subscription", "Subscription ID", { placeholder: "00000000-0000-0000-0000-000000000000" }), input("resource_group", "Resource group")),
      h(".two", null, input("workspace", "Name of the workspace"), input("workspace_id", "Workspace ID", { placeholder: "00000000-0000-0000-0000-000000000000" })),
      input("tables", "Tables with the computers' logs", { value: "Event,Syslog", help: "For example Event for Windows, Syslog for Linux, DeviceProcessEvents for Microsoft Defender." }));
    else put(form, input("api", "Address of the Wazuh server", { placeholder: "https://wazuh.example.com:55000" }), input("user", "User name"),
      input("alerts_ssh", "Where to read the alarm file", { placeholder: "provefire@wazuh.example.com", optional: true, help: "The SSH address of the Wazuh server. Leave it empty if ProveFire runs on the Wazuh server itself." }));
    put(form, input("secret", sentinel ? "Client secret" : (elastic || splunk) && draft.login === "key" ? (splunk ? "Token" : "API key") : "Password", { type: "password", help: "ProveFire forgets it when it closes and never writes it to a file." + (draft.connected ? " Leave it empty to keep the one you entered before." : ""), keep: Boolean(draft.connected) }));
    if (!sentinel) put(form, h("details", { open: Boolean(draft.ca_file || (splunk && draft.alerts_index) || (draft.space && draft.space !== "default")) }, h("summary", null, "More settings"), h(".stack", null, elastic && input("space", "Kibana space", { optional: true, placeholder: "default" }),
      splunk && input("alerts_index", "Index of Enterprise Security for its findings", { optional: true, placeholder: "notable", help: "Only if your company uses Splunk Enterprise Security." }),
      input("ca_file", "File with your company's certificate authority", { optional: true, placeholder: "ca.pem", help: "Only if the server's certificate is not from a public authority." }))));
    if (draft.offer) put(form, h(".alert.plain.stack", null, h("h3", null, "Is this really your server?"), h("p", null, `${draft.offer.server}: ${CERTIFICATE[draft.offer.why] || CERTIFICATE.unknown}`), h("p", null, "Ask your IT team whether this fingerprint is right. Your password or key was not sent yet."), h("code", null, draft.offer.pin),
      h("label.agree", null, h("input", { type: "checkbox", required: true }), h("span", null, "My IT team confirmed this fingerprint"))));
    put(form, submit("Test the connection", async () => {
      if (draft.offer) draft.pin = draft.offer.pin;
      const r = await api("POST", "connect", settings({ secret: draft.secret || "" }));
      if (r.pin) { draft.offer = r; return show(); }
      draft.offer = "";
      draft.connected = true;
      draft.secret = "";
      say("The connection works");
      to(2);
    }));
  } else if (draft.step === 2) {
    intro = "Computers with Linux or Windows can be tested. ProveFire must be installed on each of them.";
    draft.where ||= "ssh";
    draft.system ||= "linux";
    const windows = draft.system === "windows";
    if (draft.machines.length) put(form, h("h2", null, "Computers in the setup"), h("ul.list", null, draft.machines.map((m, i) => h("li.item", null, h("div", null, h("h3", null, m.name), h("p.muted", null, m.ssh ? "Reached through " + m.ssh : "This computer")), h("span.badge" + (m.kept ? "" : ".yes"), null, m.kept ? "Already set up" : "Answers"),
      h("button.link", { type: "button", onclick: () => { draft.machines.splice(i, 1); void show(); } }, "Remove")))));
    const add = h("fieldset.stack", null, h("h2", null, draft.machines.length ? "Add another computer" : "Add a computer"), S.local && radios("where", "Where is it?", [["ssh", "Another computer", "Reached through SSH"], ["here", "This computer", ""]]));
    if (draft.where === "ssh" || !S.local) put(add, input("ssh", "SSH address", { placeholder: "provefire@files.example.com", optional: draft.machines.length > 0, help: "This computer must be able to sign in there with a key, without a password." }));
    put(add, radios("system", "What runs on it?", [["linux", "Linux", ""], ["windows", "Windows", "Tested only in the lab so far"]]));
    if (draft.log === LOGS[windows ? "linux" : "windows"]) draft.log = "";
    put(add, input("log", "Its activity log", { value: LOGS[draft.system], optional: true, help: "Lets ProveFire see whether the computer noted the test. The account needs the right to read it." }));
    const go = busy("Check and add this computer", draft.machines.length ? ".quiet" : "", async () => {
      const here = S.local && draft.where === "here", r = await api("POST", "machine", { ssh: here ? "" : draft.ssh || "", log: draft.log || "" });
      if (draft.machines.some((m) => m.name === r.name)) throw new Error("A computer named " + r.name + " is already in the list.");
      draft.machines.push(r);
      draft.ssh = "";
      say(r.name + " answers");
      void show();
    });
    put(add, h(".row", null, go[0]), go[1]);
    put(form, add);
    if (draft.machines.length) put(form, submit("Continue", async () => to(3)));
  } else if (draft.step === 3) {
    intro = "Even a harmless test needs a yes from the owner. Without a valid permission, ProveFire runs nothing.";
    put(form, input("owner", "Who do these computers belong to?", { placeholder: "Your company" }), input("approved_by", "Who gives the permission?", { placeholder: "Name and role" }),
      input("until", "Last day of the permission", { type: "date", value: later(90), min: later(1), max: later(365), help: "At most one year. After that, somebody has to agree again." }),
      h("label.agree", null, h("input", { type: "checkbox", required: true, id: "f-yes" }), h("span", null, `I have this person's permission to test ${covered().join(" and ") || "these computers"}.`)),
      submit("Continue", async () => {
        if (!draft.machines.length) return to(2);
        draft.agreed = consent();
        to(4);
      }));
  } else {
    intro = "Nothing has been saved yet.";
    put(form, h("dl.facts", null, h("dt", null, "Alarm system"), h("dd", null, { elastic: "Elastic Security, " + draft.elasticsearch, wazuh: "Wazuh, " + draft.api, splunk: "Splunk, " + draft.splunk, sentinel: "Microsoft Sentinel, workspace " + draft.workspace }[draft.kind]), h("dt", null, "Computers"), h("dd", null, draft.machines.map((m) => m.name).join(", ")),
      h("dt", null, "Permission"), h("dd", null, `${draft.approved_by} for ${draft.owner}, until ${day(draft.until)}`),
      (draft.other_hosts || []).length > 0 && [h("dt", null, "Also permitted"), h("dd", null, draft.other_hosts.join(", ") + " (in the permission, but in no test here)")]),
    S.ready && h(".alert.plain", null, h("p", null, "This replaces the present setup. ProveFire keeps a copy of the old files. Your approved tests stay approved.")),
    submit("Save the setup", async () => { await api("POST", "setup", settings({ machines: draft.machines.map(({ name, hostname, id, system, ssh, log, sensors, kept }) => ({ name, hostname, id, system, ssh, log, sensors: sensors || [], kept: Boolean(kept) })) })); await load(); draft.filled = false; draft.step = 1; draft.agreed = ""; say("Saved"); location.hash = "#/tests"; }));
  }
  put(form, bad);
  return ["Setup: " + STEP_NAMES[draft.step - 1], field(h("h1", null, ["Connect your alarm system", "Add the computers to test", "Record the permission", "Check and save"][draft.step - 1]), h("p.lead", null, intro),
    h("ol.steps", null, STEP_NAMES.map((x, i) => h("li" + (i + 1 < draft.step ? ".done" : ""), { "aria-current": i + 1 === draft.step ? "step" : null }, h("b", null, String(i + 1)), x)))), body(form)];
}

// ---- frame ------------------------------------------------------------------

const PAGES = { results, run: alarm, blind, history: past, daily, coverage, check, tests, test, permission, setup };
const NAV = [["results", "Results"], ["check", "Run a check"], ["blind", "Blind spots"], ["history", "History"], ["daily", "Daily check"], ["coverage", "Coverage"], ["tests", "Tests"], ["permission", "Permission"]];
const load = async () => { S = await api("GET", "state"); };

let turn = 0, lastPage = "";
async function show() {
  const mine = ++turn, focused = document.activeElement && document.activeElement.id;
  let got, page = "", args = [];
  clearInterval(ticking);
  try {
    [page, ...args] = location.hash.replace(/^#\/?/, "").split("/").map(decodeURIComponent);
    await load();
    got = S.problem ? broken() : await (Object.hasOwn(PAGES, page) ? PAGES[page] : results)(...args);
  } catch (e) {
    if (gone) return;
    got = ["Something went wrong", field(h("h1", null, "Something went wrong"), h("p.lead", null, e.message), h("p", null, link("results", "", "Go to the results"))), body()];
  }
  if (mine !== turn || gone) return;
  const [title, ...content] = got, at = page === "run" ? "results" : page === "test" ? "tests" : page || "results";
  document.title = title + " - ProveFire";
  if (notice) { content.splice(1, 0, h(".page.top-gap", null, h(".alert", { role: "alert" }, h("h3", null, notice[0]), h("p", null, notice[1])))); notice = null; }
  const main = h("main", { id: "main", tabindex: "-1" }, ...content);
  const quit = busy("Close ProveFire", ".link", async () => { await api("POST", "quit", {}); stop("ProveFire is closed", "You can close this tab."); });
  const app = document.getElementById("app");
  app.replaceChildren();
  put(app, demo && h("aside.sample", { "aria-label": "About this demo" }, h(".page", null, h("strong", null, "Demo with made-up results"), h("span", null, "Larkfield Dental does not exist. Nothing here touches a real computer."), h("a", { href: "https://github.com/Mrutyunjaya98Gouda/provefire" }, "About ProveFire"))),
    h("header.top", null, h(".page", null, h("a.brand", { href: "#/results" }, h("img", { src: "icon.svg", alt: "" }), "ProveFire"),
      h("nav", { "aria-label": "Pages" }, S && S.ready ? NAV.map(([to, text]) => h("a", { href: "#/" + to, "aria-current": at === to ? "page" : null }, text)) : null))),
    main, h("footer.page", null, h(".row.muted", null, h("span", null, "ProveFire " + (S ? S.version : "")), S && S.ready && link("setup/1", "", "Setup"), !demo && h("span.push", null, quit[0]))));
  const here = location.hash;
  if (here !== lastPage) { window.scrollTo(0, 0); if (lastPage) main.focus({ preventScroll: true }); } else if (focused) { const e = document.getElementById(focused); if (e) e.focus(); }
  lastPage = here;
}

function broken() {
  const again = busy("Read the files again", "", show);
  return ["The settings cannot be read", field(h("h1", null, "The settings cannot be read"), h("p.lead", null, "ProveFire runs nothing until this is fixed. Somebody may have changed a file by hand.")), body(h(".stack", null, h("pre", null, S.problem), h("p", null, "The files are in ", h("code", null, S.folder)), h(".row", null, again[0])))];
}

window.addEventListener("hashchange", show);
if (!demo && !secret) lost();
else void show();
}
