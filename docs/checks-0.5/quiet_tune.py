#!/usr/bin/env python3
"""Test B, part 2: our proposal and rsigma's from the same events. Sees only "noise" and "attack". Usage: tune.py DATA OUT"""
import sys, json, subprocess, pathlib, os, collections
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from quiet_collect import RULES
D = json.load(open(sys.argv[1])); OUT = pathlib.Path(sys.argv[2]); OUT.mkdir(exist_ok=True)

def fields(e):
    p = e["process"]
    return dict(exe=p.get("executable", p.get("name")), user=e["user"]["id"], args=p.get("args", []))
def same(a, b):  # common start of the values, or "" if too short to mean anything
    s = os.path.commonprefix([a, b]); return s
def propose(noise, attacks):
    """One exception for each account, program and shape of the command. Its ACTION part must not fit any event of the attack."""
    groups = collections.defaultdict(list)
    for e in map(fields, noise):
        groups[(e["user"], e["exe"], len(e["args"]), tuple(a for a in e["args"] if a.startswith("-")))].append(e["args"])
    out = []
    for (user, exe, n, _), rows in groups.items():
        if len(rows) < 3: continue
        entries = [("process.executable", "is", exe)]
        for i in range(1, n):
            vals = {r[i] for r in rows}
            if len(vals) == 1: entries.append(("process.args", "is", vals.pop()))
            else:
                start = os.path.commonprefix(sorted(vals))
                if len(start) >= 4 and not any(c in start for c in "*?"): entries.append(("process.args", "starts", start))
        hides = [a for a in attacks if fits(entries, fields(a))]
        out.append(dict(user=user, entries=entries, count=len(rows), refused=bool(hides)))
    return out
def fits(entries, f):
    for field, how, v in entries:
        have = [f["exe"]] if field == "process.executable" else f["args"]
        if not any(h == v if how == "is" else h.startswith(v) for h in have): return False
    return True
def ours_hides(prop, e):
    f = fields(e); return any(not p["refused"] and p["user"] == f["user"] and fits(p["entries"], f) for p in prop)

def slim(e): return {"process": {k: v for k, v in e["process"].items() if k not in ("pid", "parent")}, "user": {"id": e["user"]["id"]}, "host": {"name": e["host"]["name"]}}
def sigma(r):
    d = RULES[r]; s = "title: Quiet %s\nid: 00000000-0000-4000-8000-%012d\nstatus: test\nlogsource:\n  category: process_creation\n  product: linux\ndetection:\n  selection:\n" % (r, list(RULES).index(r) + 1)
    if "name" in d: s += "    process.name:\n" + "".join(f"      - {n}\n" for n in d["name"])
    for a in d.get("args", []): s += f"    process.args: '{a}'\n"
    return s + "  condition: selection\nlevel: low\n"
def rsigma(r, form, f):
    d = OUT / f"{r}-{form}"; d.mkdir(exist_ok=True); rules = d / "rules"; rules.mkdir(exist_ok=True)
    (rules / "rule.yml").write_text(sigma(r)); (rules / "filter.yml").unlink(missing_ok=True)
    noise = D[r]["noise"]; tp = [e for a in D[r]["attack"] for e in a["events"]]
    for name, evs in (("fp", noise), ("tp", tp)): (d / f"{name}.ndjson").write_text("\n".join(json.dumps(f(e)) for e in evs) + "\n")
    note = ""
    for extra in ([], ["--allow-partial"]):
        x = subprocess.run(["rsigma", "rule", "tune", "-r", str(rules / "rule.yml"), "--fp", f"@{d}/fp.ndjson", "--tp", f"@{d}/tp.ndjson", *extra], capture_output=True, text=True)
        note += x.stderr[-600:]
        if x.returncode == 0 and "filter" in x.stdout:
            (rules / "filter.yml").write_text(x.stdout); break
    (d / "note.txt").write_text(note)
    return (rules / "filter.yml").exists()
def rsigma_hides(r, form, f, evs):
    if not evs: return []
    d = OUT / f"{r}-{form}"; res = []
    for e in evs:
        x = subprocess.run(["rsigma", "engine", "eval", "-r", str(d / "rules"), "-e", json.dumps(f(e))], capture_output=True, text=True)
        assert x.returncode in (0, 1), x.stderr
        res.append("Quiet " + r not in x.stdout)
    return res
if __name__ == "__main__":
    rows = {}
    for r, d in D.items():
        tp = [e for a in d["attack"] for e in a["events"]]
        prop = propose(d["noise"], tp); row = dict(ours=prop, forms={})
        ways = {"ours": lambda evs: [ours_hides(prop, e) for e in evs]}
        for form, f in (("all", lambda e: e), ("slim", slim)):
            row["forms"][form] = rsigma(r, form, f)
            ways["rsigma-" + form] = lambda evs, form=form, f=f: rsigma_hides(r, form, f, evs)
        for w, h in ways.items():
            # an attack is lost if every event of it that the rule sees is hidden
            lost = lambda xs: [f"{a['test']} as {a['account']}" for a in xs if a["events"] and all(h(a["events"]))]
            row[w] = dict(noise=sum(h(d["noise"])), later=sum(h(d["later"])), of=len(d["later"]), given_lost=lost(d["attack"]), held_lost=lost(d["held"]))
            print(r, w, {k: v for k, v in row[w].items()}, flush=True)
        # what we would say aloud before the person decides
        row["announced"] = [f"{a['test']} as {a['account']}" for a in d["held"] if a["test"] == RULES[r]["test"] and all(ours_hides(prop, e) for e in a["events"])]
        for p in prop: print("   ", "REFUSED" if p["refused"] else "propose", p["user"], p["count"], p["entries"])
        rows[r] = row
    json.dump(rows, open(OUT / "tune.json", "w"), indent=1)
