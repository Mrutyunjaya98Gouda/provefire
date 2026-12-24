#!/usr/bin/env python3
"""Lets ProveFire propose a change for a broken rule, makes exactly this change
in the lab, and runs the test again. Needs lab/up.sh.
Splunk needs lab/splunk.sh instead.
Usage: fixes.py elastic|wazuh|splunk"""
import hashlib, json, ssl, subprocess, sys, time
from faults import LAB, PASSWORD, pipeline, rule, run, splunk_lab, started

rows = []


def note(situation, variant, tested, proposal, after):
    rows.append(dict(situation=situation, variant=variant, tested=tested, proposal=proposal, after=after))
    print(f"{'right' if after == ['detected'] else 'wrong':6}{situation} / {variant}: {proposal} -> {', '.join(after)}", flush=True)


def attacks(results):
    return [r for r in results if not r.get("lookalike")]


def looks(results):
    return [r["status"] for r in results if r.get("lookalike")]


def elastic():
    env, t = {"ELASTIC_PASSWORD": PASSWORD}, (LAB / "elastic.yaml").read_text()
    pipeline()

    def one(name, **broken):
        rule("pf-fix", **broken)
        for r in attacks(run(t, ["pf-fix"], 12, env)["pf-fix"]):
            fixes = r.get("fixes") or [{}]
            if not fixes[0].get("tested"):
                note(name, r["variant"], False, "no tested change", [r["status"]])
                continue
            for f in fixes:
                change = {**broken, "enabled": True}
                if f.get("after"):
                    change["query"] = f["after"]
                rule("pf-fix", **change)
                again = run(t, ["pf-fix"], 25, env)["pf-fix"]
                state = [x["status"] for x in attacks(again) if x["variant"] == r["variant"]]
                # What the preview said about the everyday action must also be true.
                want = ["false-alarm" if f.get("wrong") else "quiet"]
                note(name, r["variant"], True, f.get("after") or f["title"], state if looks(again) == want else state + ["but the everyday action: " + str(looks(again))])
            rule("pf-fix", **broken)

    one("rule switched off", enabled=False)
    one("wrong value in the query", query='process.name:touch and process.args:"something-else"')
    one("wrong program in the query", query='process.name:"install" and process.args:marker')
    one("two wrong values", query='process.name:"install" and process.args:"something-else"')
    try:
        pipeline({"rename": {"field": "process.args", "target_field": "process.arguments", "ignore_missing": True}})
        one("field has another name")
    finally:
        pipeline()


def wazuh():
    pem = ssl.get_server_certificate(("127.0.0.1", 55000))
    env, t = {"WAZUH_PASSWORD": "wazuh"}, (LAB / "wazuh.yaml").read_text().replace("@PIN@", hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest())
    path = "/var/ossec/etc/rules/provefire_lab.xml"
    first = attacks(run(t, ["5710"], 12, env)["5710"])
    text = {f["after"] for r in first for f in r.get("fixes") or []}
    if len(text) != 1 or any(f["tested"] for r in first for f in r["fixes"]):
        raise SystemExit(f"expected one untested proposal, not {text}")
    try:
        subprocess.run(["docker", "exec", "-i", "pf-wazuh", "sh", "-c", f"cat > {path}"], input=text.pop().encode(), check=True)
        subprocess.run(["docker", "exec", "pf-wazuh", "/var/ossec/bin/wazuh-control", "restart"], check=True, stdout=subprocess.DEVNULL)
        time.sleep(20)
        for r in attacks(run(t, ["100900"], 20, env)["100900"]):
            note("another rule takes the event", r["variant"], False, "new rule 100900", [r["status"]])
    finally:
        subprocess.run(["docker", "exec", "pf-wazuh", "rm", "-f", path], check=True)
        subprocess.run(["docker", "exec", "pf-wazuh", "/var/ossec/bin/wazuh-control", "restart"], check=True, stdout=subprocess.DEVNULL)


def splunk():
    t, env, api, saved = splunk_lab()
    # All at once, because a run must wait for the next full minute.
    find = "index=main type=EXECVE "
    broken = {
        "search switched off": (find + "a0=touch a1=marker", {"disabled": "1"}),
        "search without a schedule": (find + "a0=touch a1=marker", {"is_scheduled": "0"}),
        "wrong value in the search": (find + "a0=touch a1=something-else", {}),
        "wrong program in the search": (find + "a0=install a1=marker", {}),
        "two wrong values": (find + "a0=install a1=something-else", {}),
        "field has another name": (find + "program=touch a1=marker", {}),
        "wrong value, and it counts": (find + "a0=install a1=marker | stats count by host a0", {}),
    }
    for name, (search, change) in broken.items():
        saved("PF fix " + name, search, **change)
    made = {}
    for name, results in run(t, ["PF fix " + n for n in broken], 15, env).items():
        for r in attacks(results):
            fix = (r.get("fixes") or [{}])[0]
            if not fix.get("tested"):
                note(name[7:], r["variant"], False, "no tested change", [r["status"]])
                continue
            again = f"PF fixed {len(made)}"
            made[again] = (name[7:], r["variant"], fix)
            saved(again, fix.get("after") or broken[name[7:]][0])
    for name in made:
        started(api, name)
    for again, results in run(t, list(made), 75, env).items():
        name, variant, fix = made[again]
        want = ["false-alarm" if fix.get("wrong") else "quiet"]
        state = [r["status"] for r in attacks(results) if r["variant"] == variant]
        note(name, variant, True, fix.get("after") or fix["title"], state if looks(results) == want else state + ["but the everyday action: " + str(looks(results))])


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("elastic", "wazuh", "splunk"):
        raise SystemExit(__doc__)
    {"elastic": elastic, "wazuh": wazuh, "splunk": splunk}[sys.argv[1]]()
    good = sum(r["after"] == ["detected"] for r in rows)
    print(f"\n{good} of {len(rows)} proposed changes worked when they were made")
    (LAB / f"results-fixes-{sys.argv[1]}.json").write_text(json.dumps(rows, indent=1) + "\n")
    sys.exit(good < len(rows))
