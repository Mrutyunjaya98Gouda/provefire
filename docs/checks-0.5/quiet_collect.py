#!/usr/bin/env python3
"""Test B, part 1: makes the noise and runs the approved tests. See PASSMARK.md. Usage: collect.py LAB OUT"""
import sys, os, json, time, subprocess, pathlib, random
sys.path.insert(0, sys.argv[1]); import faults; from faults import call, ES, sh
OUT = pathlib.Path(sys.argv[2]); random.seed(3)
MON, BUILD = ("svcmon", 2001), ("svcbuild", 2002)
# rule: what a rule in the alarm system looks for. jobs: account, folder, command for a number n.
RULES = {
 "who": dict(name=["who", "w", "users"], test="2a9b677d", jobs=[(MON, "/opt/mon", lambda n: "who -q"), (BUILD, "/opt/build/job-{n}", lambda n: "who -b")]),
 "id": dict(name=["id", "groups"], test="e6f36545", also=["952931a4"], jobs=[(MON, "/opt/mon", lambda n: "id -u"), (BUILD, "/opt/build/job-{n}", lambda n: f"id -un {['root','svcmon','svcbuild','daemon','nobody','mail'][n % 6]}")]),
 "systemctl": dict(name=["systemctl"], test="f4b26bce", jobs=[(MON, "/opt/mon", lambda n: f"systemctl is-active app{n}"), (MON, "/opt/mon", lambda n: f"systemctl show -p MainPID app{n}")]),
 "uname": dict(name=["uname"], test="3a53734a", jobs=[(BUILD, "/opt/build/job-{n}", lambda n: "uname -r"), (MON, "/opt/mon", lambda n: "uname -n")]),
 "find": dict(name=["find"], test="8e36da01", also=["3fb46e17", "13c0fef5"], jobs=[(BUILD, "/opt/build/job-{n}", lambda n: f"find /opt/build/job-{n} -name '*.o' -mtime +{n % 7}"), (MON, "/opt/mon", lambda n: "find /usr/bin -maxdepth 0 -newer /opt/mon/stamp")]),
 "findmnt": dict(name=["findmnt"], test="361fe49d", jobs=[(MON, "/opt/mon", lambda n: f"findmnt -n -o SOURCE /data{n}")]),
 "base64": dict(name=["base64"], args=["-d"], test="5bec4cc8", jobs=[(BUILD, "/opt/build/job-{n}", lambda n: f"base64 -d /opt/build/cfg-{n}.b64")]),
 "hostname": dict(name=["hostname"], test="486e88ea", also=["53b03a54"], jobs=[(MON, "/opt/mon", lambda n: "hostname"), (BUILD, "/opt/build/job-{n}", lambda n: "hostname -f")]),
 "ss": dict(name=["ss"], test="bcf05343", jobs=[(MON, "/opt/mon", lambda n: "ss -ltn"), (MON, "/opt/mon", lambda n: f"ss -tn sport = :{8000 + n}")]),
 "login.defs": dict(args=["/etc/login.defs"], test="7c86c55c", jobs=[(BUILD, "/opt/build/job-{n}", lambda n: "grep -E ^UID_MIN /etc/login.defs"), (MON, "/opt/mon", lambda n: "cat /etc/login.defs")]),
}
def jobs(phase, first):
    made = []
    for r, d in RULES.items():
        for (user, uid), folder, cmd in d["jobs"]:
            for i in range(20 // len(d["jobs"])):
                n = first + i; cwd = folder.format(n=n); os.makedirs(cwd, exist_ok=True); os.chmod(cwd, 0o755)
                subprocess.run(["setpriv", f"--reuid={uid}", f"--regid={uid}", "--clear-groups", "sh", "-c", cmd(n)], cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return made
def query(d, *more):
    f = list(more)
    if "name" in d: f.append({"terms": {"process.name": d["name"]}})
    f += [{"term": {"process.args": a}} for a in d.get("args", [])]
    return {"bool": {"filter": f}}
def events(d, a, b, uids=None, tokens=None):
    f = [{"range": {"@timestamp": {"gte": a, "lte": b}}}]
    if uids: f.append({"terms": {"user.id": [str(u) for u in uids]}})
    if tokens: f.append({"bool": {"should": [{"wildcard": {"process.working_directory": f"*{t}*"}} for t in tokens]}})
    else: f.append({"bool": {"must_not": {"wildcard": {"process.working_directory": "*pf????????????????*"}}}})
    h = call("POST", f"{ES}/auditbeat-*/_search", {"size": 1000, "sort": ["@timestamp"], "query": query(d, *f)})["hits"]["hits"]
    return [x["_source"] for x in h]
SUITE = """schema: 1
scope: /tmp/q/scope.yaml
drills: [/tmp/q/drills]
targets:
%s
siem:%s
wait: %ds
checks:
%s"""
def attack(users, checks, wait, tag):
    t = "".join(f"  - {{name: {u}, host_log: /var/log/audit/audit.log, agent: [setpriv, --reuid={i}, --regid={i}, --groups=4, /usr/local/bin/provefire, agent, --allow-custom, --host-log, /var/log/audit/audit.log]}}\n" for u, i in users).replace("host_log: /var/log/audit/audit.log, ", "")
    siem = (faults.LAB / "elastic.yaml").read_text().split("siem:")[1].split("wait:")[0]
    p = OUT / f"{tag}.yaml"; ids = {f.stem[-8:]: f.stem for f in pathlib.Path("/tmp/q/drills").glob("*.yaml")}
    p.write_text(SUITE % (t, siem, wait, "".join(f'  - {{drill: {ids[g]}, rule: "{r}"}}\n' for g, r in checks)))
    x = subprocess.run(["/usr/local/bin/provefire", "run", "-o", f"json={OUT}/{tag}.json", p], env={**os.environ, "ELASTIC_PASSWORD": faults.PASSWORD}, capture_output=True, text=True)
    if not (OUT / f"{tag}.json").exists(): raise SystemExit(x.stdout + x.stderr)
    return json.loads((OUT / f"{tag}.json").read_text())["results"]
def now(): return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
def audit(on):
    for u in (2001, 2002, 65534):
        (sh if on else lambda *a: subprocess.run(a, capture_output=True))("auditctl", "-a" if on else "-d", "always,exit", "-F", "arch=b64", "-S", "execve", "-F", f"uid={u}", "-k", "audit-wazuh-c")
if __name__ == "__main__":
    for u, i in (MON, BUILD): subprocess.run(["useradd", "-u", str(i), "-M", "-d", "/nonexistent", u], capture_output=True)
    os.makedirs("/opt/mon", exist_ok=True); os.makedirs("/opt/build", exist_ok=True); open("/opt/mon/stamp", "w").close()
    audit(False); audit(True); time.sleep(2)
    for r in RULES: faults.rule("pf-quiet-" + r, query="process.name:pf-never")
    data = {r: {} for r in RULES}
    a = now(); jobs("train", 10); time.sleep(6); b = now()
    checks = [(d["test"], "pf-quiet-" + r) for r, d in RULES.items()]
    also = [(g, "pf-quiet-" + r) for r, d in RULES.items() for g in d.get("also", [])]
    A = attack([("nobody", 65534)], checks, 8, "given")
    B = attack([MON, BUILD], checks, 8, "held-same") + attack([("nobody", 65534), MON, BUILD], also, 8, "held-other")
    c = now(); jobs("later", 50); time.sleep(6); e = now()
    for r, d in RULES.items():
        data[r]["noise"] = events(d, a, b, (2001, 2002)); data[r]["later"] = events(d, c, e, (2001, 2002))
        for key, src in (("attack", A), ("held", B)):
            data[r][key] = [dict(test=x["drill"][-8:], account=x["target"], events=events(d, a, e, tokens=[x["attempt"]["token"]])) for x in src if x["rule"] == "pf-quiet-" + r]
    (OUT / "data.json").write_text(json.dumps(data))
    for r, x in data.items(): print(r, len(x["noise"]), len(x["later"]), [len(y["events"]) for y in x["attack"]], [(y["test"], y["account"], len(y["events"])) for y in x["held"]])
