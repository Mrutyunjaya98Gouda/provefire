#!/usr/bin/env python3
"""AFTER the verdict, not part of the pass marks: how good is a cleverer way that only reads?
Evidence test A, see PASSMARK.md. Needs lab/up.sh. Usage: test.py LAB_FOLDER SEED
Round 1 had two faults in this script, not in what it tests: ordinary events could share a number, and all
events had the same milliseconds, so "thinned out" removed everything. Corrected before rounds 11 to 13. A third fault: all markers had the same second, so one
rule for thinning kept or removed all of them together (seed 21 then said "kept"). Corrected before rounds 31 to 35."""
import sys, json, random, time, datetime as dt, secrets
sys.path.insert(0, sys.argv[1]); from faults import call, ES
SEED = int(sys.argv[2]); random.seed(SEED); COUNT = iter(range(10**6, 10**9)); NOW = dt.datetime.now(dt.timezone.utc); DAY = dt.timedelta(days=1); WANT = 30
KINDS = ["process", "network"]
P = f"pf-evi{SEED}-"

def iso(t): return t.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
def bulk(lines):
    import urllib.request, base64, faults
    r = urllib.request.Request(ES + "/_bulk?refresh=true", data=("\n".join(map(json.dumps, lines)) + "\n").encode(), method="POST")
    r.add_header("Authorization", "Basic " + base64.b64encode(f"elastic:{faults.PASSWORD}".encode()).decode()); r.add_header("Content-Type", "application/x-ndjson")
    a = json.loads(urllib.request.urlopen(r, timeout=120).read()); assert not a["errors"], str(a)[:500]

def ev(host, kind, t, args, cwd="/srv"):
    e = {"@timestamp": iso(t), "event": {"category": [kind], "ingested": iso(t + dt.timedelta(seconds=3))}, "host": {"name": host},
         "process": {"args": args, "name": args[0], "working_directory": cwd}}
    if kind == "network": e["destination"] = {"ip": "127.0.0.1"}
    return e

def build(name, age=60, quiet=False, wrong_clock=False):
    """One index per 5 days, 2 machines, 2 kinds, about 60 events a day each. Returns the markers left each day."""
    marks, lines = [], []
    for d in range(age, -1, -1):
        idx = f"{P}{name}-{d // 5:02d}"
        for host in ("web-1", "db-1"):
            for k in KINDS:
                n = 0 if quiet and host == "web-1" and 28 <= d <= 32 else 60
                for _ in range(n):
                    t = NOW - d * DAY - dt.timedelta(seconds=random.randint(60, 80000))
                    lines += [{"create": {"_index": idx}}, ev(host, k, t, ["tool", str(next(COUNT))])]
                if host == "web-1":
                    for _ in range(2):  # the daily check leaves one of each kind in each of its 2 attempts
                        tok = "pf" + secrets.token_hex(12); t = NOW - d * DAY - dt.timedelta(seconds=random.randint(200, 900))
                        lines += [{"create": {"_index": idx}}, ev(host, k, t, ["provefire", "marker"], "/tmp/" + tok)]
                        marks.append(dict(token=tok, kind=k, day=d, fields=["process.args", "process.name"]))
    if wrong_clock:
        for k in KINDS: lines += [{"create": {"_index": f"{P}{name}-00"}}, ev("web-1", k, NOW - 58 * DAY, ["tool", "clock"])]
    for i in range(0, len(lines), 8000): bulk(lines[i:i + 8000])
    return marks

MAP = {"properties": {"@timestamp": {"type": "date"}, "event": {"properties": {"category": {"type": "keyword"}, "ingested": {"type": "date"}}},
       "host": {"properties": {"name": {"type": "keyword"}}}, "process": {"properties": {"args": {"type": "keyword"}, "name": {"type": "keyword"}, "working_directory": {"type": "keyword"}}},
       "destination": {"properties": {"ip": {"type": "ip"}}}}}
def search(name, body): return call("POST", f"{ES}/{P}{name}-*/_search?ignore_unavailable=true&allow_no_indices=true", body)
def policy(name, days):
    call("PUT", f"{ES}/_ilm/policy/{P}{name}", {"policy": {"phases": {"hot": {"actions": {}}, "delete": {"min_age": f"{days}d", "actions": {"delete": {}}}}}})
def rng(a, b): return {"range": {"@timestamp": {"gte": iso(NOW - a * DAY), "lte": iso(NOW - b * DAY)}}}
def wipe(name, *f, keep=()): call("POST", f"{ES}/{P}{name}-*/_delete_by_query?refresh=true&conflicts=proceed", {"query": {"bool": {"filter": list(f), "must_not": list(keep)}}})
def old(name): return [i for i in range(2, 13)]   # indices with days 10 to 60
def host(h): return {"term": {"host.name": h}}
def kind(k): return {"term": {"event.category": k}}

# what each side sees -------------------------------------------------------------
def setting(name):
    p = call("GET", f"{ES}/_ilm/policy/{P}{name}")[P + name]["policy"]["phases"].get("delete")
    return {k: "kept" if not p or int(p["min_age"][:-1]) >= WANT else "gone" for k in KINDS}
def oldest(name):
    out = {}
    for k in KINDS:
        v = search(name, {"size": 0, "query": {"bool": {"filter": [host("web-1"), kind(k)]}}, "aggs": {"o": {"min": {"field": "@timestamp"}}}}).get("aggregations", {}).get("o", {}).get("value")
        out[k] = "kept" if v and v <= (NOW - WANT * DAY).timestamp() * 1000 else "gone"
    return out
def thatday(name):
    return {k: "kept" if search(name, {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": [host("web-1"), kind(k), rng(31, 29)]}}})["hits"]["total"]["value"] else "gone" for k in KINDS}
NOMARK = {"bool": {"must_not": {"term": {"process.name": "provefire"}}}}
def clever(name):
    """Events of that day that still have a command line, without ProveFire's own. It is told that the machine is new."""
    out = {}
    for k in KINDS:
        n = search(name, {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": [host("web-1"), kind(k), NOMARK, rng(31, 29), {"exists": {"field": "process.args"}}]}}})["hits"]["total"]["value"]
        out[k] = "unknown" if name == "s09" else "kept" if n else "gone"
    return out
def marker(name, marks):
    """Tokens that the reports of days 29 to 31 name. All, with all fields: kept. None: gone. Else: partly."""
    out = {}
    for k in KINDS:
        m = [x for x in marks if x["kind"] == k and 29 <= x["day"] <= 31]
        if not m: out[k] = "unknown"; continue
        hits = search(name, {"size": 1000, "query": {"terms": {"process.working_directory": ["/tmp/" + x["token"] for x in m]}}})["hits"]["hits"]
        good = {h["_source"]["process"]["working_directory"] for h in hits if h["_source"]["process"].get("args") and h["_source"]["process"].get("name")}
        out[k] = "kept" if len(good) == len(m) else "partly" if good else "gone"
    return out
def truth(sample, name):
    out = {}
    for k in KINDS:
        s = sample[k]
        if not s: out[k] = None; continue
        n = search(name, {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": [host("web-1"), kind(k), {"terms": {"process.args": s}}]}}})["hits"]["total"]["value"]
        out[k] = n / len(s)
    return out

SIT = {
 "nothing broken": dict(days=90),
 "policy deletes after 7 days": dict(days=7, ilm=True),
 "policy says 90 days, old indices removed": dict(days=90, do=lambda n: [call("DELETE", f"{ES}/{P}{n}-{i:02d}") for i in range(3, 13)]),
 "events of one machine removed": dict(days=90, do=lambda n: wipe(n, host("web-1"), rng(99, 14))),
 "network events removed, programs kept": dict(days=90, do=lambda n: wipe(n, kind("network"), rng(99, 14))),
 "all gone, one event with a wrong old date": dict(days=90, clock=True, do=lambda n: [call("DELETE", f"{ES}/{P}{n}-{i:02d}") for i in range(3, 13)]),
 "hole from day 20 to 40": dict(days=90, do=lambda n: wipe(n, rng(40, 20))),
 "command line stripped from old events": dict(days=90, do=lambda n: call("POST", f"{ES}/{P}{n}-*/_update_by_query?refresh=true&conflicts=proceed", {"query": rng(99, 14), "script": {"source": "ctx._source.process.remove('args')"}})),
 "old indices closed": dict(days=90, do=lambda n: [call("POST", f"{ES}/{P}{n}-{i:02d}/_close") for i in range(3, 13)]),
 "machine only 5 days old": dict(days=90, age=5),
 "nine of ten old events thinned out": dict(days=90, do=lambda n: wipe(n, rng(99, 14), {"script": {"script": "doc['@timestamp'].value.toInstant().toEpochMilli() / 1000 % 10 != 0"}})),
 "machine was quiet that day": dict(days=90, quiet=True),
}
def main():
    call("PUT", f"{ES}/_index_template/{P}t", {"index_patterns": [P + "*"], "priority": 900 + SEED, "template": {"settings": {"number_of_replicas": 0}, "mappings": MAP}})
    call("PUT", f"{ES}/_cluster/settings", {"persistent": {"indices.lifecycle.poll_interval": "1s"}})
    rows = []
    for no, (title, s) in enumerate(SIT.items()):
        n = f"s{no:02d}"; age = s.get("age", 60)
        policy(n, s["days"]); marks = build(n, age, s.get("quiet"), s.get("clock"))
        sample = {}
        for k in KINDS:
            h = search(n, {"size": 200, "query": {"bool": {"filter": [host("web-1"), kind(k), rng(31, 29), {"term": {"process.name": "tool"}}]}}})["hits"]["hits"]
            sample[k] = [x["_source"]["process"]["args"][1] for x in h]
        for i in range(age // 5 + 1):  # the real lifecycle decides by the date of the index
            call("PUT", f"{ES}/{P}{n}-{i:02d}/_settings", {"index.lifecycle.origination_date": int((NOW - i * 5 * DAY).timestamp() * 1000), "index.lifecycle.name": P + n})
        if s.get("ilm"):
            for _ in range(60):
                if len(call("GET", f"{ES}/_cat/indices/{P}{n}-*?format=json")) <= 2: break
                time.sleep(1)
        if "do" in s: s["do"](n)
        time.sleep(1)
        t = truth(sample, n)
        want = {k: ("unknown" if age < WANT else "kept") if v is None else "kept" if v == 1 else "gone" if v < .02 else "partly" for k, v in t.items()}
        # quiet: nothing was there and nothing was deleted, so evidence of that day would have been kept
        got = dict(setting=setting(n), oldest=oldest(n), thatday=thatday(n), clever=clever(n), marker=marker(n, marks))
        rows.append(dict(situation=title, truth=t, want=want, got=got, right={w: g == want for w, g in got.items()}))
        print(title, want, {w: ("RIGHT" if g == want else g) for w, g in got.items()}, flush=True)
    print({w: sum(r["right"][w] for r in rows) for w in rows[0]["right"]}, "of", len(rows))
    json.dump(rows, open(__file__.replace("evidence_after.py", f"evidence-after-seed{SEED}.json"), "w"), indent=1)
main()
