#!/usr/bin/env python3
"""Breaks a real alert pipeline on purpose, one fault at a time, and counts how
often ProveFire names the right step. Needs lab/up.sh. Uses only the standard
library. Usage: faults.py elastic|wazuh|splunk
Splunk needs lab/splunk.sh instead."""
import base64, http.client, json, os, pathlib, socket, ssl, hashlib, subprocess, sys, tempfile, threading, time, urllib.error, urllib.parse, urllib.request

LAB = pathlib.Path(__file__).resolve().parent
TOOL = LAB.parent / "provefire"
def secret(file, name):
    path = LAB / file
    return dict(l.split("=", 1) for l in path.read_text().split())[name] if path.exists() else ""


PASSWORD = secret(".env", "ELASTIC_PASSWORD")
ES, KB = "http://127.0.0.1:9200", "http://127.0.0.1:5601"
AUDIT = "-a always,exit -F arch=b64 -S execve -F exe=/usr/bin/touch -k audit-wazuh-c".split()
rows = []


def sh(*a):
    subprocess.run(a, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def call(method, url, body=None, ok=()):
    req = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body is not None else None)
    req.add_header("Authorization", "Basic " + base64.b64encode(f"elastic:{PASSWORD}".encode()).decode())
    req.add_header("Content-Type", "application/json")
    if url.startswith(KB):
        req.add_header("kbn-xsrf", "lab")
        req.add_header("elastic-api-version", "2023-10-31")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        if e.code in ok:
            return {}
        raise SystemExit(f"{method} {url}: {e.code} {e.read()[:500]}")


def run(template, checks, wait, env=(), drill="placeholder-marker", extra=""):
    """Runs one suite. Returns {rule: first attack variant result}."""
    with tempfile.TemporaryDirectory() as tmp:
        suite = template.split("wait:")[0].replace("scope.yaml", str(LAB / "scope.yaml")).replace("[placeholder]", f"[{LAB / 'placeholder'}]")
        suite += extra + f"wait: {wait}s\nchecks:\n" + "".join(f'  - {{drill: {drill}, rule: "{r}"}}\n' for r in checks)
        p = pathlib.Path(tmp, "suite.yaml")
        p.write_text(suite)
        subprocess.run([TOOL, "run", "-o", f"json={tmp}/r.json", p], env={**os.environ, **dict(env)},
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=False)
        rep = json.loads(pathlib.Path(tmp, "r.json").read_text())
    out = {}
    for r in rep["results"]:
        out.setdefault(r["rule"], []).append(r)
    return out


def judge(fault, want, results, says=""):
    """want is the step that was broken, or a status if there is no such step."""
    for r in results:
        if r.get("lookalike"):
            continue
        d = r.get("diagnosis", {})
        cause = d.get("cause") or r["status"]
        chain = r.get("chain", {})
        detail = chain.get(cause, chain.get("alerted", {})).get("detail", "") or (r.get("note") or "")
        if cause == want and says in detail:
            verdict = "right"
        elif want in d.get("suspects", []):
            verdict = "narrowed"  # among the steps named as unchecked, but not named as the cause
        else:
            verdict = "wrong"
        rows.append((fault, r["variant"], want, cause, d.get("suspects", []), detail, verdict))
        print(f"{verdict:9}{fault} / {r['variant']}: {cause}. {detail[:160]}", flush=True)


def rule(rule_id, **changes):
    call("DELETE", f"{KB}/api/detection_engine/rules?rule_id={rule_id}", ok=(404,))
    body = dict(rule_id=rule_id, type="query", language="kuery", index=["auditbeat-*"], name=f"Lab: {rule_id}",
                query="process.name:touch and process.args:marker", description="Lab", risk_score=1, severity="low",
                interval="5s", **{"from": "now-65s"}, enabled=True)
    body.update(changes)
    call("POST", f"{KB}/api/detection_engine/rules", body)


ALERTS = ".alerts-security.alerts-default"
PREVIEW = "*preview.alerts-security.alerts-default*"


def account(name, *indices, kibana):
    """Makes an account with few rights and the lab's password."""
    call("PUT", f"{ES}/_security/role/{name}", {
        "indices": [{"names": ["auditbeat-*", *indices], "privileges": ["read"], "allow_restricted_indices": False}],
        "applications": [{"application": "kibana-.kibana", "privileges": [f"feature_siemV4.{kibana}"], "resources": ["space:default"]}]})
    call("PUT", f"{ES}/_security/user/{name}", {"password": PASSWORD, "roles": [name]})


def pipeline(*processors):
    """Changes events on their way into the index, as a wrong ingest pipeline does."""
    index = "auditbeat-*"
    if processors:
        call("PUT", f"{ES}/_ingest/pipeline/pf-fault", {"processors": list(processors)})
    call("PUT", f"{ES}/{index}/_settings", {"index.default_pipeline": "pf-fault" if processors else "_none"})


def elastic():
    env = {"ELASTIC_PASSWORD": PASSWORD}
    t = (LAB / "elastic.yaml").read_text()
    pipeline()
    lst = "pf-lab-exceptions"
    call("DELETE", f"{KB}/api/exception_lists?list_id={lst}", ok=(404,))
    made = call("POST", f"{KB}/api/exception_lists", dict(list_id=lst, name=lst, description="Lab", type="detection"))
    call("POST", f"{KB}/api/exception_lists/items", dict(list_id=lst, item_id=lst + "-1", name="Lab", description="Lab", type="simple",
         entries=[dict(field="process.name", type="match", operator="included", value="touch")]))
    rule("pf-ok")
    rule("pf-off", enabled=False)
    rule("pf-query", query="process.name:touch and process.args:something-else")
    rule("pf-index", index=["other-*"])
    rule("pf-exception", exceptions_list=[dict(id=made["id"], list_id=lst, type="detection", namespace_type="single")])
    rule("pf-schedule", interval="1h")
    rule("pf-short", **{"from": "now-20s"})
    rule("pf-count", type="threshold", threshold=dict(field=["process.name"], value=1))
    time.sleep(8)  # pf-schedule has its first run now, and the next one in an hour

    got = run(t, ["pf-ok", "pf-none", "pf-off", "pf-query", "pf-index", "pf-exception", "pf-schedule", "pf-count"], 25, env)
    judge("nothing broken", "detected", got["pf-ok"])
    judge("rule does not exist", "rule-ready", got["pf-none"], "no such rule")
    judge("rule switched off", "rule-ready", got["pf-off"], "switched off")
    judge("wrong value in the query", "matched", got["pf-query"], "does not match")
    judge("rule reads the wrong index", "matched", got["pf-index"], "no index matching")
    judge("exception hides the event", "matched", got["pf-exception"], "exception")
    judge("rule does not run in time", "alerted", got["pf-schedule"])
    judge("counting rule, cannot be traced", "inconclusive", got["pf-count"])

    empty = tempfile.NamedTemporaryFile()
    got = run(t, ["pf-ok"], 25, env, extra=f"delivery: {{file: {empty.name}}}\n")
    judge("alert not passed on", "delivered", got["pf-ok"])
    try:
        pipeline({"rename": {"field": "process.args", "target_field": "process.arguments", "ignore_missing": True}})
        judge("field has another name", "parsed", run(t, ["pf-ok"], 12, env)["pf-ok"], "process.args")
        pipeline({"script": {"source": "ctx['@timestamp'] = ZonedDateTime.parse(ctx['@timestamp']).minusHours(3).toString()"}})
        judge("time zone wrong", "on-time", run(t, ["pf-ok"], 12, env)["pf-ok"], "clock")
        pipeline({"set": {"field": "event.ingested", "value": "{{{_ingest.timestamp}}}"}},
                 {"script": {"source": "ctx['@timestamp'] = ZonedDateTime.parse(ctx['@timestamp']).minusSeconds(45).toString()"}})
        judge("event arrives after the rule looked", "on-time", run(t, ["pf-short"], 12, env)["pf-short"], "looks back")
    finally:
        pipeline()
    try:
        sh("docker", "pause", "pf-auditbeat")
        judge("shipper stopped", "shipped", run(t, ["pf-ok"], 8, env)["pf-ok"])
    finally:
        sh("docker", "unpause", "pf-auditbeat")
    try:
        sh("auditctl", "-D")
        judge("sensor does not record", "recorded", run(t, ["pf-ok"], 8, env)["pf-ok"])
    finally:
        sh("auditctl", *AUDIT)
    bad = run(t, ["pf-ok"], 5, {"ELASTIC_PASSWORD": "wrong"})
    judge("SIEM refuses the login", "inconclusive", bad["pf-ok"])
    account("pf-blind", kibana="read")
    blind = run(t.replace("user: elastic", "user: pf-blind"), ["pf-ok"], 5, env)
    judge("account may not read alerts", "inconclusive", blind["pf-ok"], "may not read")
    lost = run(t, ["pf-ok"], 12, env, extra="delivery: {file: /no/such/file}\n")
    judge("place of delivery cannot be read", "inconclusive", lost["pf-ok"])
    account("pf-reader", ALERTS, kibana="read")
    judge("account with the rights to read only", "detected", run(t.replace("user: elastic", "user: pf-reader"), ["pf-ok"], 12, env)["pf-ok"])
    account("pf-tester", ALERTS, PREVIEW, kibana="all")
    judge("account that may also preview", "matched", run(t.replace("user: elastic", "user: pf-tester"), ["pf-query"], 12, env)["pf-query"], "does not match")


def wazuh():
    pem = ssl.get_server_certificate(("127.0.0.1", 55000))
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
    env = {"WAZUH_PASSWORD": "wazuh"}  # the documented default of the test image
    t = (LAB / "wazuh.yaml").read_text().replace("@PIN@", pin)
    got = run(t, ["80792", "999999", "100100", "100101", "5710"], 12, env)
    judge("nothing broken", "detected", got["80792"])
    judge("rule does not exist", "rule-ready", got["999999"], "no such rule")
    judge("rule has level 0", "rule-ready", got["100100"], "level 0")
    judge("rule level is below what the manager keeps", "rule-ready", got["100101"], "level 2")
    judge("another rule takes the event", "matched", got["5710"], "80792")
    no_archive = "\n".join(l for l in t.splitlines() if "archives:" not in l) + "\n"
    try:
        sh("docker", "exec", "pf-wazuh", "pkill", "-STOP", "wazuh-logcollec")
        judge("collector stopped", "shipped", run(t, ["80792"], 8, env)["80792"])
        judge("collector stopped, no archive to look into", "shipped", run(no_archive, ["80792"], 8, env)["80792"])
    finally:
        sh("docker", "exec", "pf-wazuh", "pkill", "-CONT", "wazuh-logcollec")
    try:
        sh("auditctl", "-D")
        judge("sensor does not record", "recorded", run(t, ["80792"], 8, env)["80792"])
    finally:
        sh("auditctl", *AUDIT)
    judge("wrong certificate", "inconclusive", run(t.replace(pin, "0" * 64), ["80792"], 5, env)["80792"])


def splunk_lab():
    """Returns the suite, the environment, and functions for the lab's Splunk."""
    pem = ssl.get_server_certificate(("127.0.0.1", 8089))
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
    password = secret(".env.splunk", "SPLUNK_PASSWORD")
    env = {"SPLUNK_PASSWORD": password}
    t = (LAB / "splunk.yaml").read_text().replace("@PIN@", pin)
    # Splunk made its certificate for itself, with this name in it.
    trust = ssl.create_default_context(cadata=pem)
    trust.minimum_version = ssl.TLSVersion.TLSv1_2
    trust.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    trust.verify_flags &= ~ssl.VERIFY_X509_STRICT

    def api(method, path, ok=(), **form):
        c = http.client.HTTPSConnection("SplunkServerDefaultCert", 8089, timeout=60)
        c.sock = trust.wrap_socket(socket.create_connection(("127.0.0.1", 8089), 60), server_hostname="SplunkServerDefaultCert")
        c.request(method, "/servicesNS/nobody/search/" + path, urllib.parse.urlencode(form) if method == "POST" else None, {
            "Authorization": "Basic " + base64.b64encode(f"admin:{password}".encode()).decode(), "Content-Type": "application/x-www-form-urlencoded"})
        r = c.getresponse()
        text = r.read()
        c.close()
        if r.status >= 300 and r.status not in ok:
            raise SystemExit(f"{method} {path}: {r.status} {text[:500]}")
        return text

    def saved(name, search, **change):
        api("DELETE", "saved/searches/" + urllib.parse.quote(name), ok=(404,))
        form = {"name": name, "search": search, "is_scheduled": "1", "cron_schedule": "* * * * *", "dispatch.earliest_time": "-2m", "dispatch.latest_time": "now",
                "alert.track": "1", "alert_type": "number of events", "alert_comparator": "greater than", "alert_threshold": "0"}
        api("POST", "saved/searches", **{**form, **{k.replace("__", "."): v for k, v in change.items()}})

    return t, env, api, saved


def started(api, name):
    """Waits until Splunk runs a new search by its schedule. It can take minutes
    to notice one, and until then no alert can come."""
    for _ in range(100):
        if b"scheduler__" in api("GET", f"saved/searches/{urllib.parse.quote(name)}/history?output_mode=json"):
            return
        time.sleep(3)
    raise SystemExit(f"Splunk never ran {name}")


def splunk():
    t, env, api, saved = splunk_lab()
    api("DELETE", "admin/macros/pf_touch", ok=(404,))
    api("POST", "admin/macros", name="pf_touch", definition="type=EXECVE a0=touch")
    touch = "index=main `pf_touch` (a1=marker OR a2=marker)"
    saved("PF ok", touch)
    saved("PF table", touch + ' | eval who=host, what=a0." ".a1 | table who what')
    saved("PF groups", touch + " | stats count min(_time) as first by host a0 argc | where count>0")
    saved("PF count", touch + " | stats count | where count>0")
    saved("PF off", touch, disabled="1")
    saved("PF no schedule", touch, is_scheduled="0")
    saved("PF hidden", touch, alert__track="0")
    saved("PF query", "index=main type=EXECVE a0=touch a1=something-else")
    saved("PF field", "index=main type=EXECVE process_name=touch")
    saved("PF later step", touch + " | stats count by host a0 argc | where count>1000")
    saved("PF threshold", touch, alert_threshold="1000")
    saved("PF writes", touch + " | stats count by host a0 argc | outputlookup pf_lab.csv")
    saved("PF hourly", touch, cron_schedule="59 23 31 12 *")
    saved("PF custom", touch, alert_type="custom", alert_condition="search a1=nothing", alert_comparator="", alert_threshold="")
    saved("PF own time", touch + " earliest=-5m latest=now | stats count by host a0")
    for name in ("PF ok", "PF table", "PF groups", "PF own time"):
        started(api, name)
    names = ["PF ok", "PF table", "PF groups", "PF count", "PF none", "PF off", "PF no schedule", "PF hidden", "PF query", "PF field", "PF later step", "PF threshold", "PF writes", "PF hourly", "PF custom", "PF own time"]
    got = run(t, names, 75, env)
    judge("nothing broken", "detected", got["PF ok"])
    judge("rule that shows a table", "detected", got["PF table"])
    judge("rule that counts groups", "detected", got["PF groups"])
    judge("rule that only counts, cannot be traced", "inconclusive", got["PF count"])
    judge("rule does not exist", "rule-ready", got["PF none"], "no such rule")
    judge("rule switched off", "rule-ready", got["PF off"], "switched off")
    judge("rule has no schedule", "rule-ready", got["PF no schedule"], "no schedule")
    judge("alerts are not listed, cannot be seen", "inconclusive", got["PF hidden"])
    judge("wrong value in the search", "matched", got["PF query"], "does not find")
    judge("field has another name", "parsed", got["PF field"], "process_name")
    judge("a later step drops the event", "matched", got["PF later step"], "later step")
    judge("alert asks for more results", "matched", got["PF threshold"], "more than 1000")
    judge("rule writes a file, so it is not run", "inconclusive", got["PF writes"])
    judge("rule does not run in time", "alerted", got["PF hourly"])
    judge("alert has a condition of its own", "alerted", got["PF custom"])
    judge("rule names its own span of time", "detected", got["PF own time"])
    # Another program sets the alert off. The event of the test, of the same group
    # and the same minute, only arrives after that.
    log = "data/inputs/monitor/" + urllib.parse.quote("/host-audit/audit.log", safe="")
    saved("PF late", touch + " | stats count by host a0", dispatch__earliest_time="-1m@m", dispatch__latest_time="@m")
    started(api, "PF late")
    until = lambda second: time.sleep((second - time.time()) % 60)
    until(40)
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["touch", "marker"], cwd=tmp, check=True)
    until(50)
    again = threading.Timer(22, lambda: api("POST", log + "/enable"))
    again.start()
    try:
        api("POST", log + "/disable")
        time.sleep(2)
        judge("something else set the alert off, before the event arrived", "alerted", run(t, ["PF late"], 50, env)["PF late"])
    finally:
        again.join()
    try:
        api("POST", "data/inputs/monitor/" + urllib.parse.quote("/host-audit/audit.log", safe="") + "/disable")
        time.sleep(5)
        judge("events do not reach Splunk", "shipped", run(t, ["PF ok"], 8, env)["PF ok"])
    finally:
        api("POST", "data/inputs/monitor/" + urllib.parse.quote("/host-audit/audit.log", safe="") + "/enable")
    try:
        sh("auditctl", "-D")
        judge("sensor does not record", "recorded", run(t, ["PF ok"], 8, env)["PF ok"])
    finally:
        sh("auditctl", *AUDIT)
    judge("index that is not there", "inconclusive", run(t.replace("events_index: main", "events_index: nothing-here"), ["PF ok"], 5, env)["PF ok"])
    judge("wrong password", "inconclusive", run(t, ["PF ok"], 5, {"SPLUNK_PASSWORD": "wrong"})["PF ok"])


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("elastic", "wazuh", "splunk"):
        raise SystemExit(__doc__)
    {"elastic": elastic, "wazuh": wazuh, "splunk": splunk}[sys.argv[1]]()
    n = {v: sum(r[-1] == v for r in rows) for v in ("right", "narrowed", "wrong")}
    print(f"\n{len(rows)} attempts in {len({r[0] for r in rows})} situations: " + ", ".join(f"{c} {v}" for v, c in n.items()))
    (LAB / f"results-{sys.argv[1]}.json").write_text(json.dumps(
        [dict(zip(("situation", "variant", "expected", "answer", "suspects", "detail", "verdict"), r)) for r in rows], indent=1) + "\n")
    sys.exit(n["wrong"] > 0)
