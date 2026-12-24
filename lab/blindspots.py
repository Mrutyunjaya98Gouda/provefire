#!/usr/bin/env python3
"""Silences the sensors of the lab on purpose, one fault at a time, and counts
how often "provefire blind-spots" gives the right answer. Needs lab/up.sh and
root, and replaces the audit rules of this machine. Uses only the standard
library. Splunk needs lab/splunk.sh instead.
Usage: blindspots.py elastic|wazuh|splunk"""
import json, os, pathlib, signal, ssl, hashlib, subprocess, sys, tempfile, threading, time, urllib.parse
from faults import PASSWORD, splunk_lab

LAB = pathlib.Path(__file__).resolve().parent
TOOL = LAB.parent / "provefire"
LOG = "/var/log/audit/audit.log"
KINDS = ("program", "file", "system-file", "network")
RULES = {  # what a careful administrator would record
    "program": "-a always,exit -F arch=b64 -S execve -k watch-program",
    "file": "-a always,exit -F arch=b64 -S open,openat,creat -F dir=/tmp -F perm=w -k watch-file",
    "system-file": "-w /etc/cron.d -p wa -k watch-system-file",
    "network": "-a always,exit -F arch=b64 -S connect -k watch-network"}
LAB_RULE = "-a always,exit -F arch=b64 -S execve -F exe=/usr/bin/touch -k audit-wazuh-c"
CONFIG = LAB / "auditbeat.yml"
BROKEN_WAY = "the way from there"
NOT_BACK = "the agent of Wazuh did not come back"
rows = []


def sh(*a, check=True):
    return subprocess.run(a, check=check, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True).stdout


def rules(*kinds):
    sh("auditctl", "-D")
    for k in kinds:
        sh("auditctl", *RULES[k].split())


def look(suite, env, wait=10, host_log=True, scope=None, sensors=(), prefix=()):
    """Runs one check and returns the answer for the machine."""
    with tempfile.TemporaryDirectory() as tmp:
        scope = scope or "risk: [read-only, workspace, system-file]\nallow_root: true"
        s = (LAB / "scope.yaml").read_text().replace("risk: [workspace]", scope)
        pathlib.Path(tmp, "scope.yaml").write_text(s)
        target = {"name": "this-machine", "sensors": list(sensors)}
        if prefix:
            target["agent"] = [*prefix, str(TOOL), "agent"] + (["--host-log", LOG] if host_log else [])
        elif host_log:
            target["host_log"] = LOG
        text = "schema: 1\nscope: scope.yaml\ntargets: [" + json.dumps(target) + "]\nsiem:" + suite.split("siem:")[1].split("wait:")[0] + f"wait: {wait}s\n"
        p = pathlib.Path(tmp, "suite.yaml")
        p.write_text(text)
        done = subprocess.run([TOOL, "blind-spots", "-json", f"{tmp}/r.json", p], env={**os.environ, **env}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if not pathlib.Path(tmp, "r.json").exists():
            raise SystemExit(done.stderr)
        return {**json.loads(pathlib.Path(tmp, "r.json").read_text())["machines"][0], "exit": done.returncode}


def judge(fault, want, got, says="", code=None, **kinds):
    """want is the state of the machine. kinds are the expected states of single
    kinds, and all others must be "seen"."""
    states = {k["kind"].replace("-", "_"): k["state"] for k in got["kinds"]}
    expected = {k.replace("-", "_"): "seen" for k in KINDS} | kinds
    code = {"watching": 0, "unknown": 3}.get(want, 1) if code is None else code
    right = got["state"] == want and says in got["detail"] and states == expected and got["exit"] == code
    rows.append(dict(situation=fault, expected=want, answer=got["state"], detail=got["detail"], kinds=states, exit=got["exit"], right=right))
    print(f"{'right' if right else 'WRONG'}  {fault}: {got['state']}. {got['detail'][:230]}" + ("" if right else f" {states} exit {got['exit']}, expected {want} {expected} {code}"), flush=True)


NONE = dict(program="unseen", file="unseen", system_file="unseen", network="unseen")
LOST = dict(program="lost", file="lost", system_file="lost", network="lost")


def pid_of(name):
    return int(sh("pgrep", "-o", "-x", name).split()[0])


def elastic():
    env = {"ELASTIC_PASSWORD": PASSWORD}
    t = (LAB / "elastic.yaml").read_text()
    expect = ["auditd", "auditbeat"]
    rules(*KINDS)
    judge("nothing broken", "watching", look(t, env, sensors=expect))
    judge("nothing broken, no expected sensors named", "watching", look(t, env))
    for k in KINDS:
        rules(*[x for x in KINDS if x != k])
        judge(f"settings leave out: {k}", "partly", look(t, env, sensors=expect), **{k.replace("-", "_"): "unseen"})
    rules("program", "file", "system-file")
    judge("settings leave out network, machine's log not readable", "unknown", look(t, env, host_log=False), network="unknown")
    rules()
    judge("no rules at all", "silent", look(t, env, sensors=expect), "it has no rules", **NONE)
    rules(*KINDS)
    try:
        sh("docker", "pause", "pf-auditbeat")
        judge("shipper paused", "stopped", look(t, env, sensors=expect), "paused", **LOST)
        judge("shipper paused, not named in the settings", "stopped", look(t, env), "paused", **LOST)
    finally:
        sh("docker", "unpause", "pf-auditbeat")
    try:
        sh("docker", "stop", "pf-auditbeat")
        judge("shipper stopped", "stopped", look(t, env, sensors=expect), "Auditbeat: it does not run", **LOST)
        judge("shipper stopped, not named in the settings", "silent", look(t, env), BROKEN_WAY, **LOST)
    finally:
        sh("docker", "start", "pf-auditbeat")
        time.sleep(12)
    config = CONFIG.read_text()
    try:
        CONFIG.write_text(config.replace("127.0.0.1:9200", "127.0.0.1:9"))
        sh("docker", "restart", "pf-auditbeat")
        time.sleep(4)
        judge("shipper runs, but cannot reach the SIEM", "silent", look(t, env, sensors=expect), BROKEN_WAY, **LOST)
        CONFIG.write_text(config.replace("processors:\n", 'processors:\n  - drop_event.when.contains.tags: "watch-file"\n'))
        sh("docker", "restart", "pf-auditbeat")
        time.sleep(12)
        judge("shipper drops one kind on purpose", "partly", look(t, env, sensors=expect), file="lost")
    finally:
        CONFIG.write_text(config)
        sh("docker", "restart", "pf-auditbeat")
        time.sleep(12)
    rules("program", "network")
    sh("auditctl", *"-a always,exit -F arch=b64 -S unlink,unlinkat -k gone".split())
    judge("only the removal of files is recorded", "partly", look(t, env, sensors=expect), file="unseen", system_file="unseen")
    rules("program", "file", "system-file")
    sh("auditctl", *"-a always,exit -F arch=b64 -S bind,listen,accept4 -k listens".split())
    judge("only programs that wait for a connection are recorded", "partly", look(t, env, sensors=expect), network="unseen")
    rules(*KINDS)
    try:
        os.kill(pid_of("auditd"), signal.SIGSTOP)
        threading.Timer(3, os.kill, (pid_of("auditd"), signal.SIGCONT)).start()
        rules("program", "network", "system-file")  # makes the check wait
        judge("auditd paused at the start, works again before the end", "partly", look(t, env, sensors=expect), "did not work at the start", file="unseen")
    finally:
        os.kill(pid_of("auditd"), signal.SIGCONT)
        rules(*KINDS)
    try:
        threading.Timer(4, sh, ("docker", "stop", "-t", "0", "pf-auditbeat")).start()
        rules("program", "network", "system-file")
        judge("shipper ends while the check waits", "stopped", look(t, env), "Auditbeat: it ended during this check", file="unseen")
    finally:
        rules(*KINDS)
        sh("docker", "start", "pf-auditbeat")
        time.sleep(12)
    try:
        sh("auditctl", "-e", "0")
        judge("recording in the kernel switched off", "stopped", look(t, env, sensors=expect), "switched off", **NONE)
    finally:
        sh("auditctl", "-e", "1")
    try:
        sh("pkill", "-TERM", "-x", "auditd")
        time.sleep(1)
        # Auditbeat listens to the kernel itself, so the SIEM still gets everything.
        judge("auditd stopped, another sensor still works", "stopped", look(t, env, sensors=expect), "Linux audit: ")  # with systemd the reason has other words
    finally:
        sh("auditctl", "-e", "1")
        sh("auditd", "-s", "nochange")
        time.sleep(1)
    try:
        os.kill(pid_of("auditd"), signal.SIGSTOP)
        judge("auditd paused", "stopped", look(t, env, sensors=expect, wait=8), "Linux audit: auditd is there, but it is paused")
    finally:
        os.kill(pid_of("auditd"), signal.SIGCONT)
    judge("SIEM refuses the login", "unknown", look(t, {"ELASTIC_PASSWORD": "wrong"}, wait=3), **dict.fromkeys(NONE, "unknown"))
    judge("permission covers reading only", "watching", look(t, env, scope="risk: [read-only]"), file="not-permitted", system_file="not-permitted")
    judge("a sensor that is expected and unknown to ProveFire", "stopped", look(t, env, sensors=["my-sensor"]), "my-sensor")
    nobody = ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups"]
    judge("account without rights", "unknown", look(t, env, prefix=nobody, host_log=False), system_file="unknown")


def forget():
    """Removes the agent, also from the manager, which refuses a second one with
    the same name."""
    sh("docker", "rm", "-f", "pf-wazuh-agent", check=False)
    for l in sh("docker", "exec", "pf-wazuh", "/var/ossec/bin/manage_agents", "-l", check=False).splitlines():
        if f"Name: {os.uname().nodename}," in l:
            sh("docker", "exec", "pf-wazuh", "/var/ossec/bin/manage_agents", "-r", l.split("ID: ")[1].split(",")[0], check=False)


def wazuh():
    env = {"WAZUH_PASSWORD": "wazuh"}  # the documented default of the test image
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(ssl.get_server_certificate(("127.0.0.1", 55000)))).hexdigest()
    t = (LAB / "wazuh.yaml").read_text().replace("@PIN@", pin)
    # A real agent of Wazuh watches this machine, instead of the manager itself.
    sh("docker", "exec", "pf-wazuh", "pkill", "wazuh-logcollec", check=False)
    forget()
    sh("docker", "run", "-d", "--name", "pf-wazuh-agent", "--network", "provefire-lab", "-v", "/var/log/audit:/host-audit:ro",
       "-e", "WAZUH_MANAGER_SERVER=pf-wazuh", "-e", "WAZUH_AGENT_NAME=" + os.uname().nodename, "wazuh/wazuh-agent:" + os.environ.get("WAZUH_VERSION", "4.14.1"))
    inside = ("docker", "exec", "pf-wazuh-agent")
    add = "<ossec_config><localfile><log_format>audit</log_format><location>/host-audit/audit.log</location></localfile></ossec_config>"
    ready = lambda: "active" in sh("docker", "exec", "pf-wazuh", "/var/ossec/bin/agent_control", "-l", check=False).lower().split("name: " + os.uname().nodename.lower())[-1].split("\n")[0]
    def connected(what):
        for _ in range(60):
            if ready():
                return
            time.sleep(2)
        raise SystemExit(what)
    connected("the agent of Wazuh did not connect")
    try:
        sh(*inside, "sh", "-c", f"echo '{add}' >> /var/ossec/etc/ossec.conf && /var/ossec/bin/wazuh-control restart >/dev/null 2>&1")
        time.sleep(10)
        connected(NOT_BACK)
        expect = ["wazuh-agent"]
        rules(*KINDS)
        judge("nothing broken", "watching", look(t, env, sensors=expect, wait=25))
        for k in ("file", "network"):
            rules(*[x for x in KINDS if x != k])
            judge(f"settings leave out: {k}", "partly", look(t, env, sensors=expect), **{k: "unseen"})
        rules(*KINDS)
        try:
            sh(*inside, "pkill", "-STOP", "wazuh-logcollec")
            judge("log reader of the agent paused", "stopped", look(t, env), "wazuh-logcollector is there, but it is paused", **LOST)
        finally:
            sh(*inside, "pkill", "-CONT", "wazuh-logcollec")
            time.sleep(6)
        no_archive = "\n".join(l for l in t.splitlines() if "archives:" not in l) + "\n"
        judge("nothing broken, no archive to look into", "unknown", look(no_archive, env, sensors=expect), **dict.fromkeys(NONE, "unknown"))
        conf = "/var/ossec/etc/ossec.conf"
        sh(*inside, "sh", "-c", f"cp {conf} /tmp/conf && sed -i 's#/host-audit/audit.log#/host-audit/other.log#' {conf} && /var/ossec/bin/wazuh-control restart >/dev/null 2>&1")
        time.sleep(10)
        connected(NOT_BACK)
        judge("agent reads the wrong file", "silent", look(t, env, sensors=expect), BROKEN_WAY, **LOST)
        sh(*inside, "sh", "-c", f"cp /tmp/conf {conf} && /var/ossec/bin/wazuh-control restart >/dev/null 2>&1")
        time.sleep(10)
        connected(NOT_BACK)
        sh(*inside, "pkill", "wazuh-logcollec")
        time.sleep(1)
        judge("log reader of the agent ended", "stopped", look(t, env), "its part wazuh-logcollector does not run", **LOST)
        sh("docker", "stop", "pf-wazuh-agent")
        judge("agent stopped", "stopped", look(t, env, sensors=expect), "Wazuh agent: it does not run", **LOST)
        judge("agent stopped, not named, no archive", "silent", look(no_archive, env), "disconnected", **dict.fromkeys(NONE, "unknown"))
    finally:
        forget()
        sh("docker", "exec", "pf-wazuh", "sh", "-c", "/var/ossec/bin/wazuh-control restart >/dev/null 2>&1", check=False)


def splunk():
    t, env, api, _ = splunk_lab()
    log = "data/inputs/monitor/" + urllib.parse.quote("/host-audit/audit.log", safe="")
    rules(*KINDS)
    judge("nothing broken", "watching", look(t, env, sensors=["auditd"]))
    for k in KINDS:
        rules(*[x for x in KINDS if x != k])
        judge(f"settings leave out: {k}", "partly", look(t, env, sensors=["auditd"]), **{k.replace("-", "_"): "unseen"})
    rules()
    judge("no rules at all", "silent", look(t, env, sensors=["auditd"]), "it has no rules", **NONE)
    rules(*KINDS)
    try:
        api("POST", log + "/disable")
        time.sleep(5)
        judge("Splunk does not read the log any more", "silent", look(t, env), BROKEN_WAY, **LOST)
    finally:
        api("POST", log + "/enable")
    judge("Splunk may not be asked", "unknown", look(t, {"SPLUNK_PASSWORD": "wrong"}), **dict.fromkeys(NONE, "unknown"))


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("elastic", "wazuh", "splunk"):
        raise SystemExit(__doc__)
    try:
        {"elastic": elastic, "wazuh": wazuh, "splunk": splunk}[sys.argv[1]]()
    finally:
        rules()
        sh("auditctl", *LAB_RULE.split())
    wrong = sum(not r["right"] for r in rows)
    print(f"\n{len(rows)} situations: {len(rows) - wrong} right, {wrong} wrong")
    (LAB / f"results-blindspots-{sys.argv[1]}.json").write_text(json.dumps(rows, indent=1) + "\n")
    sys.exit(wrong > 0)
