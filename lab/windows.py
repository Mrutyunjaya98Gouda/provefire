#!/usr/bin/env python3
"""Builds a real alert pipeline on one Windows computer and breaks it on purpose:
Sysmon, the Windows event log, Winlogbeat, Elasticsearch, Kibana, one rule. It
changes the computer, so use one that you can throw away. Needs an
administrator. The downloads come from Elastic. Sysmon is a part of Windows Server 2025
and is switched on.
Usage: windows.py DOWNLOADS [APPROVED_DRILLS]"""
import concurrent.futures, hashlib, json, os, pathlib, secrets, socket, subprocess, sys, time, urllib.request

LAB = pathlib.Path(__file__).resolve().parent
TOOL = LAB.parent / "provefire.exe"
VERSION = "9.2.3"
SITE = "https://artifacts.elastic.co/downloads/"
CHANNEL = "Microsoft-Windows-Sysmon/Operational"
PLACEHOLDER = r"""schema: 1
id: placeholder-windows
name: Write a marker file
platform: windows
techniques: [T1059]
tactic: execution
risk: workspace
why: A placeholder that tests ProveFire itself. It is not an attack.
safe: Writes one empty file into its own folder, which is removed afterwards.
attack:
  - {id: plain, change: none, run: [cmd.exe, /c, copy nul marker]}
lookalike:
  - {id: other-file, run: [cmd.exe, /c, copy nul notes]}
"""
# Everything is recorded, except what this lab does all the time itself.
SYSMON = """<Sysmon schemaversion="4.50"><EventFiltering>
<ProcessCreate onmatch="exclude"/><NetworkConnect onmatch="include"><Image condition="contains">ProveFire</Image></NetworkConnect>
<FileCreate onmatch="include"><TargetFilename condition="contains">ProveFire</TargetFilename></FileCreate>
<FileDeleteDetected onmatch="include"><TargetFilename condition="contains">ProveFire</TargetFilename></FileDeleteDetected>
</EventFiltering></Sysmon>"""


def sh(*a, check=True, **k):
    p = subprocess.run(a, capture_output=True, text=True, errors="replace", check=False, **k)
    if check and p.returncode:
        raise SystemExit(f"{a[0]} ended with {p.returncode}: {p.stdout[-1500:]} {p.stderr[-1500:]}")
    return p


def fetch(url, folder):
    to = folder / url.rsplit("/", 1)[1]
    urllib.request.urlretrieve(url, to)
    if url.startswith(SITE):
        want = urllib.request.urlopen(url + ".sha512").read().split()[0].decode()
        with open(to, "rb") as f:
            if hashlib.file_digest(f, "sha512").hexdigest() != want:
                raise SystemExit(f"{to.name} is not the file that Elastic names")
    sh(r"C:\Windows\System32\tar.exe", "-xf", str(to), "-C", str(folder))
    to.unlink()


def until(what, seconds, f):
    end = time.time() + seconds
    while time.time() < end:
        try:
            if f():
                print(f"{time.strftime('%X')} {what}", flush=True)
                return
        except (OSError, SystemExit):
            pass
        time.sleep(2)
    raise SystemExit(f"not ready: {what}")


def sysmon(folder):
    """Switches on the Sysmon that Windows Server 2025 and Windows 11 bring."""
    config = folder / "sysmon.xml"
    config.write_text(SYSMON)
    sh("powershell", "-NoProfile", "-Command", "Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -All -NoRestart; exit 0")
    exe = pathlib.Path(os.environ["SystemRoot"], "System32", "Sysmon.exe")
    for _ in range(3):
        p = sh(str(exe), "-accepteula", "-i", str(config))
        print(p.stdout[-600:], sh("sc.exe", "query", "Sysmon", check=False).stdout, flush=True)
        if connections(folder):
            return
        print("Sysmon runs, but records no connections. It is installed again", flush=True)
        sh(str(exe), "-u", "force", check=False)
        time.sleep(5)
    raise SystemExit("Sysmon records no connections")


def connections(folder):
    """Tells whether Sysmon records a connection. On one of the machines of GitHub
    it did not, and wrote everything else down."""
    for i in range(3):
        token = "pf" + secrets.token_hex(8)
        work = folder / "ProveFire" / token
        work.mkdir(parents=True)
        subprocess.run([str(TOOL), "activity", "network"], cwd=work, env={**os.environ, "PROVEFIRE_TOKEN": token}, check=True)
        time.sleep(10)
        if token in sh("wevtutil", "qe", CHANNEL, "/q:*[System[(EventID=3)]]", "/rd:true", "/c:50", "/f:xml").stdout:
            return True
    return False


def configure(config, programs):
    """Gives Sysmon other settings, and waits until they count. It can still record
    a program that starts right after the command has ended."""
    sh(str(pathlib.Path(os.environ["SystemRoot"], "System32", "Sysmon.exe")), "-c", str(config))
    agreed = 0
    for _ in range(20):
        mark = "lab" + secrets.token_hex(8)
        sh("cmd.exe", "/c", "rem", mark)
        time.sleep(2)
        seen = mark in sh("wevtutil.exe", "qe", "Microsoft-Windows-Sysmon/Operational", "/q:*[System[(EventID=1)]]", "/c:200", "/rd:true", "/f:text").stdout
        agreed = agreed + 1 if seen == programs else 0
        if agreed == 2:
            return
    raise SystemExit("Sysmon does not follow its new settings")


def up(folder):
    names = [f"elasticsearch/elasticsearch-{VERSION}", f"kibana/kibana-{VERSION}", f"beats/winlogbeat/winlogbeat-{VERSION}"]
    with concurrent.futures.ThreadPoolExecutor() as pool:
        jobs = [pool.submit(fetch, f"{SITE}{n}-windows-x86_64.zip", folder) for n in names] + [pool.submit(sysmon, folder)]
        for j in jobs:
            j.result()
    print(time.strftime("%X"), "downloaded", flush=True)
    es, kibana, beat = folder / f"elasticsearch-{VERSION}", folder / f"kibana-{VERSION}", folder / f"winlogbeat-{VERSION}-windows-x86_64"
    password, other, key = (secrets.token_hex(16) for _ in range(3))
    (LAB / ".env").write_text(f"ELASTIC_PASSWORD={password}\n")
    import faults  # it reads the password
    (es / "config" / "elasticsearch.yml").write_text("discovery.type: single-node\nxpack.security.enabled: true\nxpack.security.autoconfiguration.enabled: false\nxpack.ml.enabled: false\n")
    (es / "config" / "jvm.options.d" / "lab.options").write_text("-Xms1g\n-Xmx1g\n")
    env = {k: v for k, v in os.environ.items() if k not in ("JAVA_HOME", "ES_HOME")}
    sh(str(es / "bin" / "elasticsearch-keystore.bat"), "create", env=env)
    sh(str(es / "bin" / "elasticsearch-keystore.bat"), "add", "-x", "bootstrap.password", input=password, env=env)
    subprocess.Popen([str(es / "bin" / "elasticsearch.bat")], env=env, stdout=open(folder / "es.log", "w"), stderr=subprocess.STDOUT)
    until("Elasticsearch answers", 180, lambda: faults.call("GET", faults.ES + "/_cluster/health?wait_for_status=yellow&timeout=5s"))
    faults.call("POST", faults.ES + "/_security/user/kibana_system/_password", {"password": other})
    (kibana / "config" / "kibana.yml").write_text(
        f"server.host: 127.0.0.1\nelasticsearch.hosts: ['http://127.0.0.1:9200']\nelasticsearch.username: kibana_system\nelasticsearch.password: '{other}'\n"
        "telemetry.optIn: false\ntelemetry.enabled: false\nxpack.fleet.enabled: true\n"
        + "".join(f"xpack.{n}.encryptionKey: {key}\n" for n in ("encryptedSavedObjects", "security", "reporting")))
    subprocess.Popen([str(kibana / "bin" / "kibana.bat")], env=env, stdout=open(folder / "kibana.log", "w"), stderr=subprocess.STDOUT)
    config = beat / "winlogbeat.yml"
    config.write_text(f"""winlogbeat.event_logs:
  - {{name: {CHANNEL}}}
output.elasticsearch:
  hosts: ['http://127.0.0.1:9200']
  username: elastic
  password: '{password}'
  pipeline: winlogbeat-%{{[agent.version]}}-routing
setup.template.settings: {{index.number_of_replicas: 0}}
queue.mem.flush.timeout: 1s
""")
    exe = str(beat / "winlogbeat.exe")
    base = ["-c", str(config), "--path.home", str(beat), "--path.data", str(folder / "beat-data"), "--path.logs", str(folder / "beat-logs")]
    sh(exe, "setup", "--index-management", "--pipelines", *base)
    sh("sc.exe", "create", "winlogbeat", "start=", "auto", "binPath=", subprocess.list2cmdline([exe, "--environment=windows_service", *base]))
    sh("sc.exe", "start", "winlogbeat")
    until("events arrive", 180, lambda: faults.call("GET", faults.ES + "/winlogbeat-*/_count?q=event.code:1").get("count", 0) > 0)
    until("Kibana is ready", 600, lambda: faults.call("GET", faults.KB + "/api/status").get("status", {}).get("overall", {}).get("level") == "available")
    return faults


def service(name, action, state):
    sh("sc.exe", action, name, check=False)
    until(f"{name}: {state}", 60, lambda: state in sh("sc.exe", "query", name).stdout)


class Suite:
    """One folder with a permission, drills and a suite, as a person would have."""

    def __init__(self, folder, password, drills):
        self.folder, self.env = folder, {**os.environ, "ELASTIC_PASSWORD": password}
        (folder / "drills").mkdir(parents=True)
        pins = []
        for name, data in drills.items():
            (folder / "drills" / f"{name}.yaml").write_bytes(data)
            pins.append(f"  - {{id: {name}, sha256: {hashlib.sha256(data).hexdigest()}}}\n")
        self.host = socket.gethostname()
        (folder / "scope.yaml").write_text("schema: 1\nowner: The person who runs this lab\napproved_by: The person who runs this lab\napproved: 2026-12-23\nexpires: 2027-12-23\n"
                                           f"hosts: [{{hostname: {self.host}}}]\nrisk: [read-only, workspace]\ndrills:\n" + "".join(pins))

    def run(self, command, checks, wait=25):
        text = ("schema: 1\nscope: scope.yaml\ndrills: [drills]\n"
                f"targets:\n  - {{name: {self.host}, system: windows, host_log: {CHANNEL}, sensors: [sysmon, winlogbeat, eventlog]}}\n"
                "siem:\n  elastic:\n    elasticsearch: http://127.0.0.1:9200\n    kibana: http://127.0.0.1:5601\n    events_index: winlogbeat-*\n    user: elastic\n    password_env: ELASTIC_PASSWORD\n"
                f"wait: {wait}s\nchecks:\n" + "".join(f"  - {{drill: {d}, rule: {r}}}\n" for d, r in checks))
        (self.folder / "suite.yaml").write_text(text)
        out = self.folder / "result.json"
        out.unlink(missing_ok=True)
        p = sh(str(TOOL), command, *(["-json", str(out)] if command == "blind-spots" else ["-o", f"json={out}"]), str(self.folder / "suite.yaml"), env=self.env, check=False)
        if not out.exists():
            raise SystemExit(p.stdout + p.stderr)
        return json.loads(out.read_text(encoding="utf-8"))


rows = []


def expect(situation, want, got, detail):
    rows.append(dict(situation=situation, expected=want, answer=got, detail=detail, right=want == got))
    print(f"{'right' if want == got else 'WRONG'}  {situation}: {got}. {detail[:300]}", flush=True)


def one(suite, situation, want, rule, status=None):
    for r in suite.run("run", [("placeholder-windows", rule)])["results"]:
        cause = r.get("diagnosis", {}).get("cause") or r["status"]
        if r.get("lookalike"):
            if situation == "nothing broken":
                expect("look-alike", "quiet", r["status"], r.get("note") or "")
        else:
            expect(situation, want, cause, json.dumps(r.get("chain")))
            if not r["attempt"]["cleanup"]["ok"]:
                raise SystemExit(f"not clean: {r['attempt']['cleanup']}")


def main(folder, approved=None):
    folder = pathlib.Path(folder).resolve()
    folder.mkdir(exist_ok=True)
    faults = up(folder)
    lab_rule = lambda i, **k: faults.rule(i, **{**dict(index=["winlogbeat-*"], query='process.name:"cmd.exe" and process.command_line:*marker*', interval="5s"), **k})
    suite = Suite(folder / "suite", faults.PASSWORD, {"placeholder-windows": PLACEHOLDER.encode()})
    lab_rule("pf-ok")
    lab_rule("pf-off", enabled=False)
    lab_rule("pf-query", query='process.name:"cmd.exe" and process.command_line:*something-else*')
    one(suite, "nothing broken", "detected", "pf-ok")
    one(suite, "rule switched off", "rule-ready", "pf-off")
    one(suite, "wrong value in the query", "matched", "pf-query")
    look = suite.run("blind-spots", [("placeholder-windows", "pf-ok")])["machines"][0]
    expect("blind spots, nothing broken", "watching", look["state"], look["detail"] + " " + json.dumps([(k["kind"], k["state"], k.get("detail")) for k in look["kinds"]]))
    service("winlogbeat", "stop", "STOPPED")
    one(suite, "Winlogbeat stopped", "shipped", "pf-ok")
    look = suite.run("blind-spots", [("placeholder-windows", "pf-ok")])["machines"][0]
    expect("blind spots, Winlogbeat stopped", "stopped", look["state"], look["detail"])
    service("winlogbeat", "start", "RUNNING")
    # Without programs, the new file still arrives, but has no command line.
    blind = folder / "blind.xml"
    text = SYSMON.replace('<ProcessCreate onmatch="exclude"/>', '<ProcessCreate onmatch="include"/>')
    blind.write_text(text.replace("ProveFire</TargetFilename>", "nothing-has-this-name</TargetFilename>"))
    configure(blind, programs=False)
    one(suite, "Sysmon leaves out programs and files", "recorded", "pf-ok")
    blind.write_text(text)
    configure(blind, programs=False)
    one(suite, "Sysmon leaves out programs", "parsed", "pf-ok")
    look = suite.run("blind-spots", [("placeholder-windows", "pf-ok")])["machines"][0]
    expect("blind spots, Sysmon leaves out programs", "partly", look["state"], look["detail"])
    configure(folder / "sysmon.xml", programs=True)
    one(suite, "everything works again", "detected", "pf-ok")
    if approved:
        packs(folder, faults, lab_rule, pathlib.Path(approved))
    (LAB / "results-windows.json").write_text(json.dumps(rows, indent=1) + "\n")
    return any(not r["right"] for r in rows)


def packs(folder, faults, lab_rule, approved):
    """Runs the tests in a folder. The rule notices every program that a test of
    ProveFire starts, so this shows that the tests work and can be traced, and
    says nothing about real rules."""
    lab_rule("pf-any", query="process.working_directory:*ProveFire*", max_signals=1000)
    drills = {p.stem: p.read_bytes() for p in sorted(approved.rglob("*.yaml"))}
    rep = Suite(folder / "packs", faults.PASSWORD, drills).run("run", [(d, "pf-any") for d in drills], wait=60)
    (LAB / "results-windows-packs.json").write_text(json.dumps([dict(id=r["drill"], name=r["name"], status=r["status"], exit=r["attempt"]["exit"], outcome=r["attempt"]["outcome"], reason=r["attempt"].get("reason"),
        printed=r["attempt"]["printed_bytes"], programs=r.get("programs"), cleaned=r["attempt"]["cleanup"]["ok"], chain=r.get("chain")) for r in rep["results"]], indent=1) + "\n")
    for r in rep["results"]:
        print(r["status"], r["drill"], r["attempt"]["outcome"], r["attempt"]["exit"], r["attempt"]["printed_bytes"], r.get("programs"), r["attempt"]["cleanup"]["ok"], flush=True)


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        raise SystemExit(__doc__)
    sys.exit(main(*sys.argv[1:]))
