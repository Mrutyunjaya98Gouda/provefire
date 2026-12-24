"""Counts how Sysmon names the program behind a connection: when it ends at once, and when it stays for 3 seconds."""
import os, pathlib, re, secrets, subprocess, sys, time
W = pathlib.Path("D:/probe"); W.mkdir()
(W / "all.xml").write_text('<Sysmon schemaversion="4.50"><EventFiltering><ProcessCreate onmatch="exclude"/><NetworkConnect onmatch="exclude"/></EventFiltering></Sysmon>')
def sh(*a): return subprocess.run(a, capture_output=True, text=True, errors="replace")
sh("powershell", "-NoProfile", "-Command", "Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -All -NoRestart; exit 0")
S = r"C:\Windows\System32\Sysmon.exe"
print(sh(S, "-accepteula", "-i", str(W / "all.xml")).stdout[-300:])
time.sleep(5)
import shutil
def attempt(tool, delete):
    token = "pf" + secrets.token_hex(8); d = W / token; d.mkdir()
    p = subprocess.run([tool, "activity", "network"], cwd=d, env={**os.environ, "PROVEFIRE_TOKEN": token}, capture_output=True, text=True)
    if p.returncode: print(p.stderr)
    if delete: shutil.rmtree(d, ignore_errors=True)
    return token
if __name__ == "__main__":
    quick, stays = sys.argv[1:]
    loads = []
    for load in (False, True):
        if load:
            loads = [subprocess.Popen([sys.executable, '-c', 'while True: pass']) for _ in range(2 * os.cpu_count())]
        for label, tool, delete in (("quick", quick, False), ("quick+deleted", quick, True), ("stays+deleted", stays, True)):
            tokens = [attempt(tool, delete) for _ in range(10)]
            time.sleep(8)
            text = sh("wevtutil", "qe", "Microsoft-Windows-Sysmon/Operational", "/q:*[System[(EventID=3)]]", "/rd:true", "/c:400", "/f:xml").stdout
            events = re.findall(r"<Event .*?</Event>", text, re.S)
            named = sum(any(t in e for e in events) for t in tokens)
            unknown = sum("unknown process" in e for e in events)
            print("PROBE", "busy" if load else "idle", label, "named", named, "of", len(tokens), "- all events", len(events), "unknown process", unknown, flush=True)
    for x in loads: x.terminate()
