"""Counts how Sysmon names the program behind a connection: when it ends at once, and when it stays for 3 seconds."""
import os, pathlib, re, secrets, subprocess, sys, time
W = pathlib.Path("D:/probe"); W.mkdir()
(W / "all.xml").write_text('<Sysmon schemaversion="4.50"><EventFiltering><ProcessCreate onmatch="exclude"/><NetworkConnect onmatch="exclude"/></EventFiltering></Sysmon>')
def sh(*a): return subprocess.run(a, capture_output=True, text=True, errors="replace")
sh("powershell", "-NoProfile", "-Command", "Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -All -NoRestart; exit 0")
S = r"C:\Windows\System32\Sysmon.exe"
print(sh(S, "-accepteula", "-i", str(W / "all.xml")).stdout[-300:])
time.sleep(5)
for tool in sys.argv[1:]:
    named = other = none = 0
    for i in range(20):
        token = "pf" + secrets.token_hex(8); d = W / token; d.mkdir()
        t = time.monotonic()
        # The address belongs to the token, so it is known also when the name is missing.
        p = subprocess.run([tool, "activity", "network"], cwd=d, env={**os.environ, "PROVEFIRE_TOKEN": token}, capture_output=True, text=True)
        if p.returncode: print(p.stderr)
        time.sleep(4)
        text = sh("wevtutil", "qe", "Microsoft-Windows-Sysmon/Operational", "/q:*[System[(EventID=3)]]", "/rd:true", "/c:80", "/f:xml").stdout
        events = re.findall(r"<Event .*?</Event>", text, re.S)
        mine = [e for e in events if token in e]
        if mine: named += 1
        else:
            loop = [e for e in events if re.search(r"DestinationIp'>127\.(?!0\.0\.1<)", e)]
            new = [e for e in loop if "unknown process" in e]
            other += bool(new); none += not new
            if i < 4 and loop: print(re.sub(r"\s+", " ", loop[0])[-900:])
    print("PROBE", tool, "named", named, "unnamed in the log", other, "nothing", none, flush=True)
