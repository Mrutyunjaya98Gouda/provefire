#!/usr/bin/env python3
"""Runs approved drills from Atomic Red Team against the lab and checks the
alerts of Elastic and Wazuh. Needs lab/up.sh and root.

Usage: atomic.py DRILLS SCOPE OUT
  DRILLS  folder written by "provefire import-atomic"
  SCOPE   scope file that pins the sha256 of each drill that may run
  OUT     folder for the reports

The rules below were written for this lab. They show that an alert can be traced
from a real test, not that a company's rules would notice it. The commands run as
the user "nobody"."""
import hashlib, os, pathlib, shutil, ssl, subprocess, sys, time

import faults

# First part of the test's GUID, and the Elastic query that should notice it.
QUERIES = {
    "2a9b677d": "process.name:(who or w or users)",
    "e6f36545": "process.name:(id or groups)",
    "952931a4": "process.name:getent and process.args:group",
    "486e88ea": "process.name:hostname",
    "034fe21c": "process.name:(lsmod or kmod)",
    "d57dfc9e": "process.name:(lsmod or kmod)",
    "bcf05343": "process.name:(ss or lsof)",
    "f4b26bce": "process.name:systemctl",
    "23b91cd2": "process.name:(grep or egrep) and process.args:*auditbeat*",
    "7c86c55c": 'process.args:"/etc/login.defs"',
    "837d609b": "process.name:locale",
    "bf23c7dc": 'process.args:"/etc/shells"',
    "3a53734a": "process.name:uname",
    "fcbdd43f": "process.name:env",
    "361fe49d": "process.name:findmnt",
    "d2791d72": "process.name:netstat",
    "07ce871a": "process.name:localectl",
    "8f2a5d2b": 'process.name:ls and process.args:"/etc/init.d"',
    "13c0fef5": "process.name:find and process.args:*drivers*",
    "085fe567": 'process.args:"/etc/pam.d/common-password"',
    "3fb46e17": 'process.name:find and process.args:"-2000"',
    "8e36da01": 'process.name:find and process.args:"-4000"',
    "d87d3b94": "process.name:grep and process.args:pass",
    "b1251c35": 'process.name:cat and process.args:"/dev/null"',
    "47966a1d": "process.name:truncate",
    "b04ed73c": "process.name:seq",
    "4eafdb45": "process.name:whoami",
    "5bec4cc8": 'process.name:base64 and process.args:"-d"',
    "53b03a54": "process.name:hostname",
}
SUITE = """schema: 1
scope: {scope}
drills: [{drills}]
targets:
  - name: this-machine
    agent: [setpriv, --reuid=65534, --regid=65534, --groups=4, {tool}, agent, --allow-custom, --host-log, /var/log/audit/audit.log]
"""


def main(drills, scope, out):
    drills, scope, out = (pathlib.Path(p).resolve() for p in (drills, scope, out))
    ids = {p.stem: p.stem[-8:] for p in sorted(drills.glob("*.yaml"))}
    unknown = [i for i, g in ids.items() if g not in QUERIES]
    if unknown or not ids:
        raise SystemExit(f"no lab rule for {unknown or 'an empty folder'}")
    out.mkdir(exist_ok=True)
    tool = "/usr/local/bin/provefire"  # "nobody" cannot read a home folder
    shutil.copy(faults.TOOL, tool)
    for i, g in ids.items():
        faults.rule("pf-art-" + g, query=QUERIES[g])
    head = SUITE.format(scope=scope, drills=drills, tool=tool)
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(ssl.get_server_certificate(("127.0.0.1", 55000)))).hexdigest()
    suites = {
        "elastic": ("siem:" + (faults.LAB / "elastic.yaml").read_text().split("siem:")[1].split("wait:")[0], lambda g: "pf-art-" + g),
        "wazuh": ("siem:" + (faults.LAB / "wazuh.yaml").read_text().split("siem:")[1].split("wait:")[0].replace("@PIN@", pin), lambda g: "80792"),
    }
    env = {**os.environ, "ELASTIC_PASSWORD": faults.PASSWORD, "WAZUH_PASSWORD": "wazuh"}
    everything = ["-a", "always,exit", "-F", "arch=b64", "-S", "execve", "-F", "uid=65534", "-k", "audit-wazuh-c"]
    faults.sh("auditctl", *everything)
    codes = []
    try:
        time.sleep(6)
        for name, (siem, rule) in suites.items():
            p = out / f"{name}.yaml"
            p.write_text(head + siem + "wait: 40s\nchecks:\n" + "".join(f'  - {{drill: {i}, rule: "{rule(g)}"}}\n' for i, g in ids.items()))
            print(f"== {name}", flush=True)
            codes.append(subprocess.run([tool, "run", "-o", f"json={out}/{name}.json", "-o", f"html={out}/{name}.html", p],
                                        env=env, stderr=subprocess.DEVNULL, check=False).returncode)
    finally:
        faults.sh("auditctl", "-d", *everything[1:])
    return max(codes)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit(__doc__)
    sys.exit(main(*sys.argv[1:]))
