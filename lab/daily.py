#!/usr/bin/env python3
"""Lets systemd start the daily check of a real alarm system, and looks at the
mail that a person would get. Needs lab/up.sh and a machine with systemd, on
which it plans the check for a moment. Usage: sudo daily.py"""
import base64, email, json, os, pathlib, shutil, socketserver, subprocess, sys, threading, time
from faults import LAB, PASSWORD, TOOL, pipeline, rule

HOME = pathlib.Path("/etc/provefire-lab")
PROGRAM, PORT = HOME / "provefire", 2525
mails = []


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True


class Mail(socketserver.StreamRequestHandler):
    def handle(self):
        say = lambda s: self.wfile.write(s.encode() + b"\r\n")
        say("220 lab")
        while line := self.rfile.readline().decode().strip().upper():
            if line == "DATA":
                say("354 go")
                data = b""
                while (l := self.rfile.readline()) != b".\r\n":
                    data += l
                mails.append(email.message_from_bytes(data))
            say("221 bye" if line == "QUIT" else "250 ok")
            if line == "QUIT":
                return


def tool(*args, code=0):
    p = subprocess.run([PROGRAM, *args], env={**os.environ, "ELASTIC_PASSWORD": PASSWORD}, capture_output=True, text=True)
    print("$ provefire", *args, "\n" + p.stdout + p.stderr, flush=True)
    if p.returncode != code:
        raise SystemExit(f"ended with {p.returncode}, not {code}")
    return p.stdout


def results():
    return len(list((HOME / "results").glob("*.json")))


def start_by_systemd():
    """The same start as the timer makes, without waiting for the time."""
    before = results()
    # It ends with an error if a result has no answer, such as the look-alike of a
    # rule that is off.
    subprocess.run(["systemctl", "start", "provefire-daily.service"], check=False)
    if results() != before + 1:
        raise SystemExit("the check did not run")
    state = json.loads((HOME / "daily.json").read_text())
    print("results:", results(), "open problems:", len(state["problems"]), "mails:", len(mails), flush=True)
    return state


def expect(ok, what):
    print(("right  " if ok else "wrong  ") + what, flush=True)
    if not ok:
        raise SystemExit(1)


def main():
    pipeline()
    HOME.mkdir(mode=0o700)
    shutil.copy(TOOL, PROGRAM)
    PROGRAM.chmod(0o755)
    shutil.copytree(LAB / "placeholder", HOME / "placeholder")
    shutil.copy(LAB / "scope.yaml", HOME)
    suite = HOME / "suite.yaml"
    suite.write_text((LAB / "elastic.yaml").read_text().split("wait:")[0] + "wait: 25s\nchecks: [{drill: placeholder-marker, rule: pf-daily}]\n"
                     f"notify: {{email: {{server: '127.0.0.1:{PORT}', from: provefire@example.com, to: [it@example.com]}}}}\n")
    server = Server(("127.0.0.1", PORT), Mail)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    rule("pf-daily")
    HOME.chmod(0o777)
    tool("schedule", "--at", "03:00", "--keep-secrets", str(suite), code=3)  # anybody could replace the program
    HOME.chmod(0o700)
    tool("schedule", "--at", "03:00", "--keep-secrets", str(suite))
    timer = subprocess.run(["systemctl", "show", "provefire-daily.timer", "--property=ActiveState,NextElapseUSecRealtime"], capture_output=True, text=True).stdout
    expect("ActiveState=active" in timer and "03:00:00" in timer, "systemd starts it at 03:00: " + " ".join(timer.split()))
    expect(not start_by_systemd()["problems"] and not mails, "everything works, so nobody gets a mail")
    rule("pf-daily", enabled=False)
    expect(len(start_by_systemd()["problems"]) == 1 and len(mails) == 1, "the rule was switched off, and one mail came")
    text = base64.b64decode(mails[0].get_payload()).decode()
    print(mails[0]["Subject"], "\n" + text)
    expect("did not go off" in text and PASSWORD not in text and "touch" not in text and "switched off" not in text, "the mail says what broke, without technical details")
    start_by_systemd()
    expect(len(mails) == 1, "the same problem is no news on the next day")
    rule("pf-daily")
    expect(not start_by_systemd()["problems"] and len(mails) == 2, "it works again, and one mail says so")
    tool("schedule", "--off", str(suite))
    tool("schedule", str(suite), code=1)


try:
    main()
finally:
    subprocess.run([PROGRAM, "schedule", "--off", HOME / "suite.yaml"], capture_output=True)
    shutil.rmtree(HOME, ignore_errors=True)
sys.exit(0)
