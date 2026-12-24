#!/usr/bin/env bash
# Tests a target over a real SSH connection to this machine: a normal run, and
# a connection that breaks while a command is running. Needs root and sshd.
set -euo pipefail
cd "$(dirname "$0")/.."
tool=$PWD/provefire
tmp=$(mktemp -d)
trap 'kill "$(cat "$tmp/pid")" 2>/dev/null; rm -rf "$tmp"' EXIT
ssh-keygen -q -t ed25519 -N '' -f "$tmp/host"
ssh-keygen -q -t ed25519 -N '' -f "$tmp/key"
mkdir -p /run/sshd "$tmp/drills"
cat > "$tmp/sshd" <<CONF
ListenAddress 127.0.0.1:2222
HostKey $tmp/host
PidFile $tmp/pid
AuthorizedKeysFile $tmp/key.pub
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
UsePAM no
CONF
echo "[127.0.0.1]:2222 $(cat "$tmp/host.pub")" > "$tmp/known"
/usr/sbin/sshd -f "$tmp/sshd"
cat > "$tmp/drills/slow.yaml" <<YAML
schema: 1
id: placeholder-slow
name: Wait
techniques: [T1059]
tactic: execution
risk: workspace
why: A placeholder that tests a lost connection. It is not an attack.
safe: It only waits.
attack:
  - {id: plain, change: none, run: [sleep, "25"]}
YAML
sed "s/run: \[sleep, \"25\"\]/run: [touch, marker]/; s/placeholder-slow/placeholder-fast/" "$tmp/drills/slow.yaml" > "$tmp/drills/fast.yaml"
{ cat <<YAML
schema: 1
owner: The person who runs this lab
approved_by: The person who runs this lab
approved: $(date -u +%F)
expires: $(date -u -d '+1 day' +%F)
hosts: [{hostname: "$(hostname)"}]
risk: [workspace]
drills:
YAML
"$tool" lint "$tmp/drills" | awk '{print "  - {id: " $2 ", sha256: " $1 "}"}'; } > "$tmp/scope.yaml"
: > "$tmp/alerts"
suite() { cat <<YAML
schema: 1
scope: scope.yaml
drills: [drills]
targets:
  - name: over-ssh
    agent: [ssh, -p, "2222", -i, $tmp/key, -oBatchMode=yes, -oUserKnownHostsFile=$tmp/known, "root@127.0.0.1", $tool, agent, --allow-custom]
siem: {files: {alerts: {file: $tmp/alerts}}}
wait: 1s
checks: [{drill: $1, rule: R}]
YAML
}
left() { find /tmp/provefire-0 /var/tmp/provefire-0 -mindepth 1 | wc -l; }

suite placeholder-fast > "$tmp/fast.yaml"
"$tool" run -o "json=$tmp/fast.json" "$tmp/fast.yaml" > /dev/null 2>&1 || true
grep -q '"outcome": "ran"' "$tmp/fast.json" || { echo "the command did not run over SSH"; exit 1; }
[ "$(left)" = 0 ] || { echo "something was left behind"; exit 1; }
echo "ok: runs and cleans up over SSH"

suite placeholder-slow > "$tmp/slow.yaml"
"$tool" run "$tmp/slow.yaml" > "$tmp/slow.txt" 2>&1 &
run=$!
for _ in $(seq 50); do pgrep -f '^sleep 25$' > /dev/null && break; sleep 0.2; done
pgrep -f '^sleep 25$' > /dev/null || { echo "the slow command did not start"; exit 1; }
pkill -KILL -f "ssh -p 2222 -i $tmp/key"
code=0; wait $run || code=$?
[ "$code" = 3 ] || { echo "a lost connection gave exit code $code"; cat "$tmp/slow.txt"; exit 1; }
sleep 3
! pgrep -f '^sleep 25$' > /dev/null || { echo "the command is still running"; exit 1; }
[ "$(left)" = 0 ] || { echo "something was left behind"; exit 1; }
echo "ok: a lost connection stops the command and cleans up"
