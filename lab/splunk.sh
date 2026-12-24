#!/usr/bin/env bash
# Starts Splunk Enterprise on this machine, for tests, with its own trial
# licence. Needs root, Docker and auditd, and replaces the audit rules of this
# machine: use one that you can throw away.
#
# Splunk is not free software. Read https://www.splunk.com/en_us/legal/splunk-general-terms.html
# first. This script accepts these terms in your name, and only if you say so:
#   I_ACCEPT_THE_SPLUNK_GENERAL_TERMS=yes lab/splunk.sh
# ProveFire's public tests therefore do not use it.
set -euo pipefail
cd "$(dirname "$0")"
[[ ${I_ACCEPT_THE_SPLUNK_GENERAL_TERMS:-} == yes ]] || { sed -n '2,10p' "$0"; exit 2; }
image=${SPLUNK_IMAGE:-splunk/splunk:latest}
umask 077
pass=$(openssl rand -hex 16)
echo "SPLUNK_PASSWORD=$pass" > .env.splunk
docker run -d --name pf-splunk -p 127.0.0.1:8089:8089 -v /var/log/audit:/host-audit:ro \
  -e SPLUNK_START_ARGS=--accept-license -e SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com \
  -e SPLUNK_PASSWORD="$pass" "$image" >/dev/null
api() { curl -fsSk -u "admin:$pass" "$@"; }
until [[ $(docker inspect -f '{{.State.Health.Status}}' pf-splunk) == healthy ]]; do sleep 3; done

pgrep -x auditd >/dev/null || auditd -s nochange
auditctl -e 1 >/dev/null
auditctl -D >/dev/null
auditctl -a always,exit -F arch=b64 -S execve -F exe=/usr/bin/touch -k audit-wazuh-c >/dev/null
chmod 755 /var/log/audit; chmod 644 /var/log/audit/audit.log
base=https://127.0.0.1:8089/servicesNS/nobody/search
api "$base/data/inputs/monitor" -d name=/host-audit/audit.log -d index=main -d sourcetype=linux_audit -d host="$(hostname)" >/dev/null
for _ in $(seq 60); do
  touch /tmp/pf-lab-ready
  if api "$base/search/v2/jobs/export" --data-urlencode 'search=search index=main "pf-lab-ready" | head 1' -d output_mode=json | grep -q pf-lab-ready; then
    rm -f /tmp/pf-lab-ready
    echo ready
    exit
  fi
  sleep 2
done
echo "No events arrived in Splunk" >&2
exit 1
