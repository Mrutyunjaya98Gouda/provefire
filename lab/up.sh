#!/usr/bin/env bash
# Starts Elastic Security, Wazuh and a sensor on this machine, for tests. Needs
# root, Docker and auditd, and replaces the audit rules of this machine: use a
# machine that you can throw away.
# Everything listens on 127.0.0.1. Passwords are made new each time and are
# written to lab/.env, which git ignores.
set -euo pipefail
cd "$(dirname "$0")"
elastic=${ELASTIC_VERSION:-9.2.3}
wazuh=${WAZUH_VERSION:-4.14.1}
umask 077
pass=$(openssl rand -hex 16)
kibana_pass=$(openssl rand -hex 16)
key=$(openssl rand -hex 32)

docker network create provefire-lab >/dev/null 2>&1 || true
docker run -d --name pf-es --network provefire-lab -p 127.0.0.1:9200:9200 \
  -e discovery.type=single-node -e xpack.security.http.ssl.enabled=false \
  -e ELASTIC_PASSWORD="$pass" -e ES_JAVA_OPTS="-Xms1g -Xmx1g" \
  "elasticsearch:$elastic" >/dev/null
docker run -d --name pf-wazuh --network provefire-lab -p 127.0.0.1:55000:55000 \
  -v /var/log/audit:/host-audit:ro "wazuh/wazuh-manager:$wazuh" >/dev/null

until curl -fsS -u "elastic:$pass" 'http://127.0.0.1:9200/_cluster/health?wait_for_status=yellow&timeout=5s' >/dev/null 2>&1; do sleep 2; done
curl -fsS -u "elastic:$pass" -H 'Content-Type: application/json' \
  http://127.0.0.1:9200/_security/user/kibana_system/_password -d "{\"password\":\"$kibana_pass\"}" >/dev/null
docker run -d --name pf-kibana --network provefire-lab -p 127.0.0.1:5601:5601 \
  -e ELASTICSEARCH_HOSTS=http://pf-es:9200 -e ELASTICSEARCH_USERNAME=kibana_system \
  -e ELASTICSEARCH_PASSWORD="$kibana_pass" -e TELEMETRY_OPTIN=false -e TELEMETRY_ENABLED=false \
  -e XPACK_ENCRYPTEDSAVEDOBJECTS_ENCRYPTIONKEY="$key" -e XPACK_SECURITY_ENCRYPTIONKEY="$key" \
  -e XPACK_REPORTING_ENCRYPTIONKEY="$key" "kibana:$elastic" >/dev/null
cat > .env <<ENV
ELASTIC_PASSWORD=$pass
ENV
until curl -fsS -u "elastic:$pass" http://127.0.0.1:5601/api/status 2>/dev/null | grep -q '"level":"available"'; do sleep 3; done

# The sensor: Linux audit reports each start of "touch". auditd writes it to a
# file for Wazuh, Auditbeat sends it to Elastic.
pgrep -x auditd >/dev/null || auditd -s nochange
auditctl -e 1 >/dev/null
auditctl -D >/dev/null
auditctl -a always,exit -F arch=b64 -S execve -F exe=/usr/bin/touch -k audit-wazuh-c >/dev/null
chmod 644 auditbeat.yml
docker run -d --name pf-auditbeat --network host --privileged --pid=host --user root \
  -e ELASTIC_PASSWORD="$pass" -v "$PWD/auditbeat.yml:/usr/share/auditbeat/auditbeat.yml:ro" \
  "elastic/auditbeat:$elastic" -e --strict.perms=false >/dev/null

docker exec -i pf-wazuh sh -c 'cat >> /var/ossec/etc/ossec.conf' <<'XML'
<ossec_config>
  <global><logall_json>yes</logall_json></global>
  <localfile><log_format>audit</log_format><location>/host-audit/audit.log</location></localfile>
</ossec_config>
XML
docker exec -i pf-wazuh sh -c 'cat > /var/ossec/etc/rules/local_rules.xml' <<'XML'
<group name="local,">
  <rule id="100100" level="0"><if_sid>80792</if_sid><field name="audit.cwd">never</field><description>Lab: level 0</description></rule>
  <rule id="100101" level="2"><if_sid>80792</if_sid><field name="audit.cwd">never</field><description>Lab: level 2</description></rule>
</group>
XML
docker exec pf-wazuh /var/ossec/bin/wazuh-control restart >/dev/null 2>&1

# Ready means that a harmless event really comes out at the other end of both.
wait_for() {
  local what=$1; shift
  for _ in $(seq 90); do
    touch /tmp/pf-lab-ready
    if "$@" >/dev/null 2>&1; then return; fi
    sleep 2
  done
  echo "$what did not become ready" >&2
  exit 1
}
wazuh_api() { curl -fsSk -u wazuh:wazuh -X POST https://127.0.0.1:55000/security/user/authenticate; }
wazuh_alert() { docker exec pf-wazuh grep -q pf-lab-ready /var/ossec/logs/alerts/alerts.json; }
elastic_event() { curl -fsS -u "elastic:$pass" "http://127.0.0.1:9200/auditbeat-*/_count?q=process.args:%22/tmp/pf-lab-ready%22" | grep -q '"count":[1-9]'; }
wait_for "The Wazuh API" wazuh_api
wait_for "Wazuh" wazuh_alert
wait_for "Auditbeat" elastic_event
rm -f /tmp/pf-lab-ready
echo ready
