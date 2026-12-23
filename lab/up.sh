#!/usr/bin/env bash
# Starts Elastic Security and Wazuh in containers on this machine, for tests.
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
  "wazuh/wazuh-manager:$wazuh" >/dev/null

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
echo ready
