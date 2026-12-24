#!/usr/bin/env bash
# Removes the test containers and their network.
docker rm -fv pf-es pf-kibana pf-wazuh pf-auditbeat >/dev/null 2>&1
docker network rm provefire-lab >/dev/null 2>&1
rm -f "$(dirname "$0")/.env"
