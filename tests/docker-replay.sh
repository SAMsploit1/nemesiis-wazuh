#!/usr/bin/env bash
# Run the logtest suite in a disposable Wazuh manager container. Needs only Docker.
#   tests/docker-replay.sh            # Wazuh 4.14.11
#   WAZUH_VERSION=4.14.10 tests/docker-replay.sh
# The container's own ruleset is patched for EventChannel test mode, so the
# real manager files are never touched. The container is removed afterwards.
set -euo pipefail
cd "$(dirname "$0")/.."
version=${WAZUH_VERSION:-4.14.11}
name=nemesiis-logtest-$$

docker run -d --rm --name "$name" \
  -v "$PWD/ruleset/rules/nemesiis_rules.xml:/var/ossec/etc/rules/nemesiis_rules.xml:ro" \
  -v "$PWD/tests:/nemesiis-tests:ro" \
  "wazuh/wazuh-manager:$version" >/dev/null
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT

echo "waiting for wazuh-analysisd in $name ..."
for _ in $(seq 1 60); do
  docker exec "$name" test -S /var/ossec/queue/sockets/logtest 2>/dev/null && break
  sleep 3
done
docker exec "$name" test -S /var/ossec/queue/sockets/logtest || { echo "logtest socket never appeared" >&2; exit 1; }

docker exec "$name" /var/ossec/bin/wazuh-control info -v
docker exec -e PYTHONDONTWRITEBYTECODE=1 "$name" \
  /var/ossec/framework/python/bin/python3 -I /nemesiis-tests/replay.py --eventchannel-testmode
