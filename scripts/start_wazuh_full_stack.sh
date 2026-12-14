#!/usr/bin/env bash
# Start a throwaway Wazuh 4.7.5 manager + Indexer + Dashboard with this
# repository's rules, ready for
#   python3 scripts/run_detection_flow.py --flow-dir <dir> --output <file>
#
# Every secret is generated here, per run, into FLOW_DIR (default
# .detection-flow/, git-ignored): TLS certificates, random passwords and the
# Indexer's bcrypt hashes. Ports listen on 127.0.0.1 only. Only synthetic events
# are sent to this stack. Remove it with:
#   docker compose -p soc-detection-flow down -v
set -euo pipefail
umask 077

ROOT=$(cd "$(dirname "$0")/.." && pwd)
COMPOSE_DIR="$ROOT/infrastructure/docker/full-stack"
FLOW_DIR=${1:-"$ROOT/.detection-flow"}
mkdir -p -- "$FLOW_DIR"
# The containers need to read individual bind mounts with different UIDs.
# Protect all files, including those mounts, behind a private parent directory.
if [[ -L "$FLOW_DIR" || ! -O "$FLOW_DIR" || $(stat -c '%a' "$FLOW_DIR") != 700 ]]; then
  echo "Use a dedicated directory owned by the current user with mode 0700." >&2
  exit 1
fi
FLOW_DIR=$(cd -- "$FLOW_DIR" && pwd -P)
if [[ -L "$FLOW_DIR/flow.env" || -L "$FLOW_DIR/certs" || -L "$FLOW_DIR/internal_users.yml" ]]; then
  echo "Use a dedicated directory without linked settings or certificates." >&2
  exit 1
fi
INDEXER_IMAGE=wazuh/wazuh-indexer:4.7.5
IMAGES=(wazuh/wazuh-manager:4.7.5 "$INDEXER_IMAGE" wazuh/wazuh-dashboard:4.7.5)

for image in "${IMAGES[@]}"; do
  docker image inspect "$image" >/dev/null 2>&1 && continue
  for attempt in 1 2 3; do
    docker pull -q "$image" && break
    [ "$attempt" = 3 ] && { echo "could not pull $image" >&2; exit 1; }
    sleep $((attempt * 20))
  done
done

secret() {
  # Wazuh API policy: 8-64 chars with upper, lower, digit and symbol.
  printf 'Flow.%s9Q' "$(head -c 18 /dev/urandom | od -An -tx1 | tr -d ' \n')"
}

certs() {
  # Same subjects as wazuh-certs-tool, made locally (no download at run time).
  local dir=$1 node subj="OU=Wazuh/O=Wazuh/L=California/C=US"
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=root-ca/$subj" \
    -keyout "$dir/root-ca.key" -out "$dir/root-ca.pem" 2>/dev/null
  for node in admin wazuh.indexer wazuh.manager wazuh.dashboard; do
    openssl req -newkey rsa:2048 -nodes -subj "/CN=$node/$subj" \
      -keyout "$dir/$node.tmp" -out "$dir/$node.csr" 2>/dev/null
    openssl pkcs8 -topk8 -nocrypt -in "$dir/$node.tmp" -out "$dir/$node-key.pem"
    printf 'subjectAltName=DNS:%s\n' "$node" > "$dir/$node.ext"
    openssl x509 -req -in "$dir/$node.csr" -CA "$dir/root-ca.pem" -CAkey "$dir/root-ca.key" \
      -CAcreateserial -days 2 -sha256 -extfile "$dir/$node.ext" -out "$dir/$node.pem" 2>/dev/null
    rm -f "$dir/$node.tmp" "$dir/$node.csr" "$dir/$node.ext"
  done
  cp "$dir/root-ca.pem" "$dir/root-ca-manager.pem"
  rm -f "$dir/root-ca.key" "$dir/root-ca.srl"
  # Containers read these as their own users; the stack is throwaway and local.
  chmod 755 "$dir"; chmod 644 "$dir"/*.pem
}

if [ ! -f "$FLOW_DIR/flow.env" ]; then
  # Never generate keys over a partial or pre-existing set of files.
  if [[ -e "$FLOW_DIR/certs" || -e "$FLOW_DIR/internal_users.yml" ]]; then
    echo "Use a dedicated directory for a fresh lab run." >&2
    exit 1
  fi
  mkdir "$FLOW_DIR/certs"
  certs "$FLOW_DIR/certs"
  INDEXER_PASSWORD=$(secret); DASHBOARD_PASSWORD=$(secret); WAZUH_API_PASSWORD=$(secret)
  hash() {
    docker run --rm --entrypoint bash -e JAVA_HOME=/usr/share/wazuh-indexer/jdk "$INDEXER_IMAGE" \
      /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -p "$1" | tail -n 1
  }
  cat > "$FLOW_DIR/internal_users.yml" <<EOF
---
_meta:
  type: "internalusers"
  config_version: 2
admin:
  hash: "$(hash "$INDEXER_PASSWORD")"
  reserved: true
  backend_roles: ["admin"]
  description: "Throwaway admin of the detection-flow stack"
kibanaserver:
  hash: "$(hash "$DASHBOARD_PASSWORD")"
  reserved: true
  description: "Throwaway dashboard server user of the detection-flow stack"
EOF
  chmod a+r "$FLOW_DIR/internal_users.yml"
  cat > "$FLOW_DIR/flow.env" <<EOF
FLOW_DIR=$FLOW_DIR
INDEXER_PASSWORD=$INDEXER_PASSWORD
DASHBOARD_PASSWORD=$DASHBOARD_PASSWORD
WAZUH_API_PASSWORD=$WAZUH_API_PASSWORD
EOF
fi

compose() { docker compose -p soc-detection-flow --env-file "$FLOW_DIR/flow.env" -f "$COMPOSE_DIR/docker-compose.yml" "$@"; }
# Read only the generated field. Never execute a settings file as shell code.
INDEXER_PASSWORD=$(sed -n 's/^INDEXER_PASSWORD=//p' "$FLOW_DIR/flow.env")
if [[ ! $INDEXER_PASSWORD =~ ^[a-zA-Z0-9._-]+$ ]]; then
  echo "Invalid lab credential format" >&2
  exit 1
fi
compose up -d --quiet-pull

wait_for() {
  local what=$1 tries=$2; shift 2
  for _ in $(seq 1 "$tries"); do
    "$@" >/dev/null 2>&1 && { echo "ready: $what"; return 0; }
    sleep 5
  done
  echo "$what did not become ready" >&2
  compose ps --all --format 'table {{.Service}}\t{{.State}}\t{{.Health}}' >&2
  return 1
}

manager_ready() {
  local status
  status=$(compose exec -T wazuh.manager /var/ossec/bin/wazuh-control status 2>/dev/null || true)
  [[ $status == *"wazuh-analysisd is running"* ]] \
    && compose exec -T wazuh.manager test -S /var/ossec/queue/sockets/queue
}
# Certificates name the compose hosts, so curl resolves those names to localhost.
tls() {
  printf 'user = "admin:%s"\n' "$INDEXER_PASSWORD" | \
    curl -q --config - -sf --max-time 10 --noproxy "*" --cacert "$FLOW_DIR/certs/root-ca.pem" \
      --resolve wazuh.indexer:9200:127.0.0.1 --resolve wazuh.dashboard:5601:127.0.0.1 "$@"
}
indexer_ready() {
  tls "https://wazuh.indexer:9200/_cluster/health?wait_for_status=yellow&timeout=5s"
}
template_ready() {
  # Filebeat in the manager loads the wazuh alerts template once it reaches the Indexer.
  tls "https://wazuh.indexer:9200/_template/wazuh"
}
dashboard_ready() {
  tls "https://wazuh.dashboard:5601/api/status" | grep -q '"state":"green"'
}

wait_for "Wazuh manager (analysisd)" 60 manager_ready
wait_for "Wazuh Indexer" 60 indexer_ready
wait_for "Filebeat template in Indexer" 60 template_ready
wait_for "Wazuh Dashboard" 90 dashboard_ready
compose exec -T wazuh.manager grep -q '<logall_json>yes</logall_json>' /var/ossec/etc/ossec.conf
echo "stack ready; secrets in $FLOW_DIR/flow.env"
