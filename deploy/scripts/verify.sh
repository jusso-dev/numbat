#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

echo "==> 1. Checking copy hygiene (zero em dashes)"
if grep -rn $'\xe2\x80\x94' --exclude-dir=.git --exclude-dir=node_modules --exclude-dir=dist --exclude-dir=playwright-report --exclude-dir=test-results --exclude=pnpm-lock.yaml .; then
  echo "ERROR: Em dash character detected in repository!"
  exit 1
fi

TMP_BIN="$(mktemp -d)"
trap 'kill "${SERVER_PID:-}" 2>/dev/null || true; rm -rf "$TMP_BIN"' EXIT

# Most checks below are quiet greps, so say which one failed and what the server was doing.
failed_at() {
  echo "ERROR: line $1 failed: $2"
  if [ -f "$TMP_BIN/server.log" ]; then tail -20 "$TMP_BIN/server.log"; fi
}
trap 'failed_at "$LINENO" "$BASH_COMMAND"' ERR

echo "==> 2-4. Go vet and race tests, cross-compiled binaries, and frontend checks (side by side)"
go_checks() {
  go vet ./...
  go test -race ./...
}
build_binaries() {
  GOOS=windows GOARCH=amd64 go build -o "$TMP_BIN/numbat-agent-windows-amd64.exe" ./cmd/numbat-agent
  GOOS=linux   GOARCH=amd64 go build -o "$TMP_BIN/numbat-agent-linux-amd64" ./cmd/numbat-agent
  GOOS=darwin  GOARCH=arm64 go build -o "$TMP_BIN/numbat-agent-darwin-arm64" ./cmd/numbat-agent
  go build -o "$TMP_BIN/numbat-agent-host" ./cmd/numbat-agent
  go build -o "$TMP_BIN/numbat-scanner" ./cmd/numbat-scanner
  go build -o "$TMP_BIN/numbat-server" ./cmd/numbat-server
  go build -o "$TMP_BIN/numbat-feeds" ./cmd/numbat-feeds
}
frontend_checks() {
  cd web
  pnpm typecheck
  pnpm test
  pnpm build
}
# Each job runs in its own strict shell, because bash ignores "set -e" inside a function whose exit
# status is being tested. Without this a failed step in the middle of a job would go unnoticed.
export TMP_BIN
declare -a JOBS=(go_checks build_binaries frontend_checks)
declare -a PIDS=()
for job in "${JOBS[@]}"; do
  bash -c "set -euo pipefail; $(declare -f "$job"); $job" > "$TMP_BIN/$job.log" 2>&1 &
  PIDS+=($!)
done
FAILED=0
for i in "${!JOBS[@]}"; do
  if wait "${PIDS[$i]}"; then
    echo "    ok: ${JOBS[$i]}"
  else
    FAILED=1
    echo "    FAILED: ${JOBS[$i]}"
    tail -80 "$TMP_BIN/${JOBS[$i]}.log"
  fi
done
[ "$FAILED" -eq 0 ] || exit 1

"$TMP_BIN/numbat-agent-host" --version
"$TMP_BIN/numbat-scanner" --version
"$TMP_BIN/numbat-server" --version
"$TMP_BIN/numbat-agent-host" --print-telemetry > "$TMP_BIN/telemetry.json"
grep -q '"protocol_version": "1.0"' "$TMP_BIN/telemetry.json"
"$TMP_BIN/numbat-agent-host" --check-attack-surface > "$TMP_BIN/local-attack-surface.json"
grep -q '"offline_read_only": true' "$TMP_BIN/local-attack-surface.json"
"$TMP_BIN/numbat-agent-host" --check-attack-surface --json=false > "$TMP_BIN/local-attack-surface.txt"
grep -q 'What an attacker could use on ' "$TMP_BIN/local-attack-surface.txt"

# Ask the system for free ports. A fixed one may belong to another program, such as an SSH tunnel, and the
# checks would then test whatever answers there.
read -r -a PORTS <<< "$(python3 -c '
import socket
s = [socket.socket() for _ in range(5)]
for x in s: x.bind(("127.0.0.1", 0))
print(*[x.getsockname()[1] for x in s])')"
LIVE="http://127.0.0.1:${PORTS[0]}"

echo "==> 5. Starting live compiled numbat-server and verifying OpenAPI, live agent enrolment, scanner collector upload, and Playwright E2E"
"$TMP_BIN/numbat-server" --addr "127.0.0.1:${PORTS[0]}" --db :memory: --web-dir "$ROOT_DIR/web/dist" --downloads-dir "$TMP_BIN" --demo-mode=true > "$TMP_BIN/server.log" 2>&1 &
SERVER_PID=$!

for i in $(seq 1 30); do
  if curl -fsS "$LIVE/api/v1/health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.3
done
kill -0 "$SERVER_PID"
curl -fsS "$LIVE/api/v1/health" > "$TMP_BIN/health.json"
grep -q '"status":"ok"' "$TMP_BIN/health.json"
curl -fsS "$LIVE/api/v1/openapi.yaml" > "$TMP_BIN/openapi.yaml"
grep -q 'openapi: 3.1.0' "$TMP_BIN/openapi.yaml"
curl -fsSI "$LIVE/downloads/numbat-agent-windows-amd64.exe" > "$TMP_BIN/dl-headers.txt"
grep -qi 'X-Numbat-Sha256:' "$TMP_BIN/dl-headers.txt"

# Live CLI proof: mint an Intune enrolment token, enrol real compiled numbat-agent, and upload a real numbat-scanner OWASP scan
ADMIN_TOK="$(curl -fsS -X POST "$LIVE/api/v1/auth/demo-login" -H 'Content-Type: application/json' -d '{"identifier":"admin"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
ENROL_TOK="$(curl -fsS -X POST "$LIVE/api/v1/intune/tokens" -H "Authorization: Bearer $ADMIN_TOK" -H 'Content-Type: application/json' -d '{"name":"Verify Live Agent","default_ring":"canary","allow_auto_heal":false}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["plaintext_token"])')"

"$TMP_BIN/numbat-agent-host" --server "$LIVE" --enrol-token "$ENROL_TOK" --state-file "$TMP_BIN/agent-state.json" --local-audit-log "$TMP_BIN/agent-audit.jsonl" --once
"$TMP_BIN/numbat-agent-host" --state-file "$TMP_BIN/agent-state.json" --self-check > "$TMP_BIN/self-check.json"
grep -q '"signing_key_ok": true' "$TMP_BIN/self-check.json"
"$TMP_BIN/numbat-agent-host" --state-file "$TMP_BIN/agent-state.json" --local-audit-log "$TMP_BIN/agent-audit.jsonl" --export-diagnostics > "$TMP_BIN/agent-diag.json"
grep -q '"binary_sha256":' "$TMP_BIN/agent-diag.json"
grep -q '"server_reachable": true' "$TMP_BIN/agent-diag.json"
grep -q '"tokens_redacted": true' "$TMP_BIN/agent-diag.json"
"$TMP_BIN/numbat-scanner" --type owasp --target "$LIVE" --collector-name verify-cli-collector --server "$LIVE" --token "$ADMIN_TOK" --json=false
"$TMP_BIN/numbat-scanner" --type attack-path --owasp "$LIVE" --collector-name verify-ap-cli --server "$LIVE" --token "$ADMIN_TOK" --markdown-out "$TMP_BIN/attack-paths.md" --html-out "$TMP_BIN/attack-paths.html" --navigator-out "$TMP_BIN/attack-navigator.json" --cab-out "$TMP_BIN/change-request.md" --sarif-out "$TMP_BIN/attack-paths.sarif.json" --runbooks-dir "$TMP_BIN/runbooks" --json=false
grep -q "Fixes that break the most paths" "$TMP_BIN/attack-paths.md"
grep -q "enterprise-attack" "$TMP_BIN/attack-navigator.json"
grep -q "# Change request: close " "$TMP_BIN/change-request.md"
grep -q '"version": "2.1.0"' "$TMP_BIN/attack-paths.sarif.json"
grep -q "## When it is done" "$TMP_BIN"/runbooks/numbat-runbook-*.md

# Live Sovereign Assurance API smoke checks against compiled server
curl -fsS -H "Authorization: Bearer $ADMIN_TOK" "$LIVE/api/v1/settings/health" > "$TMP_BIN/health-checks.json"
grep -q '"id":"audit-log"' "$TMP_BIN/health-checks.json"
curl -fsS -H "Authorization: Bearer $ADMIN_TOK" "$LIVE/api/v1/audit/export?format=certificate" > "$TMP_BIN/audit-cert.md"
grep -q 'VALID. All' "$TMP_BIN/audit-cert.md"
grep -q 'SHA-256 of the text above this line:' "$TMP_BIN/audit-cert.md"
curl -fsS -H "Authorization: Bearer $ADMIN_TOK" "$LIVE/api/v1/m365?format=defender-csv" > "$TMP_BIN/defender-corr.csv"
grep -q 'Endpoints In Defender,Endpoints In Numbat' "$TMP_BIN/defender-corr.csv"
curl -fsS -H "Authorization: Bearer $ADMIN_TOK" "$LIVE/api/v1/metrics" > "$TMP_BIN/metrics.prom"
grep -q 'numbat_attack_path_vectors_enabled_total 23' "$TMP_BIN/metrics.prom"

# Run the Playwright suite in shards. Every shard gets its own server and in-memory estate, so tests in
# different shards cannot affect each other.
E2E_SHARDS="${NUMBAT_E2E_SHARDS:-4}"
case "$E2E_SHARDS" in
  1|2|3|4) ;;
  *) echo "ERROR: NUMBAT_E2E_SHARDS must be between 1 and 4 (got '$E2E_SHARDS')"; exit 1 ;;
esac
echo "==> 6. Browser E2E suite ($E2E_SHARDS isolated shard(s))"
declare -a SHARD_PIDS=()
declare -a E2E_SERVERS=()
trap 'kill "${SERVER_PID:-}" "${E2E_SERVERS[@]:-}" 2>/dev/null || true; rm -rf "$TMP_BIN"' EXIT
for n in $(seq 1 "$E2E_SHARDS"); do
  port="${PORTS[$n]}"
  "$TMP_BIN/numbat-server" --addr "127.0.0.1:$port" --db :memory: --web-dir "$ROOT_DIR/web/dist" --downloads-dir "$TMP_BIN" --demo-mode=true > "$TMP_BIN/server-$n.log" 2>&1 &
  E2E_SERVERS+=($!)
done
for n in $(seq 1 "$E2E_SHARDS"); do
  port="${PORTS[$n]}"
  for _ in $(seq 1 30); do
    curl -fsS "http://127.0.0.1:$port/api/v1/health" >/dev/null 2>&1 && break
    sleep 0.3
  done
  if [ "$E2E_SHARDS" -eq 1 ]; then
    (cd web && NUMBAT_E2E_URL="http://127.0.0.1:$port" NUMBAT_SERVER_BIN="$TMP_BIN/numbat-server" PLAYWRIGHT_OUTPUT_DIR="test-results/shard-$n" pnpm test:e2e --workers=1) > "$TMP_BIN/e2e-$n.log" 2>&1 &
  else
    (cd web && NUMBAT_E2E_URL="http://127.0.0.1:$port" NUMBAT_SERVER_BIN="$TMP_BIN/numbat-server" PLAYWRIGHT_OUTPUT_DIR="test-results/shard-$n" pnpm test:e2e --shard="$n/$E2E_SHARDS") > "$TMP_BIN/e2e-$n.log" 2>&1 &
  fi
  SHARD_PIDS+=($!)
done
FAILED=0
for i in "${!SHARD_PIDS[@]}"; do
  n=$((i + 1))
  if wait "${SHARD_PIDS[$i]}"; then
    echo "    ok: shard $n ($(grep -Eo '[0-9]+ passed' "$TMP_BIN/e2e-$n.log" | tail -1))"
  else
    FAILED=1
    echo "    FAILED: shard $n"
    cat "$TMP_BIN/e2e-$n.log"
  fi
done
[ "$FAILED" -eq 0 ] || exit 1

echo "==> ALL NUMBAT VERIFICATION GATES PASSED!"
