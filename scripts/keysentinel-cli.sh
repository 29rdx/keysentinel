#!/usr/bin/env bash
# ==============================================================================
# KeySentinel Linux Shell Administration CLI
# Course: Linux & Shell Programming (CSET-213)
# Authors: Shorya Jain & Rupraj Datta
# Bennett University (The Times Group)
# ==============================================================================
set -euo pipefail

BASE_URL="${APP_URL:-http://localhost:4173}"
COOKIE_JAR="${KEYSENTINEL_COOKIE:-/tmp/keysentinel_session.cookies}"

C_RESET="\033[0m"
C_BOLD="\033[1m"
C_CYAN="\033[36m"
C_GREEN="\033[32m"
C_YELLOW="\033[33m"
C_RED="\033[31m"
C_DIM="\033[2m"

banner() {
  cat << "EOF"
  _  __          ____             _   _            _ 
 | |/ /___ _   _/ ___|  ___ _ __ | |_(_)_ __   ___| |
 | ' // _ \ | | \___ \ / _ \ '_ \| __| | '_ \ / _ \ |
 | . \  __/ |_| |___) |  __/ | | | |_| | | | |  __/ |
 |_|\_\___|\__, |____/ \___|_| |_|\__|_|_| |_|\___|_|
           |___/   Adaptive Credential Security CLI
EOF
  echo -e "${C_DIM}Bennett University · CSET-213 · Shorya Jain & Rupraj Datta${C_RESET}\n"
}

usage() {
  echo -e "${C_BOLD}Usage:${C_RESET} $0 <command> [arguments]"
  echo
  echo -e "${C_BOLD}Commands:${C_RESET}"
  echo -e "  ${C_CYAN}status${C_RESET}                         Check live backend health and storage engine"
  echo -e "  ${C_CYAN}login${C_RESET} <email> <password> [otp] Authenticate and save session cookie"
  echo -e "  ${C_CYAN}keys${C_RESET}                          List all active API keys and honey tokens"
  echo -e "  ${C_CYAN}issue-key${C_RESET} <name> [scopes]     Issue a new scoped API key (default scopes: read)"
  echo -e "  ${C_CYAN}issue-honey${C_RESET} <name>            Issue a deception honey-key decoy"
  echo -e "  ${C_CYAN}rotate${C_RESET} <key-id>                Rotate an existing API key with zero downtime"
  echo -e "  ${C_CYAN}suspend${C_RESET} <key-id>               Temporarily suspend an API key"
  echo -e "  ${C_CYAN}revoke${C_RESET} <key-id>                Permanently revoke an API key"
  echo -e "  ${C_CYAN}incidents${C_RESET}                      List detected security incidents"
  echo -e "  ${C_CYAN}verify-audit${C_RESET}                   Verify HMAC-SHA-256 audit chain integrity"
  echo -e "  ${C_CYAN}simulate${C_RESET} <scenario>            Run attack scenario (brute|burst|honey|scope|replay)"
  echo -e "  ${C_CYAN}request${C_RESET} <secret> <resource>    Send an HMAC-signed request to /protected/<resource>"
  echo
  exit 1
}

check_deps() {
  for cmd in curl jq openssl; do
    if ! command -v "$cmd" &>/dev/null; then
      echo -e "${C_RED}Error:${C_RESET} Missing required Linux utility: $cmd" >&2
      exit 1
    fi
  done
}

cmd_status() {
  echo -e "${C_BOLD}Checking KeySentinel Backend Health at ${BASE_URL}...${C_RESET}"
  local res
  res=$(curl -s -f "${BASE_URL}/api/health" || true)
  if [[ -z "$res" ]]; then
    echo -e "${C_RED}✖ Backend is unreachable at ${BASE_URL}.${C_RESET}"
    exit 1
  fi
  echo "$res" | jq .
  echo -e "\n${C_GREEN}✔ Gateway & Detection Engine Operational.${C_RESET}"
}

cmd_login() {
  local email="${1:-}"
  local pass="${2:-}"
  local otp="${3:-}"

  if [[ -z "$email" || -z "$pass" ]]; then
    echo -e "${C_RED}Usage:${C_RESET} $0 login <email> <password> [otp]"
    exit 1
  fi

  echo -e "${C_CYAN}Authenticating ${email}...${C_RESET}"
  local payload
  payload=$(jq -n --arg e "$email" --arg p "$pass" --arg c "$otp" '{email:$e, password:$p, code:$c}')

  local http_code
  http_code=$(curl -s -c "$COOKIE_JAR" -b "$COOKIE_JAR" \
    -X POST "${BASE_URL}/api/login" \
    -H "Content-Type: application/json" \
    -d "$payload" \
    -w "%{http_code}" -o /tmp/login_resp.json)

  if [[ "$http_code" == "200" ]]; then
    echo -e "${C_GREEN}✔ Authentication successful. Session stored in ${COOKIE_JAR}${C_RESET}"
  else
    echo -e "${C_RED}✖ Authentication failed (HTTP ${http_code}):${C_RESET}"
    cat /tmp/login_resp.json && echo
    exit 1
  fi
}

cmd_keys() {
  echo -e "${C_BOLD}Fetching Active API Credentials...${C_RESET}"
  curl -s -f -b "$COOKIE_JAR" "${BASE_URL}/api/dashboard" | jq '.keys[] | {id:.id, name:.name, prefix:.prefix, scopes:.scopes, status:.status, honey:.honey, risk:.risk}'
}

cmd_issue_key() {
  local name="${1:-}"
  local scopes="${2:-read}"
  local honey="${3:-false}"

  if [[ -z "$name" ]]; then
    echo -e "${C_RED}Usage:${C_RESET} $0 issue-key <name> [scopes:read,write,admin] [honey:true|false]"
    exit 1
  fi

  local scope_json
  scope_json=$(echo "$scopes" | tr ',' '\n' | jq -R . | jq -s .)

  local payload
  payload=$(jq -n --arg n "$name" --argjson s "$scope_json" --argjson h "$honey" \
    '{name:$n, scopes:$s, days:30, honey:$h, require_signature:true}')

  echo -e "${C_CYAN}Issuing key '${name}' with scopes [${scopes}]...${C_RESET}"
  local res
  res=$(curl -s -f -b "$COOKIE_JAR" -X POST "${BASE_URL}/api/keys" \
    -H "Content-Type: application/json" -d "$payload")

  echo -e "${C_GREEN}✔ API Key Issued Successfully:${C_RESET}"
  echo "$res" | jq .
  echo -e "\n${C_YELLOW}IMPORTANT:${C_RESET} The plaintext secret is displayed only once. KeySentinel stores only its HMAC-SHA-256 fingerprint."
}

cmd_incidents() {
  echo -e "${C_BOLD}Active Security Threat Incidents:${C_RESET}"
  curl -s -f -b "$COOKIE_JAR" "${BASE_URL}/api/dashboard" | jq '.incidents[] | {id:.id, title:.title, severity:.severity, action:.action, at:.at, resolved:.resolved}'
}

cmd_verify_audit() {
  echo -e "${C_BOLD}Verifying Cryptographic HMAC-SHA-256 Audit Chain...${C_RESET}"
  local res
  res=$(curl -s -f -b "$COOKIE_JAR" "${BASE_URL}/api/audit/verify")
  local valid
  valid=$(echo "$res" | jq -r '.valid')
  if [[ "$valid" == "true" ]]; then
    echo -e "${C_GREEN}✔ Cryptographic Audit Chain Valid. 0 alterations detected.${C_RESET}"
  else
    echo -e "${C_RED}✖ Tamper Alert: Cryptographic chain verification failed!${C_RESET}"
  fi
  echo "$res" | jq .
}

cmd_simulate() {
  local scenario="${1:-burst}"
  echo -e "${C_CYAN}Executing Attack Simulation Scenario [${scenario}]...${C_RESET}"
  local start_ts
  start_ts=$(date +%s%N)
  local res
  res=$(curl -s -f -b "$COOKIE_JAR" -X POST "${BASE_URL}/api/lab" \
    -H "Content-Type: application/json" \
    -d "{\"scenario\":\"${scenario}\"}")
  local end_ts
  end_ts=$(date +%s%N)
  local elapsed_ms=$(( (end_ts - start_ts) / 1000000 ))

  echo -e "${C_GREEN}✔ Simulation Finished (${elapsed_ms} ms roundtrip):${C_RESET}"
  echo "$res" | jq .
}

cmd_request() {
  local secret="${1:-}"
  local resource="${2:-read}"

  if [[ -z "$secret" ]]; then
    echo -e "${C_RED}Usage:${C_RESET} $0 request <api-secret> [read|write|admin]"
    exit 1
  fi

  local path="/protected/${resource}"
  local timestamp
  timestamp=$(date +%s)
  local nonce
  nonce=$(openssl rand -hex 16)
  local body_hash
  body_hash=$(echo -n "" | openssl dgst -sha256 | awk '{print $NF}')

  local canonical
  canonical=$(printf "GET\n%s\n%s\n%s\n%s" "$path" "$timestamp" "$nonce" "$body_hash")

  local signature
  signature=$(printf "%s" "$canonical" | openssl dgst -sha256 -hmac "$secret" | awk '{print $NF}')

  echo -e "${C_CYAN}Sending Signed Request to ${path}...${C_RESET}"
  echo -e "  Nonce: ${nonce}"
  echo -e "  Timestamp: ${timestamp}"
  echo -e "  HMAC Signature: ${signature}"

  curl -i -s -X GET "${BASE_URL}${path}" \
    -H "X-API-Key: ${secret}" \
    -H "X-Request-Timestamp: ${timestamp}" \
    -H "X-Request-Nonce: ${nonce}" \
    -H "X-Request-Signature: ${signature}" \
    -H "X-Device-ID: linux-cli-client"
  echo
}

check_deps
if [[ $# -eq 0 ]]; then
  banner
  usage
fi

cmd="$1"
shift

case "$cmd" in
  status) cmd_status ;;
  login) cmd_login "$@" ;;
  keys) cmd_keys ;;
  issue-key) cmd_issue_key "$@" ;;
  issue-honey) cmd_issue_key "$1" "read" "true" ;;
  rotate) curl -s -f -b "$COOKIE_JAR" -X POST "${BASE_URL}/api/keys/$1/rotate" | jq . ;;
  suspend) curl -s -f -b "$COOKIE_JAR" -X POST "${BASE_URL}/api/keys/$1/suspend" | jq . ;;
  revoke) curl -s -f -b "$COOKIE_JAR" -X POST "${BASE_URL}/api/keys/$1/revoke" | jq . ;;
  incidents) cmd_incidents ;;
  verify-audit) cmd_verify_audit ;;
  simulate) cmd_simulate "$@" ;;
  request) cmd_request "$@" ;;
  *)
    echo -e "${C_RED}Unknown command:${C_RESET} $cmd"
    usage
    ;;
esac
