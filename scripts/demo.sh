#!/usr/bin/env bash
# End-to-end walkthrough: Keycloak login -> token exchange (downscope +
# session_id) -> OpenSearch DLS -> audit log line containing the session id.
#
# Usage: scripts/demo.sh [username]      (default: alice, password "password")
set -euo pipefail

USER_NAME="${1:-alice}"
KC=http://localhost:8080/realms/opensearch/protocol/openid-connect/token
TES=http://localhost:8081/oauth2/token
OS=http://localhost:9201      # gateway -> OpenSearch (adds X-Session-Id for audit logs)
SESSION_ID="demo-$(date +%s)-$RANDOM"

jwt_claims() { # decode a JWT payload
  local p; p=$(cut -d. -f2 <<<"$1" | tr '_-' '/+'); while (( ${#p} % 4 )); do p+="="; done
  base64 -d <<<"$p"
}
count() { curl -sk -H "Authorization: Bearer $1" "$OS/documents/_count" | jq -r '.count // .'; }
hr() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

hr "1. Keycloak password grant for $USER_NAME"
KC_TOKEN=$(curl -sf "$KC" -d grant_type=password -d client_id=test-client -d client_secret=test-client-secret \
  -d username="$USER_NAME" -d password=password -d scope=openid | jq -r .access_token)
jwt_claims "$KC_TOKEN" | jq '{iss, preferred_username, groups_count: (.groups|length), first_groups: .groups[:5]}'
echo "Token size: ${#KC_TOKEN} bytes"

hr "2. Query OpenSearch directly with the Keycloak token (DLS on all groups)"
echo "documents visible: $(count "$KC_TOKEN")"

hr "3. RFC 8693 token exchange: downscope to A1000,A1150,A2500 and add session_id"
RESP=$(curl -sf "$TES" -u test-client:test-client-secret \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token="$KC_TOKEN" \
  -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d audience=opensearch \
  -d groups=A1000,A1150,A2500 \
  -d session_id="$SESSION_ID")
jq '.access_token |= .[:40] + "..."' <<<"$RESP"
TES_TOKEN=$(jq -r .access_token <<<"$RESP")
jwt_claims "$TES_TOKEN" | jq '{iss, sub, preferred_username, groups, session_id, client_id, aud, exp}'

hr "4. Query OpenSearch with the exchanged token (DLS on downscoped groups)"
echo "documents visible: $(count "$TES_TOKEN")"
curl -sk -H "Authorization: Bearer $TES_TOKEN" "$OS/documents/_search?size=20&_source=title,groups" \
  | jq -r '.hits.hits[]._source | "  \(.groups|join(","))\t\(.title)"'

hr "5. OpenSearch identity for the exchanged token"
curl -sk -H "Authorization: Bearer $TES_TOKEN" "$OS/_plugins/_security/authinfo" \
  | jq '{user_name, backend_roles, roles, custom_attribute_names}'

hr "6. OpenSearch audit log lines with session id $SESSION_ID"
sleep 2
LINES=$(docker compose logs opensearch --since 2m 2>/dev/null | grep -F "$SESSION_ID" | tail -2 || true)
[[ -n "$LINES" ]] && sed 's/^/  /' <<<"$LINES" || echo "  (no audit line found)"

hr "7. Proxied JWKS (Keycloak + token exchange keys)"
curl -s http://localhost:8081/.well-known/jwks.json | jq -r '.keys[] | "  kid=\(.kid) kty=\(.kty) use=\(.use // "-") alg=\(.alg // "-")"'
