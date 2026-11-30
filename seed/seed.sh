#!/bin/sh
# Creates the "documents" index and loads sample documents. Each document has
# a "groups" field; DLS shows a document only to users holding one of them.
set -eu
OS="${OPENSEARCH_URL:-https://localhost:9200}"
AUTH="admin:${OPENSEARCH_ADMIN_PASSWORD}"
c() { curl -sk -u "$AUTH" -H 'Content-Type: application/json' "$@"; }

if c -o /dev/null -w '%{http_code}' "$OS/documents" | grep -q 200; then
  echo "documents index already exists - skipping seed"; exit 0
fi

c -X PUT "$OS/documents" -d '{
  "settings": {"number_of_shards": 1, "number_of_replicas": 0},
  "mappings": {"properties": {
    "title":  {"type": "text"},
    "groups": {"type": "keyword"},
    "body":   {"type": "text"}
  }}
}'; echo

BULK=$(mktemp)
add() { # id title groups-json
  printf '{"index":{"_index":"documents","_id":"%s"}}\n{"title":"%s","groups":%s,"body":"Visible to %s"}\n' \
    "$1" "$2" "$3" "$(echo "$3" | tr -d '"[]')" >> "$BULK"
}
# Hand-picked documents (see README for who can see what).
add a1000      "Only A1000"             '["A1000"]'
add a1050      "Only A1050"             '["A1050"]'
add a1150      "Only A1150"             '["A1150"]'
add a1250      "Only A1250"             '["A1250"]'
add a1500      "Only A1500"             '["A1500"]'
add a2500      "Only A2500"             '["A2500"]'
add a1000-1250 "A1000 or A1250"         '["A1000","A1250"]'
add nogroup    "No groups (invisible)"  '[]'
# One document per 10th group: A1000, A1010, ... A2990 (200 docs).
i=1000
while [ $i -lt 3000 ]; do
  add "gen-A$i" "Generated for A$i" "[\"A$i\"]"
  i=$((i + 10))
done

c -X POST "$OS/_bulk?refresh=true" --data-binary "@$BULK" | head -c 200; echo
echo "seeded $(c "$OS/documents/_count" )"
