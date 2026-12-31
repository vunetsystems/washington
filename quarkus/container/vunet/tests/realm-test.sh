#!/bin/bash
# Checks the realm file that the image ships (needs jq). Prints paths only, never a value.
# usage: realm-test.sh [realm.json]
set -euo pipefail
realm=${1:-$(dirname "$0")/../provisioning/realm.json}
[ -s "$realm" ] || { echo "FAIL realm file missing: $realm"; exit 1; }
jq empty "$realm" 2>/dev/null || { echo "FAIL realm file is not JSON"; exit 1; }
fail=0
check() { # name, jq filter that lists offending paths
  local found
  found=$(jq -r "$2" "$realm")
  if [ -z "$found" ]; then echo "ok   $1"; else echo "FAIL $1: $found" | tr '\n' ' '; echo; fail=1; fi
}
check "no user for a person is shipped" \
  '.users | to_entries[] | select(.value.serviceAccountClientId == null) | "$.users[\(.key)]"'
check "no password or hash is shipped" \
  'paths as $p | select($p[-1] == "credentials" or $p[-1] == "secretData" or $p[-1] == "hashedSaltedValue")
   | select(getpath($p) != [] and getpath($p) != null) | $p | map(tostring) | join(".")'
check "no private key or key material is shipped" \
  'paths(strings) as $p | select($p[-1] == "privateKey" or $p[0] == "components" and $p[-2] == "secret"
   or (getpath($p) | test("-----BEGIN [A-Z ]*PRIVATE KEY"))) | $p | map(tostring) | join(".")'
check "the set-up client is off unless its secret is given, and may only manage users" \
  '([.clients[] | select(.clientId == "oidc-setup" and .enabled == "${VU_OIDC_SETUP_ENABLED}"
      and .secret == "${OIDC_SETUP_CLIENT_SECRET}" and .publicClient == false and .standardFlowEnabled == false
      and .directAccessGrantsEnabled == false
      and (.defaultClientScopes | index("kc-admin-api")) != null)] | if length == 1 then empty else "$.clients[oidc-setup]" end),
   ([.users[] | select(.serviceAccountClientId == "oidc-setup") | .clientRoles]
      | if . == [{"realm-management": ["manage-users"]}] then empty else "$.users[oidc-setup]" end)'
check "no client secret is shipped, only placeholders" \
  '.clients | to_entries[] | select(.value.secret != null and (.value.secret | test("^\\$\\{[A-Z_]+\\}$") | not))
   | "$.clients[\(.key)].secret"'
exit $fail
