#!/bin/bash
# Tests of the image's start script, with random values and a stand-in for kc.sh.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
start=${1:-$here/../scripts/vu-start.sh}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
rnd() { LC_ALL=C tr -dc A-Za-z0-9 < <(head -c 4096 /dev/urandom) | cut -c1-43; }
fail=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }
# the stand-in writes its environment and arguments to a file
printf '#!/bin/bash\nenv > "%s/env"\nprintf "%%s" "${PASSWORD_PRIVATE_RSA_KEY:-}" > "%s/private"\nprintf "%%s\\n" "$@" > "%s/args"\n' "$tmp" "$tmp" "$tmp" > "$tmp/kc"
chmod +x "$tmp/kc"
run() { env -i PATH="$PATH" KC_SCRIPT="$tmp/kc" "$@" bash "$start" start-dev --import-realm >"$tmp/out" 2>&1; }
got() { sed -n "s/^$1=//p" "$tmp/env"; }

v=$(rnd); printf '%s\n' "$v" > "$tmp/pw"
if run KC_DB_PASSWORD_FILE="$tmp/pw" KC_DB_PASSWORD="$(rnd)" && [ "$(got KC_DB_PASSWORD)" = "$v" ] \
   && ! grep -q KC_DB_PASSWORD_FILE "$tmp/env" && ! grep -qF "$v" "$tmp/out" \
   && [ "$(tr '\n' ' ' < "$tmp/args")" = "start-dev --import-realm " ]; then ok "a file is read and wins"; else bad "a file is read and wins"; fi

v=$(rnd)
if run KEYCLOAK_ADMIN_PASSWORD="$v" && [ "$(got KEYCLOAK_ADMIN_PASSWORD)" = "$v" ] \
   && grep -q 'secretfile: env source name=KEYCLOAK_ADMIN_PASSWORD' "$tmp/out" && ! grep -qF "$v" "$tmp/out"; then
  ok "the variable of an older chart is kept"; else bad "the variable of an older chart is kept"; fi

refused() { # label, expected text, variables...
  local label=$1 text=$2 rc=0; shift 2; rm -f "$tmp/env"
  run "$@" || rc=$?
  if [ $rc = 78 ] && grep -q "$text" "$tmp/out" && [ ! -e "$tmp/env" ]; then ok "$label"; else bad "$label (rc=$rc)"; fi
}
: > "$tmp/empty"
refused "a missing file stops the start" 'secretfile: KC_DB_PASSWORD: file missing' KC_DB_PASSWORD_FILE="$tmp/none" KC_DB_PASSWORD="$(rnd)"
refused "an empty file stops the start" 'secretfile: KC_DB_USERNAME: empty' KC_DB_USERNAME_FILE="$tmp/empty"
refused "a directory is no secret file" 'secretfile: KC_DB_PASSWORD: file missing' KC_DB_PASSWORD_FILE="$tmp"
refused "a missing key file stops the start" 'secretfile: PASSWORD_PRIVATE_RSA_KEY: file missing' PASSWORD_PRIVATE_RSA_KEY_FILE="$tmp/none"
# the key pair: every line of the content goes on as the variable, the file's name stays
for name in PASSWORD_PUBLIC_RSA_KEY PASSWORD_PRIVATE_RSA_KEY; do
  a=$(rnd); b=$(rnd); printf '%s\n%s\n' "$a" "$b" > "$tmp/$name"
  if run "${name}_FILE=$tmp/$name" && [ "$(grep -A1 "^$name=" "$tmp/env")" = "$name=$a"$'\n'"$b" ] \
     && [ "$(got "${name}_FILE")" = "$tmp/$name" ] && ! grep -qF -e "$a" -e "$b" "$tmp/out"; then
    ok "the key goes on as variable and file ($name)"; else bad "the key goes on as variable and file ($name)"; fi
done
# The private key loses its two header lines, whichever header it has and however it comes; the public key keeps them.
for head in "PRIVATE KEY" "RSA PRIVATE KEY"; do
  for gap in '\n' ' '; do
    a=$(rnd); b=$(rnd)
    printf -- "-----BEGIN $head-----$gap%s$gap%s$gap-----END $head-----" "$a" "$b" > "$tmp/key"
    how="$head, $([ "$gap" = ' ' ] && echo one line || echo lines)"
    for given in "PASSWORD_PRIVATE_RSA_KEY_FILE=$tmp/key" "PASSWORD_PRIVATE_RSA_KEY=$(cat "$tmp/key")"; do
      case $given in *_FILE=*) from=file ;; *) from=variable ;; esac
      if run "$given" && [ "$(tr -d ' \n' < "$tmp/private")" = "$a$b" ] && ! grep -qF -e "$a" -e "$b" "$tmp/out"; then
        ok "the private key goes on without header lines ($how, $from)"; else bad "the private key goes on without header lines ($how, $from)"; fi
    done
  done
done
v=$(rnd); pub="-----BEGIN PUBLIC KEY----- $v -----END PUBLIC KEY-----"
if run "PASSWORD_PUBLIC_RSA_KEY=$pub" && [ "$(got PASSWORD_PUBLIC_RSA_KEY)" = "$pub" ]; then
  ok "the public key goes on unchanged"; else bad "the public key goes on unchanged"; fi
v=$(rnd); printf '%s' "$v" > "$tmp/setup"
if run OIDC_SETUP_CLIENT_SECRET_FILE="$tmp/setup" && [ "$(got VU_OIDC_SETUP_ENABLED)" = true ] \
   && [ "$(got OIDC_SETUP_CLIENT_SECRET)" = "$v" ]; then ok "the set-up client is on with its file"; else bad "the set-up client is on with its file"; fi
for given in "UNUSED=1" "OIDC_SETUP_CLIENT_SECRET_FILE=$tmp/none"; do
  if run "$given" && [ "$(got VU_OIDC_SETUP_ENABLED)" = false ] && first=$(got OIDC_SETUP_CLIENT_SECRET) && [ ${#first} = 43 ] \
     && run "$given" && [ "$(got OIDC_SETUP_CLIENT_SECRET)" != "$first" ]; then
    ok "the set-up client is off and its secret random (${given%%=*})"; else bad "the set-up client is off and its secret random (${given%%=*})"; fi
done
refused "an empty set-up secret stops the start" 'secretfile: OIDC_SETUP_CLIENT_SECRET: empty' OIDC_SETUP_CLIENT_SECRET_FILE="$tmp/empty"
v=$(rnd); printf '%s\n' "$v" > "$tmp/oidc"
if run OIDC_NAIROBI_CLIENT_SECRET_FILE="$tmp/oidc" && [ "$(got OIDC_NAIROBI_CLIENT_SECRET)" = "$v" ] \
   && other=$(got OIDC_CAIRO_CLIENT_SECRET) && [ ${#other} = 43 ] && [ "$other" != "$v" ] && ! grep -qF "$v" "$tmp/out" \
   && run && [ "$(got OIDC_CAIRO_CLIENT_SECRET)" != "$other" ]; then
  ok "a client secret comes from its file, else it is random"; else bad "a client secret comes from its file, else it is random"; fi
if run OIDC_NAIROBI_CLIENT_SECRET_FILE="$tmp/oidc" && grep -q 'no value given for OIDC_CAIRO_CLIENT_SECRET:' "$tmp/out" \
   && [ "$(grep -c 'no value given for' "$tmp/out")" = 4 ] && ! grep -q 'no value given for OIDC_NAIROBI' "$tmp/out" \
   && ! grep -qF "$(got OIDC_CAIRO_CLIENT_SECRET)" "$tmp/out"; then
  ok "a client without a value is named in the log"; else bad "a client without a value is named in the log"; fi
refused "a missing client secret file stops the start" 'secretfile: OIDC_CAIRO_CLIENT_SECRET: file missing' OIDC_CAIRO_CLIENT_SECRET_FILE="$tmp/none"
# every placeholder of a secret in the realm file is filled by the start script
placeholders=$(jq -r '.clients[].secret // empty' "$here/../provisioning/realm.json" | tr -d '${}')
if run && [ -n "$placeholders" ] && for p in $placeholders; do [ -n "$(got "$p")" ] || exit 1; done; then
  ok "no placeholder of the realm file is left unfilled"; else bad "no placeholder of the realm file is left unfilled"; fi
exit $fail
