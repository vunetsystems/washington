#!/bin/bash
# Start script of the image: reads the secrets that come as files and starts kc.sh with the chart's arguments.
# For <NAME>_FILE the file's content is exported as <NAME> for this process; else <NAME> is taken as it is.
# A file that is named and cannot be used ends the start with exit code 78. A value is never printed.
set -euo pipefail

fail() { echo "secretfile: $1: $2" >&2; exit 78; }

# sets VALUE from the file that <NAME>_FILE names, minus one trailing line end
read_file() {
  local path_var="$1_FILE" path
  path=${!path_var}
  [ -f "$path" ] && [ -r "$path" ] || fail "$1" "file missing"
  VALUE=$(cat "$path" && printf x)
  VALUE=${VALUE%x}
  VALUE=${VALUE%$'\n'}
  VALUE=${VALUE%$'\r'}
  [ -n "$VALUE" ] || fail "$1" "empty"
}

load() {
  local name=$1 path_var="$1_FILE"
  if [ -n "${!path_var:-}" ]; then
    read_file "$name"
    export "$name=$VALUE"
    unset "$path_var"
  elif [ -n "${!name:-}" ]; then
    echo "WARN secretfile: env source name=$name" >&2
  fi
}

for name in KC_DB_USERNAME KC_DB_PASSWORD KC_BOOTSTRAP_ADMIN_USERNAME KC_BOOTSTRAP_ADMIN_PASSWORD \
            KEYCLOAK_ADMIN KEYCLOAK_ADMIN_PASSWORD; do
  load "$name"
done

# a value nobody knows: fills a placeholder of the realm file for which no file is given
random_value() {
  LC_ALL=C tr -dc A-Za-z0-9 < <(head -c 4096 /dev/urandom) | cut -c1-43
}

# The set-up client of a new site makes its first administrator. The chart mounts its secret as an optional volume:
# once the site is claimed the file is gone, and the server still starts. The realm file decides only at the first
# import, so the sign-in form plug-in (marauder, SetupClient) disables the client at each start that has no secret. Until
# that restart the store job vs-apply-keycloak closes it.
if [ -n "${OIDC_SETUP_CLIENT_SECRET_FILE:-}" ] && [ ! -e "$OIDC_SETUP_CLIENT_SECRET_FILE" ]; then
  unset OIDC_SETUP_CLIENT_SECRET_FILE OIDC_SETUP_CLIENT_SECRET
fi
load OIDC_SETUP_CLIENT_SECRET
if [ -n "${OIDC_SETUP_CLIENT_SECRET:-}" ]; then
  export VU_OIDC_SETUP_ENABLED=true
else
  export VU_OIDC_SETUP_ENABLED=false
  OIDC_SETUP_CLIENT_SECRET=$(random_value)
  export OIDC_SETUP_CLIENT_SECRET
fi

# Client secrets of the realm file: the vault's value from its file. Keycloak reads the placeholders only when
# it imports the realm for the first time. A client for which nothing is given gets a value nobody knows.
for name in OIDC_CAIRO_CLIENT_SECRET OIDC_DENVER_ORCHESTRATION_CLIENT_SECRET OIDC_NAIROBI_CLIENT_SECRET \
            OIDC_ORCHESTRATOR_CLIENT_SECRET OIDC_OMNIAGENT_SERVICE_CLIENT_SECRET; do
  load "$name"
  if [ -z "${!name:-}" ]; then
    echo "WARN secretfile: no value given for $name: a random one is used if the realm is imported at this start" >&2
    value=$(random_value)
    export "$name=$value"
  fi
done
unset value

# The key pair of the sign-in form: a missing file is refused here, before the server starts. The content goes on as the
# variable, which is all that the form plug-in up to v1.0.7 reads; the file's name stays, a later plug-in reads the file.
for name in PASSWORD_PUBLIC_RSA_KEY PASSWORD_PRIVATE_RSA_KEY; do
  path_var="${name}_FILE"
  if [ -n "${!path_var:-}" ]; then
    read_file "$name"
    export "$name=$VALUE"
  fi
done
unset VALUE

# The private key goes on without its two header lines: every version of the form plug-in takes it so, under either of
# the two headers. The public key keeps its lines, the sign-in page takes it as it is.
if [ -n "${PASSWORD_PRIVATE_RSA_KEY:-}" ]; then
  key=$PASSWORD_PRIVATE_RSA_KEY
  for mark in BEGIN END; do
    for head in "PRIVATE KEY" "RSA PRIVATE KEY"; do key=${key//"-----$mark $head-----"/}; done
  done
  export "PASSWORD_PRIVATE_RSA_KEY=$key"
  unset key
fi

exec "${KC_SCRIPT:-/opt/keycloak/bin/kc.sh}" "$@"
