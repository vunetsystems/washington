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

# the key pair is read by the sign-in form itself; a missing file is refused here, before the server starts
for name in PASSWORD_PUBLIC_RSA_KEY PASSWORD_PRIVATE_RSA_KEY; do
  path_var="${name}_FILE"
  if [ -n "${!path_var:-}" ]; then read_file "$name"; fi
done
unset VALUE

exec "${KC_SCRIPT:-/opt/keycloak/bin/kc.sh}" "$@"
