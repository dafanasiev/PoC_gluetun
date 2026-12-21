#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [[ -z ${OVPN_FILE:-} ]]; then
    shopt -s nullglob
    profiles=("$PWD"/*.ovpn)
    if (( ${#profiles[@]} != 1 )); then
        echo "Set OVPN_FILE or place one *.ovpn file in the project directory" >&2
        exit 1
    fi
    export OVPN_FILE="${profiles[0]}"
fi
[[ -f $OVPN_FILE ]] || { echo "Missing profile: $OVPN_FILE" >&2; exit 1; }
export ROUTER_UID="$(id -u)" ROUTER_GID="$(id -g)"
exec docker compose up --build "$@"
