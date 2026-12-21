#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
python3 e2e/test.py --preflight
extra=""
case "${1:-}" in
  "") ;;
  --openvpn) extra="-f compose.openvpn-test.yaml" ;;
  *) echo "Usage: $0 [--openvpn]" >&2; exit 2 ;;
esac
compose() {
  docker compose -p nonrusvpn-e2e -f compose.yaml -f compose.e2e.yaml $extra --profile e2e "$@"
}
trap 'compose down -v' EXIT
compose up --build --exit-code-from tests
