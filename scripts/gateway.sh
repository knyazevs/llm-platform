#!/usr/bin/env sh
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
state=${LLM_GATEWAY_HOME:-"$HOME/.llm-platform/server-state"}
[ -f "$state/.env" ] || { echo 'Initialize the server first: python3 init_server.py' >&2; exit 1; }
cd "$state"
exec "$here/bin/llm-gateway" "$@"
