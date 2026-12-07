#!/bin/sh
set -e
DATA=/app/data
if [ "$(stat -c %U "$DATA" 2>/dev/null)" != "appuser" ]; then
  chown -R appuser:appgroup "$DATA"
fi
if ! su-exec appuser test -w "$DATA"; then
  echo "FATAL: /app/data is not writable by appuser" >&2
  exit 1
fi
exec su-exec appuser bun run src/index.ts
