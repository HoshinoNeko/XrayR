#!/usr/bin/env bash
set -euo pipefail

if [ "$(go env GOOS)" != linux ]; then
  echo "Skipping Vision splice integration tests: Linux TCP splice is required"
  exit 0
fi

root=$(git rev-parse --show-toplevel)
cd "$root"
tags=${1:-}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Build a separate negative control. Production source and binaries have no
# bypass switch. Fail if the overlay no longer removes exactly one guard.
source_file="$root/app/mydispatcher/default.go"
if [ "$(grep -c '^[[:space:]]*sessionInbound.CanSpliceCopy = 3$' "$source_file")" -ne 1 ]; then
  echo "Expected exactly one XrayR splice guard assignment" >&2
  exit 1
fi
sed '/^[[:space:]]*sessionInbound.CanSpliceCopy = 3$/d' "$source_file" > "$tmp/dispatcher.go"
python3 - "$source_file" "$tmp" <<'PY'
import json
from pathlib import Path
import sys

source, temporary = sys.argv[1:]
temporary = Path(temporary)
(temporary / "overlay.json").write_text(json.dumps({
    "Replace": {source: str(temporary / "dispatcher.go")},
}))
PY

CGO_ENABLED=1 go test -mod=readonly -race -tags "$tags" ./app/mydispatcher \
  -run '^(TestSplice.*|TestStatsWriter)$' -count=1 -timeout=90s
CGO_ENABLED=1 go test -mod=readonly -race -tags "$tags" ./service/controller \
  -run '^TestVision' -count=1 -timeout=180s

# The unguarded path is deliberately exercised outside the race run. It uses
# the original core's splice state transitions, which the fix avoids.
go test -mod=readonly -tags "$tags" -overlay "$tmp/overlay.json" \
  -ldflags '-X github.com/HoshinoNeko/XrayR/service/controller.visionSpliceMode=control' \
  ./service/controller -run '^TestVision' -count=1 -timeout=180s -v
