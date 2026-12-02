#!/usr/bin/env bash
# Run from the repository root with the reference artifacts in one directory.
set -euo pipefail
spec_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_dir=$PWD
if [[ ! -f "$repo_dir/internal/core/ontology/default.go" ]]; then
  echo "Run from the repository root." >&2
  exit 2
fi
case "${1:-all}" in
  all) test_pattern='^TestEdition2(StockDeclarations|MinimalAndScopeActivity|Rejections)$' ;;
  positive) test_pattern='^TestEdition2(StockDeclarations|MinimalAndScopeActivity)$' ;;
  negative) test_pattern='^TestEdition2Rejections$' ;;
  *) echo "Expected all, positive, or negative." >&2; exit 2 ;;
esac
overlay_file=$(mktemp "${PLUG_EDITION2_SCRATCH:-${TMPDIR:-/tmp}}/plug-edition-2-overlay.XXXXXXXX.json")
trap 'rm -f -- "$overlay_file"' EXIT
python3 - "$overlay_file" "$repo_dir" "$spec_dir" <<'PY'
import json
import pathlib
import sys
path, repo, spec = map(pathlib.Path, sys.argv[1:])
path.write_text(json.dumps({"Replace": {
    str(repo / "internal/core/ontology/edition_2_design_witness_test.go"):
    str(spec / "edition-2-oracle.go.txt"),
}}))
PY
env GOTOOLCHAIN=local PLUG_EDITION2_MINIMAL="$spec_dir/minimal-document.json" \
  go test -mod=readonly -overlay "$overlay_file" -count=1 -run "$test_pattern" -v \
  ./internal/core/ontology
