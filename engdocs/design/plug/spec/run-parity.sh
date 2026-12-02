#!/usr/bin/env bash
set -euo pipefail

artifact_dir=$(cd -- "$(dirname -- "$0")" && pwd)
source_root=$(pwd)
spec=$(realpath -- "${1:-$artifact_dir/../generalized-ontology-and-principals.md}")
inventory=$(realpath -- "${2:-$artifact_dir/beads-compatibility-inventory.md}")
expected_head=$(git rev-parse HEAD)
expected_tree=$(git rev-parse 'HEAD^{tree}')
expected_parent=$(git rev-parse 'HEAD^')
source_base=b399c38266d1a44269cfe91c931d70084df59c9c
export GOTOOLCHAIN=local
export GIT_OPTIONAL_LOCKS=0
git merge-base --is-ancestor "$source_base" HEAD
git diff --quiet "$source_base" -- internal go.mod go.sum
test "$(go env GOVERSION)" = go1.26.10

work=$(mktemp -d "${TMPDIR:-/tmp}/plug-parity-run.XXXXXXXX")
export TMPDIR="$work"
export PLUG_DESIGN_SPEC="$spec" PLUG_PARITY_INVENTORY="$inventory"
overlay="$work/overlay.json"
python3 - "$source_root" "$artifact_dir" "$overlay" "$spec" "$inventory" "$work" <<'PY'
import json
import sys
from pathlib import Path

root, files, overlay, spec, inventory, work = map(Path, sys.argv[1:])
overlay.write_text(json.dumps({"Replace": {
    str(root / "internal/core/service/phase_one_transition_parity_test.go"): str(files / "beads-transition-oracle.go.txt"),
    str(root / "internal/server/authzrpc/phase_one_parity_inventory_test.go"): str(files / "beads-method-inventory.go.txt"),
}}, indent=2) + "\n")

def mutate(name, source, was, replacement):
    text = source.read_text()
    if was not in text:
        raise SystemExit(f"mutation anchor missing: {name}")
    (work / name).write_text(text.replace(was, replacement, 1))

mutate("bad-claim.md", spec, '"work_item", "clear_claim", "allowed"', '"work_item", "clear_direct", "allowed"')
mutate("bad-close.md", spec, '"work_item", "children_done_close"', '"work_item", "children_done"')
mutate("bad-create.md", spec, '    "backlog": ["allowed"]', '    "other": ["allowed"]')
mutate("duplicate-action.md", spec, '  "actions": {', '  "actions": {},\n  "actions": {')
mutate("trailing-json.md", spec, '\n  }\n}\n' + chr(96) * 3, '\n  }\n}\n{}\n' + chr(96) * 3)
mutate("bad-registry.md", inventory, '@bead.release@ @bead.heartbeat@'.replace("@", chr(96)), '@bead.heartbeat@'.replace("@", chr(96)))
PY
printf 'HEAD=%s\nTREE=%s\nPARENT=%s\nSOURCE_BASE=%s\n' "$expected_head" "$expected_tree" "$expected_parent" "$source_base"
go version
for input in "$spec" "$inventory" "$artifact_dir/beads-transition-oracle.go.txt" "$artifact_dir/beads-method-inventory.go.txt" "$overlay"; do
    sha256sum "$input"
done
printf 'start_utc=%s\n' "$(date -u +%FT%TZ)"
pattern='^(TestStockTransitionParity|TestParity.*|TestBeadsDesignMethodInventory)$'
printf 'Positive command\n'
printf '%q ' go test -mod=readonly -overlay "$overlay" -count=1 -run "$pattern" -v ./internal/core/service ./internal/server/authzrpc
printf '\n'
go test -mod=readonly -overlay "$overlay" -count=1 -run "$pattern" -v ./internal/core/service ./internal/server/authzrpc | tee "$work/positive.log"

reject() {
    local file="$1" diagnostic="$2" target="$3" testcase="$4"
    local output="$work/$file.log" status
    if [[ "$target" == "./internal/core/service" ]]; then
        if PLUG_DESIGN_SPEC="$work/$file" go test -mod=readonly -overlay "$overlay" -count=1 -run "$testcase" -v "$target" > "$output" 2>&1; then
            printf 'RED: unexpected acceptance for %s\n' "$file"
            return 1
        else
            status=$?
        fi
    else
        if PLUG_PARITY_INVENTORY="$work/$file" go test -mod=readonly -overlay "$overlay" -count=1 -run "$testcase" -v "$target" > "$output" 2>&1; then
            printf 'RED: unexpected acceptance for %s\n' "$file"
            return 1
        else
            status=$?
        fi
    fi
    grep -F -m 1 -- "$diagnostic" "$output"
    printf 'EXPECTED_RED %s exit=%s\n' "$file" "$status"
}

for mutation in claim close create; do
    reject "bad-$mutation.md" "parity mismatch" ./internal/core/service '^TestStockTransitionParity$/^legacy$'
done
reject duplicate-action.md 'duplicate or invalid key "actions"' ./internal/core/service '^TestStockTransitionParity$/^legacy$'
reject trailing-json.md 'trailing JSON after stock table' ./internal/core/service '^TestStockTransitionParity$/^legacy$'
reject bad-registry.md 'fixed inventory mismatch' ./internal/server/authzrpc '^TestBeadsDesignMethodInventory$'
git diff --quiet "$source_base" -- internal go.mod go.sum
printf 'end_utc=%s\nscratch_receipts=%s\nPASS phase-1 design evidence\n' "$(date -u +%FT%TZ)" "$work"
