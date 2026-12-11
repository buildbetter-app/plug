# Local CI and PR certification

From a Plug checkout, run the following on a trusted Linux development host with Python 3.9+, GNU `timeout`, Git, Rust and Node/npm. Publishing also needs a GitHub CLI identity with access to `nikhilshinday/plug`. Developers and Astra agents use the same commands.

```sh
# Full test and release run, defaulting to the commit at HEAD
timeout -k 10 7200 scripts/ci/plug-ci </dev/null

# Push your branch first. Test its exact PR head, publish both results and update the PR comment.
timeout -k 10 7200 scripts/ci/plug-ci run "$PR_HEAD_SHA" --certify --pr "$PR_NUMBER" </dev/null

# For a PR test gate without release binaries
timeout -k 10 7200 scripts/ci/plug-ci --sha "$PR_HEAD_SHA" --no-release --certify </dev/null

# Publish a previous successful detached run, then independently read the result from GitHub
timeout -k 10 180 scripts/ci/plug-ci certify "$PR_HEAD_SHA" --pr "$PR_NUMBER" </dev/null
timeout -k 10 120 scripts/ci/plug-ci verify "$PR_HEAD_SHA" </dev/null

# Export a release to a new or empty directory
timeout -k 10 7200 scripts/ci/plug-ci --build --export-artifacts "$RELEASE_DIR" </dev/null

# Test local edits or run the CLI's regression tests
timeout -k 10 3600 scripts/ci/plug-ci --working-tree --shell </dev/null
timeout -k 10 120 python3 -B -m unittest discover -s scripts/ci/tests -v </dev/null
```

## Suites and receipts

`--rust` runs `cargo test --workspace --locked` with `RUSTFLAGS="-D warnings"`. Set `PLUG_TEST_POSTGRES_URL` to a disposable test database to exercise the PostgreSQL conformance and parity cases. Those tests return early if it is unset. The receipt records whether the database was configured and omits its URL.

`--shell` installs the shell lockfile with `npm ci`, runs Vitest with a JSON report, and builds the shell. `--build` builds the release binaries with warnings denied and hashes both binaries and every file under the built shell's `dist/`. Combine flags to select suites. `--all` is the default. Both Rust and shell tests must pass to publish the shared `plug/local-ci` context. Release builds are optional for that context.

A commit run creates a detached worktree and a fresh Cargo target directory, then removes both. `--working-tree` runs in place, including `npm ci` and shell build outputs when selected. Its receipt lives under `working-tree/` and is ineligible for publication. Execute reviewed revisions and use a trusted copy of this tool. A detached worktree isolates source changes. Test programs still run with the local account's access.

The latest receipt is `/tmp/plug-ci/receipts/<full-sha>.json`. Each completed attempt also retains `runs/<run_id>/receipt.json` and command logs. Use `--receipt-dir DIR` or `PLUG_CI_RECEIPT_DIR` on both run and certify for persistent storage. Choose a directory you own and control. Replay trusts those local files. A per-SHA lock serializes runs sharing a receipt directory. Rerunning marks the latest receipt in progress before starting tests. A failed run replaces the latest result and returns a nonzero exit code.

`--export-artifacts DIR` stages and verifies a release before publishing the directory containing `plugd`, `plug`, `plug-shell/dist/` and `sha256.json`. Digests are SHA-256 over individual file bytes, keyed by relative export path.

## GitHub and the merge gate

The publisher resolves the local commit and tree and checks both against GitHub. With `--pr N`, it checks the current PR head and updates the App's marked verification comment. The default `--method auto` starts a Check Run and posts a pending commit status. It completes each permitted channel with success or failure. A recognized permission denial allows auto to use the other channel. For a single channel, select `--method check-run` or `--method status`.

`verify` prints JSON and exits zero when it finds a successful result from the expected publisher on the exact SHA. Auto verification reads both APIs and requires every matching channel present to pass. Pending, failed, missing evidence and API errors produce a nonzero exit. Use an explicit method when the identity can read only one channel. The Check Run includes suite counts, durations, skipped suites and release digests.

The default publisher is `nikhil-s-buildbetter-remote-dev` (App ID `2838989`). Publishing requires an installation with write access to Checks and Commit statuses on `nikhilshinday/plug`; updating the PR verification comment also requires permission to write pull request comments. Ruleset `28843585` requires a PR review. To make local certification required, a repository admin can add a required status check with context `plug/local-ci` and select that App as the expected source. GitHub can require both a check and a commit status when both use the same name, so use the same publication method consistently. [GitHub required checks documentation](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches#require-status-checks-before-merging)

## Host configuration

The CLI uses tools on PATH with fallbacks for the forge host's Nix Rust 1.95 and Paseo Node 24. Set `PLUG_CI_RUST_BIN`, `PLUG_CI_CARGO_BIN`, or `PLUG_CI_NODE_BIN` to an explicit **bin directory**. `SSL_CERT_FILE` or the detected host CA bundle supplies defaults for Git, Cargo and Node (`NODE_EXTRA_CA_CERTS`). `PLUG_CI_TIMEOUT` controls the timeout in seconds for each test, install or build command. The default is 3600.

GitHub commands prefer the forge host's `gh-app`, then the remote-dev skill's `gh-remote`, then `gh` on PATH. `PLUG_CI_GH` selects an explicit executable. For a different trusted publisher, set `PLUG_CI_APP_ID` and/or `PLUG_CI_STATUS_ACTOR` consistently on the publishing and verifying hosts. The default status actor is `nikhil-s-buildbetter-remote-dev[bot]`. Credentials stay with the selected helper.
