# Disposable forward import rehearsal

Build the harness as `//tools/roundtrip:roundtrip`. It imports an admitted
source archive into a disposable Plug store and reports the source census and
restored history boundary.

Pass `--input` and `--output-dir` with a new directory below `/tmp`.
Select `--engine=memory|sqlite|postgres` and
`--history-mode=full|partial|snapshot`. PostgreSQL requires `--postgres-dsn`
for an empty loopback database named `plug_roundtrip_*`. By default the harness
exercises claim/release and an idempotent edit. `--exercise=false` limits the
run to import. The JSON outcome contains counts, digests, and revisions.

`//tools/roundtrip:public_source_runtime_test` checks the delivered public
artifact pin and runs forward import controls on memory, SQLite, and PostgreSQL.
`//tools/roundtrip:fresh_same_run_native_test` exercises independent native
source capture and Plug continuation. Its default runs three Full cases.
Additional modes require the original exact-case native input proof.

The frozen `testdata/readback-8f19/` files record earlier migration evidence.
