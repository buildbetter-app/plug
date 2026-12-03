# V1 owner term, release fence and keyed stop

Leaf-owned evidence for generalized ontology V1 (ledger issue 0000000011).
This package holds the public-wire tests for the durable external term and
floor registry, owner start after term open, refusal of a second dispatcher,
the local release fence on HTTP JSON responses and watch frames, the keyed
stop with its durable local deny and floor-pending result, and the refusal of
owner start on a store whose ontology installed edge-property coverage. Each
cell runs on disposable SQLite and PostgreSQL stores through loopback HTTP.

TEST-ONLY engine instruments for the F6 release-controls cell live beside the
cells and are proven by `TestInstrumentControls` (evidence cell
`F6-instrument-controls`) with positive and negative controls on both engines:
a Linux inotify probe of the SQLite publication and head lock files
(`lockprobe_linux_test.go`), an exact PostgreSQL transaction-ID boundary on
the engine probe (`store_test.go`; the disposable container runs with
autovacuum off), store `read_begin` and `write_begin` trace events, a
PostgreSQL wire proxy that cuts a COMMIT or drops its acknowledgement
(`proxy_test.go`), and a SIMULATED indeterminate SQLite commit for one armed
request (`faults_test.go`). None of them changes production code.
