# V1 owner term, release fence and keyed stop

Leaf-owned evidence for generalized ontology V1 (ledger issue 0000000011).
This package holds the public-wire tests for the durable external term and
floor registry, owner start after term open, refusal of a second dispatcher,
the local release fence on HTTP JSON responses and watch frames, the keyed
stop with its durable local deny and floor-pending result, and the refusal of
owner start on a store whose ontology installed edge-property coverage. Each
cell runs on disposable SQLite and PostgreSQL stores through loopback HTTP.
