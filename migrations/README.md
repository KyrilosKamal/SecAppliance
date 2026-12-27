# Migrations

The Rust storage crate (`crates/secappliance-storage`) owns schema v8 —
the same table set as the Python database — applied idempotently at open
with a `.bak-v<N>` backup via the SQLite backup API before migration.
`0001_schema_v8.sql` is the human-readable DDL reference; the code DDL is
authoritative.
