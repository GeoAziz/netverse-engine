# NetVerse Engine

## PostgreSQL schema migrations

The canonical baseline schema is in `migrations/001_initial_schema.sql` and is
applied through Alembic. Generate SQL without connecting to a database with:

```sh
DATABASE_URL=postgresql+psycopg://netverse@localhost/netverse \
  ./venv/bin/alembic upgrade head --sql
```

Apply migrations only after reviewing the generated SQL and selecting the
intended database:

```sh
DATABASE_URL=postgresql+psycopg://USER:PASSWORD@HOST/DATABASE \
  ./venv/bin/alembic upgrade head
```

The incident Firestore migration is a separate, explicit cloud operation. Run
`scripts/migrate_incidents_to_firestore.py --dry-run` to validate input without
connecting to Firebase.

## Agent gateway mTLS

The `/agent/v1/ws/{agent_id}` gateway requires a registered SHA-256 fingerprint
of the client certificate's DER bytes. The TLS endpoint must validate the
certificate chain and expose the verified leaf certificate through the ASGI
`tls.client_cert` extension; the gateway deliberately does not trust
certificate-identity headers. Administrators can rotate a fingerprint with
`PUT /api/v1/agents/{agent_id}/certificate`. Active connections recheck the
agent record in Redis every five seconds and close when it is revoked or its
certificate is rotated. Redis must be available to accept the WebSocket.

The nftables helper only constructs allowlisted argument vectors; it does not
execute them. Its commands assume the isolated executor has created the
`inet netverse` table, `input` chain, and IPv4/IPv6 block sets. The API does not
apply firewall rules to the host.
