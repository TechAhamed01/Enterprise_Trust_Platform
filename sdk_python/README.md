# ETP Python SDK (`etp-sdk`)

Plug-and-play tamper-evident security middleware for enterprise relational databases.

## Features
- **Approach A Connection Proxy**: Wraps standard DB-API 2.0 database connections (`psycopg2`) in a single line of code.
- **Transparent Query Interception**: Automatically extracts before/after state snapshots on mutating queries (`INSERT`, `UPDATE`, `DELETE`).
- **Atomic Local Audit Logging**: Writes cryptographic audit snapshots into the caller's active database transaction.
- **Deterministic Cryptographic Proofs**: Generates RFC 8785 canonical strings, SHA-256 digests, and SECP256k1 digital signatures.
- **Durable Local Outbox Fallback**: Spools proofs locally when external ledger gateways are unreachable.

