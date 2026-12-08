# SecureLink Connector and CMDB
Status: proposed implementation specification; not deployed.

## Connector
Outbound HTTPS on TCP 443 using per-connector mutual TLS identity, short-lived enrollment tokens, certificate rotation and revocation. No inbound listener required, unrestricted tunnel, arbitrary shell, or remote code execution. Customer-local policy independently limits approved targets, job types, schedules, rate and concurrency. Deny by default; explicit opt-in for active scans. Validate resolved addresses and scope at execution. Signed, versioned jobs with expiry, replay protection and audit events. Signed updates with rollback protection. Bounded encrypted offline queue; redact sensitive data; no passwords, personal files or unrestricted browsing telemetry. Emergency local stop and cloud revocation. Separate collector privileges from transport. Initial collectors: local host inventory and approved read-only imports; later directory and network discovery with explicit authorization.

## CMDB
Tenant-scoped configuration items, classes, typed custom fields, identifiers, interfaces, software inventory, relationships, sites, ownership and support groups. Track provenance, observed_at, last_seen, lifecycle and field-level source precedence. Reconcile using stable identifiers scoped to tenant and source; never merge solely by IP or hostname. Ambiguous matches require review. Preserve manual overrides and history. Stale observations do not imply retirement. CSV import preview, validation and audited bulk edits. RBAC for read/write/export; tenant isolation for all queries, relationships, jobs and evidence.

## Integration
Connector observations -> authenticated ingestion -> schema validation -> reconciliation -> CMDB -> verified findings -> Cyber AI evidence-based investigation -> duplicate check -> deterministic customer routing policy -> ticket. AI cannot expand scan scope, elevate privileges, execute arbitrary commands or close critical incidents without approval. Group assignment must validate tenant membership and eligibility; fallback to triage. Evidence and ticket history remain auditable.

## Delivery sequence
1. Verify CI and database integration baseline; implement identity, tenancy and authorization.
2. CMDB migrations, CRUD, custom fields, import and reconciliation tests.
3. Connector enrollment, revocation, heartbeat and local inventory ingestion; Linux and Windows targets.
4. Scoped job policy and authorized discovery; test replay, cross-tenant access, scope bypass, offline buffering and revocation.
5. Link findings, assets, ownership, tickets and configurable dashboards.
6. Pilot with synthetic or explicitly authorized lab assets before customer rollout.

## Acceptance gates
Cross-tenant denial; expired/revoked identities rejected; unauthorized jobs denied locally; no inbound connector port; duplicate ingestion idempotent; ambiguous asset matches quarantined; manual ownership preserved; audit events recorded; no secrets in telemetry; customer can disable collection. No production rollout until validated.
