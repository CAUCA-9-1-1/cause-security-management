# ADR Records Overview

This index tracks Architecture Decision Records (ADRs) stored in this folder.

## How to Use

1. Add one markdown file per architectural decision under `docs/adr/records/`.
2. Use a clear, sortable naming convention: `YYYY-MM-DD-short-title.md`.
3. Update this overview with each new ADR, keeping its status column current.

## Records

| Title | Status | ADR Record |
|---|---|---|
| Multi-Scheme Authentication Routing For JWT And Certificate Flows | accepted | [2026-06-04-multi-scheme-authentication-routing.md](2026-06-04-multi-scheme-authentication-routing.md) |
| Default Authorization And Controller Conventions | accepted | [2026-06-04-default-authorization-and-controller-conventions.md](2026-06-04-default-authorization-and-controller-conventions.md) |
| Modular Packaging Boundaries Across Core Http And Wolverine | accepted | [2026-06-04-modular-packaging-boundaries.md](2026-06-04-modular-packaging-boundaries.md) |
| Extensible Security Service Registration Through Options | accepted | [2026-06-04-extensible-security-service-registration.md](2026-06-04-extensible-security-service-registration.md) |
| EF Core Security Model Integration Through Base Context And Mappings | accepted | [2026-06-04-ef-core-security-model-integration.md](2026-06-04-ef-core-security-model-integration.md) |
| Security Testing Strategy Across Unit And Integration Layers | accepted | [2026-06-04-security-testing-strategy.md](2026-06-04-security-testing-strategy.md) |
| Mobile Version Compatibility Policy Using Semantic Version Gates | accepted | [2026-06-04-mobile-version-compatibility-policy.md](2026-06-04-mobile-version-compatibility-policy.md) |
| Multi-Package Release Governance For SecurityManagement Libraries | accepted | [2026-06-04-multi-package-release-governance.md](2026-06-04-multi-package-release-governance.md) |
| Exclude Cause.SecurityManagement.Wolverine From The Published Release Set | accepted | [2026-06-04-exclude-wolverine-from-published-release-set.md](2026-06-04-exclude-wolverine-from-published-release-set.md) |
| Permission-Based Authorization Gate For Regular Users | accepted | [2026-08-11-permission-based-authorization-gate.md](2026-08-11-permission-based-authorization-gate.md) |
| Distinguish Data-Integrity Faults From Rejected Certificates In Certificate Authentication | accepted | [2026-08-13-certificate-authentication-failure-semantics.md](2026-08-13-certificate-authentication-failure-semantics.md) |
| Host-Owned Row-Scope Checks On Management Endpoints | superseded | [2026-08-24-host-owned-row-scope-checks-on-management-endpoints.md](2026-08-24-host-owned-row-scope-checks-on-management-endpoints.md) |
| Emit One Authorization Rejection Log Per 401 | accepted | [2026-09-14-single-authorization-rejection-log-per-401.md](2026-09-14-single-authorization-rejection-log-per-401.md) |
| Multi-Target net10.0 And net11.0 With Central Package Management | accepted | [2026-11-23-multi-target-frameworks-and-central-package-management.md](2026-11-23-multi-target-frameworks-and-central-package-management.md) |
| Host-Owned Authorization Hooks On Management Endpoints | accepted | [2026-11-26-host-owned-authorization-hooks-on-management-endpoints.md](2026-11-26-host-owned-authorization-hooks-on-management-endpoints.md) |
| Stored Secret Formats And Upgrade Date | accepted | [2026-12-03-stored-secret-formats-and-upgrade-date.md](2026-12-03-stored-secret-formats-and-upgrade-date.md) |

## Review Protocol

Before proposing or implementing any major architectural change:

1. Review all relevant ADR records in this folder.
2. Reference the specific ADR files consulted.
3. Explain alignment with existing decisions or justify intentional deviations.
