# Stored Secret Formats And Upgrade Date

* Status: accepted
* Date: 2026-12-03
* Deciders: Frédéric Catellier-Poulin
* Technical Story: none

## Summary

Passwords are stored with PBKDF2-HMAC-SHA512 at 210,000 iterations, and session tokens and external-system keys as `sha256:` plus 64 hex characters. Earlier formats still verify and are converted on use, so nobody logs out or resets a password. A host can set a date before which the 11.1 formats are still written, which keeps rolling updates and rollbacks transparent.

## Context and Problem Statement

Until 11.1, the password was an unsalted HMAC-SHA256 keyed by the package name, and session tokens and external-system keys were stored in clear. Eleven hosts use these tables, some through a shared database. Mobile clients update weeks late. Pods have memory limits as low as 256 MiB. No schema change and no new package are allowed.

## Decision Drivers

* No forced logout or password change at the upgrade.
* No client change.
* A rollback to 11.1 must stay possible during the first weeks.

## Considered Options

* **PBKDF2-HMAC-SHA512, 210,000 iterations (`PasswordHasher<T>`)**: shared framework; about 110 ms per hash.
* **Argon2id**: needs a new package and about 19 MiB per concurrent hash.
* **PBKDF2-HMAC-SHA256, 600,000 iterations**: shared framework; about 59 ms per hash.
* **Refresh-token rotation with reuse detection**: clients keep the first token, so every session would end at its second refresh.
* **Write the new formats immediately**: a rollback would leave converted users unable to log in.
* **A transition switch per pair of hosts sharing a database**: shipping them together is enough.

## Decision Outcome

Chosen option: **PBKDF2-HMAC-SHA512 at 210,000 iterations, hashed tokens and keys without rotation, and a per-registration upgrade date (`DelayStoredSecretUpgradeUntil`)**, because it fits the existing columns and the pods' memory, keeps existing sessions and passwords working, and keeps a rollback possible until the host's date.

### Consequences

* Good: a copy of the tables no longer yields usable tokens or keys.
* Bad: a login costs about 80 ms of one core. Hosts sharing a database must ship 11.2 before the date. Users who never log in again keep the old format.

## Maintenance Invariants

* A presented value that starts with `sha256:`, in any casing, never matches a stored value.
* Every lookup by token or key accepts the hashed and the clear form, and confirms the row with a constant-time comparison.
* Before the upgrade date, no write path stores a new format.
* An unknown user name costs the same hashing work as a wrong password.
