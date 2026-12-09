# Stored Secret Formats And Upgrade Date

* Status: accepted
* Date: 2026-12-03
* Deciders: Frédéric Catellier-Poulin
* Technical Story: none

## Summary

Passwords are stored with PBKDF2-HMAC-SHA512 at 210,000 iterations, and session tokens and external-system keys as `sha256:` plus 64 hex characters. Both are always read; the 11.1 formats are written until the host configures `WriteNewStoredSecretFormatsFrom`, so upgrades and rollbacks log nobody out.

## Context and Problem Statement

Until 11.1, the password was an unsalted HMAC-SHA256 keyed by the package name, and session tokens and external-system keys were stored in clear. Eleven hosts use these tables, some through a shared database. Mobile clients update weeks late. Pods have memory limits as low as 256 MiB. No schema change and no new package are allowed.

## Decision Drivers

* No forced logout or password reset.
* No client change.
* A rollback stays possible at any time.

## Considered Options

* **PBKDF2-HMAC-SHA512, 210,000 iterations (`PasswordHasher<T>`)**: shared framework; about 110 ms per hash.
* **Argon2id**: needs a new package and about 19 MiB per concurrent hash.
* **PBKDF2-HMAC-SHA256, 600,000 iterations**: shared framework; about 59 ms per hash.
* **Refresh-token rotation with reuse detection**: clients keep the first token, ending every session at its second refresh.
* **Write the new formats immediately**: a rollback locks converted users out.
* **Write the new formats unless a date delays them**: a forgotten setting logs people out during a rolling update and makes a rollback below 11.2 lock users out.
* **A transition switch per pair of hosts sharing a database**: shipping them together is enough.

## Decision Outcome

Chosen option: **PBKDF2-HMAC-SHA512 at 210,000 iterations, hashed tokens and keys without rotation, and the 11.1 formats until a configured date**, because it fits the existing columns and the pods' memory, keeps sessions and passwords working, and makes 11.2 without the date a safe rollback target.

### Consequences

* Good: once the new formats are written, a copy of the tables yields no usable token or key.
* Bad: storage changes only once a host sets the date. A login costs about 80 ms of one core. Hosts sharing a database must all run 11.2 first; going below 11.2 afterwards locks converted users out.

## Maintenance Invariants

* A presented `sha256:` value, in any casing, never matches.
* Every lookup by token or key accepts both forms; a hashed row must match exactly, in constant time.
* Before the configured date, no write path stores a new format.
* An unknown user name costs the same hashing work as a wrong password.
