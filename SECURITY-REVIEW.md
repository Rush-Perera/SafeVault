# SafeVault security review

## Scope and provenance

This implementation was built from the capstone requirements. No original vulnerable repository was supplied. The issues below are risks addressed during construction, not findings from an audit of an existing application. ChatGPT/Codex generated the implementation and tests. Microsoft Copilot was not used. This repository contains the source code and test evidence for peer review.

## Risks and changes in the tested Node.js version

| Risk | Implementation | Evidence |
| --- | --- | --- |
| SQL injection through account fields | Username and email are checked on the server. SQL structure is fixed, with values supplied separately to prepared statements. Unique indexes enforce case-insensitive account uniqueness. | Database tests check bound lookups, punctuation handling and duplicate records. |
| Cross-site scripting | Restricted account fields, textContent and created text nodes keep returned data out of HTML parsing. The page loads its scripts from the same origin under a restrictive content security policy. | Input tests reject markup. A source check covers text rendering and HTTP tests inspect policy headers. |
| Password disclosure | Node's scrypt uses a fresh random salt per account. Sign-in compares fixed-length results using timingSafeEqual. | Storage tests compare salts and hashes for two accounts using the same password. |
| Privilege escalation | Public registration assigns User. The service checks current database roles. Only a local operator can grant Admin. | Tests cover requested roles, anonymous access, ordinary users and administrators. |
| Stale or stolen sessions | A random opaque session identifier is stored as a digest in SQLite. Cookies are HttpOnly and SameSite=Strict. Logout, promotion and absolute 15-minute expiry invalidate access. | Tests use a controlled clock, session replay after logout and privilege changes. |
| Unwanted cross-origin requests | State-changing requests require the loopback origin and JSON. Credential operations have a size limit and a local rate cap. | HTTP tests check rejected origins, content types and oversized bodies. |

## Limits

The application is for one local machine. It binds only to IPv4 loopback and uses local HTTP. Before any deployment, use HTTPS with Secure cookies, managed database access, per-client rate limiting, account recovery and MFA, and a reviewed operational logging policy. The demo shares a single 30-request-per-minute credential budget and two concurrent password operations. SQLite is not encrypted at rest. The tests verify specific behavior and source properties, not a full browser audit or a guarantee of security.

## C# course mapping

The course's Users table is extended with a password hash, role, session digest and expiry. Accounts.cs uses SQLite parameters for data values, the Identity password hasher for password verification, and a database check for administrator access. Program.cs exposes the routes used by the shared form. Tests/TestInputValidation.cs contains NUnit cases for validation, authentication, role boundaries and logout. These are provided for review and were not run here.
