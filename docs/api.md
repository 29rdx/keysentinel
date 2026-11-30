# Endpoint map

| Endpoint | Method | Permission / purpose |
| --- | --- | --- |
| /api/health | GET | Database readiness and active crypto implementations |
| /api/backend | GET | Authenticated real workspace database record counts |
| /api/register | POST | Email/password registration |
| /api/verify | POST | Session-bound confirmation code |
| /api/login, /api/logout | POST | Authenticator-aware login and logout |
| /api/auth/recover, /api/auth/reset | POST | Code-based recovery and session revocation |
| /api/auth/step-up | POST | Recent sensitive-action authorization |
| /api/dev-inbox | GET | Development only; current browser challenge only |
| /api/me, /api/profile | GET / POST | Current identity, own profile and workspace list |
| /api/mfa | POST | Session-bound encrypted TOTP enrollment |
| /api/keys | POST | Admin key issuance with recent authentication |
| /api/keys/{id}/{rotate,resume,suspend,revoke} | POST | Admin lifecycle control |
| /api/keys/{id}/step-up/approve | POST | Password + MFA key approval |
| /protected/{read,write,admin} | GET / POST | Scoped API secret and request signature |
| /api/dashboard | GET | Workspace-scoped keys and evidence |
| /api/policy | POST | Admin policy change |
| /api/incidents/{id}/resolve | POST | Analyst or admin incident resolution |
| /api/audit/verify | GET | Workspace HMAC-chain verification |
| /api/report | GET | Actual server-generated report with integrity result |
| /api/team/invite | POST | Admin expiring email-bound role invitation |
| /api/team/accept | POST | Matching confirmed account joins workspace |
| /api/team | GET | Authorized workspace membership |
| /api/team/{id}/remove | POST | Admin membership revocation |
| /api/lab | POST | Admin-only labeled simulation |

Workspace APIs accept X-Workspace-ID only when the current account owns that workspace or has a matching membership. Supplying someone else's identifier does not grant access. All POST management endpoints require JSON and reject cross-origin browser writes. The body limiter handles streaming requests as well as Content-Length.
