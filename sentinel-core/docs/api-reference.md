# API reference

All calls go through the API gateway on port 8080. The live, exact reference is
http://localhost:8080/docs. Send `Authorization: Bearer <token>` from
`POST /api/v1/auth/login`. Accounts are created by an admin
(`POST /api/v1/auth/register`); there is no self-registration.

## Used on a node

| Path | For |
|---|---|
| `/api/v1/auth/*` | Login, refresh, logout, profile, accounts |
| `/api/v1/admin/users`, `/api/v1/tenants` | Administration |
| `/api/v1/node/overview` | Node status |
| `/api/v1/node/alerts` | Alerts raised on this node; `POST /{id}/acknowledge` and `/{id}/resolve` |
| `/api/v1/node/services` | Which optional services are installed |
| `/api/v1/alerts`, `/api/v1/threats` | Alerts and threats |
| `/api/v1/chains` | [Attack chains](attack-chains.md) |
| `/api/v1/copilot/*` | Analyst copilot, proposals and triage |
| `/api/v1/enforcement`, `/api/v1/containment` | [Containment](enforcement.md) |
| `/api/v1/policies` | Rules for a firewall named in `vendors`. Without one, a policy is only stored |
| `/api/v1/node/expected` | Activity that raises no alert. Admins add with `POST` (`path`, `uid`, `reason`, `days`) and end with `POST /{id}/end` |
| `/api/v1/integrations` | Where alerts are sent. Admins add with `POST`, remove with `DELETE /{id}` and try with `POST /{id}/test`. Secrets are never returned |
| `/api/v1/audit/*` | Audit log |

## Routed to legacy services

These need `--profile full` and are not part of a node: `/api/v1/decide`,
`action-space`, `state-space` (DRL), `explain/*`, `audit-trail` (XAI),
`frameworks`, `assess`, `gap-analysis`, `reports` (compliance), `hids/*`,
`hardening/*`, `traffic`.
