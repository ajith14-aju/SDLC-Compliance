# Engine API Reference (Generated)

> Generated from `docs/openapi.json` (`Council SDLC Governance Engine` v`0.1.0`, OpenAPI `3.1.0`).

## Authentication

- **BearerAuth**: `Authorization: Bearer <token>`
- **MutualTLS**: Verified mTLS client certificate (`X-Client-Cert-Verified`, `X-Client-Cert-Issuer`, `X-Client-Cert-Subject`, plus `X-Proxy-Attestation` in server/CI mode).

## Endpoints

| Method | Path | Summary | Responses |
| --- | --- | --- | --- |
| `GET` | `/health` | Health | `200` |
| `POST` | `/v1/analysis/file` | Analyze File | `200, 400, 401, 403, 404, 409, 422, 429` |
| `POST` | `/v1/analysis/workspace` | Start Workspace Analysis | `202, 400, 401, 403, 404, 409, 422, 429` |
| `GET` | `/v1/analysis/workspace/{job_id}/events` | Stream Workspace Analysis Events | `200, 400, 401, 403, 404, 409, 422, 429` |
| `GET` | `/v1/capabilities` | Get Capabilities | `200, 400, 401, 403, 404, 409, 422, 429` |
| `GET` | `/v1/egress/policy` | Get Egress Policy | `200, 400, 401, 403, 404, 409, 422, 429` |
| `POST` | `/v1/egress/prepare` | Prepare Egress | `200, 400, 401, 403, 404, 409, 422, 429` |
| `POST` | `/v1/evidence/bundle` | Create Evidence Bundle | `201, 400, 401, 403, 404, 409, 422, 429` |
| `GET` | `/v1/evidence/bundle/{bundle_id}/verify` | Verify Evidence Bundle | `200, 400, 401, 403, 404, 409, 422, 429` |
| `GET` | `/v1/exceptions` | List Exceptions | `200, 400, 401, 403, 404, 409, 422, 429` |
| `POST` | `/v1/exceptions` | Request Exception | `201, 400, 401, 403, 404, 409, 422, 429` |
| `POST` | `/v1/exceptions/{exception_id}/approve` | Approve Exception | `200, 400, 401, 403, 404, 409, 422, 429` |
| `GET` | `/v1/findings` | List Findings | `200, 400, 401, 403, 404, 409, 422, 429` |
| `POST` | `/v1/findings/{finding_id}/feedback` | Submit Finding Feedback | `200, 400, 401, 403, 404, 409, 422, 429` |
| `GET` | `/v1/gates/{ref}` | Get Gate Status | `200, 400, 401, 403, 404, 409, 422, 429` |
| `GET` | `/v1/health` | Get Health | `200, 400, 401, 403, 404, 409, 422, 429` |
| `GET` | `/v1/notifications` | List Notifications | `200, 400, 401, 403, 404, 409, 422, 429` |
| `POST` | `/v1/notifications/{notification_id}/ack` | Ack Notification | `200, 400, 401, 403, 404, 409, 422, 429` |
| `GET` | `/v1/principals/me` | Get Current Principal | `200, 400, 401, 403, 404, 409, 422, 429` |
| `GET` | `/v1/reports/go-no-go/{release}` | Get Go No Go Report | `200, 400, 401, 403, 404, 409, 422, 429` |
| `GET` | `/v1/requirements` | List Requirements | `200, 400, 401, 403, 404, 409, 422, 429` |
| `GET` | `/v1/requirements/{req_id}` | Get Requirement | `200, 400, 401, 403, 404, 409, 422, 429` |
| `POST` | `/v1/requirements/{req_id}/analyze` | Analyze Requirement | `200, 400, 401, 403, 404, 409, 422, 429` |
| `GET` | `/v1/roles` | List Roles | `200, 400, 401, 403, 404, 409, 422, 429` |
| `GET` | `/v1/traceability/{req_id}` | Get Traceability Chain | `200, 400, 401, 403, 404, 409, 422, 429` |
