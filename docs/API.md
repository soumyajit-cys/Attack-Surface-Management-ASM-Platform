# SentinelASM API

Generated from the OpenAPI schema of the running app (`make openapi` regenerates this file together with `docs/openapi.json`; the drift tests in `backend/tests/v3/test_openapi_docs.py` fail when either is stale).

Base URL: `/api/v1`. Every non-2xx uses the error envelope
`{"error": {"code", "message", "details"}}`. Auth: `Authorization: Bearer <access_token>`
or `X-API-Key: <key>`; `/auth/*` and `/health` need neither.

| Path | Method | Summary | Auth |
|------|--------|---------|------|
| `/api/v1/alerting/digest` | `DELETE` | Delete Digest Config | jwt or X-API-Key |
| `/api/v1/alerting/digest` | `GET` | Get Digest Config | jwt or X-API-Key |
| `/api/v1/alerting/digest` | `PATCH` | Update Digest Config | jwt or X-API-Key |
| `/api/v1/alerting/digest` | `POST` | Create Digest Config | jwt or X-API-Key |
| `/api/v1/alerting/digest/test` | `POST` | Test Digest Config | jwt or X-API-Key |
| `/api/v1/alerting/integrations` | `GET` | List Integrations | jwt or X-API-Key |
| `/api/v1/alerting/integrations` | `POST` | Create Integration | jwt or X-API-Key |
| `/api/v1/alerting/integrations/{integration_id}` | `DELETE` | Delete Integration | jwt or X-API-Key |
| `/api/v1/alerting/integrations/{integration_id}` | `GET` | Get Integration | jwt or X-API-Key |
| `/api/v1/alerting/integrations/{integration_id}` | `PATCH` | Update Integration | jwt or X-API-Key |
| `/api/v1/alerting/integrations/{integration_id}/test` | `POST` | Test Integration | jwt or X-API-Key |
| `/api/v1/alerts` | `GET` | List Alerts | jwt or X-API-Key |
| `/api/v1/assets` | `GET` | List Assets | jwt or X-API-Key |
| `/api/v1/assets/{asset_id}` | `GET` | Get Asset | jwt or X-API-Key |
| `/api/v1/assets/{asset_id}/enrich` | `POST` | Enrich Asset | jwt or X-API-Key |
| `/api/v1/assets/{asset_id}/graph` | `GET` | Get Asset Graph | jwt or X-API-Key |
| `/api/v1/assets/{asset_id}/sla-policy` | `DELETE` | Unassign Asset Sla Policy | jwt or X-API-Key |
| `/api/v1/assets/{asset_id}/sla-policy` | `PUT` | Assign Asset Sla Policy | jwt or X-API-Key |
| `/api/v1/audit-logs` | `GET` | List Audit Logs | jwt or X-API-Key |
| `/api/v1/auth/2fa/confirm` | `POST` | Confirm 2Fa | jwt or X-API-Key |
| `/api/v1/auth/2fa/disable` | `POST` | Disable 2Fa | jwt or X-API-Key |
| `/api/v1/auth/2fa/enroll` | `POST` | Enroll 2Fa | jwt or X-API-Key |
| `/api/v1/auth/2fa/regenerate-codes` | `POST` | Regenerate 2Fa Codes | jwt or X-API-Key |
| `/api/v1/auth/admin/reset-2fa` | `POST` | Admin Reset 2Fa | jwt or X-API-Key |
| `/api/v1/auth/admin/unlock-account` | `POST` | Admin Unlock Account | jwt or X-API-Key |
| `/api/v1/auth/change-password` | `POST` | Change Password | jwt or X-API-Key |
| `/api/v1/auth/forgot-password` | `POST` | Forgot Password | public |
| `/api/v1/auth/login` | `POST` | Login | public |
| `/api/v1/auth/login/2fa` | `POST` | Login 2Fa | jwt or X-API-Key |
| `/api/v1/auth/logout` | `POST` | Logout | jwt or X-API-Key |
| `/api/v1/auth/me` | `GET` | Me | jwt or X-API-Key |
| `/api/v1/auth/refresh` | `POST` | Refresh | public |
| `/api/v1/auth/register` | `POST` | Register | public |
| `/api/v1/auth/reset-password` | `POST` | Reset Password | public |
| `/api/v1/auth/step-up` | `POST` | Step Up | jwt or X-API-Key |
| `/api/v1/dashboard` | `GET` | Get Dashboard | jwt or X-API-Key |
| `/api/v1/enrichment/providers` | `GET` | List Providers | jwt or X-API-Key |
| `/api/v1/enrichment/providers/{name}` | `DELETE` | Delete Provider | jwt or X-API-Key |
| `/api/v1/enrichment/providers/{name}` | `PUT` | Upsert Provider | jwt or X-API-Key |
| `/api/v1/findings` | `GET` | List Findings | jwt or X-API-Key |
| `/api/v1/findings/bulk/assign` | `POST` | Bulk assign or unassign findings | jwt or X-API-Key |
| `/api/v1/findings/bulk/status` | `POST` | Bulk update finding status | jwt or X-API-Key |
| `/api/v1/findings/{finding_id}` | `GET` | Get Finding | jwt or X-API-Key |
| `/api/v1/findings/{finding_id}` | `PATCH` | Patch Finding | jwt or X-API-Key |
| `/api/v1/findings/{finding_id}/comments` | `GET` | List Comments | jwt or X-API-Key |
| `/api/v1/findings/{finding_id}/comments` | `POST` | Add Comment | jwt or X-API-Key |
| `/api/v1/findings/{finding_id}/timeline` | `GET` | Get Timeline (accepted_risk = status_change + new_value) | jwt or X-API-Key |
| `/api/v1/organizations` | `POST` | Create Organization | jwt or X-API-Key |
| `/api/v1/organizations/2fa-requirement` | `POST` | Set 2Fa Requirement | jwt or X-API-Key |
| `/api/v1/organizations/api-keys` | `GET` | List Api Keys | jwt or X-API-Key |
| `/api/v1/organizations/api-keys` | `POST` | Create Api Key | jwt or X-API-Key |
| `/api/v1/organizations/api-keys/{key_id}` | `DELETE` | Delete Api Key | jwt or X-API-Key |
| `/api/v1/organizations/api-keys/{key_id}` | `PATCH` | Update Api Key | jwt or X-API-Key |
| `/api/v1/organizations/invitations` | `GET` | List Invitations | jwt or X-API-Key |
| `/api/v1/organizations/invitations` | `POST` | Create Invitation | jwt or X-API-Key |
| `/api/v1/organizations/invitations/{invitation_id}/revoke` | `POST` | Revoke Invitation | jwt or X-API-Key |
| `/api/v1/organizations/invitations/{token}/accept` | `POST` | Accept Invitation | jwt or X-API-Key |
| `/api/v1/organizations/me` | `GET` | Get My Organization | jwt or X-API-Key |
| `/api/v1/organizations/sla-default-policy` | `PUT` | Set Default Sla Policy | jwt or X-API-Key |
| `/api/v1/organizations/sla-policies` | `GET` | List Sla Policies | jwt or X-API-Key |
| `/api/v1/organizations/sla-policies` | `POST` | Create Sla Policy | jwt or X-API-Key |
| `/api/v1/organizations/sla-policies/{policy_id}` | `GET` | Get Sla Policy | jwt or X-API-Key |
| `/api/v1/organizations/sla-policies/{policy_id}` | `PATCH` | Update Sla Policy | jwt or X-API-Key |
| `/api/v1/organizations/sla-policies/{policy_id}/activate` | `POST` | Activate Sla Policy Version | jwt or X-API-Key |
| `/api/v1/organizations/sla-policies/{policy_id}/archive` | `POST` | Archive Sla Policy | jwt or X-API-Key |
| `/api/v1/organizations/sla-policies/{policy_id}/deactivate` | `POST` | Deactivate Sla Policy | jwt or X-API-Key |
| `/api/v1/organizations/sla-policies/{policy_id}/versions` | `GET` | List Sla Policy Versions | jwt or X-API-Key |
| `/api/v1/organizations/sla-policies/{policy_id}/versions` | `POST` | Create Sla Policy Version | jwt or X-API-Key |
| `/api/v1/organizations/sla-policies/{policy_id}/versions/{version_id}` | `GET` | Get Sla Policy Version | jwt or X-API-Key |
| `/api/v1/organizations/sla-policies/{policy_id}/versions/{version_id}` | `PATCH` | Update Sla Policy Version | jwt or X-API-Key |
| `/api/v1/organizations/sla-policies/{policy_id}/versions/{version_id}/publish` | `POST` | Publish Sla Policy Version | jwt or X-API-Key |
| `/api/v1/organizations/sla-policies/{policy_id}/versions/{version_id}/rules` | `PUT` | Put Sla Policy Rules | jwt or X-API-Key |
| `/api/v1/organizations/sla-policies/{policy_id}/versions/{version_id}/rules/{rule_id}` | `DELETE` | Delete Sla Policy Rule | jwt or X-API-Key |
| `/api/v1/organizations/sla-policies/{policy_id}/versions/{version_id}/rules:reorder` | `PUT` | Reorder Sla Policy Rules | jwt or X-API-Key |
| `/api/v1/organizations/sla-recalculations` | `POST` | Start Sla Recalculation | jwt or X-API-Key |
| `/api/v1/organizations/sla-recalculations/{run_id}` | `GET` | Get Sla Recalculation | jwt or X-API-Key |
| `/api/v1/reports/export/all/csv` | `POST` | Export All Csv Endpoint | jwt or X-API-Key |
| `/api/v1/reports/export/assets/csv` | `POST` | Export Assets Csv Endpoint | jwt or X-API-Key |
| `/api/v1/reports/export/domains/csv` | `POST` | Export Domains Csv Endpoint | jwt or X-API-Key |
| `/api/v1/reports/export/findings/csv` | `POST` | Export Findings Csv Endpoint | jwt or X-API-Key |
| `/api/v1/reports/export/scans/csv` | `POST` | Export Scans Csv Endpoint | jwt or X-API-Key |
| `/api/v1/reports/pdf/executive-summary` | `GET` | Executive Summary Pdf | jwt or X-API-Key |
| `/api/v1/reports/pdf/finding/{finding_id}` | `GET` | Finding Detail Pdf | jwt or X-API-Key |
| `/api/v1/scan-policies` | `GET` | List Scan Policies | jwt or X-API-Key |
| `/api/v1/scan-policies` | `POST` | Create Scan Policy | jwt or X-API-Key |
| `/api/v1/scan-policies/{policy_id}` | `DELETE` | Delete Scan Policy | jwt or X-API-Key |
| `/api/v1/scan-policies/{policy_id}` | `GET` | Get Scan Policy | jwt or X-API-Key |
| `/api/v1/scan-policies/{policy_id}` | `PATCH` | Update Scan Policy | jwt or X-API-Key |
| `/api/v1/scan-policies/{policy_id}/run-now` | `POST` | Run Scan Policy Now | jwt or X-API-Key |
| `/api/v1/scans` | `GET` | List Scans | jwt or X-API-Key |
| `/api/v1/scans` | `POST` | Start Scan | jwt or X-API-Key |
| `/api/v1/scans/verified-domains` | `GET` | List Verified Domains | jwt or X-API-Key |
| `/api/v1/scans/verify-ownership` | `POST` | Request Ownership Verification | jwt or X-API-Key |
| `/api/v1/scans/verify-ownership/check` | `GET` | Check Ownership Verification | jwt or X-API-Key |
| `/api/v1/scans/{scan_id}` | `GET` | Get Scan Status | jwt or X-API-Key |
| `/api/v1/scans/{scan_id}/events` | `GET` | Stream Scan Events | jwt or X-API-Key |
| `/api/v1/scans/{scan_id}/ws-ticket` | `POST` | Issue Ws Ticket | jwt or X-API-Key |
| `/health` | `GET` | Health | public |
| `/metrics` | `GET` | Metrics | public |

## Finding workflow statuses (Phase 4b.4)

Status groups:

- **Actionable**: `open`, `in_progress`
- **Risk-bearing**: `open`, `in_progress`, `accepted_risk`
- **Dismissed**: `resolved`, `false_positive`

`accepted_risk` is real, consciously deferred exposure and is never
treated as `false_positive`.

`GET /api/v1/findings` accepts an optional `status` query parameter,
either repeated (`?status=open&status=in_progress`) or comma-separated
(`?status=open,in_progress`). Unknown values return `422`
`validation_error`.

`GET /api/v1/findings` and `GET /api/v1/findings/{finding_id}` include
these additive response fields: `status`, `assigned_to`, `version`,
`resolved_at`, `first_seen_at`, `last_seen_at`.

`POST /api/v1/reports/export/findings/csv` accepts an optional `status`
array in its JSON body (all statuses by default) and appends `Status`,
`Assigned To`, `Resolved At`, `First Seen`, `Last Seen` columns.
`POST /api/v1/reports/export/assets/csv` appends `Active Findings`,
`Accepted Risk`, `Resolved`, `False Positive` columns.

`GET /api/v1/dashboard` adds `risk_bearing_findings`,
`actionable_findings`, `total_findings_all_time`, and
`findings_by_status` (all five statuses, including zero counts).

`GET /api/v1/assets` and `GET /api/v1/assets/{asset_id}` add
`findings_count_active`, `findings_count_accepted_risk`,
`findings_count_resolved`, and `findings_count_false_positive`. Asset
graph finding nodes include `status`; the default graph uses
risk-bearing findings.

