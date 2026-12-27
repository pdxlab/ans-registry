# ans-registry — Handoff & Status

**Last updated:** 2026-12-26
**Branch:** main @ 5cb19256216bcbc9a15ccd838189ba41a5603a6f

## Current Status
Registry is live and stable. Recent work:

- **TRUS-2527 (#36)** — CI fix: GCP prod deploy now waits for the Cloud Run revision to become healthy and validates `/health` before marking the deploy successful. Previously the pipeline could pass on a bad revision.
- **TRUS-2541 (#35)** — `POST /ans/assurance` batch assurance-tier lookup added for the gateway Trust Index. Gateways can now resolve multiple agent tiers in a single call instead of N serial lookups.
- **TRUS-2497 (#33)** — Search terms and owner PII stripped from access logs and SQL error text. Closes a log-data-exposure risk.
- **TRUS-1678 (#34)** — IV (Individual Validated) assurance tier added, granted only via admin-gated `POST /ans/verify/individual`. Extends the DV/OV ladder for workspace-org owners whose org isn't a registered legal entity.
- **TRUS-2474 (#30)** — CORS updated to allow tenant subdomain origins (`https://*.tenant-domain`) via compiled regex in `app/config.py` rather than Starlette literal matching, which silently dropped wildcard entries.

## Open Work
- Open PRs: 2
- Check current state: `gh pr list --repo pdxlab/ans-registry`

## Known Issues
- `gh issue list --repo pdxlab/ans-registry --state open`

## Deployment
Use the checked-in workflows for the intended provider/environment, preserving their confirmations, protected environments and health checks. Do not infer a deployment target from the shared backend hostname.

- `.github/workflows/build-and-push.yml`: PR lint/tests and migration SQL validation; builds/pushes an image only on its supported push/manual triggers.
- `.github/workflows/deploy-azure-prod.yml`: version-tag/manual production workflow; manual confirmation is `deploy-prod`.
- `.github/workflows/deploy-gcp-prod.yml`: manual Cloud Run standby refresh; confirmation is `deploy-gcp-prod`. It does not switch production traffic.
- Other provider/QA workflows are explicit alternatives; check their inputs before use.
- Container startup runs `alembic upgrade head` before uvicorn. Check deployment health through the workflow; do not bypass its guards with an ad hoc `gcloud run deploy`.

## Next Steps
- Implement OV (Org Validated) tier automation — currently OV requires manual admin review; a document-upload + webhook flow would reduce friction
- Add agent capability indexing for semantic Trust Index search (beyond name/org substring)
- Publish the batch assurance-tier endpoint (`TRUS-2541`) to the public developer docs at trustmodel.ai/developers
- Monitor IV adoption while preserving admin-only `POST /ans/verify/individual`; any authorization change requires a separately reviewed design.
- Wire OTel tracing to the batch lookup and verification paths for latency visibility

## Environment Variables Required
```
APP_ENV                    # development | qa | prod
ANS_DATABASE_URL           # Postgres DSN (required in non-dev)
ANS_SESSION_SECRET         # Session signing secret (required in non-dev)
ANS_ADMIN_EMAIL            # Superadmin email for seed
ANS_ADMIN_PASSWORD         # Superadmin password (seed only, optional after first run)
ANS_CORS_ORIGINS           # Comma-separated allowed origins (supports https://*.domain wildcards)
ANS_SESSION_COOKIE_SECURE  # true in Cloud Run, false in local dev
ANS_RUN_AUTO_CREATE        # false in cloud (Alembic owns schema); true only for local scratch
LOG_LEVEL                  # info | debug | warning | error
WEB_WORKERS                # uvicorn worker count

```
