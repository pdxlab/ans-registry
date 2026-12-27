# ans-registry — Persistent Memory

## Key Architecture Decisions
- **FastAPI + SQLModel, not Django** — this repo is a lightweight stand-alone registry, not the main aurora-gateway Django monolith. Do not apply aurora-gateway Django patterns here.
- **Alembic owns all schema changes** — `ANS_RUN_AUTO_CREATE` exists only for local scratch environments; `create_all()` is never the right path in cloud. `start.sh` runs `alembic upgrade head` on every cold start.
- **CORS wildcard subdomains use regex, not literals** — Starlette's `allow_origins` exact-matches, so `https://*.tenant.com` entries are compiled into `allow_origin_regex` in `app/config.py` (TRUS-2474). Adding a new wildcard origin means adding it to `ANS_CORS_ORIGINS`; do not patch FastAPI's middleware directly.

## Critical Conventions
- **IV tier is admin-gated** — `POST /ans/verify/individual` requires `require_admin`; never expose it to unauthenticated or user-token callers (TRUS-1678).
- **No PII in logs** — search query strings, owner emails, and org names must not appear in access logs or SQL error messages (TRUS-2497). Check `app/logging_config.py` before adding new log statements that touch request params or model fields.
- **Batch endpoint is public and gateway-consumed** — `POST /ans/assurance` (TRUS-2541) accepts up to 200 names and returns only active-name assurance tiers; do not add internal fields (admin notes, raw tokens, unverified contact data) to its response schema.

## Related Repos
- **pdxlab/aurora-gateway** — main Django API; owns billing, RBAC, eval orchestration, and the GoDaddy ANS write integration that calls this registry's endpoints. Changes to ANS assurance tiers here may need corresponding serializer updates there (lesson from TRUS-2248).
- **pdxlab/cosmic-vector** — React console at app.trustmodel.ai; renders agent ANS badges, `godaddy_status`, and `ans_id` by calling aurora-gateway which proxies to this registry.
- **pdxlab/trustmodel-mcp-server** — MCP server that exposes ANS lookup and Trust Index tools to AI agents; integrations must use actual routes defined in `app/main.py`, including `POST /ans/assurance`; do not assume a `/v1/ans/` prefix.
