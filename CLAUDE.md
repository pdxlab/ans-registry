# ans-registry — Claude Code Context

## Repository
- **Org:** pdxlab
- **Stack:** Python · FastAPI · SQLModel · Alembic · Pydantic-Settings · OTel
- **Role:** ANS (Agent Naming Service) open registry — DNS + SSL for AI agents. 19K+ agents, public Trust Index API, TrustScore cert issuance, ownership transfer, typosquat/orphan detection.
- **Primary branch:** main
- **Deployment:** use the reviewed GitHub Actions deployment workflows for the intended environment/provider. `.github/workflows/build-and-push.yml` builds artifacts after its checks; it is not an automatic Cloud Build production deployment. `start.sh` applies Alembic migrations before serving requests.


## Architecture
The service is a single FastAPI app (`app/main.py`) with SQLModel + Alembic for the database layer (defaults to SQLite in dev, Postgres in cloud via `ANS_DATABASE_URL`). All runtime config flows through `app/config.py` → `Settings` (pydantic-settings, validated at import). CORS wildcard subdomain matching is compiled into regexes (TRUS-2474); do not use Starlette's plain `allow_origins` for `https://*.domain` entries. Admin endpoints use `Depends(require_admin)`; admin accounts are seeded by `seed_superadmin()`. public endpoints are rate-limited via `slowapi`. Assurance tiers (`unverified → IV → DV → OV`) are computed in `app/assurance.py`; IV tier is admin-gated only (TRUS-1678).

## Development Conventions
- Branch naming: `feature/TRUS-NNNN-short-description` · `fix/TRUS-NNNN-...` · `chore/...`
- PRs required — do not push schema-breaking changes directly to main
- No secrets in code — all sensitive values via env vars or Cloud Run secret mounts (see `app/config.py` for the full list)
- No `Co-Authored-By: Claude` trailers in commits
- No AI footer in PR bodies
- Alembic for all schema changes — never use `ANS_RUN_AUTO_CREATE=true` in cloud

## API boundaries
- `POST /ans/assurance` accepts `names` (up to 200), is public, returns only `tiers` for active names, and omits unknown/inactive names. It does not return owner identity or write lookup logs.
- `POST /ans/verify/individual` requires `Depends(require_admin)`; anonymous and ordinary user tokens cannot grant IV. Preserve the existing no-downgrade and active-agent checks.

## Key Commands
```bash
# Install
pip install -r requirements.txt

# Run (dev)
uvicorn app.main:app --reload --port 8080

# Migrations
alembic upgrade head           # apply
alembic revision --autogenerate -m "describe change"  # generate

# Tests
pytest

# Docker build
docker build -t ans-registry .
docker run -p 8080:8080 --env-file .env ans-registry

# Deployment
# Use the intended checked-in deployment workflow and its confirmation/environment guards.
```

## Do Not
- Commit `.env` files, API keys, signing credentials, or sensitive customer data
- Add speculative abstractions beyond what the task requires
- Use `ANS_RUN_AUTO_CREATE=true` in cloud — Alembic owns schema lifecycle
- Log search terms, email addresses, or owner PII in access logs (see TRUS-2497)
- Trust user-supplied `ans_name` for org-scoped authorization without validating ownership
