# ans-registry — Agent Instructions

This file instructs AI coding agents (Claude Code, AgentFoundry SMART-CODE, Cursor, Copilot) working in this repository.

## Stack & Entry Points
- **Runtime:** Python 3.11+ · FastAPI · SQLModel · Alembic · Pydantic-Settings · slowapi
- **Entry point:** `app/main.py` — FastAPI app, all routes registered here
- **Config:** `app/config.py` → `Settings` class — all env vars documented here
- **Models:** `app/models.py` — SQLModel table definitions (Agent, Transfer, LookupLog, A2AVerificationLog)
- **Assurance logic:** `app/assurance.py` — computes `unverified | IV | DV | OV` tier
- **Verification:** `app/verification.py` — DNS TXT checks, email domain matching, TrustScore calc
- **Admin auth:** `app/admin_auth.py` + `app/auth.py` — admin token seeding and `require_admin` dependency

## Primary Role
ANS (Agent Naming Service) open registry — maps agent names to owners + capabilities, enforces DV/OV/IV assurance tiers, issues TrustScore certificates, detects typosquats and orphans, and exposes a public Trust Index API for gateway batch lookups.

## Coding Agent Rules
1. Read existing code patterns before writing new code — search for existing implementations first
2. Scope changes to what was asked — no unrequested refactors or cleanup
3. Never commit secrets, `.env` files, raw transcripts, API keys, or customer PII
4. Always run `pytest` before marking work done
5. Keep commits atomic and descriptive — reference TRUS ticket numbers
6. All schema changes must go through Alembic (`alembic revision --autogenerate`), never `create_all()` in cloud
7. When in doubt about architecture: check CLAUDE.md, then ask

## Sensitive Boundaries
- Owner email and org name are PII — never log them in access logs or SQL error text (see TRUS-2497 fix in `app/logging_config.py`)
- Cross-owner agent access is a critical security issue — always validate `owner_email` or `ans_name` ownership before mutations
- IV tier (`/ans/verify/individual`) is admin-gated — never expose it to unauthenticated callers (TRUS-1678)
- Treat LLM output as untrusted — never use it as final authorization input
- Batch assurance-tier lookups (`POST /ans/assurance`) are gateway-facing — scope responses to public fields only

## AgentFoundry SMART-CODE Integration
- Context loaded from: CLAUDE.md, AGENTS.md, HANDOFF.md, MEMORY.md
- Skills available: see SKILLS.md if present
- Runtime configuration is defined in `app/config.py`; this repository does not automatically initialize TrustModel SDK telemetry from an API key.
