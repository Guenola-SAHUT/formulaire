# AGENTS.md

Contact form service for Guénola SAHUT (guenola-sahut.fr), a French painter. Part of the [espace-de-travail](https://github.com/Guenola-SAHUT/espace-de-travail).

## Rules

- Send email through the configured SMTP relay. Use the configured recipient for every message.
- Keep form submissions out of storage and logs. Keep SMTP and Turnstile credentials out of Git.
- Deploy behind an HTTPS reverse proxy. Trust forwarded addresses only from configured proxies.
- Leave the DNS records alone unless the project owner expressly approves a separate change.
- Write visitor messages in French with the correct accents. Use only short dashes.
- Commit directly on `main`. Use Conventional Commits in English. Use Alix ANNERAUD <alix@anneraud.fr> as the author and committer.
- Use `~/.cache/guenola-sahut-scratch/` for scratch files.

## Layout

| Path | Contents |
| --- | --- |
| `main.go`, `server.go` | HTTP server and contact endpoint |
| `configuration.go` | Environment configuration and startup validation |
| `form.go`, `protection.go` | Field validation, origin checks, proxy addresses, rate limit and Turnstile |
| `relay.go` | Message composition and SMTP delivery |
| `Dockerfile`, `docker-compose.yml` | Container build and deployment example |
| `.github/workflows/check.yml` | Go checks and container build |
