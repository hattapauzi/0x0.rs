# 0x0.rs

Minimal v0.1 foundation for the `0x0` service: PostgreSQL schema bootstrap (`migrate`), private admin health checks (`/healthz`, `/readyz`), and a public HTTP listener (`serve`).

> **Note:** In this Minimal foundation release, all requests on the public listener return `404 Not Found`. File upload and serving endpoints are not implemented yet.

## Running with Docker Compose

### 1. Provision secrets in a private directory

Local Compose file secrets preserve host file permissions inside the container mount instead of remapping `uid`, `gid`, or `mode`. Keep the parent directory private (`0700`, owned by the operator, with no shared parent access through alternate paths), and mount only the two individual files (`0644`) so the non-root container user (`10001:10001`) can read `/run/secrets/database_url` while `db` reads `/run/secrets/db_password`. Never relax permissions on a shared directory or mount the directory wholesale.

```bash
umask 077
mkdir -p secrets
chmod 0700 secrets

password=$(openssl rand -hex 32)
printf '%s\n' "$password" > secrets/db_password
printf 'postgresql://fhost:%s@db:5432/fhost\n' "$password" > secrets/database_url
unset password

chmod 0644 secrets/db_password secrets/database_url
```

If you supply your own password instead of generating a hex string, store the raw password in `secrets/db_password` and percent-encode reserved URI characters (such as `%`, `@`, `:`, `/`, `?`, `#`) in the password portion of `secrets/database_url`.

You can override the default `./secrets` path by setting `SECRETS_DIR` to another `0700` directory before running Compose.

### 2. Start the stack

```bash
docker compose up -d --build
```

Compose publishes only loopback ports on `127.0.0.1` (`PUBLIC_PORT` defaults to `8081`, `ADMIN_PORT` defaults to `8082`). PostgreSQL is not published to the host. To use alternate host ports:

```bash
PUBLIC_PORT=18081 ADMIN_PORT=18082 docker compose up -d --build
```

Verify the private readiness endpoint and expected public `404`:

```bash
curl -fsS http://127.0.0.1:8082/readyz
curl -i http://127.0.0.1:8081/
```

Run the automated Compose smoke test:

```bash
bash tests/compose.sh
```

### Rotating database credentials

`POSTGRES_PASSWORD_FILE` only initializes a fresh `pgdata` volume on first boot. To rotate credentials later without deleting `pgdata`, open an interactive `psql` session (for example `docker compose exec db psql -U fhost -d fhost`) and run `\password fhost` (which prompts without echoing or writing plaintext SQL to `psql` history, server statement logs, or `argv`), update both `db_password` (raw password) and `database_url` (percent-encoded if needed), and restart or recreate `app` (`docker compose up -d --force-recreate app`) so `0x0` reloads `DATABASE_URL_FILE`.

## Running natively

Build with Cargo (`cargo build --locked --release`, binary at `target/release/0x0`):

```bash
0x0 check     # Validate configuration without opening listeners
0x0 migrate   # Apply embedded SQLx migrations and exit
0x0 serve     # Serve public traffic and private health endpoints
```

Configuration precedence is: explicit CLI flags (`--config`, `--public-bind`, `--admin-bind`), environment variables (`PUBLIC_BIND`, `ADMIN_BIND`, `DATABASE_URL` or `DATABASE_URL_FILE`), `config.toml`, and built-in defaults (`127.0.0.1:8080` public, `127.0.0.1:8082` admin).

Native operators should supply database credentials via `DATABASE_URL_FILE` (for example with systemd `LoadCredential=database_url:/path/to/database_url` and `DATABASE_URL_FILE=%d/database_url`) rather than storing a plaintext URI in `config.toml` under `[database].url`. Setting both `DATABASE_URL` and `DATABASE_URL_FILE` is rejected as a conflict, and `[database].url_file` in `config.toml` is deferred.

## License

MIT — see [LICENSE](LICENSE).
