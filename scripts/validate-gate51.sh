#!/usr/bin/env bash
set -Eeuo pipefail

if ! command -v docker >/dev/null 2>&1; then
  echo 'Docker CLI not found. Install/start Docker, then rerun.' >&2
  exit 1
fi
docker info >/dev/null
docker compose version >/dev/null

if [[ ! -f .env ]]; then
  cp .env.example .env
  echo 'Created .env. Generate three unique 64-character hex secrets, update it, then rerun.' >&2
  exit 1
fi

python - <<'PY'
import re
from pathlib import Path
text = Path('.env').read_text(encoding='utf-8')
values = []
for key in ('POSTGRES_BOOTSTRAP_PASSWORD', 'DB_MIGRATOR_PASSWORD', 'DB_APP_PASSWORD'):
    match = re.search(rf'(?m)^{key}=([0-9a-fA-F]{{64}})\s*$', text)
    if not match:
        raise SystemExit(f'{key} must be a 64-character hexadecimal secret in .env')
    values.append(match.group(1))
if len(set(values)) != 3:
    raise SystemExit('The three database passwords must be different secrets')
PY

echo '[1/6] Validate Compose configuration'
docker compose config --quiet

echo '[2/6] Build and start DB, migrations, and API'
docker compose up -d --build db migrate api

echo '[3/6] Wait for API readiness'
ready=0
for _ in $(seq 1 60); do
  if curl --fail --silent http://127.0.0.1:18080/health/ready >/tmp/cyberfusion-ready.json; then
    ready=1
    break
  fi
  sleep 2
done
if [[ "$ready" -ne 1 ]]; then
  docker compose ps
  docker compose logs --tail 100 db migrate api
  echo 'API readiness failed; inspect logs above.' >&2
  exit 1
fi
cat /tmp/cyberfusion-ready.json

echo '[4/6] Check Alembic schema drift using migration role'
docker compose run --rm migrate alembic check

echo '[5/6] RBAC was seeded by the migration service using the migration role'

echo '[6/6] Service status'
docker compose ps
cat <<'EOF2'
PostgreSQL validation completed. Create the first administrator manually:
  docker compose exec api python -m app.cli create-admin
Never share .env, passwords, cookies, or tokens.
EOF2
