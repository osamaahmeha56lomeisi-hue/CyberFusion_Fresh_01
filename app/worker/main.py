from __future__ import annotations

import argparse
import json
import logging
import time

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings
from app.worker.supervisor import run_once


def main() -> None:
    parser = argparse.ArgumentParser(prog="cyberfusion-worker")
    parser.add_argument("--once", action="store_true",
        help="Prepare one queued internal job and exit")
    parser.add_argument("--poll-seconds", type=float, default=3.0)
    args = parser.parse_args()
    if not 0.5 <= args.poll_seconds <= 60:
        raise SystemExit("--poll-seconds must be between 0.5 and 60")

    settings = get_settings()
    if not settings.worker_database_url:
        raise SystemExit("WORKER_DATABASE_URL is required")
    if not settings.cyberfusion_worker_id or not settings.cyberfusion_worker_token:
        raise SystemExit("CYBERFUSION_WORKER_ID and CYBERFUSION_WORKER_TOKEN are required")

    logging.basicConfig(level=settings.log_level.upper(),
        format="%(asctime)s %(levelname)s %(message)s")
    engine = create_engine(settings.worker_database_url, pool_pre_ping=True)
    factory = sessionmaker(bind=engine, class_=Session, autoflush=False, expire_on_commit=False)
    try:
        if args.once:
            result = run_once(
                factory,
                worker_id=settings.cyberfusion_worker_id,
                worker_token=settings.cyberfusion_worker_token,
                lease_seconds=settings.worker_lease_seconds,
            )
            print(json.dumps(result or {"status": "NO_WORK"}, ensure_ascii=False, sort_keys=True))
            return

        logging.info(
            "Worker supervisor started; preparation-only mode; "
            "tools and network execution disabled"
        )
        while True:
            result = run_once(
                factory,
                worker_id=settings.cyberfusion_worker_id,
                worker_token=settings.cyberfusion_worker_token,
                lease_seconds=settings.worker_lease_seconds,
            )
            if result is None:
                time.sleep(args.poll_seconds)
            else:
                logging.info("Worker result: %s", json.dumps(result, sort_keys=True))
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
