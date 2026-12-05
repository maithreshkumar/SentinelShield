from __future__ import annotations

import argparse
from typing import Sequence

import uvicorn

from sentinelshield.config import get_settings
from sentinelshield.main import create_app


def main(argv: Sequence[str] | None = None) -> int:
    settings = get_settings()
    parser = argparse.ArgumentParser(
        prog="sentinelshield",
        description="Run the SentinelShield educational WAF & IDS web server.",
    )
    parser.add_argument(
        "--host",
        default=settings.host,
        help="Bind host address (default: %(default)s)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=settings.port,
        help="Bind TCP port (default: %(default)s)",
    )
    parser.add_argument(
        "--reload",
        action="store_true",
        help="Enable Uvicorn auto-reload for development",
    )
    args = parser.parse_args(argv)

    if args.reload:
        uvicorn.run(
            "sentinelshield.main:app",
            host=args.host,
            port=args.port,
            reload=True,
        )
    else:
        uvicorn.run(
            create_app(get_settings()),
            host=args.host,
            port=args.port,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
