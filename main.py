"""Application entrypoint with robust runtime configuration.

Environment variables:
    APP_HOST   - host interface (default: 0.0.0.0)
    APP_PORT   - TCP port (default: 5000)
    APP_DEBUG  - true/false toggle (default: false)
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from typing import Sequence

from app import app

DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 5000


def _str_to_bool(value: str | None, default: bool = False) -> bool:
    """Convert common truthy/falsey strings to bool."""
    if value is None:
        return default

    normalized = value.strip().lower()
    truthy = {"1", "true", "yes", "y", "on"}
    falsey = {"0", "false", "no", "n", "off"}

    if normalized in truthy:
        return True
    if normalized in falsey:
        return False

    raise ValueError(f"Invalid boolean value: {value!r}")


def _resolve_port(value: str | int | None, default: int = DEFAULT_PORT) -> int:
    """Validate and normalize port to a legal TCP range."""
    if value is None or value == "":
        return default

    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid port value: {value!r}") from exc

    if not (1 <= port <= 65535):
        raise ValueError(f"Port out of range (1-65535): {port}")

    return port


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run Smart Antivirus dashboard web server."
    )
    parser.add_argument(
        "--host",
        default=os.getenv("APP_HOST", DEFAULT_HOST),
        help=f"Bind interface (default: env APP_HOST or {DEFAULT_HOST})",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=_resolve_port(os.getenv("APP_PORT"), DEFAULT_PORT),
        help=f"Bind port (default: env APP_PORT or {DEFAULT_PORT})",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        default=_str_to_bool(os.getenv("APP_DEBUG"), False),
        help="Enable Flask debug mode (also enables auto-reload).",
    )
    parser.add_argument(
        "--no-debug",
        action="store_false",
        dest="debug",
        help="Force-disable Flask debug mode.",
    )
    return parser.parse_args(argv)


def configure_logging(debug: bool) -> None:
    level = logging.DEBUG if debug else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    )


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = parse_args(argv)
    except ValueError as exc:
        print(f"[startup error] {exc}", file=sys.stderr)
        return 2

    configure_logging(args.debug)
    logger = logging.getLogger("smart-antivirus")
    logger.info(
        "Starting dashboard server on http://%s:%s (debug=%s)",
        args.host,
        args.port,
        args.debug,
    )

    app.run(host=args.host, port=args.port, debug=args.debug)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
