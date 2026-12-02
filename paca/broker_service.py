"""Service entrypoint for deployment-configured Unix-domain PACA brokers."""

from __future__ import annotations

import argparse
import re
import signal
import sys
from collections.abc import Sequence
from importlib.metadata import entry_points
from types import FrameType

from paca.unix_broker import UnixDomainBrokerServer


BROKER_FACTORY_GROUP = "paca.broker.factories"
_FACTORY_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")


class BrokerServiceError(RuntimeError):
    """Raised when a trusted broker service factory cannot be loaded or run."""


def load_broker_server(factory_name: str) -> UnixDomainBrokerServer:
    """Load exactly one installed, trusted broker factory by entry-point name."""
    if (
        not isinstance(factory_name, str)
        or _FACTORY_NAME.fullmatch(factory_name) is None
    ):
        raise BrokerServiceError("invalid broker factory name")
    try:
        matches = [
            entry
            for entry in entry_points(group=BROKER_FACTORY_GROUP)
            if entry.name == factory_name
        ]
    except Exception as exc:
        raise BrokerServiceError(
            "could not inspect installed broker factories"
        ) from exc
    if len(matches) != 1:
        raise BrokerServiceError(
            "broker factory must resolve to exactly one entry point"
        )
    try:
        factory = matches[0].load()
        if not callable(factory):
            raise BrokerServiceError("broker factory entry point is not callable")
        server = factory()
    except BrokerServiceError:
        raise
    except Exception as exc:
        raise BrokerServiceError(
            "broker factory could not construct its server"
        ) from exc
    if not isinstance(server, UnixDomainBrokerServer):
        raise BrokerServiceError(
            "broker factory must return a UnixDomainBrokerServer instance"
        )
    return server


def _handle_sigterm(signum: int, frame: FrameType | None) -> None:
    del signum, frame
    raise KeyboardInterrupt


def main(argv: Sequence[str] | None = None) -> int:
    """Run a deployment-provided broker server until SIGINT or SIGTERM."""
    parser = argparse.ArgumentParser(
        prog="paca-broker",
        description=(
            "Run a trusted Unix-domain broker factory installed through "
            "the paca.broker.factories entry-point group."
        ),
    )
    parser.add_argument(
        "--factory",
        required=True,
        help="unique installed broker factory entry-point name",
    )
    args = parser.parse_args(argv)

    try:
        server = load_broker_server(args.factory)
    except BrokerServiceError as exc:
        print(f"paca-broker: {exc}", file=sys.stderr)
        return 2

    previous_sigterm = None
    try:
        previous_sigterm = signal.signal(signal.SIGTERM, _handle_sigterm)
        server.serve_forever()
    except KeyboardInterrupt:
        return 0
    except Exception:
        print(
            "paca-broker: broker service stopped after an internal error",
            file=sys.stderr,
        )
        return 1
    finally:
        if previous_sigterm is not None:
            signal.signal(signal.SIGTERM, previous_sigterm)
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
