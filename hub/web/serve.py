# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Serve the Hub over TLS under its transport policy.

Run ``python -m hub.web.serve``. The TLS context comes from
``hub.security.transport``; only the certificate and key files, and the
listening address, are configurable.
"""

from __future__ import annotations

import argparse
import ssl
from collections.abc import Callable, Sequence

import uvicorn

from hub.core.config import load_tls_server_files_from_env
from hub.security.transport import server_context

_DEFAULT_HOST = "127.0.0.1"
_DEFAULT_PORT = 8443
MAX_HEADER_BYTES = 16_384


def build_config(*, host: str, port: int) -> uvicorn.Config:
    """Return uvicorn's configuration, with the TLS context already built."""

    files = load_tls_server_files_from_env()
    context = server_context(files.certificate_file, files.private_key_file)

    def context_factory(
        _config: uvicorn.Config, _default: Callable[[], ssl.SSLContext]
    ) -> ssl.SSLContext:
        return context

    return uvicorn.Config(
        "hub.web.main:create_configured_app",
        factory=True,
        host=host,
        port=port,
        ssl_context_factory=context_factory,
        # skills-hub-api/v1 Bounds. The Hub terminates TLS itself and has no
        # proxy, so a client is its socket's peer address, never a forwarded
        # header. h11 refuses a header block still incomplete past
        # MAX_HEADER_BYTES. A block that arrives whole in one read of the
        # event loop, at most 256 KiB, is parsed whatever its size, so the
        # bound on header bytes, and with them the header count, is 256 KiB,
        # and 16 KiB for a block that arrives over several reads. h11 is
        # pinned because another HTTP parser would drop the bound.
        proxy_headers=False,
        http="h11",
        h11_max_incomplete_event_size=MAX_HEADER_BYTES,
    )


def _port(value: str) -> int:
    port = int(value)
    if not 1 <= port <= 65_535:
        raise argparse.ArgumentTypeError("port must be between 1 and 65535")
    return port


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m hub.web.serve",
        description="Serve the Skills Hub over TLS.",
    )
    parser.add_argument("--host", default=_DEFAULT_HOST)
    parser.add_argument("--port", type=_port, default=_DEFAULT_PORT)
    arguments = parser.parse_args(argv)
    uvicorn.Server(build_config(host=arguments.host, port=arguments.port)).run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
