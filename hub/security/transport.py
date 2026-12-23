# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The Hub's TLS policy under skills-hub-api/v1 and transport-security/v1.

Every link class of skills-hub-api/v1 (``hub.download`` and ``hub.upload``,
where the Hub is the server, and ``hub.scan``, where the Hub is the client of
an external scanner) is at generation 1 in ``offer`` mode, with the groups
``X25519MLKEM768``, ``x25519`` and ``secp256r1`` in that order, over TLS 1.2
or later. The policy comes only from this release: no setting, environment
variable or OpenSSL configuration file selects a group, a mode or a protocol
version. Every TLS context the Hub uses is built here.
"""

from __future__ import annotations

import ssl
from pathlib import Path
from typing import Final

import httpx

from hub.core.errors import TransportSecurityError

#: The groups of every link class, in preference order.
GROUPS: Final[tuple[str, ...]] = ("X25519MLKEM768", "x25519", "secp256r1")

#: The offer-mode floor. The ceiling is the library's highest version.
MINIMUM_VERSION: Final = ssl.TLSVersion.TLSv1_2

#: transport-security/v1 *Groups*: the hybrid ones.
_HYBRID_GROUPS: Final = frozenset(
    {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}
)

#: skills-hub-api/v1 *Transport security*, the initial policy of every class.
_CONTRACT_GROUPS: Final = ("X25519MLKEM768", "x25519", "secp256r1")

#: OpenSSL 3.5 is the first release with ML-KEM in its default provider.
_MINIMUM_OPENSSL: Final = (3, 5)

_VERSION_OPTIONS: Final = ssl.OP_NO_TLSv1_2 | ssl.OP_NO_TLSv1_3


def _validated_groups() -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return the hybrid and the classical groups, refusing any list but the
    contract's."""

    groups = tuple(GROUPS)
    if groups != _CONTRACT_GROUPS:
        raise TransportSecurityError(
            "the transport group list is not skills-hub-api/v1's initial policy"
        )
    hybrid = tuple(group for group in groups if group in _HYBRID_GROUPS)
    return hybrid, groups[len(hybrid) :]


def check_transport_support() -> None:
    """Refuse to run unless this interpreter can enforce the policy.

    The Hub needs ``SSLContext.set_groups`` (CPython 3.15), TLS 1.3, and
    OpenSSL 3.5 or later for ``X25519MLKEM768``.
    """

    if not callable(getattr(ssl.SSLContext, "set_groups", None)):
        raise TransportSecurityError(
            "this Python cannot set TLS groups; the Hub needs CPython 3.15"
        )
    if not ssl.HAS_TLSv1_3:
        raise TransportSecurityError("this Python's TLS library lacks TLS 1.3")
    if tuple(ssl.OPENSSL_VERSION_INFO[:2]) < _MINIMUM_OPENSSL:
        raise TransportSecurityError(
            f"the Hub needs OpenSSL 3.5 or later; this Python links "
            f"{ssl.OPENSSL_VERSION}"
        )
    _validated_groups()


def _apply_policy(context: ssl.SSLContext, group_list: str) -> ssl.SSLContext:
    # OpenSSL's configuration file can set protocol bounds, protocol options
    # and groups on every new context, so each is set here explicitly and
    # read back.
    context.minimum_version = MINIMUM_VERSION
    context.maximum_version = ssl.TLSVersion.MAXIMUM_SUPPORTED
    context.options &= ~_VERSION_OPTIONS
    try:
        context.set_groups(group_list)
    except ssl.SSLError as exc:
        raise TransportSecurityError(
            "this TLS library refused the transport group list"
        ) from exc
    if (
        context.minimum_version != MINIMUM_VERSION
        or context.maximum_version != ssl.TLSVersion.MAXIMUM_SUPPORTED
        or context.options & _VERSION_OPTIONS
    ):
        raise TransportSecurityError("the TLS protocol bounds did not hold")
    return context


def _refuse_key_password() -> str:
    raise TransportSecurityError(
        "the TLS private key is encrypted; the Hub loads an unencrypted PEM key"
    )


def server_context(certificate_file: Path, private_key_file: Path) -> ssl.SSLContext:
    """Build the context of the ``hub.download`` and ``hub.upload`` server.

    Its hybrid groups form OpenSSL's first preference tuple, so a client that
    offers ``X25519MLKEM768`` is asked for it even when its first key share
    is classical.
    """

    check_transport_support()
    hybrid, classical = _validated_groups()
    context = _apply_policy(
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER),
        ":".join(hybrid) + "/" + ":".join(classical),
    )
    try:
        context.load_cert_chain(
            certfile=certificate_file,
            keyfile=private_key_file,
            password=_refuse_key_password,
        )
    except TransportSecurityError:
        raise
    except (OSError, ValueError) as exc:
        raise TransportSecurityError(
            "the TLS certificate or private key could not be loaded"
        ) from exc
    return context


def client_context() -> ssl.SSLContext:
    """Build the context of the ``hub.scan`` client.

    Certificate verification is httpx's default: the certifi bundle, or the
    file or directory named by ``SSL_CERT_FILE`` or ``SSL_CERT_DIR``. It offers
    the groups in order, with a key share for the first.
    """

    check_transport_support()
    context = httpx.create_ssl_context()
    if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
        raise TransportSecurityError("the scan client must verify its peer")
    return _apply_policy(context, ":".join(GROUPS))
