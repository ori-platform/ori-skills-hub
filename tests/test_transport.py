# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Handshake probes of the Hub's TLS policy (transport-security/v1, offer mode).

Every probe is a real TLS handshake over loopback, with peer verification on
the client side, against a certificate generated for the test.
"""

from __future__ import annotations

import ast
import dataclasses
import datetime
import http.server
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import sys
import textwrap
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Literal

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

import hub.integrations.scan as scan_module
from hub.core.config import TlsServerFiles, load_tls_server_files_from_env
from hub.core.errors import ConfigError, TransportSecurityError
from hub.integrations.scan import ScannerTemporaryError, VirusTotalScanner
from hub.security.transport import (
    GROUPS,
    check_transport_support,
    client_context,
    server_context,
)
from hub.web import serve
from hub.web.main import create_configured_app

_ROOT = Path(__file__).resolve().parents[1]
_TIMEOUT = 10.0

_X25519MLKEM768 = 0x11EC
_X25519 = 0x001D
_SECP256R1 = 0x0017
_TLS12 = 0x0303
_TLS13 = 0x0304

_EXT_SUPPORTED_GROUPS = 0x000A
_EXT_SUPPORTED_VERSIONS = 0x002B
_EXT_KEY_SHARE = 0x0033


@dataclasses.dataclass(frozen=True)
class _Credentials:
    certificate: Path
    key: Path


def _write_credentials(
    directory: Path, name: str, key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey
) -> _Credentials:
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "hub.test")])
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("hub.test"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    certificate_path = directory / f"{name}-cert.pem"
    key_path = directory / f"{name}-key.pem"
    certificate_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return _Credentials(certificate=certificate_path, key=key_path)


@pytest.fixture(scope="module")
def credentials(tmp_path_factory: pytest.TempPathFactory) -> _Credentials:
    return _write_credentials(
        tmp_path_factory.mktemp("tls"), "ecdsa", ec.generate_private_key(ec.SECP256R1())
    )


@pytest.fixture(scope="module")
def rsa_credentials(tmp_path_factory: pytest.TempPathFactory) -> _Credentials:
    return _write_credentials(
        tmp_path_factory.mktemp("tls-rsa"),
        "rsa",
        rsa.generate_private_key(public_exponent=65537, key_size=2048),
    )


def _peer_client(
    credentials: _Credentials,
    groups: str,
    *,
    maximum: ssl.TLSVersion = ssl.TLSVersion.MAXIMUM_SUPPORTED,
    ciphers: str | None = None,
) -> ssl.SSLContext:
    """A test client with its own explicit groups and protocol bounds."""

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=credentials.certificate)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.maximum_version = maximum
    context.set_groups(groups)
    if ciphers is not None:
        context.set_ciphers(ciphers)
    return context


def _peer_server(
    credentials: _Credentials,
    groups: str,
    *,
    maximum: ssl.TLSVersion = ssl.TLSVersion.MAXIMUM_SUPPORTED,
) -> ssl.SSLContext:
    """A test server with its own explicit groups and protocol bounds."""

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.maximum_version = maximum
    context.set_groups(groups)
    context.load_cert_chain(credentials.certificate, credentials.key)
    return context


@dataclasses.dataclass(frozen=True)
class _Outcome:
    version: str | None
    group: str | None
    error: str | None


def _handshake(
    server: ssl.SSLContext,
    client: ssl.SSLContext,
    *,
    proxy: _HelloProxy | None = None,
) -> tuple[_Outcome, _Outcome]:
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(_TIMEOUT)
    port = listener.getsockname()[1]
    if proxy is not None:
        proxy.upstream_port = port
        port = proxy.port
    server_outcome: list[_Outcome] = []

    def serve_one() -> None:
        connection, _ = listener.accept()
        connection.settimeout(_TIMEOUT)
        try:
            with server.wrap_socket(connection, server_side=True) as tls:
                server_outcome.append(_Outcome(tls.version(), tls.group(), None))
        except (ssl.SSLError, OSError) as exc:
            connection.close()
            server_outcome.append(_Outcome(None, None, type(exc).__name__))

    thread = threading.Thread(target=serve_one)
    thread.start()
    try:
        with (
            socket.create_connection(("127.0.0.1", port), timeout=_TIMEOUT) as raw,
            client.wrap_socket(raw, server_hostname="127.0.0.1") as tls,
        ):
            client_outcome = _Outcome(tls.version(), tls.group(), None)
    except (ssl.SSLError, OSError) as exc:
        client_outcome = _Outcome(None, None, type(exc).__name__)
    finally:
        thread.join(_TIMEOUT)
        listener.close()
    assert server_outcome, "the server thread did not finish"
    return server_outcome[0], client_outcome


def _hub_server(credentials: _Credentials) -> ssl.SSLContext:
    return server_context(credentials.certificate, credentials.key)


def _hub_client(credentials: _Credentials) -> ssl.SSLContext:
    context = client_context()
    context.load_verify_locations(cafile=credentials.certificate)
    return context


# --- Server: hub.download and hub.upload -------------------------------------


def test_tls_server_negotiates_x25519mlkem768(credentials: _Credentials) -> None:
    server, client = _handshake(
        _hub_server(credentials), _peer_client(credentials, "X25519MLKEM768")
    )

    assert server == _Outcome("TLSv1.3", "X25519MLKEM768", None)
    assert client == _Outcome("TLSv1.3", "X25519MLKEM768", None)


@pytest.mark.parametrize(
    "client_groups",
    ["x25519:X25519MLKEM768", "secp256r1:X25519MLKEM768:x25519"],
)
def test_tls_server_selects_hybrid_when_the_client_offers_it(
    credentials: _Credentials, client_groups: str
) -> None:
    # The client's first key share is classical; the server still asks for
    # the hybrid group the client supports.
    server, client = _handshake(
        _hub_server(credentials), _peer_client(credentials, client_groups)
    )

    assert server.group == "X25519MLKEM768"
    assert client == _Outcome("TLSv1.3", "X25519MLKEM768", None)


@pytest.mark.parametrize("client_groups", ["x25519", "secp256r1", "x25519:secp256r1"])
def test_tls_server_accepts_a_classical_peer_in_offer_mode(
    credentials: _Credentials, client_groups: str
) -> None:
    _, client = _handshake(
        _hub_server(credentials), _peer_client(credentials, client_groups)
    )

    assert client == _Outcome("TLSv1.3", client_groups.split(":")[0], None)


@pytest.mark.parametrize(
    "client_groups",
    [
        "secp521r1",
        "ffdhe2048",
        "ffdhe3072",
        "x448",
        "secp384r1",
        "SecP256r1MLKEM768",
        "brainpoolP256r1tls13",
    ],
)
@pytest.mark.parametrize(
    "maximum", [ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_2], ids=["1.3", "1.2"]
)
def test_tls_server_refuses_groups_outside_table(
    credentials: _Credentials,
    rsa_credentials: _Credentials,
    client_groups: str,
    maximum: ssl.TLSVersion,
) -> None:
    if maximum is ssl.TLSVersion.TLSv1_2:
        if client_groups in {"SecP256r1MLKEM768", "brainpoolP256r1tls13"}:
            pytest.skip("a TLS 1.3-only group cannot be offered over TLS 1.2")
        # An ECDSA P-256 certificate would itself need secp256r1 in TLS 1.2,
        # so only an RSA certificate shows the group list refusing.
        credentials = rsa_credentials
    server, client = _handshake(
        _hub_server(credentials),
        _peer_client(credentials, client_groups, maximum=maximum),
    )

    assert server.error is not None
    assert client.error is not None


def test_tls_server_refuses_finite_field_dhe_over_tls12(
    rsa_credentials: _Credentials,
) -> None:
    server, client = _handshake(
        _hub_server(rsa_credentials),
        _peer_client(
            rsa_credentials,
            "ffdhe2048:ffdhe3072",
            maximum=ssl.TLSVersion.TLSv1_2,
            ciphers="DHE",
        ),
    )

    assert server.error is not None
    assert client.error is not None


def test_tls_server_no_hybrid_over_tls12(credentials: _Credentials) -> None:
    _, hybrid_only = _handshake(
        _hub_server(credentials),
        _peer_client(credentials, "X25519MLKEM768", maximum=ssl.TLSVersion.TLSv1_2),
    )
    _, every_group = _handshake(
        _hub_server(credentials),
        _peer_client(
            credentials,
            "X25519MLKEM768:x25519:secp256r1",
            maximum=ssl.TLSVersion.TLSv1_2,
        ),
    )

    assert hybrid_only.error is not None
    assert every_group == _Outcome("TLSv1.2", "x25519", None)


def test_tls_server_refuses_tls11(credentials: _Credentials) -> None:
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.load_verify_locations(cafile=credentials.certificate)
    with pytest.warns(DeprecationWarning):
        client.minimum_version = ssl.TLSVersion.TLSv1_1
    with pytest.warns(DeprecationWarning):
        client.maximum_version = ssl.TLSVersion.TLSv1_1
    client.set_ciphers("DEFAULT:@SECLEVEL=0")

    server, outcome = _handshake(_hub_server(credentials), client)

    assert server.error is not None
    assert outcome.error is not None


# --- Client: hub.scan --------------------------------------------------------


def _read_client_hello(connection: socket.socket) -> bytes:
    buffer = b""
    while len(buffer) < 5:
        chunk = connection.recv(65_536)
        if not chunk:
            raise AssertionError("connection closed before a ClientHello")
        buffer += chunk
    assert buffer[0] == 0x16, "the first record is not a handshake record"
    length = int.from_bytes(buffer[3:5])
    while len(buffer) < 5 + length:
        chunk = connection.recv(65_536)
        if not chunk:
            raise AssertionError("connection closed inside the ClientHello")
        buffer += chunk
    return buffer[5 : 5 + length]


def _split_client_hello(handshake: bytes) -> tuple[bytes, list[tuple[int, bytes]]]:
    """Return a ClientHello's body up to its extensions, and the extensions."""

    assert handshake[0] == 0x01, "the handshake message is not a ClientHello"
    length = int.from_bytes(handshake[1:4])
    assert len(handshake) == 4 + length, "the ClientHello spans records"
    body = handshake[4:]
    offset = 2 + 32
    offset += 1 + body[offset]
    offset += 2 + int.from_bytes(body[offset : offset + 2])
    offset += 1 + body[offset]
    prefix = body[:offset]
    end = offset + 2 + int.from_bytes(body[offset : offset + 2])
    assert end == len(body), "the ClientHello has trailing bytes"
    offset += 2
    extensions: list[tuple[int, bytes]] = []
    while offset < end:
        kind = int.from_bytes(body[offset : offset + 2])
        size = int.from_bytes(body[offset + 2 : offset + 4])
        extensions.append((kind, body[offset + 4 : offset + 4 + size]))
        offset += 4 + size
    return prefix, extensions


def _join_client_hello(prefix: bytes, extensions: list[tuple[int, bytes]]) -> bytes:
    encoded = b"".join(
        kind.to_bytes(2) + len(data).to_bytes(2) + data for kind, data in extensions
    )
    body = prefix + len(encoded).to_bytes(2) + encoded
    return b"\x01" + len(body).to_bytes(3) + body


def _client_hello_extensions(handshake: bytes) -> dict[int, bytes]:
    _, extension_list = _split_client_hello(handshake)
    extensions = dict(extension_list)
    assert len(extensions) == len(extension_list), "an extension is repeated"
    return extensions


def _u16_list(data: bytes) -> list[int]:
    return [int.from_bytes(data[i : i + 2]) for i in range(0, len(data), 2)]


def _key_shares(data: bytes) -> list[tuple[int, bytes]]:
    entries = data[2 : 2 + int.from_bytes(data[:2])]
    shares: list[tuple[int, bytes]] = []
    offset = 0
    while offset < len(entries):
        size = 4 + int.from_bytes(entries[offset + 2 : offset + 4])
        shares.append(
            (
                int.from_bytes(entries[offset : offset + 2]),
                entries[offset : offset + size],
            )
        )
        offset += size
    return shares


def _key_share_groups(data: bytes) -> list[int]:
    return [group for group, _ in _key_shares(data)]


def _offers_hybrid(handshake: bytes) -> bool:
    extensions = _client_hello_extensions(handshake)
    return _X25519MLKEM768 in _u16_list(
        extensions[_EXT_SUPPORTED_GROUPS][2:]
    ) or _X25519MLKEM768 in _key_share_groups(extensions[_EXT_KEY_SHARE])


def _strip_hybrid(handshake: bytes) -> bytes:
    """Remove X25519MLKEM768 from supported_groups and key_share."""

    prefix, extensions = _split_client_hello(handshake)
    rewritten: list[tuple[int, bytes]] = []
    for kind, data in extensions:
        if kind == _EXT_SUPPORTED_GROUPS:
            groups = [g for g in _u16_list(data[2:]) if g != _X25519MLKEM768]
            encoded = b"".join(group.to_bytes(2) for group in groups)
            data = len(encoded).to_bytes(2) + encoded
        elif kind == _EXT_KEY_SHARE:
            encoded = b"".join(
                entry for group, entry in _key_shares(data) if group != _X25519MLKEM768
            )
            data = len(encoded).to_bytes(2) + encoded
        rewritten.append((kind, data))
    return _join_client_hello(prefix, rewritten)


class _HelloProxy:
    """A TCP proxy that rewrites ClientHellos on their way to the server.

    ``strip`` removes the hybrid group from every ClientHello; ``drop`` closes
    any connection whose ClientHello offers it, before reaching the server.
    Everything else is relayed byte for byte.
    """

    def __init__(self, mode: Literal["strip", "drop"]) -> None:
        self.mode = mode
        self.upstream_port: int | None = None
        self.received: list[bytes] = []
        self.forwarded: list[bytes] = []
        self.upstream_connections = 0
        self._listener = socket.create_server(("127.0.0.1", 0))
        self._listener.settimeout(0.05)
        self._closing = threading.Event()
        self.port: int = self._listener.getsockname()[1]
        self._threads: list[threading.Thread] = []

    def __enter__(self) -> _HelloProxy:
        self._start(self._accept_loop)
        return self

    def __exit__(self, *_exc: object) -> None:
        self._closing.set()
        for thread in self._threads:
            thread.join(_TIMEOUT)

    def _start(self, target: Callable[..., None], *args: object) -> threading.Thread:
        thread = threading.Thread(target=target, args=args, daemon=True)
        self._threads.append(thread)
        thread.start()
        return thread

    @staticmethod
    def _shut(*ends: socket.socket) -> None:
        # shutdown, not close, wakes another thread's recv on every OS.
        for end in ends:
            try:
                end.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def _accept_loop(self) -> None:
        with self._listener:
            while not self._closing.is_set():
                try:
                    client, _ = self._listener.accept()
                except TimeoutError:
                    continue
                client.settimeout(_TIMEOUT)
                self._start(self._relay_client, client)

    @staticmethod
    def _pump(source: socket.socket, sink: socket.socket) -> None:
        try:
            while chunk := source.recv(65_536):
                sink.sendall(chunk)
        except OSError:
            pass
        finally:
            _HelloProxy._shut(source, sink)

    def _relay_client(self, client: socket.socket) -> None:
        upstream: socket.socket | None = None
        pump: threading.Thread | None = None
        buffer = b""
        hellos = 0
        try:
            while chunk := client.recv(65_536):
                buffer += chunk
                while len(buffer) >= 5:
                    size = int.from_bytes(buffer[3:5])
                    if len(buffer) < 5 + size:
                        break
                    record, buffer = buffer[: 5 + size], buffer[5 + size :]
                    payload = record[5:]
                    if (
                        hellos < 2
                        and record[0] == 0x16
                        and payload[:1] == b"\x01"
                        and payload[4:6] == b"\x03\x03"
                    ):
                        hellos += 1
                        self.received.append(payload)
                        if self.mode == "drop" and _offers_hybrid(payload):
                            return
                        if self.mode == "strip":
                            payload = _strip_hybrid(payload)
                            record = record[:3] + len(payload).to_bytes(2) + payload
                        self.forwarded.append(payload)
                    if upstream is None:
                        assert self.upstream_port is not None
                        upstream = socket.create_connection(
                            ("127.0.0.1", self.upstream_port), timeout=_TIMEOUT
                        )
                        self.upstream_connections += 1
                        pump = self._start(self._pump, upstream, client)
                    upstream.sendall(record)
        except OSError:
            pass
        finally:
            ends = [client] if upstream is None else [client, upstream]
            self._shut(*ends)
            if pump is not None:
                pump.join(_TIMEOUT)
            for end in ends:
                end.close()


@pytest.fixture
def capture_client_hello() -> Iterator[tuple[int, list[bytes]]]:
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(_TIMEOUT)
    hellos: list[bytes] = []

    def serve() -> None:
        while True:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            with connection:
                connection.settimeout(_TIMEOUT)
                try:
                    hellos.append(_read_client_hello(connection))
                except (AssertionError, OSError):
                    return

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield listener.getsockname()[1], hellos
    listener.close()
    thread.join(_TIMEOUT)


def _point_scanner_at(monkeypatch: pytest.MonkeyPatch, port: int) -> None:
    base = f"https://127.0.0.1:{port}/api/v3"
    monkeypatch.setattr(scan_module, "_VIRUSTOTAL_API_URL", base)
    monkeypatch.setattr(scan_module, "_UPLOAD_URL", f"{base}/files")


def test_outbound_client_offers_table_groups(
    monkeypatch: pytest.MonkeyPatch,
    capture_client_hello: tuple[int, list[bytes]],
) -> None:
    port, hellos = capture_client_hello
    _point_scanner_at(monkeypatch, port)
    # A proxy from the environment would carry the request elsewhere.
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(name, "https://127.0.0.1:9")
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    scanner = VirusTotalScanner("vt-test-api-key", request_timeout_seconds=_TIMEOUT)

    with pytest.raises(ScannerTemporaryError):
        scanner.submit(b"archive")
    with pytest.raises(ScannerTemporaryError):
        scanner.poll_once("analysis-id")
    assert scanner.scan(b"archive").status == "pending_manual_review"

    assert len(hellos) == 3
    for hello in hellos:
        extensions = _client_hello_extensions(hello)
        groups = _u16_list(extensions[_EXT_SUPPORTED_GROUPS][2:])
        assert groups == [_X25519MLKEM768, _X25519, _SECP256R1]
        assert _key_share_groups(extensions[_EXT_KEY_SHARE])[0] == _X25519MLKEM768
        versions = _u16_list(extensions[_EXT_SUPPORTED_VERSIONS][1:])
        assert versions == [_TLS13, _TLS12]


class _UploadHandler(http.server.BaseHTTPRequestHandler):
    negotiated: list[tuple[str | None, str | None]]

    def do_POST(self) -> None:  # noqa: N802 - http.server's name
        assert isinstance(self.connection, ssl.SSLSocket)
        type(self).negotiated.append(
            (self.connection.version(), self.connection.group())
        )
        self.rfile.read(int(self.headers["Content-Length"]))
        body = json.dumps({"data": {"type": "analysis", "id": "a-1"}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


@pytest.fixture
def upload_server(
    credentials: _Credentials, request: pytest.FixtureRequest
) -> Iterator[tuple[int, list[tuple[str | None, str | None]]]]:
    groups, maximum = request.param

    class _Handler(_UploadHandler):
        negotiated: list[tuple[str | None, str | None]] = []  # one per test

    server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    server.socket = _peer_server(credentials, groups, maximum=maximum).wrap_socket(
        server.socket, server_side=True
    )
    server.timeout = _TIMEOUT
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1], _Handler.negotiated
    server.shutdown()
    server.server_close()
    thread.join(_TIMEOUT)


@pytest.mark.parametrize(
    ("upload_server", "expected"),
    [
        (
            ("X25519MLKEM768", ssl.TLSVersion.MAXIMUM_SUPPORTED),
            ("TLSv1.3", "X25519MLKEM768"),
        ),
        (("x25519", ssl.TLSVersion.MAXIMUM_SUPPORTED), ("TLSv1.3", "x25519")),
        (("secp256r1", ssl.TLSVersion.MAXIMUM_SUPPORTED), ("TLSv1.3", "secp256r1")),
        (("x25519:secp256r1", ssl.TLSVersion.TLSv1_2), ("TLSv1.2", "x25519")),
    ],
    indirect=["upload_server"],
    ids=["hybrid-only", "x25519-only", "secp256r1-only", "tls12-only"],
)
def test_outbound_client_completes_with_policy_servers(
    monkeypatch: pytest.MonkeyPatch,
    credentials: _Credentials,
    upload_server: tuple[int, list[tuple[str | None, str | None]]],
    expected: tuple[str, str],
) -> None:
    port, negotiated = upload_server
    _point_scanner_at(monkeypatch, port)
    monkeypatch.setenv("SSL_CERT_FILE", str(credentials.certificate))
    scanner = VirusTotalScanner("vt-test-api-key", request_timeout_seconds=_TIMEOUT)

    assert scanner.submit(b"archive") == "a-1"
    assert negotiated == [expected]


@pytest.mark.parametrize(
    "upload_server",
    [
        ("secp521r1", ssl.TLSVersion.MAXIMUM_SUPPORTED),
        ("ffdhe2048", ssl.TLSVersion.MAXIMUM_SUPPORTED),
        ("secp384r1", ssl.TLSVersion.MAXIMUM_SUPPORTED),
    ],
    indirect=True,
    ids=["secp521r1-only", "ffdhe2048-only", "secp384r1-only"],
)
def test_outbound_client_refuses_servers_outside_table(
    monkeypatch: pytest.MonkeyPatch,
    credentials: _Credentials,
    upload_server: tuple[int, list[tuple[str | None, str | None]]],
) -> None:
    port, negotiated = upload_server
    _point_scanner_at(monkeypatch, port)
    monkeypatch.setenv("SSL_CERT_FILE", str(credentials.certificate))
    scanner = VirusTotalScanner("vt-test-api-key", request_timeout_seconds=_TIMEOUT)

    with pytest.raises(ScannerTemporaryError):
        scanner.submit(b"archive")
    assert negotiated == []


@pytest.mark.parametrize(
    "upload_server",
    [("X25519MLKEM768", ssl.TLSVersion.MAXIMUM_SUPPORTED)],
    indirect=True,
)
def test_outbound_client_verifies_the_scanner_certificate(
    monkeypatch: pytest.MonkeyPatch,
    upload_server: tuple[int, list[tuple[str | None, str | None]]],
) -> None:
    port, negotiated = upload_server
    _point_scanner_at(monkeypatch, port)
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)
    scanner = VirusTotalScanner("vt-test-api-key", request_timeout_seconds=_TIMEOUT)

    with pytest.raises(ScannerTemporaryError):
        scanner.submit(b"archive")
    assert negotiated == []


def test_hub_client_negotiates_hybrid_and_refuses_outside_table(
    credentials: _Credentials,
) -> None:
    _, hybrid = _handshake(
        _peer_server(credentials, "X25519MLKEM768"), _hub_client(credentials)
    )
    _, outside = _handshake(
        _peer_server(credentials, "secp521r1:ffdhe2048"), _hub_client(credentials)
    )

    assert hybrid == _Outcome("TLSv1.3", "X25519MLKEM768", None)
    assert outside.error is not None


# --- Active attacker (transport-security/v1 *Conformance tests*) -----------


def _assert_stripped(proxy: _HelloProxy) -> None:
    assert proxy.received and all(_offers_hybrid(h) for h in proxy.received)
    assert proxy.forwarded and not any(_offers_hybrid(h) for h in proxy.forwarded)


def test_attacker_stripping_the_hybrid_is_refused_by_the_server(
    credentials: _Credentials,
) -> None:
    with _HelloProxy("strip") as proxy:
        server, client = _handshake(
            _hub_server(credentials),
            _peer_client(credentials, "X25519MLKEM768:x25519"),
            proxy=proxy,
        )

    _assert_stripped(proxy)
    assert server.error is not None
    assert client.error is not None


def test_attacker_stripping_the_hybrid_is_refused_by_the_client(
    credentials: _Credentials,
) -> None:
    with _HelloProxy("strip") as proxy:
        server, client = _handshake(
            _peer_server(credentials, "X25519MLKEM768:x25519"),
            _hub_client(credentials),
            proxy=proxy,
        )

    _assert_stripped(proxy)
    assert server.error is not None
    assert client.error is not None


def test_stripping_proxy_relays_a_classical_handshake_unchanged(
    credentials: _Credentials,
) -> None:
    with _HelloProxy("strip") as proxy:
        server, client = _handshake(
            _hub_server(credentials), _peer_client(credentials, "x25519"), proxy=proxy
        )

    assert proxy.received == proxy.forwarded != []
    assert server == _Outcome("TLSv1.3", "x25519", None)
    assert client == _Outcome("TLSv1.3", "x25519", None)


@pytest.mark.parametrize(
    "upload_server",
    [("X25519MLKEM768:x25519", ssl.TLSVersion.MAXIMUM_SUPPORTED)],
    indirect=True,
)
def test_attacker_dropping_hybrid_handshakes_yields_no_classical_session(
    monkeypatch: pytest.MonkeyPatch,
    credentials: _Credentials,
    upload_server: tuple[int, list[tuple[str | None, str | None]]],
) -> None:
    upstream_port, negotiated = upload_server
    monkeypatch.setenv("SSL_CERT_FILE", str(credentials.certificate))
    scanner = VirusTotalScanner("vt-test-api-key", request_timeout_seconds=_TIMEOUT)
    with _HelloProxy("drop") as proxy:
        proxy.upstream_port = upstream_port
        _point_scanner_at(monkeypatch, proxy.port)
        for _ in range(2):
            with pytest.raises(ScannerTemporaryError):
                scanner.submit(b"archive")

    # Every attempt offered the hybrid with the same groups; none reached the
    # server, so no session was made.
    assert len(proxy.received) == 2
    assert all(_offers_hybrid(hello) for hello in proxy.received)
    assert (
        len(
            {
                _client_hello_extensions(hello)[_EXT_SUPPORTED_GROUPS]
                for hello in proxy.received
            }
        )
        == 1
    )
    assert proxy.upstream_connections == 0
    assert negotiated == []


# --- Policy source and start-up refusals -------------------------------------


def test_transport_policy_not_configurable() -> None:
    tree = ast.parse((_ROOT / "hub" / "security" / "transport.py").read_text())
    imported = {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.Import | ast.ImportFrom)
        for alias in node.names
    } | {
        node.module
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module is not None
    }
    names = {
        node.attr if isinstance(node, ast.Attribute) else node.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute | ast.Name)
    }

    # The policy module reads no setting: nothing from os, no environment.
    assert not imported & {"os", "environ", "getenv", "hub.core.config"}
    assert not names & {"environ", "getenv", "environb"}
    assert {field.name for field in dataclasses.fields(TlsServerFiles)} == {
        "certificate_file",
        "private_key_file",
    }
    assert GROUPS == ("X25519MLKEM768", "x25519", "secp256r1")


_OPENSSL_CONF = """\
openssl_conf = openssl_init

[openssl_init]
ssl_conf = ssl_section

[ssl_section]
system_default = system_default_section

[system_default_section]
MinProtocol = TLSv1.3
MaxProtocol = TLSv1.2
Protocol = -TLSv1.2, -TLSv1.3
Groups = ffdhe2048:secp521r1
"""

_CHILD = textwrap.dedent(
    """
    import json, socket, ssl, sys, threading
    from pathlib import Path
    from hub.security.transport import client_context, server_context

    certificate, key = Path(sys.argv[1]), Path(sys.argv[2])

    def peer(server_side, groups, maximum):
        protocol = ssl.PROTOCOL_TLS_SERVER if server_side else ssl.PROTOCOL_TLS_CLIENT
        context = ssl.SSLContext(protocol)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.maximum_version = maximum
        context.options &= ~(ssl.OP_NO_TLSv1_2 | ssl.OP_NO_TLSv1_3)
        context.set_groups(groups)
        if server_side:
            context.load_cert_chain(certificate, key)
        else:
            context.load_verify_locations(cafile=certificate)
        return context

    def handshake(server, client):
        listener = socket.create_server(("127.0.0.1", 0))
        listener.settimeout(10)
        def serve():
            connection, _ = listener.accept()
            try:
                server.wrap_socket(connection, server_side=True).close()
            except (ssl.SSLError, OSError):
                connection.close()
        thread = threading.Thread(target=serve)
        thread.start()
        try:
            with socket.create_connection(listener.getsockname(), timeout=10) as raw:
                with client.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
                    result = [tls.version(), tls.group()]
        except (ssl.SSLError, OSError):
            result = None
        thread.join(10)
        listener.close()
        return result

    hub_client = client_context()
    hub_client.load_verify_locations(cafile=certificate)
    top = ssl.TLSVersion.MAXIMUM_SUPPORTED
    print(json.dumps({
        "server_hybrid": handshake(
            server_context(certificate, key), peer(False, "X25519MLKEM768", top)
        ),
        "server_tls12": handshake(
            server_context(certificate, key),
            peer(False, "x25519:secp256r1", ssl.TLSVersion.TLSv1_2),
        ),
        "server_secp521r1": handshake(
            server_context(certificate, key), peer(False, "secp521r1", top)
        ),
        "client_hybrid": handshake(peer(True, "X25519MLKEM768", top), hub_client),
        "client_secp521r1": handshake(peer(True, "secp521r1", top), hub_client),
    }))
    """
)


def test_openssl_configuration_file_changes_no_policy(
    tmp_path: Path, credentials: _Credentials
) -> None:
    configuration = tmp_path / "openssl.cnf"
    configuration.write_text(_OPENSSL_CONF)
    script = tmp_path / "child.py"
    script.write_text(_CHILD)

    result = subprocess.run(
        [
            sys.executable,
            str(script),
            str(credentials.certificate),
            str(credentials.key),
        ],
        capture_output=True,
        check=False,
        cwd=_ROOT,
        env={**os.environ, "OPENSSL_CONF": str(configuration)},
        text=True,
        timeout=60,
    )

    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {
        "server_hybrid": ["TLSv1.3", "X25519MLKEM768"],
        "server_tls12": ["TLSv1.2", "x25519"],
        "server_secp521r1": None,
        "client_hybrid": ["TLSv1.3", "X25519MLKEM768"],
        "client_secp521r1": None,
    }


class _NoGroupsContext:
    pass


@pytest.mark.parametrize(
    ("attribute", "value"),
    [
        ("OPENSSL_VERSION_INFO", (3, 4, 9, 0, 15)),
        ("OPENSSL_VERSION_INFO", (3, 0, 16, 0, 15)),
        ("HAS_TLSv1_3", False),
        ("SSLContext", _NoGroupsContext),
    ],
    ids=["openssl-3.4", "openssl-3.0", "no-tls13", "no-set-groups"],
)
def test_startup_refuses_an_unsupported_tls_library(
    monkeypatch: pytest.MonkeyPatch,
    credentials: _Credentials,
    attribute: str,
    value: object,
) -> None:
    monkeypatch.setattr(ssl, attribute, value)

    with pytest.raises(TransportSecurityError):
        check_transport_support()
    with pytest.raises(TransportSecurityError):
        server_context(credentials.certificate, credentials.key)
    with pytest.raises(TransportSecurityError):
        client_context()
    with pytest.raises(TransportSecurityError):
        VirusTotalScanner("vt-test-api-key")
    with pytest.raises(TransportSecurityError):
        create_configured_app()


# --- Certificate loading and the launcher ------------------------------------


def test_server_refuses_missing_mismatched_and_encrypted_keys(
    tmp_path: Path, credentials: _Credentials
) -> None:
    other = _write_credentials(
        tmp_path, "other", ec.generate_private_key(ec.SECP256R1())
    )
    encrypted = tmp_path / "encrypted-key.pem"
    encrypted.write_bytes(
        serialization.load_pem_private_key(
            credentials.key.read_bytes(), password=None
        ).private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(b"passphrase"),
        )
    )

    for certificate, key in [
        (tmp_path / "missing.pem", credentials.key),
        (credentials.certificate, tmp_path / "missing.pem"),
        (credentials.certificate, other.key),
        (credentials.key, credentials.key),
    ]:
        with pytest.raises(TransportSecurityError, match="could not be loaded"):
            server_context(certificate, key)
    # Refused by the password callback, never prompted for.
    with pytest.raises(TransportSecurityError, match="encrypted"):
        server_context(credentials.certificate, encrypted)


def test_tls_server_files_are_required(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("HUB_TLS_CERT_FILE", "HUB_TLS_KEY_FILE"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(ConfigError):
        load_tls_server_files_from_env()

    monkeypatch.setenv("HUB_TLS_CERT_FILE", "/run/secrets/cert.pem")
    monkeypatch.setenv("HUB_TLS_KEY_FILE", "  ")
    with pytest.raises(ConfigError):
        load_tls_server_files_from_env()


def test_launcher_serves_health_over_the_policy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, credentials: _Credentials
) -> None:
    import uvicorn

    monkeypatch.setenv("HUB_TLS_CERT_FILE", str(credentials.certificate))
    monkeypatch.setenv("HUB_TLS_KEY_FILE", str(credentials.key))
    monkeypatch.setenv("HUB_ADMIN_API_KEY", "a" * 32)
    monkeypatch.setenv("HUB_DATABASE_URL", f"sqlite:///{tmp_path / 'hub.db'}")
    monkeypatch.setenv("HUB_STORAGE_LOCAL_DIR", str(tmp_path / "objects"))
    monkeypatch.delenv("HUB_PUBLISH_ENABLED", raising=False)
    config = serve.build_config(host="127.0.0.1", port=0)
    assert config.proxy_headers is False
    assert config.http == "h11"
    assert config.h11_max_incomplete_event_size == serve.MAX_HEADER_BYTES
    config.log_level = "warning"
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run)
    thread.start()
    try:
        deadline = time.monotonic() + _TIMEOUT
        while not server.started:
            assert thread.is_alive() and time.monotonic() < deadline
            time.sleep(0.05)
        port = server.servers[0].sockets[0].getsockname()[1]

        def get_health(
            client: ssl.SSLContext, extra_headers: bytes = b"", pause_after: int = 0
        ) -> tuple[str, str | None, bytes]:
            with (
                socket.create_connection(("127.0.0.1", port), timeout=_TIMEOUT) as raw,
                client.wrap_socket(raw, server_hostname="127.0.0.1") as tls,
            ):
                request = (
                    b"GET /health HTTP/1.1\r\nHost: hub.test\r\n"
                    + extra_headers
                    + b"Connection: close\r\n\r\n"
                )
                if pause_after:
                    # The server reads the first part before the rest is sent.
                    tls.sendall(request[:pause_after])
                    time.sleep(0.3)
                    request = request[pause_after:]
                try:
                    tls.sendall(request)
                except OSError:
                    pass
                response = b""
                while chunk := tls.recv(65_536):
                    response += chunk
                return tls.version() or "", tls.group(), response

        version, group, response = get_health(
            _peer_client(credentials, "X25519MLKEM768")
        )
        assert (version, group) == ("TLSv1.3", "X25519MLKEM768")
        assert response.startswith(b"HTTP/1.1 200 ")
        # A header block still incomplete past MAX_HEADER_BYTES is refused,
        # and so is one too large to arrive in one read. Each pauses once its
        # first part is past the bound, so the 400 is read before the server
        # closes on the rest.
        padding = b"".join(
            b"X-Pad-%d: %s\r\n" % (index, b"a" * 100) for index in range(6_000)
        )
        for extra, pause_after in (
            (padding[:20_000], serve.MAX_HEADER_BYTES + 1024),
            (padding, 300 * 1024),
        ):
            _, _, response = get_health(
                _peer_client(credentials, "X25519MLKEM768"), extra, pause_after
            )
            assert response.startswith(b"HTTP/1.1 400 "), response[:40]
        with pytest.raises(ssl.SSLError):
            get_health(_peer_client(credentials, "secp521r1"))
    finally:
        server.should_exit = True
        thread.join(_TIMEOUT)
    assert not thread.is_alive()


def test_launcher_refuses_to_start_without_tls_files(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("HUB_TLS_CERT_FILE", raising=False)
    monkeypatch.delenv("HUB_TLS_KEY_FILE", raising=False)

    with pytest.raises(ConfigError):
        serve.main(["--port", "8443"])
