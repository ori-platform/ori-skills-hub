# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Every TLS context in hub/ comes from hub.security.transport."""

from __future__ import annotations

import ast
from pathlib import Path

_HUB = Path(__file__).resolve().parents[1] / "hub"
_POLICY_MODULE = Path("security/transport.py")

#: Calls or names that build or tune a TLS context or a TLS transport.
_TLS_CONSTRUCTION = frozenset(
    {
        "SSLContext",
        "create_default_context",
        "_create_unverified_context",
        "_create_default_https_context",
        "create_ssl_context",
        "wrap_socket",
        "wrap_bio",
        "set_groups",
        "set_ecdh_curve",
        "set_ciphers",
        "load_cert_chain",
        "HTTPTransport",
        "AsyncHTTPTransport",
    }
)
_TLS_ATTRIBUTES = frozenset({"minimum_version", "maximum_version", "options"})
_HTTPX_CLIENTS = frozenset({"Client", "AsyncClient"})
#: uvicorn keywords that build a context without the policy.
_UVICORN_TLS_KEYWORDS = frozenset(
    {
        "ssl_certfile",
        "ssl_keyfile",
        "ssl_keyfile_password",
        "ssl_version",
        "ssl_cert_reqs",
        "ssl_ca_certs",
        "ssl_ciphers",
    }
)


def _called_name(node: ast.Call) -> str | None:
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    if isinstance(node.func, ast.Name):
        return node.func.id
    return None


def violations(source: str, *, policy_module: bool) -> list[str]:
    found: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom) and node.module in {"ssl", "_ssl"}:
            for alias in node.names:
                if alias.name in _TLS_CONSTRUCTION and not policy_module:
                    found.append(f"line {node.lineno}: imports ssl.{alias.name}")
        if isinstance(node, ast.Import) and not policy_module:
            for alias in node.names:
                if alias.name == "_ssl":
                    found.append(f"line {node.lineno}: imports _ssl")
        if isinstance(node, ast.Assign | ast.AugAssign | ast.AnnAssign):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if (
                    isinstance(target, ast.Attribute)
                    and target.attr in _TLS_ATTRIBUTES
                    and not policy_module
                ):
                    found.append(f"line {node.lineno}: sets .{target.attr}")
        if not isinstance(node, ast.Call):
            continue
        name = _called_name(node)
        keywords = {keyword.arg: keyword.value for keyword in node.keywords}
        if name in _TLS_CONSTRUCTION and not policy_module:
            found.append(f"line {node.lineno}: calls {name}")
        if name in _HTTPX_CLIENTS:
            verify = keywords.get("verify")
            if verify is None or isinstance(verify, ast.Constant):
                found.append(
                    f"line {node.lineno}: {name} without verify=<policy context>"
                )
            trust_env = keywords.get("trust_env")
            if not (isinstance(trust_env, ast.Constant) and trust_env.value is False):
                found.append(f"line {node.lineno}: {name} without trust_env=False")
        if None in keywords:
            # A **mapping can carry any keyword, including verify= or ssl_*.
            if name in _HTTPX_CLIENTS or name in {"Config", "run"}:
                found.append(f"line {node.lineno}: {name} with **keywords")
        for keyword in node.keywords:
            if keyword.arg in _UVICORN_TLS_KEYWORDS:
                found.append(f"line {node.lineno}: passes {keyword.arg}")
    return found


def test_no_tls_context_outside_the_policy_module() -> None:
    found: dict[str, list[str]] = {}
    for path in sorted(_HUB.rglob("*.py")):
        relative = path.relative_to(_HUB)
        problems = violations(
            path.read_text(encoding="utf-8"),
            policy_module=relative == _POLICY_MODULE,
        )
        if problems:
            found[str(relative)] = problems

    assert found == {}


def test_guard_detects_each_bypass() -> None:
    samples = [
        "import ssl\nssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)",
        "import ssl as s\ns.create_default_context()",
        "from ssl import create_default_context",
        "import ssl\nssl._create_unverified_context()",
        "import httpx\nhttpx.create_ssl_context()",
        "import httpx\nhttpx.Client()",
        "import httpx\nhttpx.AsyncClient(timeout=1)",
        "import httpx\nhttpx.Client(verify=False)",
        "import httpx\nhttpx.Client(verify=True)",
        "import httpx\nhttpx.Client(verify=context)",
        "import httpx\nhttpx.Client(verify=context, trust_env=True)",
        "import httpx\nhttpx.Client(**options)",
        "import httpx\nhttpx.HTTPTransport(verify=False)",
        "context.set_groups('x25519')",
        "context.set_ciphers('ALL')",
        "context.minimum_version = 0",
        "context.options |= 1",
        "import uvicorn\nuvicorn.run('app', ssl_certfile='cert.pem')",
        "import uvicorn\nuvicorn.Config('app', ssl_keyfile='key.pem')",
        "context.wrap_socket(sock)",
        "import _ssl",
    ]
    for sample in samples:
        assert violations(sample, policy_module=False), sample

    assert (
        violations("httpx.Client(verify=context, trust_env=False)", policy_module=False)
        == []
    )
    assert violations("httpx.Client()", policy_module=True)
