# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Every TLS context in hub/ comes from hub.security.transport.

The guard works on modules, not call names:

- outside three files, no network or TLS module is imported at all, and no
  call takes ``ssl=``;
- in those files, imports are resolved through their aliases, httpx's
  module-level request functions are refused, every httpx client takes the
  policy context and ``trust_env=False``, and only the policy module builds or
  tunes a TLS context.

Its limit: a context or client that reaches a call as a value (a parameter,
an attribute or a container) is not traced. Review those by hand.
"""

from __future__ import annotations

import ast
from pathlib import Path

_HUB = Path(__file__).resolve().parents[1] / "hub"
_POLICY_MODULE = Path("security/transport.py")
_ALLOWED_MODULES = frozenset(
    {_POLICY_MODULE, Path("integrations/scan.py"), Path("web/serve.py")}
)
_LIMIT = (
    "a TLS context or client passed in as a value (a parameter, an attribute "
    "or a container) is not traced by this guard"
)

_NETWORK_MODULES = (
    "ssl",
    "_ssl",
    "httpx",
    "httpcore",
    "http.client",
    "urllib.request",
    "urllib3",
    "requests",
    "aiohttp",
)
#: What the allowed files may import.
_ALLOWED_IMPORTS = ("ssl", "httpx")

_HTTPX_CLIENTS = frozenset({"httpx.Client", "httpx.AsyncClient"})
_HTTPX_REQUEST_FUNCTIONS = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream"}
)
#: Calls, by resolved name, that build a TLS context or transport.
_TLS_CONSTRUCTORS = frozenset(
    {
        "ssl.SSLContext",
        "ssl.create_default_context",
        "ssl._create_unverified_context",
        "ssl._create_default_https_context",
        "httpx.create_ssl_context",
        "httpx.HTTPTransport",
        "httpx.AsyncHTTPTransport",
    }
)
#: Methods and attributes of a context, whatever its receiver.
_TLS_METHODS = frozenset(
    {
        "wrap_socket",
        "wrap_bio",
        "set_groups",
        "set_ecdh_curve",
        "set_ciphers",
        "load_cert_chain",
        "load_verify_locations",
        "load_default_certs",
        "set_default_verify_paths",
    }
)
_TLS_ATTRIBUTES = frozenset(
    {
        "minimum_version",
        "maximum_version",
        "options",
        "verify_mode",
        "check_hostname",
        "keylog_filename",
        "verify_flags",
    }
)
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


def _module_in(name: str, modules: tuple[str, ...]) -> bool:
    return any(name == module or name.startswith(f"{module}.") for module in modules)


def _imported_names(node: ast.Import | ast.ImportFrom) -> list[str]:
    if isinstance(node, ast.Import):
        return [alias.name for alias in node.names]
    base = node.module or ""
    return [base] + [f"{base}.{alias.name}" for alias in node.names]


def _aliases(tree: ast.AST) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname is not None:
                    aliases[alias.asname] = alias.name
                else:
                    top = alias.name.split(".")[0]
                    aliases[top] = top
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            for alias in node.names:
                aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    # Plain rebindings of an imported name, ``c = httpx.Client``; one pass,
    # so a rebinding of a rebinding is not followed.
    imported = dict(aliases)
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            value = _qualify(node.value, imported)
            if value is not None:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        aliases[target.id] = value
    return aliases


def _qualify(node: ast.expr, aliases: dict[str, str]) -> str | None:
    if isinstance(node, ast.Name):
        return aliases.get(node.id)
    if isinstance(node, ast.Attribute):
        base = _qualify(node.value, aliases)
        return None if base is None else f"{base}.{node.attr}"
    return None


def violations(source: str, *, path: Path) -> list[str]:
    allowed = path in _ALLOWED_MODULES
    policy = path == _POLICY_MODULE
    tree = ast.parse(source)
    aliases = _aliases(tree)
    found: list[str] = []

    def refuse(node: ast.AST, reason: str) -> None:
        found.append(f"line {getattr(node, 'lineno', '?')}: {reason}")

    for node in ast.walk(tree):
        if isinstance(node, ast.Import | ast.ImportFrom):
            for module in _imported_names(node):
                if not _module_in(module, _NETWORK_MODULES):
                    continue
                if not allowed or not _module_in(module, _ALLOWED_IMPORTS):
                    refuse(node, f"imports {module}")
        if isinstance(node, ast.Assign | ast.AugAssign | ast.AnnAssign) and not policy:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Attribute) and target.attr in _TLS_ATTRIBUTES:
                    refuse(node, f"sets .{target.attr}")
        if not isinstance(node, ast.Call):
            continue

        name = _qualify(node.func, aliases)
        method = node.func.attr if isinstance(node.func, ast.Attribute) else None
        keywords = {keyword.arg: keyword.value for keyword in node.keywords}

        if isinstance(node.func, ast.Name) and node.func.id in {
            "__import__",
            "import_module",
        }:
            name = "importlib.import_module"
        if name in {"importlib.import_module", "builtins.__import__"} or (
            isinstance(node.func, ast.Name) and node.func.id == "__import__"
        ):
            argument = node.args[0] if node.args else None
            if not isinstance(argument, ast.Constant) or _module_in(
                str(argument.value), _NETWORK_MODULES
            ):
                refuse(node, "imports a module dynamically")
        if (
            isinstance(node.func, ast.Name)
            and node.func.id == "getattr"
            and node.args
            and not policy
        ):
            receiver = _qualify(node.args[0], aliases)
            if receiver is not None and _module_in(receiver, _NETWORK_MODULES):
                refuse(node, f"reads an attribute of {receiver} dynamically")
        if name in _TLS_CONSTRUCTORS and not policy:
            refuse(node, f"calls {name}")
        if (
            name is not None
            and name.startswith("httpx.")
            and name.removeprefix("httpx.") in _HTTPX_REQUEST_FUNCTIONS
        ):
            refuse(node, f"calls {name}, which builds its own client")
        if method in _TLS_METHODS and not policy:
            refuse(node, f"calls .{method}")
        if name in _HTTPX_CLIENTS:
            verify = keywords.get("verify")
            if verify is None or isinstance(verify, ast.Constant):
                refuse(node, f"{name} without verify=<policy context>")
            trust_env = keywords.get("trust_env")
            if not (isinstance(trust_env, ast.Constant) and trust_env.value is False):
                refuse(node, f"{name} without trust_env=False")
        if None in keywords and (
            name in _HTTPX_CLIENTS or name in {"uvicorn.Config", "uvicorn.run"}
        ):
            refuse(node, f"{name} with **keywords")
        if "ssl" in keywords and not policy:
            refuse(node, "passes ssl=")
        for keyword in node.keywords:
            if keyword.arg in _UVICORN_TLS_KEYWORDS:
                refuse(node, f"passes {keyword.arg}")
    return found


def test_no_tls_context_outside_the_policy_module() -> None:
    found: dict[str, list[str]] = {}
    for path in sorted(_HUB.rglob("*.py")):
        relative = path.relative_to(_HUB)
        problems = violations(path.read_text(encoding="utf-8"), path=relative)
        if problems:
            found[str(relative)] = problems

    assert found == {}, f"{found}; limit: {_LIMIT}"


_OUTSIDE = Path("core/publish.py")
_SCAN = Path("integrations/scan.py")


def test_guard_detects_each_bypass() -> None:
    outside = [
        "import ssl",
        "import _ssl",
        "import httpx",
        "import httpcore",
        "import http.client",
        "from http import client",
        "from http.client import HTTPSConnection\nHTTPSConnection('h')",
        "from urllib.request import urlopen\nurlopen('https://h')",
        "from urllib import request",
        "import urllib3",
        "import requests",
        "import aiohttp",
        "import asyncio\nasyncio.open_connection('h', 443, ssl=True)",
        "import importlib\nimportlib.import_module('ssl')",
        "__import__('httpx')",
        "context.wrap_socket(sock)",
        "ctx.verify_mode = 0",
    ]
    allowed = [
        "import httpx\nhttpx.get('https://h')",
        "import httpx\nhttpx.post('https://h')",
        "import httpx\nhttpx.stream('GET', 'https://h')",
        "import httpx\nhttpx.request('GET', 'https://h')",
        "import httpx as h\nh.put('https://h')",
        "from httpx import get\nget('https://h')",
        "from httpx import Client as C\nC()",
        "import httpx\nc = httpx.Client\nc()",
        "import httpx\nhttpx.Client()",
        "import httpx\nhttpx.AsyncClient(timeout=1)",
        "import httpx\nhttpx.Client(verify=False, trust_env=False)",
        "import httpx\nhttpx.Client(verify=True, trust_env=False)",
        "import httpx\nhttpx.Client(verify=context)",
        "import httpx\nhttpx.Client(verify=context, trust_env=True)",
        "import httpx\nhttpx.Client(**options)",
        "import httpx\nhttpx.HTTPTransport(verify=False)",
        "import httpx\nhttpx.create_ssl_context()",
        "import ssl\nssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)",
        "import ssl as s\ns.create_default_context()",
        "from ssl import create_default_context as make\nmake()",
        "import ssl\nssl._create_unverified_context()",
        "import ssl\ngetattr(ssl, 'create_default_context')()",
        "import ssl\nctx.verify_mode = ssl.CERT_NONE",
        "context.check_hostname = False",
        "context.set_groups('x25519')",
        "context.set_ciphers('ALL')",
        "context.minimum_version = 0",
        "context.options |= 1",
        "import uvicorn\nuvicorn.run('app', ssl_certfile='cert.pem')",
        "import uvicorn\nuvicorn.Config('app', ssl_keyfile='key.pem')",
        "import uvicorn\nuvicorn.Config('app', **options)",
        "import asyncio\nasyncio.open_connection('h', 443, ssl=True)",
        "from urllib.request import urlopen\nurlopen('https://h')",
        "import http.client\nhttp.client.HTTPSConnection('h')",
        "import importlib\nimportlib.import_module(name)",
    ]
    for sample in outside:
        assert violations(sample, path=_OUTSIDE), sample
    for sample in allowed:
        assert violations(sample, path=_SCAN), sample

    assert (
        violations(
            "import httpx\nhttpx.Client(verify=context, trust_env=False)", path=_SCAN
        )
        == []
    )
    assert violations("import urllib.parse", path=_OUTSIDE) == []
    assert violations("import httpx\nhttpx.Client()", path=_POLICY_MODULE)
