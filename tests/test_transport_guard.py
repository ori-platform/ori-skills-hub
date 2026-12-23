# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Every TLS context in hub/ comes from hub.security.transport.

The guard works on closed allow-lists:

- each network or TLS module family (ssl, http, urllib, httpx, uvicorn and
  the rest below, parents included) is imported only by the files named for
  it, by a plain ``import``, never renamed; ``urllib.parse`` alone may be
  imported anywhere, and only by ``from urllib.parse import``;
- no family is reached through one of the Hub's own modules;
- importlib is never imported and ``sys.modules`` is never read;
- outside the policy module, a name from ssl, httpx or uvicorn is only
  called, written in an annotation or caught in an ``except``: it is never
  bound to another name, passed, returned or stored;
- scan.py uses only the httpx names it needs, and its client takes only the
  keywords it needs;
- every httpx client takes the policy context and ``trust_env=False``, and
  only the policy module builds or tunes a TLS context.

Its limit: a context or client that reaches a call as a value (a parameter,
an attribute or a container) is not traced. Review those by hand.
"""

from __future__ import annotations

import ast
from pathlib import Path

_HUB = Path(__file__).resolve().parents[1] / "hub"
_POLICY_MODULE = Path("security/transport.py")
_SCAN = Path("integrations/scan.py")
_SERVE = Path("web/serve.py")
_LIMIT = (
    "a TLS context or client passed in as a value (a parameter, an attribute "
    "or a container) is not traced by this guard"
)

#: Module families refused everywhere unless a file is named for them below.
_FAMILIES = (
    "ssl",
    "_ssl",
    "http",
    "urllib",
    "urllib3",
    "httpx",
    "httpcore",
    "requests",
    "aiohttp",
    "uvicorn",
    "smtplib",
    "imaplib",
    "poplib",
    "ftplib",
    "xmlrpc",
    "importlib",
)
_FAMILY_TOPS = frozenset(family.split(".")[0] for family in _FAMILIES)
#: What each named file may import, by plain ``import``.
_FILE_IMPORTS: dict[Path, frozenset[str]] = {
    _POLICY_MODULE: frozenset({"ssl", "httpx"}),
    _SCAN: frozenset({"httpx"}),
    _SERVE: frozenset({"ssl", "uvicorn"}),
}
#: Modules of a family any file may name, by ``from … import`` only.
_PURE_MODULES = frozenset({"urllib.parse"})
#: Families whose names, outside the policy module, are only called,
#: annotated or caught.
_REFERENCED_FAMILIES = frozenset({"ssl", "httpx", "uvicorn"})

#: The httpx names scan.py uses, and its client's keywords.
_SCAN_HTTPX_NAMES = frozenset(
    {
        "httpx.Client",
        "httpx.BaseTransport",
        "httpx.Response",
        "httpx.TimeoutException",
        "httpx.HTTPStatusError",
        "httpx.HTTPError",
    }
)
_SCAN_CLIENT_KEYWORDS = frozenset(
    {"headers", "follow_redirects", "verify", "trust_env", "transport", "timeout"}
)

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


def _module_in(name: str, modules: tuple[str, ...] | frozenset[str]) -> bool:
    return any(name == module or name.startswith(f"{module}.") for module in modules)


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
    return aliases


def _qualify(node: ast.expr, aliases: dict[str, str]) -> str | None:
    if isinstance(node, ast.Name):
        return aliases.get(node.id)
    if isinstance(node, ast.Attribute):
        base = _qualify(node.value, aliases)
        return None if base is None else f"{base}.{node.attr}"
    return None


def _import_violations(node: ast.Import | ast.ImportFrom, path: Path) -> list[str]:
    permitted = _FILE_IMPORTS.get(path, frozenset())
    found: list[str] = []
    if isinstance(node, ast.Import):
        for alias in node.names:
            if not _module_in(alias.name, _FAMILIES):
                continue
            if alias.name not in permitted:
                found.append(f"imports {alias.name}")
            elif alias.asname is not None:
                found.append(f"imports {alias.name} as {alias.asname}")
        return found
    # A family module re-exported by one of the Hub's own modules.
    if node.level or (node.module or "").split(".")[0] == "hub":
        for alias in node.names:
            if alias.name in _FAMILY_TOPS:
                found.append(f"imports {alias.name} through a Hub module")
    if node.level:
        return found
    base = node.module or ""
    if base == "sys" and any(alias.name == "modules" for alias in node.names):
        found.append("imports sys.modules")
    if _module_in(base, _FAMILIES) and base not in _PURE_MODULES:
        found.append(f"imports from {base}")
    return found


def _passive_positions(tree: ast.AST) -> set[int]:
    """Ids of every node in an annotation or an ``except`` clause's type."""

    roots: list[ast.expr | None] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            arguments = node.args
            roots.append(node.returns)
            for argument in (
                *arguments.posonlyargs,
                *arguments.args,
                *arguments.kwonlyargs,
                arguments.vararg,
                arguments.kwarg,
            ):
                if argument is not None:
                    roots.append(argument.annotation)
        elif isinstance(node, ast.AnnAssign):
            roots.append(node.annotation)
        elif isinstance(node, ast.ExceptHandler):
            roots.append(node.type)
    return {id(child) for root in roots if root is not None for child in ast.walk(root)}


def violations(source: str, *, path: Path) -> list[str]:
    policy = path == _POLICY_MODULE
    tree = ast.parse(source)
    aliases = _aliases(tree)
    parents = {
        child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)
    }
    passive = _passive_positions(tree)
    found: list[str] = []

    def refuse(node: ast.AST, reason: str) -> None:
        found.append(f"line {getattr(node, 'lineno', '?')}: {reason}")

    for node in ast.walk(tree):
        if isinstance(node, ast.Import | ast.ImportFrom):
            for reason in _import_violations(node, path):
                refuse(node, reason)
        if isinstance(node, ast.Assign | ast.AugAssign | ast.AnnAssign) and not policy:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Attribute) and target.attr in _TLS_ATTRIBUTES:
                    refuse(node, f"sets .{target.attr}")

        if isinstance(node, ast.Name | ast.Attribute):
            parent = parents.get(node)
            if not (isinstance(parent, ast.Attribute) and parent.value is node):
                # The whole dotted name, ``httpx.Client`` and never ``httpx``.
                name = _qualify(node, aliases)
                if name is not None and _module_in(name, frozenset({"sys.modules"})):
                    refuse(node, "reads sys.modules")
                if (
                    name is not None
                    and name.startswith("hub.")
                    and _FAMILY_TOPS.intersection(name.split(".")[1:])
                ):
                    refuse(node, f"reaches a network module through {name}")
                if (
                    name is not None
                    and not policy
                    and _module_in(name, _REFERENCED_FAMILIES)
                ):
                    called = isinstance(parent, ast.Call) and parent.func is node
                    if not called and id(node) not in passive:
                        refuse(node, f"uses {name} as a value")
                    if path == _SCAN and name not in _SCAN_HTTPX_NAMES:
                        refuse(node, f"uses {name}, outside scan.py's httpx names")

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
                str(argument.value), _FAMILIES
            ):
                refuse(node, "imports a module dynamically")
        if (
            isinstance(node.func, ast.Name)
            and node.func.id in {"getattr", "vars"}
            and node.args
        ):
            receiver = _qualify(node.args[0], aliases)
            if receiver is not None and (
                receiver == "sys" or (not policy and _module_in(receiver, _FAMILIES))
            ):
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
        if name == "httpx.Client" and path == _SCAN:
            if node.args:
                refuse(node, f"{name} with a positional argument")
            for keyword in node.keywords:
                if keyword.arg is not None and keyword.arg not in _SCAN_CLIENT_KEYWORDS:
                    refuse(node, f"{name} with {keyword.arg}=")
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


def test_guard_detects_each_bypass() -> None:
    outside = [
        "import ssl",
        "import _ssl",
        "import httpx",
        "import httpcore",
        "import uvicorn",
        "import http.client",
        "from http import client",
        "from http.client import HTTPSConnection\nHTTPSConnection('h')",
        "from urllib.request import urlopen\nurlopen('https://h')",
        "from urllib import request",
        "from urllib import parse",
        "import urllib.parse",
        "import urllib3",
        "import requests",
        "import aiohttp",
        "import smtplib",
        "import xmlrpc.client",
        # A parent package reaches its submodules once anything loads them.
        "import urllib\nurllib.request.urlopen('https://h')",
        "import http\nhttp.client.HTTPSConnection('h')",
        "import asyncio\nasyncio.open_connection('h', 443, ssl=True)",
        "import importlib",
        "from importlib import import_module",
        "import importlib\nimportlib.import_module('ssl')",
        "__import__('httpx')",
        "__import__('importlib')",
        "import sys\nsys.modules['ssl']",
        "import sys\nsys.modules.get('ssl')",
        "import sys as s\ns.modules['ssl']",
        "from sys import modules",
        "import sys\ngetattr(sys, 'modules')",
        "import sys\nvars(sys)",
        "from hub.integrations.scan import httpx",
        "from hub.security.transport import ssl as s",
        "from .transport import ssl",
        "from hub.security import transport\ntransport.ssl.create_default_context()",
        "import hub.integrations.scan\nhub.integrations.scan.httpx.get('https://h')",
        "context.wrap_socket(sock)",
        "ctx.verify_mode = 0",
    ]
    scan = [
        "import ssl",
        "import uvicorn",
        "import httpx as h\nh.Client(verify=context, trust_env=False)",
        "from httpx import Client",
        "from httpx import Client as C\nC(verify=context, trust_env=False)",
        "import importlib",
        "import httpx\nhttpx.get('https://h')",
        "import httpx\nhttpx.post('https://h')",
        "import httpx\nhttpx.stream('GET', 'https://h')",
        "import httpx\nhttpx.request('GET', 'https://h')",
        "import httpx\nhttpx.Client()",
        "import httpx\nhttpx.AsyncClient(verify=context, trust_env=False)",
        "import httpx\nhttpx.Client(verify=False, trust_env=False)",
        "import httpx\nhttpx.Client(verify=True, trust_env=False)",
        "import httpx\nhttpx.Client(verify=context)",
        "import httpx\nhttpx.Client(verify=context, trust_env=True)",
        "import httpx\nhttpx.Client(**options)",
        "import httpx\nhttpx.Client(context, trust_env=False)",
        "import httpx\nhttpx.Client(verify=context, trust_env=False, proxy='https://p')",
        "import httpx\nhttpx.Client(verify=context, trust_env=False, mounts={})",
        "import httpx\nhttpx.Client(verify=context, trust_env=False, cert='c.pem')",
        "import httpx\nhttpx.Proxy('https://p')",
        "import httpx\nhttpx.HTTPTransport(verify=False)",
        "import httpx\nhttpx.create_ssl_context()",
        "import httpx\nhttpx.Client.__init__(client, verify=context, trust_env=False)",
        # Rebinding, at any depth, and every other way of holding the name.
        "import httpx\nc = httpx.Client\nc(verify=context, trust_env=False)",
        "import httpx\na = httpx.Client\nb = a\nb(verify=context, trust_env=False)",
        "import httpx\nmodule = httpx\nmodule.Client(verify=context, trust_env=False)",
        "import httpx\n(c := httpx.Client)",
        "import httpx\nfactory(httpx.Client)",
        "import httpx\nfactories = [httpx.Client]",
        "import httpx\ndef f():\n    return httpx.Client",
        "import httpx\ndef f(make=httpx.Client):\n    pass",
        "import httpx\ngetattr(httpx, 'Client')",
    ]
    serve = [
        "import httpx",
        "import ssl as s",
        "from ssl import create_default_context",
        "import ssl\nssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)",
        "import ssl\nssl.create_default_context()",
        "import ssl\nssl._create_unverified_context()",
        "import ssl\ngetattr(ssl, 'create_default_context')()",
        "import ssl\nctx.verify_mode = ssl.CERT_NONE",
        "import ssl\nmake = ssl.SSLContext",
        "import uvicorn\nconfig = uvicorn.Config\nconfig('app')",
        "context.check_hostname = False",
        "context.set_groups('x25519')",
        "context.set_ciphers('ALL')",
        "context.minimum_version = 0",
        "context.options |= 1",
        "import uvicorn\nuvicorn.run('app', ssl_certfile='cert.pem')",
        "import uvicorn\nuvicorn.Config('app', ssl_keyfile='key.pem')",
        "import uvicorn\nuvicorn.Config('app', **options)",
        "import asyncio\nasyncio.open_connection('h', 443, ssl=True)",
        "import importlib\nimportlib.import_module(name)",
    ]
    policy = [
        "import httpx\nhttpx.Client()",
        "import httpx as h",
        "import uvicorn",
        "import importlib",
        "import sys\nsys.modules['ssl']",
    ]
    for sample in outside:
        assert violations(sample, path=_OUTSIDE), sample
    for sample in scan:
        assert violations(sample, path=_SCAN), sample
    for sample in serve:
        assert violations(sample, path=_SERVE), sample
    for sample in policy:
        assert violations(sample, path=_POLICY_MODULE), sample


def test_guard_admits_the_uses_it_names() -> None:
    scan_client = (
        "import httpx\n"
        "def client(transport: httpx.BaseTransport | None) -> httpx.Client:\n"
        "    try:\n"
        "        return httpx.Client(\n"
        "            headers={}, follow_redirects=False, verify=context,\n"
        "            trust_env=False, transport=transport, timeout=1.0,\n"
        "        )\n"
        "    except (httpx.TimeoutException, httpx.HTTPError):\n"
        "        raise\n"
        "    except httpx.HTTPStatusError as exc:\n"
        "        raise ValueError from exc\n"
        "response: httpx.Response = client(None).get('https://h')\n"
    )
    serve_config = (
        "import ssl\nimport uvicorn\n"
        "def factory(_config: uvicorn.Config, _d: object) -> ssl.SSLContext:\n"
        "    return context\n"
        "uvicorn.Server(uvicorn.Config('app', ssl_context_factory=factory)).run()\n"
    )
    assert violations(scan_client, path=_SCAN) == []
    assert violations(serve_config, path=_SERVE) == []
    assert violations("from urllib.parse import quote", path=_OUTSIDE) == []
    assert (
        violations(
            "from hub.security.transport import client_context\nclient_context()",
            path=_SCAN,
        )
        == []
    )
    assert violations("from urllib.parse import quote", path=_SCAN) == []
    assert violations("import sys\nprint('x', file=sys.stderr)", path=_OUTSIDE) == []
