# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Every TLS context in hub/ comes from hub.security.transport.

The guard works on closed allow-lists:

- each network or TLS module family (ssl, http, urllib, httpx, uvicorn and
  the rest below, parents included) is imported only by the files named for
  it, by a plain ``import``, never renamed; ``urllib.parse`` alone may be
  imported anywhere, and only by ``from urllib.parse import``;
- no family is reached as an attribute of another module, the Hub's own
  included, and relative imports are resolved before they are judged;
- importlib is never imported and ``sys.modules`` is never read;
- outside the policy module, a name from ssl, httpx or uvicorn is only
  called, written in an annotation or caught in an ``except``: it is never
  bound to another name, passed, returned or stored;
- scan.py and serve.py use only the httpx, ssl and uvicorn names they need,
  and their client and listener take only the keywords they need;
- every httpx client takes the policy context, by name, and
  ``trust_env=False``, and only the policy module builds or tunes a TLS
  context.

What it is. transport-security/v1 is proven by handshakes, through each
endpoint's real connection path, not by a static check. The Hub's governed
links are ``hub.download`` and ``hub.upload``, served by serve.py's listener,
and ``hub.scan``, opened by scan.py's client. Each has one construction site,
which this guard holds to one, and probes in tests/test_transport.py that
build it the way production does (``_GOVERNED_PATHS``): the test checks the
site count and that each named probe calls the site's entry point; that the
handshake then runs through the site is the probe's own assertion. This guard
is the Hub's drift guard around those probes: it catches an ordinary change
that would open TLS some other way. The families in ``_HYGIENE_FAMILIES`` open
TLS on no governed link; they are refused for hygiene, not as contract
enforcement.

Its limit: a context or client that reaches a call as a value (a parameter,
an attribute or a container) is not traced, and neither is deliberate
evasion: dynamic attribute or namespace access (getattr, vars, ``__dict__``,
globals), exec, eval, reflection, ctypes or a subprocess. Review those by hand.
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
    "or a container), and deliberate evasion (dynamic access, exec, eval, "
    "reflection, ctypes, a subprocess), are not traced by this guard"
)
#: Each governed link's one construction site, and the probes that run
#: through it.
_GOVERNED_PATHS: dict[str, tuple[Path, str, str, tuple[str, ...]]] = {
    "hub.download and hub.upload": (
        Path("web/serve.py"),
        "uvicorn.Config",
        "build_config",
        ("test_launcher_serves_health_over_the_policy",),
    ),
    "hub.scan": (
        Path("integrations/scan.py"),
        "httpx.Client",
        "VirusTotalScanner",
        (
            "test_outbound_client_offers_table_groups",
            "test_outbound_client_completes_with_policy_servers",
            "test_outbound_client_refuses_servers_outside_table",
            "test_outbound_client_verifies_the_scanner_certificate",
            "test_attacker_dropping_hybrid_handshakes_yields_no_classical_session",
        ),
    ),
}

#: Module families that build TLS contexts or open connections a governed
#: link could use, refused everywhere unless a file is named for them below.
_GOVERNED_FAMILIES = (
    "ssl",
    "_ssl",
    "http",
    "urllib",
    "urllib3",
    "httpx",
    "httpcore",
    "requests",
    "aiohttp",
    "anyio",
    "uvicorn",
    "importlib",
)
#: Modules that open TLS on no governed link, refused for hygiene only.
_HYGIENE_FAMILIES = (
    "smtplib",
    "imaplib",
    "poplib",
    "ftplib",
    "xmlrpc",
    "logging.handlers",
    "xml.sax",
)
_FAMILIES = _GOVERNED_FAMILIES + _HYGIENE_FAMILIES
#: Families named by one segment, which no other module's attribute may name.
_FAMILY_TOPS = frozenset(family for family in _FAMILIES if "." not in family)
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
#: The ssl and uvicorn names serve.py uses, and its listener's keywords.
_SERVE_NAMES = frozenset({"ssl.SSLContext", "uvicorn.Config", "uvicorn.Server"})
_SERVE_CONFIG_KEYWORDS = frozenset(
    {
        "factory",
        "host",
        "port",
        "ssl_context_factory",
        "proxy_headers",
        "http",
        "h11_max_incomplete_event_size",
    }
)
_FILE_NAMES: dict[Path, frozenset[str]] = {
    _SCAN: _SCAN_HTTPX_NAMES,
    _SERVE: _SERVE_NAMES,
}
#: Calls that open a connection and take ``ssl=`` by keyword.
_CONNECTION_METHODS = frozenset(
    {
        "open_connection",
        "create_connection",
        "start_server",
        "create_server",
        "start_tls",
        "open_unix_connection",
        "start_unix_server",
        "create_unix_connection",
        "create_unix_server",
        "connect_accepted_socket",
    }
)
_TLS_KEYWORDS = frozenset({"ssl", "tls", "tls_standard_compatible", "ssl_context"})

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
#: uvicorn Config attributes that set or replace its TLS context.
_UVICORN_TLS_ATTRIBUTES = frozenset(
    {
        "ssl",
        "ssl_certfile",
        "ssl_keyfile",
        "ssl_keyfile_password",
        "ssl_version",
        "ssl_cert_reqs",
        "ssl_ca_certs",
        "ssl_ciphers",
        "ssl_context_factory",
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


def _from_module(node: ast.ImportFrom, path: Path) -> str:
    """The absolute module an ``ImportFrom`` names, relative ones resolved."""

    if not node.level:
        return node.module or ""
    package = ["hub", *path.parent.parts]
    if node.level > 1:
        package = package[: len(package) - (node.level - 1)]
    return ".".join([*package, *([node.module] if node.module else [])])


def _aliases(tree: ast.AST, path: Path) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname is not None:
                    aliases[alias.asname] = alias.name
                else:
                    top = alias.name.split(".")[0]
                    aliases[top] = top
        elif isinstance(node, ast.ImportFrom):
            base = _from_module(node, path)
            for alias in node.names:
                aliases[alias.asname or alias.name] = f"{base}.{alias.name}"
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
    base = _from_module(node, path)
    # A family module reached as another module's attribute.
    for alias in node.names:
        if alias.name in _FAMILY_TOPS:
            found.append(f"imports {alias.name} through {base}")
    if base == "sys" and any(alias.name == "modules" for alias in node.names):
        found.append("imports sys.modules")
    if _module_in(base, _FAMILIES) and base not in _PURE_MODULES:
        found.append(f"imports from {base}")
    return found


def _write_targets(node: ast.AST) -> list[ast.expr]:
    """Every target a statement writes, unpacking included."""

    if isinstance(node, ast.Assign):
        roots = list(node.targets)
    elif isinstance(node, ast.AugAssign | ast.AnnAssign | ast.For | ast.AsyncFor):
        roots = [node.target]
    elif isinstance(node, ast.withitem) and node.optional_vars is not None:
        roots = [node.optional_vars]
    elif isinstance(node, ast.NamedExpr | ast.comprehension):
        roots = [node.target]
    else:
        return []
    targets: list[ast.expr] = []
    while roots:
        target = roots.pop()
        if isinstance(target, ast.Tuple | ast.List):
            roots.extend(target.elts)
        elif isinstance(target, ast.Starred):
            roots.append(target.value)
        else:
            targets.append(target)
    return targets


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
    aliases = _aliases(tree, path)
    permitted = _FILE_IMPORTS.get(path, frozenset())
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
        if not policy:
            for target in _write_targets(node):
                if isinstance(target, ast.Attribute) and (
                    target.attr in _TLS_ATTRIBUTES
                    or target.attr in _UVICORN_TLS_ATTRIBUTES
                ):
                    refuse(node, f"sets .{target.attr}")

        if isinstance(node, ast.Name | ast.Attribute):
            parent = parents.get(node)
            if not (isinstance(parent, ast.Attribute) and parent.value is node):
                # The whole dotted name, ``httpx.Client`` and never ``httpx``.
                name = _qualify(node, aliases)
                if name is not None and _module_in(name, frozenset({"sys.modules"})):
                    refuse(node, "reads sys.modules")
                if name is not None and _FAMILY_TOPS.intersection(name.split(".")[1:]):
                    refuse(node, f"reaches a network module through {name}")
                if (
                    name is not None
                    and _module_in(name, _FAMILIES)
                    and not _module_in(name, permitted)
                    and not _module_in(name, _PURE_MODULES)
                ):
                    refuse(node, f"uses {name}")
                if (
                    name is not None
                    and not policy
                    and _module_in(name, _REFERENCED_FAMILIES)
                ):
                    called = isinstance(parent, ast.Call) and parent.func is node
                    if not called and id(node) not in passive:
                        refuse(node, f"uses {name} as a value")
                    names = _FILE_NAMES.get(path)
                    if names is not None and name not in names:
                        refuse(node, f"uses {name}, outside {path.name}'s names")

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
            verify_name = None if verify is None else _qualify(verify, aliases)
            # The policy context by name: a variable, an attribute or a call of
            # client_context; never an expression or another module's value.
            if not (
                (
                    isinstance(verify, ast.Name | ast.Attribute)
                    and (verify_name is None or not _module_in(verify_name, _FAMILIES))
                )
                or (
                    isinstance(verify, ast.Call)
                    and _qualify(verify.func, aliases)
                    == "hub.security.transport.client_context"
                )
            ):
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
        if name == "uvicorn.Config" and path == _SERVE:
            if len(node.args) > 1 or any(
                isinstance(argument, ast.Starred) for argument in node.args
            ):
                refuse(node, f"{name} with more than the app positional")
            for keyword in node.keywords:
                if (
                    keyword.arg is not None
                    and keyword.arg not in _SERVE_CONFIG_KEYWORDS
                ):
                    refuse(node, f"{name} with {keyword.arg}=")
        if None in keywords and (
            name in _HTTPX_CLIENTS
            or (name is not None and _module_in(name, ("uvicorn",)))
            or method in _CONNECTION_METHODS
            or (name is not None and name.rsplit(".", 1)[-1] in _CONNECTION_METHODS)
        ):
            refuse(node, f"{name or method} with **keywords")
        for keyword in node.keywords:
            if keyword.arg in _TLS_KEYWORDS and not policy:
                refuse(node, f"passes {keyword.arg}=")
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
        "from ..web import serve\nserve.ssl.create_default_context()",
        "from .scan import httpx",
        "from . import transport\ntransport.ssl.SSLContext(2)",
        "import asyncio\nasyncio.sslproto.ssl.create_default_context()",
        "import asyncio.sslproto as p\np.ssl.SSLContext(2)",
        "from asyncio.sslproto import ssl",
        "import asyncio\nasyncio.open_connection('h', 443, **{'ssl': True})",
        "loop.create_connection(protocol, 'h', 443, **options)",
        "import anyio",
        "import anyio\nanyio.connect_tcp('h', 443, tls=True)",
        "from anyio.streams.tls import TLSStream",
        "connect_tcp('h', 443, tls=True)",
        "import logging.handlers",
        "import logging\nlogging.handlers.HTTPHandler('h', '/u', secure=True)",
        "import xml.sax\nxml.sax.parse('https://h/x', handler)",
        "import xml\nxml.sax.parse('https://h/x', handler)",
        "context.wrap_socket(sock)",
        "ctx.verify_mode = 0",
        "ctx.check_hostname, ctx.verify_mode = False, 0",
        "with factory() as ctx.verify_mode:\n    pass",
        "loop.create_unix_connection(protocol, path, **options)",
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
        # verify= names the policy context; an expression builds the default.
        "import httpx\nhttpx.Client(verify=not False, trust_env=False)",
        "import httpx\nhttpx.Client(verify=f'/ca.pem', trust_env=False)",
        "import httpx\nhttpx.Client(verify=make(), trust_env=False)",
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
        "import ssl\nssl.get_server_certificate(('h', 443))",
        "import uvicorn\nuvicorn.config.create_ssl_context('k', 'c', None, 2, 0)",
        "import uvicorn\nuvicorn.config.Config('app', **options)",
        "import uvicorn\nuvicorn.Config('app', None, None)",
        "import uvicorn\nuvicorn.Config('app', log_level='info')",
        "config.ssl_certfile = 'cert.pem'",
        "config.ssl_context_factory = None",
        "config.ssl = None",
        "config.ssl_certfile, config.ssl_keyfile = 'c', 'k'",
        "(config.ssl,) = (None,)",
        "[config.ssl_context_factory, *rest] = values",
        "for config.ssl_certfile in files:\n    pass",
        "import uvicorn\nuvicorn.Config(*arguments)",
        "import uvicorn\nuvicorn.Config(*('app', None, None), factory=True)",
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
    for verify in (
        "context",
        "self._ssl_context",
        "client_context()",
    ):
        sample = (
            "import httpx\nfrom hub.security.transport import client_context\n"
            f"httpx.Client(verify={verify}, trust_env=False)"
        )
        assert violations(sample, path=_SCAN) == [], sample
    assert violations("from urllib.parse import quote", path=_OUTSIDE) == []
    for ordinary in (
        "self.ssl_context = None",
        "settings.ssl_redirect = True",
        "import asyncio\nasyncio.to_thread(function, *arguments, **options)",
    ):
        assert violations(ordinary, path=_OUTSIDE) == [], ordinary
    assert (
        violations(
            "from hub.security.transport import client_context\nclient_context()",
            path=_SCAN,
        )
        == []
    )
    assert violations("from urllib.parse import quote", path=_SCAN) == []
    assert violations("import sys\nprint('x', file=sys.stderr)", path=_OUTSIDE) == []


def test_each_governed_link_has_one_construction_site_and_its_probes() -> None:
    probe_source = (_HUB.parent / "tests" / "test_transport.py").read_text("utf-8")
    probes = {
        node.name: node
        for node in ast.walk(ast.parse(probe_source))
        if isinstance(node, ast.FunctionDef)
    }
    for link, (path, constructor, entry, names) in _GOVERNED_PATHS.items():
        tree = ast.parse((_HUB / path).read_text(encoding="utf-8"))
        aliases = _aliases(tree, path)
        sites = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and _qualify(node.func, aliases) == constructor
        ]
        # A second site is a second path for this link: probe it, then name it.
        assert len(sites) == 1, f"{link}: {path} calls {constructor} {len(sites)} times"
        missing = set(names) - probes.keys()
        assert not missing, f"{link}: missing probes {missing}"
        for probe in names:
            calls = {
                node.func.attr if isinstance(node.func, ast.Attribute) else node.func.id
                for node in ast.walk(probes[probe])
                if isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute | ast.Name)
            }
            assert entry in calls, f"{link}: {probe} does not call {entry}"
