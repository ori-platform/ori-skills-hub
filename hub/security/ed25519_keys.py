# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The one way 32 bytes become an Ed25519 verifier in the Hub.

``cryptography`` builds a verifier from any 32 bytes that decode to a point.
Under a point of small order a signature can be made with no private key, and
under a point of mixed order one private key answers to two encodings. The
refusal clauses are those of ``ed25519-key-admission/v1`` in ori-specs, whose
corpus is vendored under ``tests/fixtures/ed25519_key_admission``: RFC 8032
section 5.1.3 decoding, then small-order and mixed-order points refused. A key
is recognised by ``key_identity``, which a key shares with its negation.
"""

from __future__ import annotations

from typing import Final

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

CLAUSE_NON_CANONICAL: Final = "non_canonical"
CLAUSE_OFF_CURVE: Final = "off_curve"
CLAUSE_INVALID_SIGN: Final = "invalid_sign"
CLAUSE_SMALL_ORDER: Final = "small_order"
CLAUSE_MIXED_ORDER: Final = "mixed_order"

_PUBLIC_KEY_BYTES: Final = 32
# RFC 8032, section 5.1.
_P: Final = 2**255 - 19
_D: Final = (-121665 * pow(121666, _P - 2, _P)) % _P
_SQRT_M1: Final = pow(2, (_P - 1) // 4, _P)
# The prime order of the base point.
_L: Final = 2**252 + 27742317777372353535851937790883648493

_Point = tuple[int, int, int, int]
_IDENTITY: Final[_Point] = (0, 1, 1, 0)


class RefusedPublicKeyError(ValueError):
    """A 32-byte value that ed25519-key-admission/v1 refuses as a public key."""

    def __init__(self, clause: str) -> None:
        super().__init__(f"Ed25519 public key refused: {clause}")
        self.clause = clause


def _point_add(p: _Point, q: _Point) -> _Point:
    """Extended-coordinate addition, RFC 8032 section 5.1.4."""

    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % _P
    b = (y1 + x1) * (y2 + x2) % _P
    c = 2 * t1 * t2 * _D % _P
    d = 2 * z1 * z2 % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _scalar_mul(k: int, point: _Point) -> _Point:
    result = _IDENTITY
    while k:
        if k & 1:
            result = _point_add(result, point)
        point = _point_add(point, point)
        k >>= 1
    return result


def _is_identity(point: _Point) -> bool:
    x, y, z, _t = point
    return x % _P == 0 and (y - z) % _P == 0


def refused_public_key_clause(public_key: bytes) -> str | None:
    """non_canonical | off_curve | invalid_sign | small_order | mixed_order.

    Returns None when the key is admitted. The clauses are checked in the
    contract's order and the first that holds is returned.
    """

    if not isinstance(public_key, bytes) or len(public_key) != _PUBLIC_KEY_BYTES:
        raise ValueError("an Ed25519 public key is exactly 32 bytes")
    encoded = int.from_bytes(public_key, "little")
    sign = encoded >> 255
    y = encoded & ((1 << 255) - 1)
    if y >= _P:
        return CLAUSE_NON_CANONICAL
    u = (y * y - 1) % _P
    v = (_D * y * y + 1) % _P
    x = u * pow(v, 3, _P) * pow(u * pow(v, 7, _P), (_P - 5) // 8, _P) % _P
    vxx = v * x * x % _P
    if vxx != u:
        if vxx != (-u) % _P:
            return CLAUSE_OFF_CURVE
        x = x * _SQRT_M1 % _P
    if x == 0 and sign:
        return CLAUSE_INVALID_SIGN
    # The sign of x is not applied: a point and its negation have one order.
    point: _Point = (x, y, 1, x * y % _P)
    if _is_identity(_scalar_mul(8, point)):
        return CLAUSE_SMALL_ORDER
    if not _is_identity(_scalar_mul(_L, point)):
        return CLAUSE_MIXED_ORDER
    return None


def key_identity(public_key: bytes) -> bytes:
    """The bytes a key shares with its negation: y, with the sign of x cleared.

    The holder of a key's scalar a holds -a, which signs under the negated key,
    and admission refuses neither. A check that recognises a key (a duplicate,
    a key that must not return) compares this, not the encoding, as
    ed25519-key-admission/v1 *Recognising a key* requires. Verification still
    uses the key as supplied.
    """

    if not isinstance(public_key, bytes) or len(public_key) != _PUBLIC_KEY_BYTES:
        raise ValueError("an Ed25519 public key is exactly 32 bytes")
    return public_key[:31] + bytes([public_key[31] & 0x7F])


def admit_public_key(public_key: bytes) -> Ed25519PublicKey:
    """A verifier for an admitted key, or RefusedPublicKeyError (a ValueError)."""

    clause = refused_public_key_clause(public_key)
    if clause is not None:
        raise RefusedPublicKeyError(clause)
    return Ed25519PublicKey.from_public_bytes(public_key)
