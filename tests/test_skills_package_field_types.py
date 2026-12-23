# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Hub admission against skills-package/vectors/field-types.json, unchanged."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any, cast

import pytest

from hub.core.errors import SkillValidationError
from hub.core.validation import validate_skill_metadata

_DIR = Path(__file__).parent / "fixtures" / "skills_package"
_CORPUS_PATH = _DIR / "field-types.json"
_MANIFEST = cast(
    dict[str, Any], json.loads((_DIR / "MANIFEST.json").read_text(encoding="utf-8"))
)
_CORPUS = cast(dict[str, Any], json.loads(_CORPUS_PATH.read_text(encoding="utf-8")))
_CASES = cast(list[dict[str, Any]], _CORPUS["cases"])

# Cases only skills-package/v3 makes, while the Hub admits for v2 runtimes: a v2
# runtime upper-cases an ASCII action tier, and config_schema is v3's.
_V3_ONLY = frozenset(
    {
        "action_tier_lowercase_refused",
        "config_schema_null_refused",
        "config_schema_wrong_type_refused",
    }
)


def test_the_corpus_is_vendored_unchanged() -> None:
    assert _MANIFEST["source_repository"] == "ori-platform/ori-specs"
    assert _MANIFEST["source_commit"] == "cfdcca59f1ac9649dea4a37b897581a32766c893"
    digest = hashlib.sha256(_CORPUS_PATH.read_bytes()).hexdigest()
    assert digest == _MANIFEST["files"]["field-types.json"]
    assert _CORPUS["phase"] == "package_admission"
    assert _V3_ONLY <= {case["name"] for case in _CASES}


@pytest.mark.parametrize(
    "case",
    [case for case in _CASES if case["name"] not in _V3_ONLY],
    ids=lambda case: str(case["name"]),
)
def test_admission_follows_the_field_types_corpus(case: dict[str, Any]) -> None:
    manifest = copy.deepcopy(case["manifest"])
    if case["expect"] == "accepted":
        validate_skill_metadata(manifest)
        return
    assert case["error"] == "SkillValidationError"
    with pytest.raises(SkillValidationError) as refused:
        validate_skill_metadata(manifest)
    for identifier in case["must_name"]:
        assert identifier in str(refused.value), (identifier, str(refused.value))


def _accepted_manifest() -> dict[str, Any]:
    (accepted,) = [c for c in _CASES if c["name"] == "every_field_typed_accepted"]
    return cast(dict[str, Any], copy.deepcopy(accepted["manifest"]))


def test_an_empty_reasoning_policy_is_its_default() -> None:
    manifest = _accepted_manifest()
    manifest["triggers"][0]["reasoning_policy"] = ""
    validate_skill_metadata(manifest)


@pytest.mark.parametrize(
    ("path", "member"),
    [((), "signature"), (("sensors_required", 0), "protocol")],
)
def test_null_in_an_optional_member_is_refused(
    path: tuple[str | int, ...], member: str
) -> None:
    manifest = _accepted_manifest()
    target: Any = manifest
    for step in path:
        target = target[step]
    target[member] = None
    with pytest.raises(SkillValidationError, match=member):
        validate_skill_metadata(manifest)


@pytest.mark.parametrize(
    ("cooldown", "accepted"), [(0, True), (86_400, True), (-1, False), (86_401, False)]
)
def test_cooldown_bounds(cooldown: int, accepted: bool) -> None:
    manifest = _accepted_manifest()
    manifest["triggers"][0]["cooldown_seconds"] = cooldown
    if accepted:
        validate_skill_metadata(manifest)
    else:
        with pytest.raises(SkillValidationError, match="cooldown_seconds"):
            validate_skill_metadata(manifest)


@pytest.mark.parametrize(("length", "accepted"), [(4096, True), (4097, False)])
def test_condition_bound(length: int, accepted: bool) -> None:
    manifest = _accepted_manifest()
    manifest["triggers"][0]["condition"] = "v" * length
    if accepted:
        validate_skill_metadata(manifest)
    else:
        with pytest.raises(SkillValidationError, match="condition"):
            validate_skill_metadata(manifest)
