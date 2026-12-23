# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Hub admission against skills-package/vectors tier-authority and tier-b-policy."""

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
_MANIFEST = cast(
    dict[str, Any], json.loads((_DIR / "MANIFEST.json").read_text(encoding="utf-8"))
)
_FILES = ("tier-authority.json", "tier-b-policy.json")

# Cases decided by the runtime's action registry, which the Hub does not hold:
# each refuses an action name for the outcome or floor the registry gives it.
_REGISTRY_CASES = frozenset(
    {
        "close_protected_circuit_never_requestable_refused",
        "legacy_actuator_name_refused_naming_its_outcome",
        "outcome_declared_below_its_floor_refused",
        "transport_verb_refused_from_a_package",
    }
)


def _corpus(name: str) -> dict[str, Any]:
    return cast(dict[str, Any], json.loads((_DIR / name).read_text(encoding="utf-8")))


_CASES = [
    case
    for name in _FILES
    for case in cast(list[dict[str, Any]], _corpus(name)["cases"])
]


@pytest.mark.parametrize("name", _FILES)
def test_the_corpus_is_vendored_unchanged(name: str) -> None:
    assert _MANIFEST["source_commit"] == "cfdcca59f1ac9649dea4a37b897581a32766c893"
    digest = hashlib.sha256((_DIR / name).read_bytes()).hexdigest()
    assert digest == _MANIFEST["files"][name]
    assert _corpus(name)["phase"] == "package_admission"


def test_every_registry_case_is_in_the_corpus() -> None:
    assert _REGISTRY_CASES <= {case["name"] for case in _CASES}


@pytest.mark.parametrize(
    "case",
    [case for case in _CASES if case["name"] not in _REGISTRY_CASES],
    ids=lambda case: str(case["name"]),
)
def test_admission_follows_the_tier_corpora(case: dict[str, Any]) -> None:
    manifest = copy.deepcopy(case["manifest"])
    if case["expect"] == "accepted":
        validate_skill_metadata(manifest)
        return
    assert case["error"] == "SkillValidationError"
    with pytest.raises(SkillValidationError) as refused:
        validate_skill_metadata(manifest)
    for identifier in case["must_name"]:
        assert identifier in str(refused.value), (identifier, str(refused.value))
