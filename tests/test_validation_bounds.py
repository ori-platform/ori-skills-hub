# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Identity bounds, workload budgets and reserved config names at admission."""

from __future__ import annotations

from typing import Any

import pytest

from hub.core.errors import SkillValidationError
from hub.core.validation import validate_skill_metadata


def _skill(
    *,
    triggers: int = 1,
    sensors: int = 1,
    actions: int = 1,
    defaults_per_trigger: int = 1,
    prompts: int = 1,
    config: int = 0,
) -> dict[str, Any]:
    trigger_names = [f"t{index}" for index in range(triggers)]
    action_names = [f"a{index}" for index in range(actions)]
    return {
        "name": "example-skill",
        "version": "1.0.0",
        "author": "example",
        "sensors_required": [{"type": f"s{index}"} for index in range(sensors)],
        "triggers": [
            {"name": name, "condition": "value > 80", "action_tier": "A"}
            for name in trigger_names
        ],
        "actions": {
            "available": [{"name": name, "tier": "A"} for name in action_names],
            "defaults": {
                name: action_names[:defaults_per_trigger] for name in trigger_names
            },
        },
        "prompts": {f"p{index}": "text" for index in range(prompts)},
        "config": {f"c{index}": index for index in range(config)},
    }


def _refused(skill: dict[str, Any], match: str) -> None:
    with pytest.raises(SkillValidationError, match=match):
        validate_skill_metadata(skill)


@pytest.mark.parametrize(
    ("field", "limit"), [("name", 64), ("author", 128), ("version", 32)]
)
def test_identity_fields_are_bounded(field: str, limit: int) -> None:
    skill = _skill()
    skill[field] = "a" * limit
    validate_skill_metadata(skill)
    skill[field] = "a" * (limit + 1)
    _refused(skill, rf"^{field} must be at most {limit} characters")


@pytest.mark.parametrize("field", ["name", "author", "version"])
@pytest.mark.parametrize(
    "character",
    ["\x01", "\x7f", "\x85", "\u202e", "\u200b", "\u2028", "\u2029", "\ud800"],
)
def test_identity_fields_refuse_unsafe_characters(field: str, character: str) -> None:
    skill = _skill()
    skill[field] = f"a{character}b"
    _refused(skill, rf"^{field} contains U\+{ord(character):04X}")


@pytest.mark.parametrize("author", ["Ori Nexus Systems", "José Ñúñez", "例え"])
def test_an_author_may_carry_spaces_and_letters_beyond_ascii(author: str) -> None:
    skill = _skill()
    skill["author"] = author
    validate_skill_metadata(skill)


@pytest.mark.parametrize("name", ["café", "a b", "-a", ".a", "_a", "a/b", "a:b"])
def test_a_skill_name_outside_its_form_is_refused(name: str) -> None:
    skill = _skill()
    skill["name"] = name
    _refused(skill, r"^name must start with a letter or digit")


@pytest.mark.parametrize("name", ["a", "9", "a.b_c-d", "A1"])
def test_a_skill_name_in_its_form_is_admitted(name: str) -> None:
    skill = _skill()
    skill["name"] = name
    validate_skill_metadata(skill)


@pytest.mark.parametrize(
    ("within", "beyond", "match"),
    [
        ({"triggers": 64, "sensors": 4}, {"triggers": 65, "sensors": 3}, "triggers"),
        ({"sensors": 32}, {"sensors": 33}, "sensors_required"),
        ({"actions": 64}, {"actions": 65}, "actions.available"),
        (
            {"actions": 16, "defaults_per_trigger": 16},
            {"actions": 17, "defaults_per_trigger": 17},
            r"actions\.defaults\.t0",
        ),
        ({"prompts": 64}, {"prompts": 65}, "prompts"),
        ({"config": 256}, {"config": 257}, "config entries"),
    ],
)
def test_workload_budgets(
    within: dict[str, int], beyond: dict[str, int], match: str
) -> None:
    validate_skill_metadata(_skill(**within))
    _refused(_skill(**beyond), rf"{match} is \d+, above the limit")


def test_subscriptions_are_triggers_times_sensors() -> None:
    validate_skill_metadata(_skill(triggers=8, sensors=32))
    validate_skill_metadata(_skill(triggers=64, sensors=4))
    # 258 is the smallest product above the limit that the other budgets allow.
    _refused(_skill(triggers=43, sensors=6), r"subscriptions is 258, above")
    _refused(_skill(triggers=9, sensors=29), r"subscriptions is 261, above")


def test_a_skill_with_no_sensor_counts_one_subscription_per_trigger() -> None:
    validate_skill_metadata(_skill(triggers=64, sensors=0))


def test_default_action_references_are_bounded_across_the_skill() -> None:
    validate_skill_metadata(
        _skill(triggers=16, sensors=1, actions=16, defaults_per_trigger=16)
    )
    _refused(
        _skill(triggers=17, sensors=1, actions=16, defaults_per_trigger=16),
        r"default action references is 272, above the limit of 256",
    )


@pytest.mark.parametrize(
    "key", ["value", "sensor_id", "sensor_type", "unit", "quality"]
)
def test_config_may_not_use_a_reserved_name(key: str) -> None:
    skill = _skill()
    skill["config"] = {key: 1}
    _refused(skill, rf"^config uses {key}, reserved")


@pytest.mark.parametrize("key", ["Value", "values", "threshold"])
def test_config_may_use_any_other_name(key: str) -> None:
    skill = _skill()
    skill["config"] = {key: 1}
    validate_skill_metadata(skill)


@pytest.mark.parametrize(
    "name",
    [
        "battery-lifecycle-observer",
        "energy-anomaly-detector",
        "hvac-refrigerant-monitor",
        "pc-network-threat-monitor",
        "pc-system-health",
        "prosumer-energy-advisor",
        "retail-occupancy-optimizer",
        "site-safety-ppe",
        "solar-performance-monitor",
        "template",
    ],
)
def test_a_skill_may_not_take_the_name_of_one_the_runtime_ships(name: str) -> None:
    skill = _skill()
    skill["name"] = name
    _refused(
        skill, rf"^name '{name}' is the name of a skill that ships with the runtime"
    )


@pytest.mark.parametrize("name", ["pc-system-health-2", "Template", "site-safety"])
def test_a_name_near_one_the_runtime_ships_is_admitted(name: str) -> None:
    skill = _skill()
    skill["name"] = name
    validate_skill_metadata(skill)
