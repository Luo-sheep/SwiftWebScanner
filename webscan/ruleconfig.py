"""Load and validate structured rule configuration (YAML or JSON).

Rule metadata is decoupled from detection code: the ``rules_config/`` directory
holds one file per rule, and this module turns those files into validated
:class:`RuleConfig` objects sorted by priority. Editing a file enables/disables
a rule or changes its severity/remediation without touching ``engine.py``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from .models import Risk, RuleConfig

VALID_KINDS = {"passive", "active", "upload", "standalone"}
VALID_SEVERITIES = {r.value for r in Risk}


class RuleConfigError(Exception):
    pass


def default_rule_config_dir() -> Path:
    # scanner/rules_config, next to the webscan package.
    return Path(__file__).resolve().parent.parent / "rules_config"


def load_rule_configs(directory: str | Path | None = None) -> list[RuleConfig]:
    directory = Path(directory) if directory else default_rule_config_dir()
    if not directory.is_dir():
        raise RuleConfigError(f"rule config directory not found: {directory}")

    configs: list[RuleConfig] = []
    for path in sorted(directory.iterdir()):
        suffix = path.suffix.lower()
        if suffix not in (".yaml", ".yml", ".json"):
            continue
        configs.append(_load_file(path))

    if not configs:
        raise RuleConfigError(f"no rule config files found in {directory}")

    seen: set[str] = set()
    for config in configs:
        if config.rule_id in seen:
            raise RuleConfigError(f"duplicate rule_id {config.rule_id!r}")
        seen.add(config.rule_id)

    return sorted(configs, key=lambda c: (c.priority, c.rule_id))


def _load_file(path: Path) -> RuleConfig:
    try:
        text = path.read_text(encoding="utf-8")
        if path.suffix.lower() == ".json":
            data = json.loads(text)
        else:
            data = yaml.safe_load(text)
    except (OSError, json.JSONDecodeError, yaml.YAMLError) as exc:
        raise RuleConfigError(f"cannot read rule config {path}: {exc}") from exc
    return parse_rule_config(data, source=str(path))


def parse_rule_config(data: Any, source: str = "<dict>") -> RuleConfig:
    if not isinstance(data, dict):
        raise RuleConfigError(f"{source}: rule config must be a mapping")

    rule_id = data.get("rule_id")
    if not isinstance(rule_id, str) or not rule_id.strip():
        raise RuleConfigError(f"{source}: rule_id is required")
    rule_id = rule_id.strip()

    name = data.get("name")
    if not isinstance(name, str) or not name.strip():
        raise RuleConfigError(f"{source}: name is required")

    kind = data.get("kind")
    if kind not in VALID_KINDS:
        raise RuleConfigError(
            f"{source}: kind must be one of {sorted(VALID_KINDS)}, got {kind!r}"
        )

    enabled = data.get("enabled", True)
    if not isinstance(enabled, bool):
        raise RuleConfigError(f"{source}: enabled must be a boolean")

    severity = data.get("severity", "medium")
    if severity not in VALID_SEVERITIES:
        raise RuleConfigError(
            f"{source}: severity must be one of {sorted(VALID_SEVERITIES)}, got {severity!r}"
        )

    priority = data.get("priority", 100)
    if isinstance(priority, bool) or not isinstance(priority, int):
        raise RuleConfigError(f"{source}: priority must be an integer")

    description = data.get("description", "")
    remediation = data.get("remediation", "")
    if not isinstance(description, str) or not isinstance(remediation, str):
        raise RuleConfigError(f"{source}: description/remediation must be strings")

    match_patterns = data.get("match_patterns", [])
    if not isinstance(match_patterns, list) or not all(
        isinstance(p, str) for p in match_patterns
    ):
        raise RuleConfigError(f"{source}: match_patterns must be a list of strings")

    return RuleConfig(
        rule_id=rule_id,
        name=name.strip(),
        kind=kind,
        enabled=enabled,
        severity=severity,
        priority=priority,
        description=description,
        remediation=remediation,
        match_patterns=[p for p in match_patterns if p],
    )
