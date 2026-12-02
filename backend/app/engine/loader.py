"""Loader and synthetic-account boundary validator for scenario datasets."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from app.config import SYNTHETIC_ACCOUNT_ID, settings
from app.engine.evaluator import validate_arn_account_boundary
from app.models.iam import ScenarioDataset


def load_scenario(path: Path | None = None) -> ScenarioDataset:
    """Load and validate a synthetic IAM scenario dataset from disk."""

    target = path or settings.scenario_path
    raw = json.loads(target.read_text(encoding="utf-8"))
    scenario = ScenarioDataset.model_validate(raw)

    if scenario.account_id != SYNTHETIC_ACCOUNT_ID:
        raise ValueError(
            f"Scenario account_id must be '{SYNTHETIC_ACCOUNT_ID}', got '{scenario.account_id}'"
        )

    validate_arn_account_boundary(scenario.role.arn, SYNTHETIC_ACCOUNT_ID)
    for stmt in scenario.role.initial_policy.Statement:
        for resource in stmt.Resource:
            validate_arn_account_boundary(resource, SYNTHETIC_ACCOUNT_ID)

    for log_entry in scenario.activity_logs.observed_actions:
        validate_arn_account_boundary(log_entry.resource, SYNTHETIC_ACCOUNT_ID)
    for dep in scenario.service_dependencies:
        validate_arn_account_boundary(dep.target_resource, SYNTHETIC_ACCOUNT_ID)
    for cat in scenario.permission_catalog:
        for resource in cat.resources:
            validate_arn_account_boundary(resource, SYNTHETIC_ACCOUNT_ID)

    for probe in scenario.workload_probes:
        validate_arn_account_boundary(probe.resource, SYNTHETIC_ACCOUNT_ID)
    for probe in scenario.security_probes:
        validate_arn_account_boundary(probe.resource, SYNTHETIC_ACCOUNT_ID)

    return scenario


@lru_cache(maxsize=1)
def get_default_scenario() -> ScenarioDataset:
    """Cached accessor for the immutable PaymentServiceRole scenario."""

    return load_scenario(settings.scenario_path)
