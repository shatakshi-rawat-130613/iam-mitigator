"""Pydantic schemas for synthetic IAM policies, scenario fixtures, and deterministic simulation.

Supported AWS IAM policy subset (Version 2012-10-17):
    - Top-level keys: Version ("2012-10-17" required), Id (optional), Statement (non-empty)
    - Statement keys: Sid (optional), Effect ("Allow" | "Deny"), Action, Resource
    - Wildcards: '*' and '?' only

Explicitly rejected AWS IAM features (never silently ignored):
    - Condition, NotAction, NotResource, Principal, NotPrincipal (rejected via extra='forbid')
    - Policy variables such as '${aws:username}' or '${...}' (rejected in Action/Resource)
    - Character-range globs '[' or ']' (not valid IAM wildcards)
    - Permissions boundaries, SCPs, session policies, and resource-based policies (out of scope;
      role evaluation models identity-based policy simulation only)
"""

from __future__ import annotations

from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


def _ensure_string_list(value: str | list[str], field_name: str) -> list[str]:
    if isinstance(value, str):
        items = [value]
    elif isinstance(value, list) and all(isinstance(item, str) for item in value):
        items = value
    else:
        raise ValueError(f"{field_name} must be a non-empty string or list of strings")

    cleaned = [item.strip() for item in items]
    if not cleaned or any(not item for item in cleaned):
        raise ValueError(f"{field_name} entries must be non-empty strings")
    return cleaned


def _reject_unsupported_iam_syntax(entry: str, field_name: str) -> None:
    if "${" in entry:
        raise ValueError(
            f"IAM policy variables ('${{...}}') are unsupported in {field_name}: '{entry}'"
        )
    if "[" in entry or "]" in entry:
        raise ValueError(
            f"Bracket character ranges ('[' or ']') are invalid in IAM {field_name}: '{entry}'"
        )


class PolicyStatement(BaseModel):
    """Single IAM policy statement normalized for deterministic evaluation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    Sid: str | None = None
    Effect: Literal["Allow", "Deny"]
    Action: list[str]
    Resource: list[str]

    @model_validator(mode="before")
    @classmethod
    def reject_unsupported_statement_elements(cls, data: object) -> object:
        if isinstance(data, dict):
            unsupported = {
                "Condition",
                "NotAction",
                "NotResource",
                "Principal",
                "NotPrincipal",
            } & set(data.keys())
            if unsupported:
                joined = ", ".join(sorted(unsupported))
                raise ValueError(
                    f"Unsupported IAM statement element(s) [{joined}]: simulator "
                    "rejects unsupported IAM features rather than ignoring them"
                )
        return data

    @field_validator("Action", mode="before")
    @classmethod
    def normalize_action(cls, value: str | list[str]) -> list[str]:
        items = _ensure_string_list(value, "Action")
        for action in items:
            _reject_unsupported_iam_syntax(action, "Action")
            if any(ch.isspace() for ch in action):
                raise ValueError(f"Invalid IAM action '{action}': whitespace not allowed")
            if action == "*":
                continue
            if action.count(":") != 1:
                raise ValueError(
                    f"Invalid IAM action '{action}': expected '<service>:<action>' or '*'"
                )
            service, operation = action.split(":", 1)
            if not service or not operation:
                raise ValueError(
                    f"Invalid IAM action '{action}': service and action segments must be non-empty"
                )
            if is_wildcard := ("*" in service or "?" in service):
                if is_wildcard:
                    raise ValueError(
                        f"Invalid IAM action '{action}': wildcards are not allowed in service prefix '{service}'"
                    )
            if not service.replace("-", "").isalnum():
                raise ValueError(
                    f"Invalid IAM action '{action}': invalid service prefix '{service}'"
                )
        return items

    @field_validator("Resource", mode="before")
    @classmethod
    def normalize_resource(cls, value: str | list[str]) -> list[str]:
        items = _ensure_string_list(value, "Resource")
        for resource in items:
            _reject_unsupported_iam_syntax(resource, "Resource")
        return items


class PolicyDocument(BaseModel):
    """IAM policy document requiring explicit AWS Version '2012-10-17'."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    Version: Literal["2012-10-17"]
    Id: str | None = None
    Statement: list[PolicyStatement] = Field(min_length=1)

    @field_validator("Statement", mode="before")
    @classmethod
    def normalize_statements(
        cls, value: dict | list[dict] | list[PolicyStatement]
    ) -> list[dict] | list[PolicyStatement]:
        if isinstance(value, dict):
            return [value]
        return value


class ObservedActionLog(BaseModel):
    model_config = ConfigDict(frozen=True)

    action: str
    resource: str
    invocation_count: int = Field(ge=0)
    last_seen: str | None = None
    source_component: str


class UnusedActionSummary(BaseModel):
    model_config = ConfigDict(frozen=True)

    action_pattern: str
    invocation_count: int = Field(ge=0)
    last_seen: str | None = None
    note: str


class ActivityLogSummary(BaseModel):
    model_config = ConfigDict(frozen=True)

    window_days: int = Field(gt=0)
    window_start: str
    window_end: str
    observed_actions: list[ObservedActionLog]
    unused_granted_actions: list[UnusedActionSummary]


class ServiceDependency(BaseModel):
    model_config = ConfigDict(frozen=True)

    dependency_id: str
    service_name: str
    component: str
    trigger: str
    critical: bool
    required_actions: list[str]
    target_resource: str
    reason: str


class ServicePermissionCatalog(BaseModel):
    model_config = ConfigDict(frozen=True)

    service: str
    actions: list[str] = Field(min_length=1)
    resources: list[str] = Field(min_length=1)


class WorkloadProbe(BaseModel):
    model_config = ConfigDict(frozen=True)

    probe_id: str
    name: str
    component: str
    action: str
    resource: str
    critical: bool = True
    description: str


class SecurityProbe(BaseModel):
    model_config = ConfigDict(frozen=True)

    probe_id: str
    name: str
    action: str
    resource: str
    rationale: str


class RoleFixture(BaseModel):
    model_config = ConfigDict(frozen=True)

    role_name: str
    arn: str
    policy_name: str
    description: str
    initial_policy: PolicyDocument


class ScenarioDataset(BaseModel):
    model_config = ConfigDict(frozen=True)

    scenario_id: str
    environment: Literal["synthetic-iam-sandbox"]
    account_id: str
    role: RoleFixture
    activity_logs: ActivityLogSummary
    service_dependencies: list[ServiceDependency]
    permission_catalog: list[ServicePermissionCatalog]
    workload_probes: list[WorkloadProbe] = Field(min_length=1)
    security_probes: list[SecurityProbe] = Field(min_length=1)


DecisionEffect = Literal["ALLOW", "EXPLICIT_DENY", "IMPLICIT_DENY"]


class AccessEvaluation(BaseModel):
    """Result of evaluating a single (action, resource) request against a policy."""

    action: str
    resource: str
    allowed: bool
    decision: DecisionEffect
    matching_allow_sids: list[str] = Field(default_factory=list)
    matching_deny_sids: list[str] = Field(default_factory=list)


class WorkloadProbeResult(BaseModel):
    probe_id: str
    name: str
    component: str
    action: str
    resource: str
    critical: bool
    passed: bool
    decision: DecisionEffect
    failure_reason: str | None = None


class SecurityProbeResult(BaseModel):
    probe_id: str
    name: str
    action: str
    resource: str
    blocked: bool
    decision: DecisionEffect
    violation_reason: str | None = None


class PolicyMetrics(BaseModel):
    """All metrics are computed deterministically from the policy AST and synthetic catalog."""

    statement_count: int
    wildcard_action_statements: int
    wildcard_resource_statements: int
    wildcard_resource_pattern_statements: int
    permitted_catalog_pairs: int
    total_catalog_pairs: int
    unscoped_allow_statements: int
    baseline_permitted_catalog_pairs: int
    permitted_pairs_delta_vs_baseline: int
    privilege_reduction_ratio: float
    workload_probes_passed: int
    workload_probes_total: int
    critical_workloads_failed: int
    security_probes_blocked: int
    security_probes_total: int


class SimulationResult(BaseModel):
    """Complete deterministic validation and probe simulation output."""

    policy_sha256: str
    passed: bool
    verdict: Literal["PASS", "FAIL_WORKLOAD_BROKEN", "FAIL_OVERPRIVILEGED", "FAIL_BOTH"]
    summary: str
    unscoped_statement_warnings: list[str] = Field(default_factory=list)
    workload_results: list[WorkloadProbeResult]
    security_results: list[SecurityProbeResult]
    metrics: PolicyMetrics
