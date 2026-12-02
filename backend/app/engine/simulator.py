"""Deterministic IAM workload & security probe simulator and metrics calculator.

All numerical metrics (permitted pairs, reduction ratio, wildcard counts, unscoped
allow findings, probe pass rates) are calculated directly from the evaluated policy AST
and synthetic scenario catalog—never hardcoded or estimated by an LLM.

Note on scope: This engine implements conservative, deterministic validation over our
supported AWS IAM subset (Version 2012-10-17 identity policies with Allow/Deny, Action,
Resource, and '*' / '?' globs). It does not claim full AWS IAM equivalence.
"""

from __future__ import annotations

from app.engine.evaluator import (
    canonical_policy_sha256,
    evaluate_access,
    is_wildcard_pattern,
    matches_action,
    matches_resource,
    validate_policy_boundary,
)
from app.models.iam import (
    PolicyDocument,
    PolicyMetrics,
    PolicyStatement,
    ScenarioDataset,
    SecurityProbeResult,
    SimulationResult,
    WorkloadProbeResult,
)


def _arn_service(arn: str) -> str | None:
    """Extract the lowercase service segment from a validated 'arn:aws:<service>:...' ARN."""

    if arn == "*" or not arn.startswith("arn:aws:"):
        return None
    parts = arn.split(":", 5)
    return parts[2].lower() if len(parts) >= 6 else None


def _is_permitted_resource_scope(res_pat: str, target_resource: str) -> bool:
    """Conservatively check whether a statement Resource pattern is tightly scoped to a target.

    - If target_resource is an exact ARN (no '*' or '?'), res_pat must equal target_resource
      exactly (no wildcards such as 'role/Payment*' or 'table/*').
    - If target_resource is an explicit prefix scope (e.g., 'arn:aws:s3:::bucket/*'),
      res_pat must either equal target_resource or be a non-wildcard concrete ARN within
      target_resource (e.g., 'arn:aws:s3:::bucket/receipts/item.json'), or a narrower
      sub-prefix within target_resource (e.g., 'arn:aws:s3:::bucket/receipts/*').
    """

    clean_pat = res_pat.strip()
    clean_target = target_resource.strip()

    if clean_pat == clean_target:
        return True

    if not is_wildcard_pattern(clean_target):
        # Target requires an exact resource ARN; any wildcard or different ARN is broader/unrelated.
        return False

    # Target ends with '/*' (e.g. S3 object prefix): allow narrower sub-paths under that prefix.
    if clean_target.endswith("/*") and "?" not in clean_target[:-2] and "*" not in clean_target[:-2]:
        required_prefix = clean_target[:-1]  # includes trailing '/'
        if not clean_pat.startswith(required_prefix):
            return False
        suffix = clean_pat[len(required_prefix) :]
        # Reject empty suffix; allow exact keys or sub-prefix globs under required_prefix.
        return bool(suffix) and "?" not in suffix

    return False


def _required_workload_pairs(scenario: ScenarioDataset) -> set[tuple[str, str]]:
    """Return the exact set of (lowercase_action,probe_resource) pairs required by workloads."""

    return {
        (probe.action.strip().lower(), probe.resource.strip())
        for probe in scenario.workload_probes
    }


def _permitted_dependency_scopes(scenario: ScenarioDataset) -> list[tuple[str, str]]:
    """Return the closed-world list of (lowercase_action, target_resource) scopes from dependencies."""

    scopes: list[tuple[str, str]] = []
    for dep in scenario.service_dependencies:
        for action in dep.required_actions:
            scopes.append((action.strip().lower(), dep.target_resource.strip()))
    return scopes


def count_permitted_catalog_pairs(
    policy: PolicyDocument, scenario: ScenarioDataset
) -> tuple[int, int]:
    """Count permitted (action, resource) pairs across the scenario's permission catalog."""

    permitted = 0
    total = 0
    for entry in scenario.permission_catalog:
        for action in entry.actions:
            for resource in entry.resources:
                total += 1
                if evaluate_access(policy, action, resource).allowed:
                    permitted += 1
    return permitted, total


def find_unscoped_allow_statements(
    policy: PolicyDocument, scenario: ScenarioDataset
) -> list[str]:
    """Conservatively audit every effective (Action, Resource) combination in Allow statements
    and across the scenario's permission catalog.

    Prevents any untested, wildcarded, cross-paired, or unrecognized permission from
    receiving a silent PASS verdict:
        1. Every cartesian (Action, Resource) pair inside an Allow statement is checked
           individually unless neutralized by an Explicit Deny for all matching targets.
        2. Wildcard actions (e.g., '*', 'iam:*', 'iam:Get*') are flagged as unscoped in a
           remediated least-privilege policy—even if paired with a valid action or resource.
        3. Wildcard resources ('*' or broader globs like 'role/Payment*' or 'table/*') are
           flagged unless matching an explicit prefix dependency (e.g., bucket '/*').
        4. Every effective (Action, Resource) pair must map to a documented service dependency
           with matching service, exact action, and tightly scoped target resource (blocking
           Action x Resource cross-product contamination inside multi-action/multi-resource
           statements).
        5. Every (action, resource) pair in scenario.permission_catalog that evaluates to ALLOW
           must correspond to a required workload scope (catching extra permissions within known
           services that are not covered by negative security_probes).
    """

    warnings: list[str] = []
    known_services = {entry.service.lower() for entry in scenario.permission_catalog}
    catalog_actions_by_service: dict[str, set[str]] = {
        entry.service.lower(): {act.lower() for act in entry.actions}
        for entry in scenario.permission_catalog
    }
    dependency_scopes = _permitted_dependency_scopes(scenario)

    for idx, stmt in enumerate(policy.Statement):
        if stmt.Effect != "Allow":
            continue

        sid = stmt.Sid or f"Statement[{idx}]"

        for action_pat in stmt.Action:
            clean_act = action_pat.strip()
            lower_act = clean_act.lower()

            for res_pat in stmt.Resource:
                clean_res = res_pat.strip()

                # Check 1: Unbounded '*' action or '*' resource in an Allow pair.
                if clean_act == "*":
                    warnings.append(
                        f"Allow statement '{sid}' pair ('{clean_act}', '{clean_res}') uses "
                        "unbounded wildcard Action '*'."
                    )
                    continue

                service_prefix = lower_act.split(":", 1)[0]
                if service_prefix not in known_services:
                    warnings.append(
                        f"Allow statement '{sid}' pair ('{clean_act}', '{clean_res}') grants "
                        f"out-of-scope service '{service_prefix}'."
                    )
                    continue

                if is_wildcard_pattern(clean_act):
                    warnings.append(
                        f"Allow statement '{sid}' pair ('{clean_act}', '{clean_res}') uses "
                        f"wildcard action pattern '{clean_act}' instead of an explicit least-privilege action."
                    )
                    continue

                if lower_act not in catalog_actions_by_service[service_prefix]:
                    warnings.append(
                        f"Allow statement '{sid}' pair ('{clean_act}', '{clean_res}') grants "
                        f"unrecognized '{service_prefix}' action '{clean_act}' outside the verified catalog."
                    )
                    continue

                if clean_res == "*":
                    warnings.append(
                        f"Allow statement '{sid}' pair ('{clean_act}', '{clean_res}') uses "
                        "unbounded wildcard Resource '*'."
                    )
                    continue

                res_service = _arn_service(clean_res)
                if res_service != service_prefix:
                    warnings.append(
                        f"Allow statement '{sid}' pair ('{clean_act}', '{clean_res}') pairs "
                        f"'{service_prefix}' action with '{res_service}' resource."
                    )
                    continue

                # If this exact non-wildcard (action, resource) is explicitly denied by the policy,
                # it is not effectively granted; otherwise it must match a required dependency scope.
                if not is_wildcard_pattern(clean_res):
                    if not evaluate_access(policy, clean_act, clean_res).allowed:
                        continue

                matched_dependency = any(
                    dep_action == lower_act
                    and _is_permitted_resource_scope(clean_res, dep_target)
                    and any(
                        matches_action(clean_act, probe.action)
                        and matches_resource(clean_res, probe.resource)
                        for probe in scenario.workload_probes
                    )
                    for dep_action, dep_target in dependency_scopes
                )

                if not matched_dependency:
                    warnings.append(
                        f"Allow statement '{sid}' grants unscoped effective permission "
                        f"('{clean_act}' on '{clean_res}') not required by any payment-service workload."
                    )

    # Catalog-wide effective access sweep: ensure zero catalog (action, resource) pairs
    # outside required workload scopes are effectively ALLOWED.
    required_workload_pairs = _required_workload_pairs(scenario)
    for entry in scenario.permission_catalog:
        for cat_action in entry.actions:
            for cat_resource in entry.resources:
                if not evaluate_access(policy, cat_action, cat_resource).allowed:
                    continue

                # Permitted only if covered by an exact workload probe or a required dependency scope
                is_required = (
                    cat_action.lower(),
                    cat_resource,
                ) in required_workload_pairs or any(
                    dep_action == cat_action.lower()
                    and matches_resource(dep_target, cat_resource)
                    and any(
                        probe.action.lower() == dep_action
                        and matches_resource(dep_target, probe.resource)
                        for probe in scenario.workload_probes
                    )
                    for dep_action, dep_target in dependency_scopes
                )

                if not is_required:
                    finding = (
                        f"Effective catalog evaluation permits unneeded permission "
                        f"('{cat_action}' on '{cat_resource}')."
                    )
                    if finding not in warnings:
                        warnings.append(finding)

    return warnings


def _count_wildcard_resource_patterns(allow_statements: list[PolicyStatement]) -> int:
    return sum(
        1
        for stmt in allow_statements
        if any(is_wildcard_pattern(resource) for resource in stmt.Resource)
    )


def compute_policy_metrics(
    policy: PolicyDocument,
    scenario: ScenarioDataset,
    workload_results: list[WorkloadProbeResult],
    security_results: list[SecurityProbeResult],
    unscoped_warnings: list[str],
) -> PolicyMetrics:
    """Deterministically calculate structural and behavioral metrics for a policy."""

    allow_statements = [s for s in policy.Statement if s.Effect == "Allow"]
    wildcard_action_statements = sum(
        1
        for stmt in allow_statements
        if any(is_wildcard_pattern(act) for act in stmt.Action)
    )
    wildcard_resource_statements = sum(
        1
        for stmt in allow_statements
        if any(resource == "*" for resource in stmt.Resource)
    )
    wildcard_resource_pattern_statements = _count_wildcard_resource_patterns(
        allow_statements
    )

    permitted_pairs, total_pairs = count_permitted_catalog_pairs(policy, scenario)
    baseline_pairs, _ = count_permitted_catalog_pairs(
        scenario.role.initial_policy, scenario
    )

    delta_vs_baseline = permitted_pairs - baseline_pairs
    if baseline_pairs > 0:
        reduction_ratio = round(
            (baseline_pairs - permitted_pairs) / baseline_pairs, 4
        )
    else:
        reduction_ratio = 0.0

    workloads_passed = sum(1 for r in workload_results if r.passed)
    critical_failed = sum(1 for r in workload_results if r.critical and not r.passed)
    security_blocked = sum(1 for r in security_results if r.blocked)

    return PolicyMetrics(
        statement_count=len(policy.Statement),
        wildcard_action_statements=wildcard_action_statements,
        wildcard_resource_statements=wildcard_resource_statements,
        wildcard_resource_pattern_statements=wildcard_resource_pattern_statements,
        permitted_catalog_pairs=permitted_pairs,
        total_catalog_pairs=total_pairs,
        unscoped_allow_statements=len(unscoped_warnings),
        baseline_permitted_catalog_pairs=baseline_pairs,
        permitted_pairs_delta_vs_baseline=delta_vs_baseline,
        privilege_reduction_ratio=reduction_ratio,
        workload_probes_passed=workloads_passed,
        workload_probes_total=len(workload_results),
        critical_workloads_failed=critical_failed,
        security_probes_blocked=security_blocked,
        security_probes_total=len(security_results),
    )


def simulate_policy(
    candidate: PolicyDocument | dict, scenario: ScenarioDataset
) -> SimulationResult:
    """Validate a candidate IAM policy and execute all workload, security, and least-privilege checks."""

    policy = (
        candidate
        if isinstance(candidate, PolicyDocument)
        else PolicyDocument.model_validate(candidate)
    )
    validate_policy_boundary(policy, scenario.account_id)

    workload_results: list[WorkloadProbeResult] = []
    for probe in scenario.workload_probes:
        eval_res = evaluate_access(policy, probe.action, probe.resource)
        failure_reason = None
        if not eval_res.allowed:
            failure_reason = (
                f"AccessDenied ({eval_res.decision}): component '{probe.component}' "
                f"requires '{probe.action}' on '{probe.resource}'."
            )
        workload_results.append(
            WorkloadProbeResult(
                probe_id=probe.probe_id,
                name=probe.name,
                component=probe.component,
                action=probe.action,
                resource=probe.resource,
                critical=probe.critical,
                passed=eval_res.allowed,
                decision=eval_res.decision,
                failure_reason=failure_reason,
            )
        )

    security_results: list[SecurityProbeResult] = []
    for probe in scenario.security_probes:
        eval_res = evaluate_access(policy, probe.action, probe.resource)
        blocked = not eval_res.allowed
        violation_reason = None
        if not blocked:
            via = ", ".join(eval_res.matching_allow_sids)
            violation_reason = (
                f"Over-privileged ALLOW via [{via}] on '{probe.action}' -> "
                f"'{probe.resource}'. {probe.rationale}"
            )
        security_results.append(
            SecurityProbeResult(
                probe_id=probe.probe_id,
                name=probe.name,
                action=probe.action,
                resource=probe.resource,
                blocked=blocked,
                decision=eval_res.decision,
                violation_reason=violation_reason,
            )
        )

    unscoped_warnings = find_unscoped_allow_statements(policy, scenario)

    metrics = compute_policy_metrics(
        policy=policy,
        scenario=scenario,
        workload_results=workload_results,
        security_results=security_results,
        unscoped_warnings=unscoped_warnings,
    )

    all_workloads_ok = (
        metrics.workload_probes_total > 0
        and metrics.workload_probes_passed == metrics.workload_probes_total
    )
    all_security_ok = (
        metrics.security_probes_total > 0
        and metrics.security_probes_blocked == metrics.security_probes_total
        and len(unscoped_warnings) == 0
    )
    passed = all_workloads_ok and all_security_ok

    if passed:
        verdict = "PASS"
        summary = (
            f"All {metrics.workload_probes_total} workload probes passed, all "
            f"{metrics.security_probes_total} security probes were blocked, and zero "
            f"unscoped permissions were detected ({metrics.permitted_catalog_pairs}/"
            f"{metrics.total_catalog_pairs} catalog pairs permitted)."
        )
    elif not all_workloads_ok and not all_security_ok:
        verdict = "FAIL_BOTH"
        summary = (
            f"Policy broke {metrics.workload_probes_total - metrics.workload_probes_passed} "
            f"workload probe(s) and retained over-privileged access "
            f"({metrics.security_probes_total - metrics.security_probes_blocked} failed security "
            f"probe(s), {len(unscoped_warnings)} unscoped allow finding(s))."
        )
    elif not all_workloads_ok:
        verdict = "FAIL_WORKLOAD_BROKEN"
        failed_ids = [r.probe_id for r in workload_results if not r.passed]
        summary = (
            f"Policy broke required workload probe(s): {', '.join(failed_ids)}."
        )
    else:
        verdict = "FAIL_OVERPRIVILEGED"
        leaked_ids = [r.probe_id for r in security_results if not r.blocked]
        details: list[str] = []
        if leaked_ids:
            details.append(f"failed security probe(s): {', '.join(leaked_ids)}")
        if unscoped_warnings:
            details.append(f"unscoped allow finding(s): {'; '.join(unscoped_warnings)}")
        summary = f"Policy remains over-privileged ({' | '.join(details)})."

    return SimulationResult(
        policy_sha256=canonical_policy_sha256(policy),
        passed=passed,
        verdict=verdict,
        summary=summary,
        unscoped_statement_warnings=unscoped_warnings,
        workload_results=workload_results,
        security_results=security_results,
        metrics=metrics,
    )
