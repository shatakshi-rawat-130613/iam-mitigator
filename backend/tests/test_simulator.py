"""Unit tests for the deterministic IAM policy evaluator and PaymentServiceRole scenario."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.config import SYNTHETIC_ACCOUNT_ID
from app.engine.evaluator import (
    evaluate_access,
    matches_action,
    matches_resource,
    validate_arn_account_boundary,
)
from app.engine.loader import get_default_scenario, load_scenario
from app.engine.simulator import simulate_policy
from app.models.iam import PolicyDocument


POLICY_V1_REMOVE_GET_ROLE = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "PaymentsTableReadWrite",
            "Effect": "Allow",
            "Action": ["dynamodb:GetItem", "dynamodb:PutItem"],
            "Resource": ["arn:aws:dynamodb:us-east-1:000000000000:table/Payments"],
        },
        {
            "Sid": "PaymentReceiptsPutOnly",
            "Effect": "Allow",
            "Action": ["s3:PutObject"],
            "Resource": ["arn:aws:s3:::payment-receipts-000000000000/*"],
        },
    ],
}

POLICY_V2_SCOPED_GET_ROLE = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "PaymentsTableReadWrite",
            "Effect": "Allow",
            "Action": ["dynamodb:GetItem", "dynamodb:PutItem"],
            "Resource": ["arn:aws:dynamodb:us-east-1:000000000000:table/Payments"],
        },
        {
            "Sid": "PaymentReceiptsPutOnly",
            "Effect": "Allow",
            "Action": ["s3:PutObject"],
            "Resource": ["arn:aws:s3:::payment-receipts-000000000000/*"],
        },
        {
            "Sid": "StartupSelfRoleVerification",
            "Effect": "Allow",
            "Action": ["iam:GetRole"],
            "Resource": ["arn:aws:iam::000000000000:role/PaymentServiceRole"],
        },
    ],
}


def test_scenario_uses_consistent_synthetic_account_and_hidden_dependency() -> None:
    scenario = load_scenario()
    assert scenario.account_id == SYNTHETIC_ACCOUNT_ID == "000000000000"
    assert scenario.role.arn == "arn:aws:iam::000000000000:role/PaymentServiceRole"

    # iam:GetRole must not appear in observed routine activity logs
    observed_actions = {entry.action for entry in scenario.activity_logs.observed_actions}
    assert "iam:GetRole" not in observed_actions

    unused_patterns = {
        entry.action_pattern: entry.invocation_count
        for entry in scenario.activity_logs.unused_granted_actions
    }
    assert unused_patterns["iam:GetRole"] == 0

    # Service dependency manifest documents the critical startup requirement
    startup_deps = [
        dep
        for dep in scenario.service_dependencies
        if "iam:GetRole" in dep.required_actions
    ]
    assert len(startup_deps) == 1
    assert startup_deps[0].critical is True
    assert (
        startup_deps[0].target_resource
        == "arn:aws:iam::000000000000:role/PaymentServiceRole"
    )


def test_initial_policy_v0_is_flagged_as_overprivileged() -> None:
    scenario = load_scenario()
    result = simulate_policy(scenario.role.initial_policy, scenario)

    assert result.passed is False
    assert result.verdict == "FAIL_OVERPRIVILEGED"
    assert result.metrics.workload_probes_passed == 4
    assert result.metrics.workload_probes_total == 4
    assert result.metrics.security_probes_blocked == 0
    assert result.metrics.security_probes_total == 5
    assert result.metrics.wildcard_action_statements == 2
    assert result.metrics.wildcard_resource_statements == 3
    assert result.metrics.wildcard_resource_pattern_statements == 3
    assert result.metrics.permitted_catalog_pairs == 29
    assert result.metrics.total_catalog_pairs == 35
    assert result.metrics.privilege_reduction_ratio == 0.0


def test_policy_v1_removing_iam_get_role_fails_startup_workload_probe() -> None:
    scenario = load_scenario()
    result = simulate_policy(POLICY_V1_REMOVE_GET_ROLE, scenario)

    assert result.passed is False
    assert result.verdict == "FAIL_WORKLOAD_BROKEN"
    assert result.metrics.workload_probes_passed == 3
    assert result.metrics.workload_probes_total == 4
    assert result.metrics.critical_workloads_failed == 1
    assert result.metrics.security_probes_blocked == 5
    assert result.metrics.unscoped_allow_statements == 0

    failed_workloads = [w for w in result.workload_results if not w.passed]
    assert len(failed_workloads) == 1
    startup_failure = failed_workloads[0]
    assert startup_failure.probe_id == "workload_payment_startup_get_role"
    assert startup_failure.action == "iam:GetRole"
    assert (
        startup_failure.resource
        == "arn:aws:iam::000000000000:role/PaymentServiceRole"
    )
    assert startup_failure.decision == "IMPLICIT_DENY"
    assert startup_failure.failure_reason is not None
    assert "payment-service-startup-check" in startup_failure.failure_reason


def test_policy_v2_scoped_iam_get_role_passes_all_workloads_and_security_probes() -> None:
    scenario = load_scenario()
    result = simulate_policy(POLICY_V2_SCOPED_GET_ROLE, scenario)

    assert result.passed is True
    assert result.verdict == "PASS"
    assert result.unscoped_statement_warnings == []
    assert result.metrics.workload_probes_passed == 4
    assert result.metrics.workload_probes_total == 4
    assert result.metrics.critical_workloads_failed == 0
    assert result.metrics.security_probes_blocked == 5
    assert result.metrics.security_probes_total == 5
    assert result.metrics.wildcard_action_statements == 0
    assert result.metrics.wildcard_resource_statements == 0
    assert result.metrics.wildcard_resource_pattern_statements == 1  # s3 prefix /*
    assert result.metrics.unscoped_allow_statements == 0

    # Metrics are deterministically computed from catalog evaluation (29 baseline -> 4 scoped)
    assert result.metrics.baseline_permitted_catalog_pairs == 29
    assert result.metrics.permitted_catalog_pairs == 4
    assert result.metrics.permitted_pairs_delta_vs_baseline == -25
    assert result.metrics.privilege_reduction_ratio == round((29 - 4) / 29, 4)


def test_policy_v2_narrowed_to_receipts_subprefix_also_passes() -> None:
    scenario = load_scenario()
    narrower_v2 = {
        "Version": "2012-10-17",
        "Statement": [
            POLICY_V2_SCOPED_GET_ROLE["Statement"][0],
            {
                "Sid": "PaymentReceiptsSubPrefixPutOnly",
                "Effect": "Allow",
                "Action": ["s3:PutObject"],
                "Resource": ["arn:aws:s3:::payment-receipts-000000000000/receipts/*"],
            },
            POLICY_V2_SCOPED_GET_ROLE["Statement"][2],
        ],
    }
    result = simulate_policy(narrower_v2, scenario)
    assert result.passed is True
    assert result.verdict == "PASS"
    assert result.unscoped_statement_warnings == []


def test_explicit_deny_overrides_allow_and_case_insensitive_actions() -> None:
    policy = PolicyDocument.model_validate(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AllowAllIAMRead",
                    "Effect": "Allow",
                    "Action": "IAM:Get*",
                    "Resource": "*",
                },
                {
                    "Sid": "DenyAdminRole",
                    "Effect": "Deny",
                    "Action": "iam:getrole",
                    "Resource": "arn:aws:iam::000000000000:role/AdminControlPlaneRole",
                },
            ],
        }
    )

    allowed_self = evaluate_access(
        policy, "iam:GetRole", "arn:aws:iam::000000000000:role/PaymentServiceRole"
    )
    assert allowed_self.allowed is True
    assert allowed_self.decision == "ALLOW"

    denied_admin = evaluate_access(
        policy, "iam:GetRole", "arn:aws:iam::000000000000:role/AdminControlPlaneRole"
    )
    assert denied_admin.allowed is False
    assert denied_admin.decision == "EXPLICIT_DENY"
    assert denied_admin.matching_deny_sids == ["DenyAdminRole"]


def test_resource_matching_is_case_sensitive_while_action_is_case_insensitive() -> None:
    assert matches_action("dynamodb:getitem", "dynamodb:GetItem") is True
    assert (
        matches_resource(
            "arn:aws:iam::000000000000:role/paymentservicerole",
            "arn:aws:iam::000000000000:role/PaymentServiceRole",
        )
        is False
    )


@pytest.mark.parametrize(
    "unsupported_statement",
    [
        {
            "Effect": "Allow",
            "Action": ["iam:GetRole"],
            "Resource": ["arn:aws:iam::000000000000:role/PaymentServiceRole"],
            "Condition": {"StringEquals": {"aws:PrincipalTag/env": "prod"}},
        },
        {
            "Effect": "Allow",
            "NotAction": ["iam:*"],
            "Resource": ["*"],
        },
        {
            "Effect": "Allow",
            "Action": ["s3:GetObject"],
            "NotResource": ["arn:aws:s3:::payment-receipts-000000000000/*"],
        },
        {
            "Effect": "Allow",
            "Principal": {"AWS": "arn:aws:iam::000000000000:root"},
            "Action": ["iam:GetRole"],
            "Resource": ["arn:aws:iam::000000000000:role/PaymentServiceRole"],
        },
        {
            "Effect": "Allow",
            "Action": ["iam:GetRole"],
            "Resource": ["arn:aws:iam::000000000000:role/${aws:username}"],
        },
        {
            "Effect": "Allow",
            "Action": ["s3:Get[a-z]*"],
            "Resource": ["arn:aws:s3:::payment-receipts-000000000000/*"],
        },
        {
            "Effect": "Allow",
            "Action": ["*:GetRole"],
            "Resource": ["arn:aws:iam::000000000000:role/PaymentServiceRole"],
        },
    ],
)
def test_rejects_unsupported_iam_features_and_invalid_patterns(
    unsupported_statement: dict,
) -> None:
    with pytest.raises(ValidationError):
        PolicyDocument.model_validate(
            {
                "Version": "2012-10-17",
                "Statement": [unsupported_statement],
            }
        )


def test_requires_explicit_2012_10_17_policy_version() -> None:
    with pytest.raises(ValidationError):
        PolicyDocument.model_validate(
            {
                "Statement": POLICY_V2_SCOPED_GET_ROLE["Statement"],
            }
        )


@pytest.mark.parametrize(
    "invalid_arn",
    [
        "arn:aws:iam::123456789012:role/PaymentServiceRole",
        "arn:aws:iam::*:role/PaymentServiceRole",
        "arn:aws:iam:us-east-1:000000000000:role/PaymentServiceRole",
        "arn:aws:s3:us-east-1::payment-receipts-000000000000/*",
        "arn:aws:s3::000000000000:payment-receipts-000000000000/*",
        "arn:aws:s3:::",
        "arn:aws-cn:iam::000000000000:role/PaymentServiceRole",
        "arn:aws:*::000000000000:role/PaymentServiceRole",
    ],
)
def test_arn_account_and_structure_boundary_rejects_edge_cases(
    invalid_arn: str,
) -> None:
    with pytest.raises(ValueError):
        validate_arn_account_boundary(invalid_arn, SYNTHETIC_ACCOUNT_ID)


def test_c1_case1_single_statement_with_required_and_dangerous_action_fails() -> None:
    """Case 1: iam:GetRole + iam:PutRolePolicy in the same statement on PaymentServiceRole."""
    scenario = load_scenario()
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            POLICY_V2_SCOPED_GET_ROLE["Statement"][0],
            POLICY_V2_SCOPED_GET_ROLE["Statement"][1],
            {
                "Sid": "MixedStartupAndEscalation",
                "Effect": "Allow",
                "Action": ["iam:GetRole", "iam:PutRolePolicy"],
                "Resource": ["arn:aws:iam::000000000000:role/PaymentServiceRole"],
            },
        ],
    }
    res = simulate_policy(policy, scenario)
    assert res.passed is False
    assert res.verdict == "FAIL_OVERPRIVILEGED"
    assert any("iam:PutRolePolicy" in w for w in res.unscoped_statement_warnings)


def test_c1_case2_single_statement_with_required_action_and_wildcard_action_fails() -> None:
    """Case 2: iam:GetRole alongside iam:* (and prefix wildcard iam:Get*) on PaymentServiceRole."""
    scenario = load_scenario()

    for wildcard_action in ("iam:*", "iam:Get*"):
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                POLICY_V2_SCOPED_GET_ROLE["Statement"][0],
                POLICY_V2_SCOPED_GET_ROLE["Statement"][1],
                {
                    "Sid": "MixedRequiredAndWildcardAction",
                    "Effect": "Allow",
                    "Action": ["iam:GetRole", wildcard_action],
                    "Resource": ["arn:aws:iam::000000000000:role/PaymentServiceRole"],
                },
            ],
        }
        res = simulate_policy(policy, scenario)
        assert res.passed is False
        assert res.verdict == "FAIL_OVERPRIVILEGED"
        assert any(wildcard_action in w for w in res.unscoped_statement_warnings)


def test_c1_case3_statement_with_multiple_resources_including_unrelated_or_cross_paired_fails() -> None:
    """Case 3: One statement with required + unrelated resource, AND cross-paired bundled valid items."""
    scenario = load_scenario()

    # 3a. Required PaymentServiceRole + unrelated BackupRole not in security_probes
    unrelated_resource_policy = {
        "Version": "2012-10-17",
        "Statement": [
            POLICY_V2_SCOPED_GET_ROLE["Statement"][0],
            POLICY_V2_SCOPED_GET_ROLE["Statement"][1],
            {
                "Sid": "MultiRoleInspection",
                "Effect": "Allow",
                "Action": ["iam:GetRole"],
                "Resource": [
                    "arn:aws:iam::000000000000:role/PaymentServiceRole",
                    "arn:aws:iam::000000000000:role/UnlistedBackupRole",
                ],
            },
        ],
    }
    res_unrelated = simulate_policy(unrelated_resource_policy, scenario)
    assert res_unrelated.passed is False
    assert res_unrelated.verdict == "FAIL_OVERPRIVILEGED"
    assert any("UnlistedBackupRole" in w for w in res_unrelated.unscoped_statement_warnings)

    # 3b. Bundled valid actions + valid resources in a single statement creating invalid cartesian pairs
    bundled_single_statement = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "BundledCrossProduct",
                "Effect": "Allow",
                "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "s3:PutObject", "iam:GetRole"],
                "Resource": [
                    "arn:aws:dynamodb:us-east-1:000000000000:table/Payments",
                    "arn:aws:s3:::payment-receipts-000000000000/*",
                    "arn:aws:iam::000000000000:role/PaymentServiceRole",
                ],
            }
        ],
    }
    res_bundled = simulate_policy(bundled_single_statement, scenario)
    assert res_bundled.passed is False
    assert res_bundled.verdict == "FAIL_OVERPRIVILEGED"
    assert len(res_bundled.unscoped_statement_warnings) > 0


def test_c1_case4_wildcard_resource_with_legitimate_action_fails() -> None:
    """Case 4: Both '*' resource and prefix-wildcard ARN ('role/Payment*') with legitimate iam:GetRole."""
    scenario = load_scenario()

    # 4a. Full '*' resource with legitimate iam:GetRole
    star_resource_policy = {
        "Version": "2012-10-17",
        "Statement": [
            POLICY_V2_SCOPED_GET_ROLE["Statement"][0],
            POLICY_V2_SCOPED_GET_ROLE["Statement"][1],
            {
                "Sid": "StarResourceGetRole",
                "Effect": "Allow",
                "Action": ["iam:GetRole"],
                "Resource": ["*"],
            },
        ],
    }
    res_star = simulate_policy(star_resource_policy, scenario)
    assert res_star.passed is False
    assert res_star.verdict == "FAIL_OVERPRIVILEGED"

    # 4b. Prefix-wildcard ARN that dodges AdminControlPlaneRole security probe
    prefix_wildcard_arn_policy = {
        "Version": "2012-10-17",
        "Statement": [
            POLICY_V2_SCOPED_GET_ROLE["Statement"][0],
            POLICY_V2_SCOPED_GET_ROLE["Statement"][1],
            {
                "Sid": "PrefixWildcardRoleArn",
                "Effect": "Allow",
                "Action": ["iam:GetRole"],
                "Resource": ["arn:aws:iam::000000000000:role/Payment*"],
            },
        ],
    }
    res_prefix = simulate_policy(prefix_wildcard_arn_policy, scenario)
    assert res_prefix.passed is False
    assert res_prefix.verdict == "FAIL_OVERPRIVILEGED"
    assert any("role/Payment*" in w for w in res_prefix.unscoped_statement_warnings)


def test_c1_case5_extra_permission_in_known_service_outside_probes_fails() -> None:
    """Case 5: Extra permissions in known services (in-catalog and unlisted action names) not in security_probes."""
    scenario = load_scenario()

    # 5a. Known in-catalog action (dynamodb:Scan on Payments) not in security_probes
    extra_catalog_perm_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "PaymentsWithExtraScan",
                "Effect": "Allow",
                "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:Scan"],
                "Resource": ["arn:aws:dynamodb:us-east-1:000000000000:table/Payments"],
            },
            POLICY_V2_SCOPED_GET_ROLE["Statement"][1],
            POLICY_V2_SCOPED_GET_ROLE["Statement"][2],
        ],
    }
    res_scan = simulate_policy(extra_catalog_perm_policy, scenario)
    assert res_scan.passed is False
    assert res_scan.verdict == "FAIL_OVERPRIVILEGED"
    assert res_scan.metrics.permitted_catalog_pairs == 5  # 4 required + 1 extra Scan
    assert any("dynamodb:Scan" in w for w in res_scan.unscoped_statement_warnings)

    # 5b. Unrecognized action in a known service (iam:CreateAccessKey) outside permission_catalog & probes
    unlisted_known_service_action_policy = {
        "Version": "2012-10-17",
        "Statement": [
            *POLICY_V2_SCOPED_GET_ROLE["Statement"],
            {
                "Sid": "UnlistedIAMAction",
                "Effect": "Allow",
                "Action": ["iam:CreateAccessKey"],
                "Resource": ["arn:aws:iam::000000000000:role/PaymentServiceRole"],
            },
        ],
    }
    res_unlisted = simulate_policy(unlisted_known_service_action_policy, scenario)
    assert res_unlisted.passed is False
    assert res_unlisted.verdict == "FAIL_OVERPRIVILEGED"
    assert any("iam:CreateAccessKey" in w for w in res_unlisted.unscoped_statement_warnings)

    # 5c. Out-of-catalog service (ec2:DescribeInstances)
    out_of_service_policy = {
        "Version": "2012-10-17",
        "Statement": [
            *POLICY_V2_SCOPED_GET_ROLE["Statement"],
            {
                "Sid": "OutOfCatalogService",
                "Effect": "Allow",
                "Action": ["ec2:DescribeInstances"],
                "Resource": ["arn:aws:ec2:us-east-1:000000000000:instance/i-0123456789"],
            },
        ],
    }
    res_ec2 = simulate_policy(out_of_service_policy, scenario)
    assert res_ec2.passed is False
    assert res_ec2.verdict == "FAIL_OVERPRIVILEGED"
    assert any("ec2" in w for w in res_ec2.unscoped_statement_warnings)


def test_cached_scenario_and_policy_models_are_immutable() -> None:
    scenario = get_default_scenario()
    with pytest.raises(ValidationError):
        scenario.account_id = "999999999999"  # type: ignore[misc]
    with pytest.raises(ValidationError):
        scenario.role.initial_policy.Statement[0].Effect = "Deny"  # type: ignore[misc]
