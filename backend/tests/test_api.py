"""API tests for Phase 1 FastAPI endpoints."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.main import app
from tests.test_simulator import POLICY_V1_REMOVE_GET_ROLE, POLICY_V2_SCOPED_GET_ROLE


client = TestClient(app)


def test_health_endpoint_requires_no_llm_key() -> None:
    response = client.get("/api/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["account_id"] == "000000000000"
    assert payload["environment"] == "synthetic-iam-sandbox"
    assert payload["llm_provider_required"] is False


def test_scenario_overview_returns_baseline_simulation() -> None:
    response = client.get("/api/v1/scenario")
    assert response.status_code == 200
    payload = response.json()
    assert payload["account_id"] == "000000000000"
    assert payload["role"]["role_name"] == "PaymentServiceRole"
    assert payload["baseline_simulation"]["verdict"] == "FAIL_OVERPRIVILEGED"


def test_simulate_endpoint_evaluates_v1_failure_and_v2_success() -> None:
    res_v1 = client.post("/api/v1/simulate", json={"policy": POLICY_V1_REMOVE_GET_ROLE})
    assert res_v1.status_code == 200
    assert res_v1.json()["passed"] is False
    assert res_v1.json()["verdict"] == "FAIL_WORKLOAD_BROKEN"

    res_v2 = client.post("/api/v1/simulate", json={"policy": POLICY_V2_SCOPED_GET_ROLE})
    assert res_v2.status_code == 200
    assert res_v2.json()["passed"] is True
    assert res_v2.json()["verdict"] == "PASS"


def test_simulate_endpoint_returns_422_for_foreign_account_or_unsupported_condition() -> None:
    bad_account_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["iam:GetRole"],
                "Resource": ["arn:aws:iam::999999999999:role/PaymentServiceRole"],
            }
        ],
    }
    res_account = client.post("/api/v1/simulate", json={"policy": bad_account_policy})
    assert res_account.status_code == 422

    unsupported_condition_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["iam:GetRole"],
                "Resource": ["arn:aws:iam::000000000000:role/PaymentServiceRole"],
                "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
            }
        ],
    }
    res_cond = client.post(
        "/api/v1/simulate", json={"policy": unsupported_condition_policy}
    )
    assert res_cond.status_code == 422

    extra_top_level_key = client.post(
        "/api/v1/simulate",
        json={"policy": POLICY_V2_SCOPED_GET_ROLE, "bypass_checks": True},
    )
    assert extra_top_level_key.status_code == 422
