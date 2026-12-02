"""FastAPI Phase 1 foundation for IAM Mitigator.

Provides health status, synthetic scenario inspection, and deterministic policy
simulation without requiring an LLM provider key or live cloud credentials.
"""

from __future__ import annotations

from typing import Any
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, ConfigDict, ValidationError

from app.config import settings
from app.engine.loader import get_default_scenario
from app.engine.simulator import simulate_policy
from app.models.iam import (
    ActivityLogSummary,
    RoleFixture,
    SimulationResult,
)


app = FastAPI(
    title="IAM Mitigator Backend",
    version="0.1.0",
    description="Deterministic synthetic IAM policy simulator and control-plane foundation.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        f"http://localhost:{settings.frontend_port}",
        f"http://127.0.0.1:{settings.frontend_port}",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class HealthResponse(BaseModel):
    status: str
    phase: str
    environment: str
    account_id: str
    llm_provider_required: bool


class ScenarioOverviewResponse(BaseModel):
    scenario_id: str
    environment: str
    account_id: str
    role: RoleFixture
    activity_logs: ActivityLogSummary
    baseline_simulation: SimulationResult


class SimulatePolicyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    policy: dict[str, Any]


@app.get("/api/health", response_model=HealthResponse)
def get_health() -> HealthResponse:
    """Return service health and confirm synthetic sandbox isolation."""

    scenario = get_default_scenario()
    return HealthResponse(
        status="ok",
        phase="phase-1-foundation",
        environment=scenario.environment,
        account_id=scenario.account_id,
        llm_provider_required=False,
    )


@app.get("/api/v1/scenario", response_model=ScenarioOverviewResponse)
def get_scenario_overview() -> ScenarioOverviewResponse:
    """Return the PaymentServiceRole synthetic scenario and calculated baseline simulation."""

    scenario = get_default_scenario()
    baseline = simulate_policy(scenario.role.initial_policy, scenario)
    return ScenarioOverviewResponse(
        scenario_id=scenario.scenario_id,
        environment=scenario.environment,
        account_id=scenario.account_id,
        role=scenario.role,
        activity_logs=scenario.activity_logs,
        baseline_simulation=baseline,
    )


@app.post("/api/v1/simulate", response_model=SimulationResult)
def run_policy_simulation(request: SimulatePolicyRequest) -> SimulationResult:
    """Deterministically validate and simulate a candidate IAM policy document."""

    scenario = get_default_scenario()
    try:
        return simulate_policy(request.policy, scenario)
    except ValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail=exc.errors(include_url=False, include_context=False),
        ) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
