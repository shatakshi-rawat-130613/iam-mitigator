# IAM Mitigator

Agentic cloud IAM risk investigation and least-privilege remediation prototype for **Code Relay 5.0**, featuring deterministic policy simulation, failure recovery, human-in-the-loop approval, controlled sandbox execution, and independent read-only verification.

> **Synthetic Environment Only:** This project operates strictly against synthetic IAM fixtures (Account ID `000000000000`) and a local simulated IAM control-plane sandbox. It uses no AWS credentials, makes no live cloud API calls, and never mutates real cloud infrastructure.

---

## Central Demonstration Scenario (`PaymentServiceRole`)

1. **Apparent Over-Privilege (`v0`):** `arn:aws:iam::000000000000:role/PaymentServiceRole` holds broad wildcard permissions (`dynamodb:*`, `s3:*`, and `iam:GetRole` on `*`). Routine 90-day activity logs show `dynamodb:GetItem`, `dynamodb:PutItem`, and `s3:PutObject`, while `iam:GetRole` has zero routine log entries.
2. **Candidate Policy `v1` & Simulation Failure:** Removing `iam:GetRole` in `v1` causes the deterministic simulator to fail the critical `payment_startup_role_check` workload probe (`AccessDenied`), because `payment-service` verifies its own IAM role metadata on startup.
3. **Failure Recovery (`v2`):** Investigating the service dependency manifest reveals the startup requirement. Policy `v2` retains `iam:GetRole` restricted strictly to `arn:aws:iam::000000000000:role/PaymentServiceRole` while scoping `dynamodb` and `s3` to exact least-privilege ARNs.
4. **Controlled Remediation & Verification:** After `v2` passes deterministic simulation, human approval is enforced at both the TrueForge harness and FastAPI backend boundaries before updating the synthetic IAM sandbox, followed by independent read-only verification and audit report generation.

---

## Architecture

- **Custom React + TypeScript Mission Control (`frontend/`):** Purpose-built operator dashboard (no embedded generic chat widget) surfacing agent traces, policy diffs, calculated simulation metrics, human approval controls, sandbox state, and verification evidence.
- **Python + FastAPI Deterministic Engine (`backend/`):** Authoritative IAM policy parser, `Explicit Deny > Explicit Allow > Implicit Deny` evaluator, workload/security probe simulator, dynamically computed metrics, approval-guarded synthetic IAM sandbox, and MCP tool servers. An LLM never decides whether a policy is safe.
  - *Supported IAM subset:* Identity-based `Version: "2012-10-17"` policies with `Sid`, `Effect` (`Allow` / `Deny`), `Action`, `Resource`, and `*` / `?` wildcards.
  - *Explicitly rejected features:* `Condition`, `NotAction`, `NotResource`, `Principal`, `NotPrincipal`, `${...}` policy variables, and `[...]` character classes raise deterministic validation errors (`422`) rather than being silently ignored. Permissions boundaries, SCPs, and resource-based policies are out of scope.
- **TrueForge Agent Harness (`npx @truefoundry/trueforge`, Phase 3):** Runs the Orchestrator and four specialist roles (**Evidence**, **Policy**, **Simulation**, and **Verification**), using Google Gemini (`google-gemini` provider) provisionally.

### TrueForge Capability Mapping & Boundaries

| Capability | Role in IAM Mitigator |
| :--- | :--- |
| **1. Tool Approval** | `require_approval_for_tools` pauses execution with `tool.approval_required` before `apply_sandbox_policy` runs, resuming on the same turn via `subscribe_to_turn` + `create_turn_events` (`user.tool_approval`), paired with backend hash/simulation verification. |
| **2. Sub-Agents** | `config.dynamic_sub_agents` (`create_sub_agent`) delegates **Evidence**, **Policy**, and **Simulation** subtasks to isolated threads, while **Verification** runs as a separate saved TrueForge agent restricted to read-only tools. |
| **3. Context Engineering** | Uses TrueForge's context management (`compaction`, selective tool `preload`, and sub-agent context isolation) to keep raw telemetry out of the root reasoning context. *(Note: Dedicated TrueForge long-term **Memory** requires Zep and is intentionally kept disabled via `config.memory.enabled: false`; session persistence and context compaction are not counted as Memory.)* |
| **4. MCP Tools & Skills** | FastAPI exposes typed remote HTTP MCP servers consumed by TrueForge (`mcp_servers`). *(Note: TrueForge `SKILL.md` skills require `config.sandbox.enabled: true` backed by Daytona; core operation uses MCP tools + agent `instructions` with TrueForge's code sandbox disabled, keeping our synthetic IAM control-plane sandbox completely self-contained in Python.)* |

---

## Repository Structure (Phase 1)

```text
iam-mitigator/
├── backend/
│   ├── app/
│   │   ├── config.py                  # Environment settings (LLM-independent in Phase 1)
│   │   ├── main.py                    # FastAPI foundation (/api/health, /api/v1/scenario, /api/v1/simulate)
│   │   ├── engine/
│   │   │   ├── evaluator.py           # Deterministic IAM policy evaluator
│   │   │   ├── loader.py              # Synthetic scenario loader & validator
│   │   │   └── simulator.py           # Workload/security probe runner & calculated metrics
│   │   └── models/
│   │       └── iam.py                 # Strict Pydantic schemas
│   ├── data/
│   │   └── payment_service_scenario.json
│   ├── tests/
│   │   ├── test_api.py
│   │   └── test_simulator.py          # Proves v0 over-privilege, v1 failure, and v2 pass
│   └── pyproject.toml
├── frontend/                          # Vite + React + TypeScript + Tailwind foundation
├── .env.example
└── .gitignore
```

---

## Quickstart (Phase 1)

### Backend & Deterministic Simulator Tests

```bash
python3 -m venv backend/.venv
backend/.venv/bin/pip install -e "backend[dev]"
backend/.venv/bin/pytest backend/tests -v
```

Start the FastAPI server locally:

```bash
backend/.venv/bin/uvicorn app.main:app --app-dir backend --reload --port 8000
```

### Frontend Foundation

```bash
npm --prefix frontend install
npm --prefix frontend run typecheck
npm --prefix frontend run build
```
