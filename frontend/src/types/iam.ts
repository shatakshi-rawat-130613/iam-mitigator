export type DecisionEffect = "ALLOW" | "EXPLICIT_DENY" | "IMPLICIT_DENY";

export interface PolicyStatement {
  Sid?: string | null;
  Effect: "Allow" | "Deny";
  Action: string[];
  Resource: string[];
}

export interface PolicyDocument {
  Version: "2012-10-17";
  Id?: string | null;
  Statement: PolicyStatement[];
}

export interface ObservedActionLog {
  action: string;
  resource: string;
  invocation_count: number;
  last_seen?: string | null;
  source_component: string;
}

export interface UnusedActionSummary {
  action_pattern: string;
  invocation_count: number;
  last_seen?: string | null;
  note: string;
}

export interface ActivityLogSummary {
  window_days: number;
  window_start: string;
  window_end: string;
  observed_actions: ObservedActionLog[];
  unused_granted_actions: UnusedActionSummary[];
}

export interface PolicyMetrics {
  statement_count: number;
  wildcard_action_statements: number;
  wildcard_resource_statements: number;
  wildcard_resource_pattern_statements: number;
  permitted_catalog_pairs: number;
  total_catalog_pairs: number;
  unscoped_allow_statements: number;
  baseline_permitted_catalog_pairs: number;
  permitted_pairs_delta_vs_baseline: number;
  privilege_reduction_ratio: number;
  workload_probes_passed: number;
  workload_probes_total: number;
  critical_workloads_failed: number;
  security_probes_blocked: number;
  security_probes_total: number;
}

export interface WorkloadProbeResult {
  probe_id: string;
  name: string;
  component: string;
  action: string;
  resource: string;
  critical: boolean;
  passed: boolean;
  decision: DecisionEffect;
  failure_reason?: string | null;
}

export interface SecurityProbeResult {
  probe_id: string;
  name: string;
  action: string;
  resource: string;
  blocked: boolean;
  decision: DecisionEffect;
  violation_reason?: string | null;
}

export interface SimulationResult {
  policy_sha256: string;
  passed: boolean;
  verdict:
    | "PASS"
    | "FAIL_WORKLOAD_BROKEN"
    | "FAIL_OVERPRIVILEGED"
    | "FAIL_BOTH";
  summary: string;
  unscoped_statement_warnings: string[];
  workload_results: WorkloadProbeResult[];
  security_results: SecurityProbeResult[];
  metrics: PolicyMetrics;
}

export interface RoleFixture {
  role_name: string;
  arn: string;
  policy_name: string;
  description: string;
  initial_policy: PolicyDocument;
}

export interface ScenarioOverviewResponse {
  scenario_id: string;
  environment: string;
  account_id: string;
  role: RoleFixture;
  activity_logs: ActivityLogSummary;
  baseline_simulation: SimulationResult;
}
