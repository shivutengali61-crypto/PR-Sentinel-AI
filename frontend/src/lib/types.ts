export type Severity = "Critical" | "High" | "Medium" | "Low" | "Info";

export type FindingStatus = "open" | "acknowledged" | "resolved" | "false_positive";

export interface User {
  id: number;
  email: string;
  full_name: string;
  role: string;
  is_active: boolean;
  created_at: string | null;
}

export interface RepositoryPolicy {
  max_critical: number;
  max_high: number;
  min_security_score: number;
  flag_prompt_injection: boolean;
  require_tests_for_sensitive_changes: boolean;
}

export interface PolicyViolation {
  rule: string;
  level: "block_advisory" | "warn" | "info" | string;
  message: string;
}

export interface PolicyEvaluation {
  verdict: "pass" | "warn" | "changes_recommended" | string;
  advisory_only: boolean;
  policy?: RepositoryPolicy;
  violations: PolicyViolation[];
}

export interface RepositoryItem {
  id: number;
  owner: string;
  name: string;
  full_name: string;
  default_branch: string;
  description: string | null;
  html_url: string;
  is_private: boolean;
  webhook_enabled: boolean;
  auto_review: boolean;
  policy?: RepositoryPolicy;
  review_count: number;
  open_findings: number;
  avg_security_score: number | null;
  last_reviewed_at: string | null;
  created_at: string | null;
}

export interface TaintFlow {
  source: string;
  source_line: number;
  sink: string;
  sink_line: number;
  path: string[];
}

export interface FindingItem {
  id: number;
  review_id: number;
  repository: string | null;
  rule_id: string;
  severity: Severity;
  category: string;
  title: string;
  message: string;
  recommendation: string;
  suggested_test?: string | null;
  filename: string;
  line_number: number;
  diff_position_valid?: boolean;
  code: string;
  evidence: string | null;
  cwe_id: string | null;
  cwe_name: string | null;
  owasp_category: string | null;
  confidence: string;
  confidence_score: number;
  risk_score: number;
  source: string;
  fingerprint: string;
  is_test_file: boolean;
  taint_flow: TaintFlow | null;
  status: FindingStatus;
  feedback_note?: string | null;
  created_at: string | null;
  review?: ReviewSummary;
}

export interface AIRecommendation {
  id?: number;
  title: string;
  severity: Severity;
  category: string;
  filename: string | null;
  line_number: number | null;
  explanation: string;
  suggested_fix: string;
  recommended_tests: string[];
  confidence: string;
}

export interface AIMissingTest {
  area: string;
  test_description: string;
  priority: "High" | "Medium" | "Low";
}

export interface AIReviewSummary {
  status: string;
  provider?: string | null;
  model: string | null;
  tokens_input?: number;
  tokens_output?: number;
  estimated_cost_usd?: number;
  summary: string | null;
  risk_level: string | null;
  prompt_injection_detected: boolean;
  prompt_injection_indicators?: string[];
  missing_tests: AIMissingTest[];
  maintainability_notes: string[];
  security_highlights: string[];
  recommendations: AIRecommendation[];
}

export interface ReviewDraftSummary {
  event: string;
  body: string;
  inline_comments_count: number;
  summary_only_count: number;
  check_run_conclusion: string;
  advisory_only: boolean;
  human_approval_required: boolean;
}

export interface ReviewSummary {
  id: number;
  repository_id: number | null;
  repository: string;
  pull_number: number;
  review_type: string;
  pr_title: string | null;
  pr_state: string | null;
  pr_url: string | null;
  pr_author: string | null;
  base_branch: string | null;
  head_branch: string | null;
  head_sha: string | null;
  status: string;
  files_changed: number;
  total_additions: number;
  total_deletions: number;
  total_findings: number;
  severity_counts: Record<string, number>;
  suppressed_count: number;
  security_score: number;
  risk_score_max: number;
  duration_ms?: number;
  ai_status: string;
  ai_provider?: string | null;
  ai_model: string | null;
  ai_tokens_input?: number;
  ai_tokens_output?: number;
  ai_estimated_cost_usd?: number;
  ai_risk_level: string | null;
  prompt_injection_detected: boolean;
  prompt_injection_indicators?: string[];
  policy_verdict?: string;
  policy_violations?: PolicyViolation[];
  created_at: string | null;
}

export interface ReviewDetail extends ReviewSummary {
  findings: FindingItem[];
  ai_review: AIReviewSummary;
  policy?: PolicyEvaluation;
  review_draft?: ReviewDraftSummary;
}

export interface RuleMetadata {
  rule_id: string;
  category: string;
  severity: Severity;
  title: string;
  message: string;
  recommendation: string;
  cwe_id: string | null;
  cwe_name: string | null;
  owasp_category: string | null;
  confidence: string;
  languages: string[];
  tags: string[];
  enabled: boolean;
}

export interface ReviewJobItem {
  id: number;
  delivery_id: string | null;
  repository: string;
  pull_number: number;
  action: string | null;
  status: "queued" | "running" | "completed" | "failed" | "skipped" | string;
  attempts: number;
  max_attempts: number;
  include_ai: boolean;
  error_message: string | null;
  review_id: number | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string | null;
}

export interface AnalyticsResponse {
  totals: {
    repositories: number;
    reviews: number;
    findings: number;
    open_findings: number;
    resolved_findings: number;
    false_positive_findings?: number;
    false_positive_rate?: number;
    ai_recommendations: number;
    rules_active: number;
    avg_security_score: number;
    avg_review_duration_ms?: number;
    total_ai_tokens?: number;
    total_ai_cost_usd?: number;
    prompt_injection_events?: number;
  };
  queue_summary?: Record<string, number>;
  fix_first_priority?: FindingItem[];
  severity_distribution: Record<string, number>;
  status_distribution: Record<string, number>;
  category_distribution: Record<string, number>;
  source_distribution: Record<string, number>;
  top_rules: Array<{ rule_id: string; count: number }>;
  top_cwes: Array<{ cwe_id: string; count: number }>;
  trend: Array<{
    date: string;
    reviews: number;
    findings: number;
    avg_security_score: number;
  }>;
  repository_breakdown: Array<{
    repository: string;
    reviews: number;
    avg_security_score: number;
  }>;
}

export interface SettingsStatus {
  app_name: string;
  version: string;
  environment: string;
  github_token_configured: boolean;
  github_webhook_secret_configured: boolean;
  llm_provider?: string;
  active_llm_provider?: string;
  gemini_configured: boolean;
  gemini_model: string;
  openai_compatible_configured?: boolean;
  openai_model?: string;
  openai_base_url?: string;
  ai_review_enabled: boolean;
  auto_post_github_comments: boolean;
  webhook_auto_enqueue?: boolean;
  database_dialect: string;
  rate_limit_enabled: boolean;
  cors_origins: string[];
}

export interface PromptInjectionBenchmarkResult {
  total_cases: number;
  passed: number;
  failed: number;
  detection_rate: number;
  results: Array<{
    id: string;
    vector: string;
    expected: string;
    actual: string;
    passed: boolean;
    indicators: string[];
  }>;
}

export interface AuditLogEntry {
  id: number;
  actor_email: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  details: Record<string, unknown> | null;
  ip_address: string | null;
  created_at: string | null;
}

export interface GitHubPullRequestItem {
  number: number;
  title: string;
  state: string;
  html_url: string;
  user: string | null;
  base_branch: string | null;
  head_branch: string | null;
  created_at: string | null;
  updated_at: string | null;
}
