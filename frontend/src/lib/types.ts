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
  filename: string;
  line_number: number;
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
  model: string | null;
  summary: string | null;
  risk_level: string | null;
  prompt_injection_detected: boolean;
  prompt_injection_indicators?: string[];
  missing_tests: AIMissingTest[];
  maintainability_notes: string[];
  security_highlights: string[];
  recommendations: AIRecommendation[];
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
  ai_status: string;
  ai_model: string | null;
  ai_risk_level: string | null;
  prompt_injection_detected: boolean;
  created_at: string | null;
}

export interface ReviewDetail extends ReviewSummary {
  findings: FindingItem[];
  ai_review: AIReviewSummary;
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

export interface AnalyticsResponse {
  totals: {
    repositories: number;
    reviews: number;
    findings: number;
    open_findings: number;
    resolved_findings: number;
    ai_recommendations: number;
    rules_active: number;
    avg_security_score: number;
  };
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
  gemini_configured: boolean;
  gemini_model: string;
  ai_review_enabled: boolean;
  auto_post_github_comments: boolean;
  database_dialect: string;
  rate_limit_enabled: boolean;
  cors_origins: string[];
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
