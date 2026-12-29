"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useEffect, useState } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  Download,
  ExternalLink,
  FlaskConical,
  GitBranch,
  MessageSquareText,
  Send,
  ShieldCheck,
  Sparkles,
  ThumbsDown,
  Waypoints,
} from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { ScoreRing } from "@/components/ScoreRing";
import { SeverityBadge, StatusBadge } from "@/components/SeverityBadge";
import { api, ApiError } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import type { FindingStatus, ReviewDetail } from "@/lib/types";

function PolicyBadge({ verdict }: { verdict: string }) {
  const v = verdict.toLowerCase();
  if (v === "changes_recommended") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/40 bg-rose-500/10 px-2.5 py-0.5 text-xs font-medium text-rose-300">
        <AlertTriangle className="h-3 w-3" />
        Changes Recommended (Advisory)
      </span>
    );
  }
  if (v === "warn") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/40 bg-amber-500/10 px-2.5 py-0.5 text-xs font-medium text-amber-300">
        <AlertTriangle className="h-3 w-3" />
        Policy Warning
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-300">
      <ShieldCheck className="h-3 w-3" />
      Policy Pass
    </span>
  );
}

export default function ReviewDetailPage() {
  const params = useParams<{ id: string }>();
  const { user } = useAuth();
  const [review, setReview] = useState<ReviewDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [showDraft, setShowDraft] = useState(false);
  const [copied, setCopied] = useState(false);
  const [publishing, setPublishing] = useState(false);

  useEffect(() => {
    if (!params?.id) return;
    api
      .get<ReviewDetail>(`/api/reviews/${params.id}`)
      .then((res) => setReview(res))
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load review."))
      .finally(() => setLoading(false));
  }, [params?.id]);

  async function updateFindingStatus(findingId: number, nextStatus: FindingStatus) {
    setError(null);
    try {
      await api.patch(`/api/findings/${findingId}`, { status: nextStatus });
      setReview((prev) =>
        prev
          ? {
              ...prev,
              findings: prev.findings.map((f) =>
                f.id === findingId ? { ...f, status: nextStatus } : f
              ),
            }
          : prev
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not update finding status.");
    }
  }

  async function handleCopyDraft() {
    if (!review?.review_draft?.body) return;
    try {
      await navigator.clipboard.writeText(review.review_draft.body);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setError("Clipboard copy failed in this browser context.");
    }
  }

  async function handleExportJson() {
    if (!review) return;
    try {
      const data = await api.get<Record<string, unknown>>(
        `/api/reviews/${review.id}/export`
      );
      const blob = new Blob([JSON.stringify(data, null, 2)], {
        type: "application/json",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `pr-sentinel-review-${review.id}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to export JSON.");
    }
  }

  async function handlePublishComment() {
    if (!review) return;
    setError(null);
    setActionMsg(null);
    setPublishing(true);
    try {
      const res = await api.post<{
        published: boolean;
        inline_comments_posted: number;
        github_review_url?: string | null;
      }>(`/api/reviews/${review.id}/publish`, {
        confirm_advisory_comment: true,
      });
      setActionMsg(
        `Advisory COMMENT review posted to GitHub (${res.inline_comments_posted} inline comment(s)).${
          res.github_review_url ? ` URL: ${res.github_review_url}` : ""
        }`
      );
    } catch (err) {
      setError(
        err instanceof ApiError
          ? err.message
          : "Sign in and configure GITHUB_TOKEN to post advisory comments."
      );
    } finally {
      setPublishing(false);
    }
  }

  const totalTokens =
    (review?.ai_tokens_input ?? 0) + (review?.ai_tokens_output ?? 0);

  return (
    <AppShell>
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <Link
            href="/reviews"
            className="inline-flex items-center gap-1.5 text-xs text-ink-muted hover:text-ink"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Back to reviews
          </Link>
          {review && (
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handleExportJson}
                className="btn-secondary text-xs"
              >
                <Download className="h-3.5 w-3.5" />
                Export Standard JSON
              </button>
              <button
                type="button"
                onClick={() => setShowDraft((v) => !v)}
                className="btn-secondary text-xs"
              >
                <MessageSquareText className="h-3.5 w-3.5" />
                {showDraft ? "Hide GitHub Draft" : "GitHub Review Draft"}
              </button>
            </div>
          )}
        </div>

        {actionMsg && (
          <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-300">
            {actionMsg}
          </div>
        )}

        {loading ? (
          <div className="card h-48 animate-pulse" />
        ) : error && !review ? (
          <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-4 text-sm text-rose-300">
            {error}
          </div>
        ) : !review ? (
          <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-4 text-sm text-rose-300">
            Review not found.
          </div>
        ) : (
          <>
            {error && (
              <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-300">
                {error}
              </div>
            )}

            <div className="card flex flex-col gap-6 p-6 md:flex-row md:items-center md:justify-between">
              <div className="space-y-2.5">
                <div className="flex flex-wrap items-center gap-2 text-xs text-ink-muted">
                  <span className="rounded-md bg-canvas px-2 py-0.5 font-mono">
                    {review.review_type}
                  </span>
                  {review.pr_state && (
                    <span className="rounded-md bg-canvas px-2 py-0.5 capitalize">
                      {review.pr_state}
                    </span>
                  )}
                  <PolicyBadge verdict={review.policy?.verdict || review.policy_verdict || "pass"} />
                  {review.created_at && (
                    <span>{new Date(review.created_at).toLocaleString()}</span>
                  )}
                </div>
                <h1 className="text-2xl font-semibold tracking-tight text-ink">
                  {review.repository}
                  {review.pull_number > 0 ? ` #${review.pull_number}` : ""}
                </h1>
                <p className="text-sm text-ink-muted">
                  {review.pr_title || "Security analysis report"}
                </p>
                <div className="flex flex-wrap items-center gap-4 pt-1 text-xs text-ink-muted">
                  {review.head_branch && review.base_branch && (
                    <span className="inline-flex items-center gap-1 font-mono">
                      <GitBranch className="h-3.5 w-3.5" />
                      {review.head_branch} → {review.base_branch}
                    </span>
                  )}
                  <span>{review.files_changed} file(s)</span>
                  <span className="font-mono text-emerald-400">
                    +{review.total_additions}
                  </span>
                  <span className="font-mono text-rose-400">
                    -{review.total_deletions}
                  </span>
                  <span className="inline-flex items-center gap-1 font-mono">
                    <Clock className="h-3.5 w-3.5" />
                    {review.duration_ms ?? 0} ms
                  </span>
                  {totalTokens > 0 && (
                    <span className="font-mono text-cyan">
                      {totalTokens.toLocaleString()} tok · $
                      {(review.ai_estimated_cost_usd ?? 0).toFixed(4)}
                    </span>
                  )}
                  {review.pr_url && (
                    <a
                      href={review.pr_url}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 text-accent hover:underline"
                    >
                      View on GitHub <ExternalLink className="h-3 w-3" />
                    </a>
                  )}
                </div>
              </div>
              <ScoreRing score={review.security_score} size={124} />
            </div>

            {review.prompt_injection_detected && (
              <div className="flex items-start gap-3 rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 text-sm text-amber-200">
                <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-400" />
                <div className="space-y-1.5">
                  <div className="font-semibold">
                    Prompt-injection pattern detected in untrusted PR input
                  </div>
                  <p className="text-xs text-amber-200/80">
                    PR Sentinel AI wrapped all code inside randomized nonce delimiters and treated suspicious directives strictly as inert data.
                  </p>
                  {(review.prompt_injection_indicators?.length ?? 0) > 0 && (
                    <div className="flex flex-wrap gap-1.5 pt-1">
                      {review.prompt_injection_indicators?.map((tag) => (
                        <span
                          key={tag}
                          className="rounded border border-amber-500/40 bg-canvas/80 px-2 py-0.5 font-mono text-[11px] text-amber-300"
                        >
                          {tag}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )}

            {review.policy && review.policy.violations.length > 0 && (
              <section className="card p-5 space-y-2.5">
                <div className="flex items-center justify-between">
                  <h2 className="text-xs font-semibold uppercase tracking-wider text-ink-muted">
                    Advisory Policy Evaluation
                  </h2>
                  <span className="text-[11px] text-ink-muted">
                    Human reviewers retain final merge authority
                  </span>
                </div>
                <ul className="space-y-1.5 text-xs">
                  {review.policy.violations.map((v, i) => (
                    <li
                      key={`${v.rule}-${i}`}
                      className="flex items-center justify-between rounded-md bg-canvas/60 px-3 py-2 text-ink-muted"
                    >
                      <span>{v.message}</span>
                      <span className="font-mono text-[10px] uppercase text-ink-muted">
                        {v.level}
                      </span>
                    </li>
                  ))}
                </ul>
              </section>
            )}

            {showDraft && review.review_draft && (
              <section className="card p-6 space-y-4 border-accent/30">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h2 className="text-sm font-semibold text-ink">
                      GitHub Review Comment Draft (event: COMMENT)
                    </h2>
                    <p className="text-xs text-ink-muted">
                      {review.review_draft.inline_comments_count} diff-validated inline comment(s) ·{" "}
                      {review.review_draft.summary_only_count} summary-only · Check conclusion:{" "}
                      <span className="font-mono text-ink">
                        {review.review_draft.check_run_conclusion}
                      </span>
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={handleCopyDraft}
                      className="btn-secondary text-xs"
                    >
                      {copied ? (
                        <>
                          <Check className="h-3.5 w-3.5 text-emerald-400" />
                          Copied
                        </>
                      ) : (
                        <>
                          <Copy className="h-3.5 w-3.5" />
                          Copy Markdown
                        </>
                      )}
                    </button>
                    {review.review_type === "pull_request" && review.pull_number > 0 && (
                      <button
                        type="button"
                        disabled={!user || publishing}
                        onClick={handlePublishComment}
                        title={
                          user
                            ? "Post advisory COMMENT review (never approves or merges)"
                            : "Sign in to post advisory comments"
                        }
                        className="btn-primary text-xs"
                      >
                        <Send className="h-3.5 w-3.5" />
                        {publishing ? "Posting..." : "Post Advisory Comment"}
                      </button>
                    )}
                  </div>
                </div>
                <pre className="max-h-72 overflow-auto rounded-lg border border-borderline bg-canvas p-4 font-mono text-xs text-ink-muted whitespace-pre-wrap">
                  {review.review_draft.body}
                </pre>
                <p className="text-[11px] text-ink-muted">
                  Safety guarantee: PR Sentinel AI strictly posts{" "}
                  <span className="font-mono text-ink">event=&quot;COMMENT&quot;</span> and never automatically approves or merges pull requests.
                </p>
              </section>
            )}

            <section className="card p-6 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Sparkles className="h-4 w-4 text-amber-400" />
                  <h2 className="text-sm font-semibold text-ink">
                    AI Review Recommendations
                  </h2>
                </div>
                <span className="rounded-md border border-borderline bg-canvas px-2 py-0.5 text-xs capitalize text-ink-muted">
                  {review.ai_review.provider ? `${review.ai_review.provider} · ` : ""}
                  Status: {review.ai_review.status}
                  {review.ai_review.model ? ` · ${review.ai_review.model}` : ""}
                </span>
              </div>

              {review.ai_review.summary ? (
                <div className="space-y-4">
                  <p className="text-sm leading-relaxed text-ink-muted">
                    {review.ai_review.summary}
                  </p>
                  {review.ai_review.recommendations.length > 0 && (
                    <div className="space-y-3">
                      {review.ai_review.recommendations.map((rec, idx) => (
                        <div
                          key={rec.id ?? idx}
                          className="rounded-lg border border-borderline bg-canvas/60 p-4 space-y-2"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="text-sm font-medium text-ink">
                              {rec.title}
                            </div>
                            <SeverityBadge severity={rec.severity} />
                          </div>
                          <p className="text-xs leading-relaxed text-ink-muted">
                            {rec.explanation}
                          </p>
                          {rec.suggested_fix && (
                            <pre className="overflow-x-auto rounded-md border border-borderline bg-surface p-3 font-mono text-xs text-emerald-300">
                              {rec.suggested_fix}
                            </pre>
                          )}
                          {rec.recommended_tests?.length > 0 && (
                            <div className="text-[11px] text-cyan">
                              <span className="font-semibold">Suggested tests:</span>{" "}
                              {rec.recommended_tests.join(" · ")}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                  {review.ai_review.missing_tests.length > 0 && (
                    <div>
                      <h3 className="text-xs font-semibold uppercase tracking-wider text-ink-muted">
                        Recommended Missing Tests
                      </h3>
                      <ul className="mt-2 space-y-1.5 text-xs text-ink-muted">
                        {review.ai_review.missing_tests.map((t, i) => (
                          <li key={i} className="rounded-md bg-canvas/60 px-3 py-2">
                            <span className="font-medium text-ink">{t.area}:</span>{" "}
                            {t.test_description}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              ) : (
                <p className="text-xs text-ink-muted">
                  AI analysis was {review.ai_review.status}. Static SAST, Python AST, taint analysis, and test recommendations below remain fully active.
                </p>
              )}
            </section>

            <section className="card overflow-hidden">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-borderline px-6 py-4">
                <h2 className="text-sm font-semibold text-ink">
                  Security & Quality Findings ({review.findings.length})
                </h2>
                <span className="text-xs text-ink-muted">
                  Ordered by fix-first risk score
                </span>
              </div>
              {review.findings.length === 0 ? (
                <div className="p-10 text-center text-sm text-emerald-300">
                  No issues detected by active rules, AST, or taint analyzers.
                </div>
              ) : (
                <div className="divide-y divide-borderline">
                  {review.findings.map((f, idx) => (
                    <div key={f.id} className="space-y-3 p-5">
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono text-[11px] text-ink-muted">
                              #{idx + 1}
                            </span>
                            <SeverityBadge severity={f.severity} />
                            <span className="font-mono text-xs font-semibold text-cyan">
                              {f.rule_id}
                            </span>
                            {f.cwe_id && (
                              <span className="rounded bg-canvas px-1.5 py-0.5 font-mono text-[11px] text-ink-muted">
                                {f.cwe_id}
                              </span>
                            )}
                            <span className="rounded bg-canvas px-1.5 py-0.5 text-[11px] text-ink-muted">
                              {f.source}
                            </span>
                            {f.diff_position_valid !== undefined && (
                              <span
                                className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
                                  f.diff_position_valid
                                    ? "bg-emerald-500/10 text-emerald-300"
                                    : "bg-slate-700/40 text-ink-muted"
                                }`}
                              >
                                {f.diff_position_valid ? "inline-ready" : "summary-only"}
                              </span>
                            )}
                            <StatusBadge status={f.status} />
                          </div>
                          <Link
                            href={`/findings/${f.id}`}
                            className="block text-sm font-semibold text-ink hover:text-accent"
                          >
                            {f.title}
                          </Link>
                          <div className="font-mono text-xs text-ink-muted">
                            {f.filename}:{f.line_number} · confidence{" "}
                            {Math.round(f.confidence_score * 100)}%
                          </div>
                        </div>
                        <div className="flex items-center gap-3">
                          <div className="flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() =>
                                updateFindingStatus(
                                  f.id,
                                  f.status === "resolved" ? "open" : "resolved"
                                )
                              }
                              className="inline-flex items-center gap-1 rounded-md border border-borderline bg-canvas px-2 py-1 text-[11px] text-ink-muted hover:border-emerald-500/50 hover:text-emerald-300"
                              title="Mark resolved"
                            >
                              <CheckCircle2 className="h-3 w-3" />
                              {f.status === "resolved" ? "Reopen" : "Resolve"}
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                updateFindingStatus(
                                  f.id,
                                  f.status === "false_positive"
                                    ? "open"
                                    : "false_positive"
                                )
                              }
                              className="inline-flex items-center gap-1 rounded-md border border-borderline bg-canvas px-2 py-1 text-[11px] text-ink-muted hover:border-amber-500/50 hover:text-amber-300"
                              title="Mark false positive"
                            >
                              <ThumbsDown className="h-3 w-3" />
                              FP
                            </button>
                          </div>
                          <div className="text-right">
                            <div className="font-mono text-sm font-semibold text-ink">
                              {f.risk_score.toFixed(1)}
                            </div>
                            <div className="text-[10px] uppercase tracking-wider text-ink-muted">
                              Risk
                            </div>
                          </div>
                        </div>
                      </div>

                      <p className="text-xs leading-relaxed text-ink-muted">
                        {f.message}
                      </p>

                      {f.code && (
                        <pre className="overflow-x-auto rounded-lg border border-borderline bg-canvas p-3 font-mono text-xs text-rose-200">
                          {f.code}
                        </pre>
                      )}

                      {f.taint_flow && (
                        <div className="flex flex-wrap items-center gap-1.5 rounded-lg border border-cyan/25 bg-cyan/5 px-3 py-2 text-xs text-cyan">
                          <Waypoints className="h-3.5 w-3.5 shrink-0" />
                          <span className="font-medium">Taint Flow:</span>
                          <span className="font-mono">
                            {f.taint_flow.path.join(" → ")}
                          </span>
                        </div>
                      )}

                      <div className="grid gap-2 md:grid-cols-2">
                        <div className="rounded-lg bg-surface-elevated px-3 py-2 text-xs text-ink-muted">
                          <span className="font-medium text-emerald-300">
                            Suggested fix:{" "}
                          </span>
                          {f.recommendation}
                        </div>
                        {f.suggested_test && (
                          <div className="rounded-lg border border-cyan/20 bg-cyan/5 px-3 py-2 text-xs text-ink-muted">
                            <span className="inline-flex items-center gap-1 font-medium text-cyan">
                              <FlaskConical className="h-3 w-3" />
                              Suggested test:
                            </span>{" "}
                            {f.suggested_test}
                          </div>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>
          </>
        )}
      </div>
    </AppShell>
  );
}
