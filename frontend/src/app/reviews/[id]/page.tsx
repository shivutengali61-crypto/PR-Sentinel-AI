"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useEffect, useState } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  ExternalLink,
  GitBranch,
  Sparkles,
  Waypoints,
} from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { ScoreRing } from "@/components/ScoreRing";
import { SeverityBadge, StatusBadge } from "@/components/SeverityBadge";
import { api } from "@/lib/api";
import type { ReviewDetail } from "@/lib/types";

export default function ReviewDetailPage() {
  const params = useParams<{ id: string }>();
  const [review, setReview] = useState<ReviewDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    if (!params?.id) return;
    api
      .get<ReviewDetail>(`/api/reviews/${params.id}`)
      .then((res) => setReview(res))
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load review."))
      .finally(() => setLoading(false));
  }, [params?.id]);

  return (
    <AppShell>
      <div className="space-y-6">
        <Link
          href="/reviews"
          className="inline-flex items-center gap-1.5 text-xs text-ink-muted hover:text-ink"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to reviews
        </Link>

        {loading ? (
          <div className="card h-48 animate-pulse" />
        ) : error || !review ? (
          <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-4 text-sm text-rose-300">
            {error || "Review not found."}
          </div>
        ) : (
          <>
            <div className="card flex flex-col gap-6 p-6 md:flex-row md:items-center md:justify-between">
              <div className="space-y-2">
                <div className="flex flex-wrap items-center gap-2 text-xs text-ink-muted">
                  <span className="rounded-md bg-canvas px-2 py-0.5 font-mono">
                    {review.review_type}
                  </span>
                  {review.pr_state && (
                    <span className="rounded-md bg-canvas px-2 py-0.5 capitalize">
                      {review.pr_state}
                    </span>
                  )}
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
                <div>
                  <div className="font-semibold">
                    Prompt-injection pattern detected in untrusted PR input
                  </div>
                  <p className="mt-0.5 text-xs text-amber-200/80">
                    PR Sentinel AI wrapped all code inside nonce-delimited tags and treated suspicious directives as inert text.
                  </p>
                </div>
              </div>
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
                  AI analysis was {review.ai_review.status}. Static SAST, Python AST, and taint findings below remain fully active.
                </p>
              )}
            </section>

            <section className="card overflow-hidden">
              <div className="flex items-center justify-between border-b border-borderline px-6 py-4">
                <h2 className="text-sm font-semibold text-ink">
                  Security & Quality Findings ({review.findings.length})
                </h2>
                <span className="text-xs text-ink-muted">
                  Sorted by risk score
                </span>
              </div>
              {review.findings.length === 0 ? (
                <div className="p-10 text-center text-sm text-emerald-300">
                  No issues detected by active rules, AST, or taint analyzers.
                </div>
              ) : (
                <div className="divide-y divide-borderline">
                  {review.findings.map((f) => (
                    <div key={f.id} className="space-y-3 p-5">
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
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
                            <StatusBadge status={f.status} />
                          </div>
                          <Link
                            href={`/findings/${f.id}`}
                            className="block text-sm font-semibold text-ink hover:text-accent"
                          >
                            {f.title}
                          </Link>
                          <div className="font-mono text-xs text-ink-muted">
                            {f.filename}:{f.line_number}
                          </div>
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

                      <div className="rounded-lg bg-surface-elevated px-3 py-2 text-xs text-ink-muted">
                        <span className="font-medium text-emerald-300">
                          Fix:{" "}
                        </span>
                        {f.recommendation}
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
