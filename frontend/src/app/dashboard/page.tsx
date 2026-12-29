"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import {
  ArrowRight,
  FolderGit2,
  GitPullRequest,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { ScoreRing } from "@/components/ScoreRing";
import { SeverityBadge } from "@/components/SeverityBadge";
import { api } from "@/lib/api";
import type { AnalyticsResponse, ReviewSummary } from "@/lib/types";

export default function DashboardPage() {
  const [analytics, setAnalytics] = useState<AnalyticsResponse | null>(null);
  const [reviews, setReviews] = useState<ReviewSummary[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    Promise.all([
      api.get<AnalyticsResponse>("/api/analytics"),
      api.get<{ reviews: ReviewSummary[] }>("/api/reviews?limit=8"),
    ])
      .then(([analyticsData, reviewData]) => {
        setAnalytics(analyticsData);
        setReviews(reviewData.reviews);
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load dashboard."))
      .finally(() => setLoading(false));
  }, []);

  const sev = analytics?.severity_distribution ?? {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
  };
  const maxSev = Math.max(1, ...Object.values(sev));

  return (
    <AppShell>
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-2xl font-semibold tracking-tight text-ink">
              Security Overview
            </h1>
            <p className="mt-1 text-sm text-ink-muted">
              Live metrics from persisted pull request reviews and code scans.
            </p>
          </div>
          <Link href="/reviews" className="btn-primary">
            New Review / Scan
            <ArrowRight className="h-4 w-4" />
          </Link>
        </div>

        {error && (
          <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-4 text-sm text-rose-300">
            {error}
          </div>
        )}

        {loading ? (
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {[1, 2, 3, 4].map((i) => (
              <div key={i} className="card h-28 animate-pulse bg-surface/60" />
            ))}
          </div>
        ) : (
          <>
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <div className="card p-5">
                <div className="flex items-center justify-between text-ink-muted">
                  <span className="text-xs font-medium">Tracked Repositories</span>
                  <FolderGit2 className="h-4 w-4 text-cyan" />
                </div>
                <div className="mt-3 text-3xl font-semibold text-ink">
                  {analytics?.totals.repositories ?? 0}
                </div>
              </div>
              <div className="card p-5">
                <div className="flex items-center justify-between text-ink-muted">
                  <span className="text-xs font-medium">Total Reviews</span>
                  <GitPullRequest className="h-4 w-4 text-accent" />
                </div>
                <div className="mt-3 text-3xl font-semibold text-ink">
                  {analytics?.totals.reviews ?? 0}
                </div>
              </div>
              <div className="card p-5">
                <div className="flex items-center justify-between text-ink-muted">
                  <span className="text-xs font-medium">Open Findings</span>
                  <ShieldAlert className="h-4 w-4 text-rose-400" />
                </div>
                <div className="mt-3 text-3xl font-semibold text-ink">
                  {analytics?.totals.open_findings ?? 0}
                </div>
              </div>
              <div className="card p-5">
                <div className="flex items-center justify-between text-ink-muted">
                  <span className="text-xs font-medium">AI Recommendations</span>
                  <Sparkles className="h-4 w-4 text-amber-400" />
                </div>
                <div className="mt-3 text-3xl font-semibold text-ink">
                  {analytics?.totals.ai_recommendations ?? 0}
                </div>
              </div>
            </div>

            <div className="grid gap-6 lg:grid-cols-3">
              <div className="card flex items-center justify-center p-6">
                <ScoreRing
                  score={analytics?.totals.avg_security_score ?? 100}
                  size={156}
                  label="Average PR Security Score"
                />
              </div>

              <div className="card p-6 lg:col-span-2">
                <h2 className="text-sm font-semibold text-ink">
                  Findings by Severity
                </h2>
                <div className="mt-5 space-y-4">
                  {[
                    { key: "Critical", bar: "bg-rose-500" },
                    { key: "High", bar: "bg-orange-500" },
                    { key: "Medium", bar: "bg-amber-500" },
                    { key: "Low", bar: "bg-sky-500" },
                  ].map(({ key, bar }) => {
                    const count = sev[key] ?? 0;
                    const pct = Math.round((count / maxSev) * 100);
                    return (
                      <div key={key} className="space-y-1.5">
                        <div className="flex items-center justify-between text-xs">
                          <SeverityBadge severity={key} />
                          <span className="font-mono text-ink-muted">
                            {count}
                          </span>
                        </div>
                        <div className="h-2 w-full overflow-hidden rounded-full bg-canvas">
                          <div
                            className={`h-full rounded-full ${bar} transition-all duration-300`}
                            style={{ width: `${count > 0 ? Math.max(4, pct) : 0}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>

            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <div className="card p-4">
                <div className="text-[11px] text-ink-muted">False-Positive Rate</div>
                <div className="mt-1 font-mono text-xl font-semibold text-ink">
                  {analytics?.totals.false_positive_rate ?? 0}%
                </div>
              </div>
              <div className="card p-4">
                <div className="text-[11px] text-ink-muted">Avg Review Latency</div>
                <div className="mt-1 font-mono text-xl font-semibold text-cyan">
                  {Math.round(analytics?.totals.avg_review_duration_ms ?? 0)} ms
                </div>
              </div>
              <div className="card p-4">
                <div className="text-[11px] text-ink-muted">Prompt-Injection Alerts</div>
                <div className="mt-1 font-mono text-xl font-semibold text-amber-400">
                  {analytics?.totals.prompt_injection_events ?? 0}
                </div>
              </div>
              <div className="card p-4">
                <div className="text-[11px] text-ink-muted">Estimated AI Cost</div>
                <div className="mt-1 font-mono text-xl font-semibold text-emerald-400">
                  ${(analytics?.totals.total_ai_cost_usd ?? 0).toFixed(4)}
                </div>
                <div className="mt-0.5 text-[10px] font-mono text-ink-muted">
                  {(analytics?.totals.total_ai_tokens ?? 0).toLocaleString()} tokens
                </div>
              </div>
            </div>

            {(analytics?.fix_first_priority?.length ?? 0) > 0 && (
              <div className="card overflow-hidden">
                <div className="flex items-center justify-between border-b border-borderline px-6 py-4">
                  <h2 className="text-sm font-semibold text-ink">
                    Fix-First Priority Queue
                  </h2>
                  <Link href="/findings" className="text-xs text-accent hover:underline">
                    Explore all findings
                  </Link>
                </div>
                <div className="divide-y divide-borderline">
                  {analytics?.fix_first_priority?.map((item) => (
                    <Link
                      key={item.id}
                      href={`/findings/${item.id}`}
                      className="flex flex-wrap items-center justify-between gap-3 px-6 py-3.5 hover:bg-surface-elevated transition-colors"
                    >
                      <div className="min-w-0 space-y-0.5">
                        <div className="flex items-center gap-2">
                          <SeverityBadge severity={item.severity} />
                          <span className="font-mono text-xs text-cyan">
                            {item.rule_id}
                          </span>
                          <span className="truncate text-sm font-medium text-ink">
                            {item.title}
                          </span>
                        </div>
                        <div className="font-mono text-[11px] text-ink-muted">
                          {item.repository} · {item.filename}:{item.line_number}
                        </div>
                      </div>
                      <div className="font-mono text-sm font-semibold text-ink">
                        {item.risk_score.toFixed(1)}
                        <span className="ml-1 text-[10px] font-normal text-ink-muted">
                          /10
                        </span>
                      </div>
                    </Link>
                  ))}
                </div>
              </div>
            )}

            <div className="card overflow-hidden">
              <div className="flex items-center justify-between border-b border-borderline px-6 py-4">
                <h2 className="text-sm font-semibold text-ink">Recent Reviews</h2>
                <Link
                  href="/reviews"
                  className="text-xs font-medium text-accent hover:underline"
                >
                  View all
                </Link>
              </div>
              {reviews.length === 0 ? (
                <div className="px-6 py-12 text-center text-sm text-ink-muted">
                  No reviews recorded yet. Run a{" "}
                  <Link href="/reviews" className="text-accent hover:underline">
                    pull request review or code scan
                  </Link>{" "}
                  to populate your dashboard.
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead className="border-b border-borderline bg-canvas/50 text-xs text-ink-muted">
                      <tr>
                        <th className="px-6 py-3 font-medium">Target</th>
                        <th className="px-4 py-3 font-medium">Type</th>
                        <th className="px-4 py-3 font-medium">Score</th>
                        <th className="px-4 py-3 font-medium">Findings</th>
                        <th className="px-4 py-3 font-medium">AI</th>
                        <th className="px-6 py-3 text-right font-medium">Date</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-borderline">
                      {reviews.map((r) => (
                        <tr
                          key={r.id}
                          className="transition-colors hover:bg-surface-elevated"
                        >
                          <td className="px-6 py-3">
                            <Link
                              href={`/reviews/${r.id}`}
                              className="font-medium text-ink hover:text-accent"
                            >
                              {r.repository}
                              {r.pull_number > 0 ? ` #${r.pull_number}` : ""}
                            </Link>
                            {r.pr_title && (
                              <div className="truncate text-xs text-ink-muted max-w-xs">
                                {r.pr_title}
                              </div>
                            )}
                          </td>
                          <td className="px-4 py-3 text-xs capitalize text-ink-muted">
                            {r.review_type.replace("_", " ")}
                          </td>
                          <td className="px-4 py-3 font-mono text-xs text-ink">
                            {r.security_score}
                          </td>
                          <td className="px-4 py-3 font-mono text-xs text-ink-muted">
                            {r.total_findings}
                          </td>
                          <td className="px-4 py-3 text-xs capitalize text-ink-muted">
                            {r.ai_status}
                          </td>
                          <td className="px-6 py-3 text-right text-xs text-ink-muted">
                            {r.created_at
                              ? new Date(r.created_at).toLocaleDateString()
                              : "—"}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </>
        )}
      </div>
    </AppShell>
  );
}
