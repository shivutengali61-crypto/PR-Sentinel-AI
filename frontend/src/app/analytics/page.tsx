"use client";

import { useEffect, useState } from "react";
import { AppShell } from "@/components/AppShell";
import { api } from "@/lib/api";
import type { AnalyticsResponse } from "@/lib/types";

function HorizontalBarList({
  title,
  items,
  colorClass = "bg-accent",
}: {
  title: string;
  items: Array<{ label: string; value: number }>;
  colorClass?: string;
}) {
  const max = Math.max(1, ...items.map((i) => i.value));
  return (
    <div className="card p-6 space-y-4">
      <h2 className="text-sm font-semibold text-ink">{title}</h2>
      {items.length === 0 ? (
        <p className="text-xs text-ink-muted">No data recorded yet.</p>
      ) : (
        <div className="space-y-3">
          {items.map((item) => (
            <div key={item.label} className="space-y-1">
              <div className="flex items-center justify-between text-xs">
                <span className="font-mono text-ink">{item.label}</span>
                <span className="font-mono text-ink-muted">{item.value}</span>
              </div>
              <div className="h-2 w-full overflow-hidden rounded-full bg-canvas">
                <div
                  className={`h-full rounded-full ${colorClass}`}
                  style={{ width: `${Math.max(4, Math.round((item.value / max) * 100))}%` }}
                />
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export default function AnalyticsPage() {
  const [data, setData] = useState<AnalyticsResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .get<AnalyticsResponse>("/api/analytics")
      .then((res) => setData(res))
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load analytics."));
  }, []);

  const maxTrend = Math.max(1, ...(data?.trend.map((t) => Math.max(t.reviews, t.findings)) ?? [1]));

  return (
    <AppShell>
      <div className="space-y-6">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-ink">
            Security & Review Analytics
          </h1>
          <p className="mt-1 text-sm text-ink-muted">
            Quality trends, false-positive rate, review latency, AI cost tracking, rule hotspots, and async queue health.
          </p>
        </div>

        {error && (
          <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-4 text-sm text-rose-300">
            {error}
          </div>
        )}

        {!data ? (
          <div className="card h-56 animate-pulse" />
        ) : (
          <>
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <div className="card p-5">
                <div className="text-xs text-ink-muted">Total Findings</div>
                <div className="mt-2 font-mono text-2xl font-semibold text-ink">
                  {data.totals.findings}
                </div>
                <div className="mt-1 text-[11px] text-emerald-400">
                  {data.totals.resolved_findings} resolved
                </div>
              </div>
              <div className="card p-5">
                <div className="text-xs text-ink-muted">False-Positive Rate</div>
                <div className="mt-2 font-mono text-2xl font-semibold text-amber-400">
                  {data.totals.false_positive_rate ?? 0}%
                </div>
                <div className="mt-1 text-[11px] text-ink-muted">
                  {data.totals.false_positive_findings ?? 0} marked FP
                </div>
              </div>
              <div className="card p-5">
                <div className="text-xs text-ink-muted">Avg Review Latency</div>
                <div className="mt-2 font-mono text-2xl font-semibold text-cyan">
                  {Math.round(data.totals.avg_review_duration_ms ?? 0)} ms
                </div>
                <div className="mt-1 text-[11px] text-ink-muted">
                  {data.totals.prompt_injection_events ?? 0} injection alert(s)
                </div>
              </div>
              <div className="card p-5">
                <div className="text-xs text-ink-muted">AI Token & Cost Usage</div>
                <div className="mt-2 font-mono text-2xl font-semibold text-emerald-400">
                  ${(data.totals.total_ai_cost_usd ?? 0).toFixed(4)}
                </div>
                <div className="mt-1 text-[11px] font-mono text-ink-muted">
                  {(data.totals.total_ai_tokens ?? 0).toLocaleString()} tokens
                </div>
              </div>
            </div>

            {data.trend.length > 0 && (
              <div className="card p-6 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h2 className="text-sm font-semibold text-ink">
                    Review & Finding Volume Trend
                  </h2>
                  <div className="flex items-center gap-4 text-[11px] text-ink-muted">
                    <span className="inline-flex items-center gap-1.5">
                      <span className="h-2.5 w-2.5 rounded-sm bg-accent" /> Reviews
                    </span>
                    <span className="inline-flex items-center gap-1.5">
                      <span className="h-2.5 w-2.5 rounded-sm bg-rose-500" /> Findings
                    </span>
                  </div>
                </div>
                <div className="flex items-end gap-3 overflow-x-auto pb-2 pt-4">
                  {data.trend.map((point) => (
                    <div key={point.date} className="flex min-w-[60px] flex-col items-center gap-2">
                      <div className="flex h-28 items-end gap-1">
                        <div
                          className="w-4 rounded-t bg-accent/85"
                          style={{
                            height: `${Math.max(6, Math.round((point.reviews / maxTrend) * 100))}%`,
                          }}
                          title={`${point.reviews} reviews`}
                        />
                        <div
                          className="w-4 rounded-t bg-rose-500/85"
                          style={{
                            height: `${point.findings > 0 ? Math.max(6, Math.round((point.findings / maxTrend) * 100)) : 2}%`,
                          }}
                          title={`${point.findings} findings`}
                        />
                      </div>
                      <span className="font-mono text-[10px] text-ink-muted">
                        {point.date.slice(5)}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div className="grid gap-6 lg:grid-cols-2">
              <HorizontalBarList
                title="Top Triggered Rules"
                items={data.top_rules.map((r) => ({ label: r.rule_id, value: r.count }))}
                colorClass="bg-accent"
              />
              <HorizontalBarList
                title="Top CWE Categories"
                items={data.top_cwes.map((c) => ({ label: c.cwe_id, value: c.count }))}
                colorClass="bg-orange-500"
              />
              <HorizontalBarList
                title="Findings by Analyzer Engine"
                items={Object.entries(data.source_distribution).map(([label, value]) => ({
                  label,
                  value,
                }))}
                colorClass="bg-cyan"
              />
              <HorizontalBarList
                title="Webhook Async Job Queue"
                items={Object.entries(data.queue_summary ?? {}).map(([label, value]) => ({
                  label,
                  value,
                }))}
                colorClass="bg-indigo-400"
              />
            </div>

            <div className="card p-6">
              <h2 className="text-sm font-semibold text-ink">
                Repository Security Score Breakdown
              </h2>
              {data.repository_breakdown.length === 0 ? (
                <p className="mt-3 text-xs text-ink-muted">
                  Run reviews to compare security scores across repositories.
                </p>
              ) : (
                <div className="mt-4 overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead className="border-b border-borderline text-xs text-ink-muted">
                      <tr>
                        <th className="py-2 font-medium">Repository</th>
                        <th className="py-2 font-medium">Reviews</th>
                        <th className="py-2 text-right font-medium">Avg Score</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-borderline">
                      {data.repository_breakdown.map((repo) => (
                        <tr key={repo.repository}>
                          <td className="py-2.5 font-mono text-xs text-ink">
                            {repo.repository}
                          </td>
                          <td className="py-2.5 font-mono text-xs text-ink-muted">
                            {repo.reviews}
                          </td>
                          <td className="py-2.5 text-right font-mono text-xs font-semibold text-emerald-400">
                            {repo.avg_security_score}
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
