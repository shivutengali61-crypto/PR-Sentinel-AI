"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useEffect, useState } from "react";
import { ArrowLeft, Waypoints } from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { SeverityBadge, StatusBadge } from "@/components/SeverityBadge";
import { api } from "@/lib/api";
import type { FindingItem, FindingStatus } from "@/lib/types";

export default function FindingDetailPage() {
  const params = useParams<{ id: string }>();
  const [finding, setFinding] = useState<FindingItem | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!params?.id) return;
    api
      .get<FindingItem>(`/api/findings/${params.id}`)
      .then((res) => setFinding(res))
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load finding."))
      .finally(() => setLoading(false));
  }, [params?.id]);

  async function handleStatusChange(nextStatus: FindingStatus) {
    if (!finding) return;
    try {
      const updated = await api.patch<FindingItem>(`/api/findings/${finding.id}`, {
        status: nextStatus,
      });
      setFinding({ ...finding, status: updated.status });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update status.");
    }
  }

  return (
    <AppShell>
      <div className="space-y-6">
        <Link
          href="/findings"
          className="inline-flex items-center gap-1.5 text-xs text-ink-muted hover:text-ink"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to findings
        </Link>

        {loading ? (
          <div className="card h-56 animate-pulse" />
        ) : error || !finding ? (
          <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-4 text-sm text-rose-300">
            {error || "Finding not found."}
          </div>
        ) : (
          <div className="space-y-6">
            <div className="card p-6 space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={finding.severity} />
                    <StatusBadge status={finding.status} />
                    <span className="font-mono text-xs font-semibold text-cyan">
                      {finding.rule_id}
                    </span>
                    {finding.cwe_id && (
                      <span className="rounded bg-canvas px-2 py-0.5 font-mono text-xs text-ink-muted">
                        {finding.cwe_id}
                      </span>
                    )}
                  </div>
                  <h1 className="text-2xl font-semibold text-ink">
                    {finding.title}
                  </h1>
                  <div className="font-mono text-xs text-ink-muted">
                    {finding.filename}:{finding.line_number}
                  </div>
                </div>

                <div className="flex items-center gap-3">
                  <select
                    value={finding.status}
                    onChange={(e) => handleStatusChange(e.target.value as FindingStatus)}
                    className="input-field w-44"
                  >
                    <option value="open">Open</option>
                    <option value="acknowledged">Acknowledged</option>
                    <option value="resolved">Resolved</option>
                    <option value="false_positive">False positive</option>
                  </select>
                </div>
              </div>

              <div className="grid gap-3 sm:grid-cols-4 pt-2">
                <div className="rounded-lg bg-canvas p-3">
                  <div className="text-[11px] text-ink-muted">Risk Score</div>
                  <div className="mt-1 font-mono text-lg font-semibold text-ink">
                    {finding.risk_score.toFixed(1)} / 10
                  </div>
                </div>
                <div className="rounded-lg bg-canvas p-3">
                  <div className="text-[11px] text-ink-muted">Confidence</div>
                  <div className="mt-1 text-sm font-semibold capitalize text-ink">
                    {finding.confidence} ({Math.round(finding.confidence_score * 100)}%)
                  </div>
                </div>
                <div className="rounded-lg bg-canvas p-3">
                  <div className="text-[11px] text-ink-muted">Analyzer</div>
                  <div className="mt-1 font-mono text-xs text-ink">
                    {finding.source}
                  </div>
                </div>
                <div className="rounded-lg bg-canvas p-3">
                  <div className="text-[11px] text-ink-muted">Fingerprint</div>
                  <div className="mt-1 font-mono text-xs text-ink-muted">
                    {finding.fingerprint}
                  </div>
                </div>
              </div>
            </div>

            <div className="card p-6 space-y-4">
              <h2 className="text-sm font-semibold text-ink">Details & Evidence</h2>
              <p className="text-sm leading-relaxed text-ink-muted">
                {finding.message}
              </p>
              {finding.cwe_name && (
                <div className="text-xs text-ink-muted">
                  <span className="font-medium text-ink">CWE:</span>{" "}
                  {finding.cwe_id} — {finding.cwe_name}
                </div>
              )}
              {finding.owasp_category && (
                <div className="text-xs text-ink-muted">
                  <span className="font-medium text-ink">OWASP:</span>{" "}
                  {finding.owasp_category}
                </div>
              )}
              <pre className="overflow-x-auto rounded-lg border border-borderline bg-canvas p-4 font-mono text-xs text-rose-200">
                {finding.code}
              </pre>
              {finding.taint_flow && (
                <div className="rounded-lg border border-cyan/30 bg-cyan/5 p-4 space-y-1">
                  <div className="flex items-center gap-2 text-xs font-semibold text-cyan">
                    <Waypoints className="h-4 w-4" />
                    Data-Flow Trace
                  </div>
                  <div className="font-mono text-xs text-ink">
                    {finding.taint_flow.path.join(" → ")}
                  </div>
                  <div className="text-[11px] text-ink-muted">
                    Source line {finding.taint_flow.source_line} → Sink line{" "}
                    {finding.taint_flow.sink_line}
                  </div>
                </div>
              )}
            </div>

            <div className="card p-6 space-y-4">
              <div className="space-y-2">
                <h2 className="text-sm font-semibold text-emerald-300">
                  Remediation Guidance
                </h2>
                <p className="text-sm leading-relaxed text-ink-muted">
                  {finding.recommendation}
                </p>
              </div>
              {finding.suggested_test && (
                <div className="rounded-lg border border-cyan/25 bg-cyan/5 p-4 space-y-1">
                  <div className="text-xs font-semibold text-cyan">
                    Recommended Regression Test
                  </div>
                  <p className="text-xs leading-relaxed text-ink-muted">
                    {finding.suggested_test}
                  </p>
                </div>
              )}
              <div className="flex flex-wrap items-center justify-between gap-2 pt-2 text-xs">
                <span className="text-ink-muted">
                  Diff line status:{" "}
                  <span className={finding.diff_position_valid ? "text-emerald-300" : "text-ink-muted"}>
                    {finding.diff_position_valid ? "Valid inline diff target" : "Summary-only"}
                  </span>
                </span>
                {finding.review_id && (
                  <Link
                    href={`/reviews/${finding.review_id}`}
                    className="font-medium text-accent hover:underline"
                  >
                    Open parent review #{finding.review_id}
                  </Link>
                )}
              </div>
              {finding.feedback_note && (
                <div className="rounded-lg border border-borderline bg-canvas px-4 py-3 text-xs text-ink-muted">
                  <span className="font-semibold text-ink">Reviewer feedback:</span>{" "}
                  {finding.feedback_note}
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </AppShell>
  );
}
