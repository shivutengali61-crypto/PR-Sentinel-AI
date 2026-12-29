"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { Search } from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { SeverityBadge } from "@/components/SeverityBadge";
import { api } from "@/lib/api";
import type { FindingItem, FindingStatus } from "@/lib/types";

export default function FindingsPage() {
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [total, setTotal] = useState(0);
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadFindings = useCallback(() => {
    setLoading(true);
    const params = new URLSearchParams();
    if (severity) params.set("severity", severity);
    if (status) params.set("status", status);
    if (search.trim()) params.set("search", search.trim());
    params.set("limit", "100");

    api
      .get<{ total: number; findings: FindingItem[] }>(
        `/api/findings?${params.toString()}`
      )
      .then((res) => {
        setFindings(res.findings);
        setTotal(res.total);
        setError(null);
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load findings."))
      .finally(() => setLoading(false));
  }, [severity, status, search]);

  useEffect(() => {
    loadFindings();
  }, [loadFindings]);

  async function updateStatus(id: number, nextStatus: FindingStatus) {
    try {
      const updated = await api.patch<FindingItem>(`/api/findings/${id}`, {
        status: nextStatus,
      });
      setFindings((prev) =>
        prev.map((item) => (item.id === id ? { ...item, status: updated.status } : item))
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not update finding status.");
    }
  }

  function handleExportJson() {
    const payload = findings.map((f) => ({
      title: f.title,
      severity: f.severity.toLowerCase(),
      category: f.category.toLowerCase(),
      file: f.filename,
      line: f.line_number,
      confidence: Number(f.confidence_score.toFixed(2)),
      evidence: f.evidence || f.code,
      explanation: f.message,
      suggested_fix: f.recommendation,
      suggested_test: f.suggested_test || "",
      rule_id: f.rule_id,
      status: f.status,
    }));
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "pr-sentinel-findings.json";
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <AppShell>
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-2xl font-semibold tracking-tight text-ink">
              Security Findings
            </h1>
            <p className="mt-1 text-sm text-ink-muted">
              Prioritized vulnerabilities and quality issues across all reviews ({total} total).
            </p>
          </div>
          {findings.length > 0 && (
            <button
              type="button"
              onClick={handleExportJson}
              className="btn-secondary text-xs"
            >
              Export Standard JSON
            </button>
          )}
        </div>

        <div className="card grid gap-3 p-4 sm:grid-cols-4">
          <div className="relative sm:col-span-2">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-ink-muted" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search rule ID, CWE, filename, title..."
              className="input-field pl-9"
            />
          </div>
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="input-field"
          >
            <option value="">All severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
          </select>
          <select
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            className="input-field"
          >
            <option value="">All statuses</option>
            <option value="open">Open</option>
            <option value="acknowledged">Acknowledged</option>
            <option value="resolved">Resolved</option>
            <option value="false_positive">False positive</option>
          </select>
        </div>

        {error && (
          <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-sm text-rose-300">
            {error}
          </div>
        )}

        <div className="card overflow-hidden">
          {loading ? (
            <div className="p-8 text-sm text-ink-muted">Loading findings...</div>
          ) : findings.length === 0 ? (
            <div className="p-10 text-center text-sm text-ink-muted">
              No findings match the current filters.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-borderline bg-canvas/50 text-xs text-ink-muted">
                  <tr>
                    <th className="px-5 py-3 font-medium">Severity</th>
                    <th className="px-4 py-3 font-medium">Finding</th>
                    <th className="px-4 py-3 font-medium">Location</th>
                    <th className="px-4 py-3 font-medium">Risk</th>
                    <th className="px-5 py-3 text-right font-medium">Triage</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-borderline">
                  {findings.map((f) => (
                    <tr
                      key={f.id}
                      className="transition-colors hover:bg-surface-elevated"
                    >
                      <td className="px-5 py-3">
                        <SeverityBadge severity={f.severity} />
                      </td>
                      <td className="px-4 py-3">
                        <Link
                          href={`/findings/${f.id}`}
                          className="font-medium text-ink hover:text-accent"
                        >
                          {f.title}
                        </Link>
                        <div className="mt-0.5 flex items-center gap-2 font-mono text-[11px] text-ink-muted">
                          <span className="text-cyan">{f.rule_id}</span>
                          {f.cwe_id && <span>{f.cwe_id}</span>}
                          <span>{f.source}</span>
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-ink-muted">
                        <div>{f.filename}:{f.line_number}</div>
                        <div className="text-[11px]">{f.repository}</div>
                      </td>
                      <td className="px-4 py-3 font-mono text-xs font-semibold text-ink">
                        {f.risk_score.toFixed(1)}
                      </td>
                      <td className="px-5 py-3 text-right">
                        <select
                          aria-label={`Triage status for finding ${f.id}`}
                          value={f.status}
                          onChange={(e) =>
                            updateStatus(f.id, e.target.value as FindingStatus)
                          }
                          className="rounded-md border border-borderline bg-canvas px-2 py-1 text-xs text-ink outline-none focus:border-accent"
                        >
                          <option value="open">Open</option>
                          <option value="acknowledged">Acknowledged</option>
                          <option value="resolved">Resolved</option>
                          <option value="false_positive">False positive</option>
                        </select>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </AppShell>
  );
}
