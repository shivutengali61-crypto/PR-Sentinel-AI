"use client";

import { useEffect, useState } from "react";
import { CheckCircle2, Lock, XCircle } from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { SeverityBadge } from "@/components/SeverityBadge";
import { api, ApiError } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import type { AuditLogEntry, RuleMetadata, SettingsStatus } from "@/lib/types";

export default function SettingsPage() {
  const { user } = useAuth();
  const [status, setStatus] = useState<SettingsStatus | null>(null);
  const [rules, setRules] = useState<RuleMetadata[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    Promise.all([
      api.get<SettingsStatus>("/api/settings/status"),
      api.get<{ rules: RuleMetadata[] }>("/api/rules"),
    ])
      .then(([s, r]) => {
        setStatus(s);
        setRules(r.rules);
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load settings."));
  }, []);

  useEffect(() => {
    if (!user) {
      setAuditLogs([]);
      return;
    }
    api
      .get<{ logs: AuditLogEntry[] }>("/api/audit-logs?limit=25")
      .then((res) => setAuditLogs(res.logs))
      .catch(() => setAuditLogs([]));
  }, [user]);

  async function toggleRule(rule: RuleMetadata) {
    setError(null);
    try {
      const updated = await api.patch<RuleMetadata>(`/api/rules/${rule.rule_id}`, {
        enabled: !rule.enabled,
      });
      setRules((prev) =>
        prev.map((item) => (item.rule_id === updated.rule_id ? updated : item))
      );
    } catch (err) {
      setError(
        err instanceof ApiError
          ? err.message
          : "Sign in to enable or disable rules."
      );
    }
  }

  function Flag({ ok, label }: { ok: boolean; label: string }) {
    return (
      <div className="flex items-center justify-between rounded-lg bg-canvas px-4 py-3 text-xs">
        <span className="text-ink-muted">{label}</span>
        <span
          className={`inline-flex items-center gap-1.5 font-medium ${
            ok ? "text-emerald-400" : "text-slate-400"
          }`}
        >
          {ok ? (
            <CheckCircle2 className="h-3.5 w-3.5" />
          ) : (
            <XCircle className="h-3.5 w-3.5" />
          )}
          {ok ? "Configured" : "Not set"}
        </span>
      </div>
    );
  }

  return (
    <AppShell>
      <div className="space-y-6">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-ink">
            Settings & Rule Registry
          </h1>
          <p className="mt-1 text-sm text-ink-muted">
            Safe non-secret runtime diagnostics, configurable SAST rules, and audit trail.
          </p>
        </div>

        {error && (
          <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-sm text-rose-300">
            {error}
          </div>
        )}

        {status && (
          <div className="card p-6 space-y-4">
            <h2 className="text-sm font-semibold text-ink">
              Integration & Security Status
            </h2>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              <Flag ok={status.github_token_configured} label="GitHub API Token" />
              <Flag ok={status.github_webhook_secret_configured} label="GitHub Webhook Secret" />
              <Flag ok={status.gemini_configured} label={`Gemini AI (${status.gemini_model})`} />
              <Flag ok={status.rate_limit_enabled} label="Rate Limiting Middleware" />
              <Flag ok={!status.auto_post_github_comments} label="Auto-Comment Safeguard Active" />
              <div className="flex items-center justify-between rounded-lg bg-canvas px-4 py-3 text-xs">
                <span className="text-ink-muted">Database Dialect</span>
                <span className="font-mono font-medium text-ink">
                  {status.database_dialect}
                </span>
              </div>
            </div>
          </div>
        )}

        <div className="card overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-borderline px-6 py-4">
            <h2 className="text-sm font-semibold text-ink">
              Security & Quality Rule Registry ({rules.length})
            </h2>
            {!user && (
              <span className="inline-flex items-center gap-1.5 text-xs text-ink-muted">
                <Lock className="h-3.5 w-3.5" />
                Sign in to toggle rules
              </span>
            )}
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-borderline bg-canvas/50 text-ink-muted">
                <tr>
                  <th className="px-5 py-3 font-medium">Rule</th>
                  <th className="px-4 py-3 font-medium">Severity</th>
                  <th className="px-4 py-3 font-medium">CWE</th>
                  <th className="px-4 py-3 font-medium">Title</th>
                  <th className="px-5 py-3 text-right font-medium">Enabled</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-borderline">
                {rules.map((r) => (
                  <tr key={r.rule_id} className="hover:bg-surface-elevated">
                    <td className="px-5 py-3 font-mono font-semibold text-cyan">
                      {r.rule_id}
                    </td>
                    <td className="px-4 py-3">
                      <SeverityBadge severity={r.severity} />
                    </td>
                    <td className="px-4 py-3 font-mono text-ink-muted">
                      {r.cwe_id || "—"}
                    </td>
                    <td className="px-4 py-3 text-ink">{r.title}</td>
                    <td className="px-5 py-3 text-right">
                      <button
                        type="button"
                        disabled={!user}
                        onClick={() => toggleRule(r)}
                        className={`rounded-md border px-2.5 py-1 font-medium transition-colors disabled:opacity-50 ${
                          r.enabled
                            ? "border-emerald-500/30 bg-emerald-500/15 text-emerald-300"
                            : "border-borderline bg-canvas text-ink-muted"
                        }`}
                      >
                        {r.enabled ? "Enabled" : "Disabled"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {user && (
          <div className="card overflow-hidden">
            <div className="border-b border-borderline px-6 py-4">
              <h2 className="text-sm font-semibold text-ink">Recent Audit Logs</h2>
            </div>
            {auditLogs.length === 0 ? (
              <div className="p-6 text-xs text-ink-muted">No audit events recorded yet.</div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-borderline bg-canvas/50 text-ink-muted">
                    <tr>
                      <th className="px-5 py-2.5 font-medium">Action</th>
                      <th className="px-4 py-2.5 font-medium">Actor</th>
                      <th className="px-4 py-2.5 font-medium">Resource</th>
                      <th className="px-5 py-2.5 text-right font-medium">Timestamp</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-borderline">
                    {auditLogs.map((entry) => (
                      <tr key={entry.id}>
                        <td className="px-5 py-2.5 font-mono text-ink">
                          {entry.action}
                        </td>
                        <td className="px-4 py-2.5 text-ink-muted">
                          {entry.actor_email || "anonymous"}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-ink-muted">
                          {entry.resource_type}#{entry.resource_id}
                        </td>
                        <td className="px-5 py-2.5 text-right text-ink-muted">
                          {entry.created_at
                            ? new Date(entry.created_at).toLocaleString()
                            : "—"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </div>
    </AppShell>
  );
}
