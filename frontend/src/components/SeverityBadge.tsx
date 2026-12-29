import type { Severity, FindingStatus } from "@/lib/types";

const SEVERITY_STYLES: Record<string, string> = {
  Critical: "bg-rose-500/15 text-rose-300 border-rose-500/30",
  High: "bg-orange-500/15 text-orange-300 border-orange-500/30",
  Medium: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  Low: "bg-sky-500/15 text-sky-300 border-sky-500/30",
  Info: "bg-slate-500/15 text-slate-300 border-slate-500/30",
};

const STATUS_STYLES: Record<string, string> = {
  open: "bg-rose-500/10 text-rose-300 border-rose-500/25",
  acknowledged: "bg-amber-500/10 text-amber-300 border-amber-500/25",
  resolved: "bg-emerald-500/10 text-emerald-300 border-emerald-500/25",
  false_positive: "bg-slate-500/10 text-slate-300 border-slate-500/25",
};

export function SeverityBadge({ severity }: { severity: Severity | string }) {
  const cls = SEVERITY_STYLES[severity] || SEVERITY_STYLES.Info;
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium tracking-wide ${cls}`}
    >
      {severity}
    </span>
  );
}

export function StatusBadge({ status }: { status: FindingStatus | string }) {
  const cls = STATUS_STYLES[status] || STATUS_STYLES.open;
  const label = status.replace("_", " ");
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium capitalize ${cls}`}
    >
      {label}
    </span>
  );
}
