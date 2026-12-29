"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import {
  ArrowRight,
  BrainCircuit,
  Code2,
  GitPullRequest,
  Lock,
  ShieldCheck,
  Workflow,
} from "lucide-react";
import { api } from "@/lib/api";

interface HealthResponse {
  status: string;
  database: string;
  rules_loaded: number;
  ai_configured: boolean;
}

const CAPABILITIES = [
  {
    icon: ShieldCheck,
    title: "Extensible SAST Rule Engine",
    description:
      "24 built-in security and quality rules (SEC001–SEC020, QUAL001–QUAL004) with CWE/OWASP mappings, inline suppression, and risk scoring.",
  },
  {
    icon: Code2,
    title: "Python AST & Taint Analysis",
    description:
      "Non-executing AST inspection (AST001–AST008) and intraprocedural taint tracking (TAINT001–TAINT005) with sanitizer recognition.",
  },
  {
    icon: BrainCircuit,
    title: "Gemini AI Code Review",
    description:
      "Structured fix recommendations, missing test suggestions, and nonce-delimited prompt-injection protection with graceful offline fallback.",
  },
  {
    icon: GitPullRequest,
    title: "Secure GitHub Integration",
    description:
      "Paginated PR retrieval, rate-limit tracking, HMAC-SHA256 webhook verification, and duplicate delivery prevention without auto-posting.",
  },
  {
    icon: Workflow,
    title: "Persistent Review History",
    description:
      "SQLAlchemy ORM and Alembic migrations supporting PostgreSQL in production with review history, finding triage, and analytics.",
  },
  {
    icon: Lock,
    title: "Defensive by Default",
    description:
      "bcrypt password hashing, JWT auth, strict CORS allowlists, sliding-window rate limiting, audit logging, and secret masking.",
  },
];

export default function LandingPage() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [apiError, setApiError] = useState(false);

  useEffect(() => {
    api
      .get<HealthResponse>("/api/health")
      .then((res) => {
        setHealth(res);
        setApiError(false);
      })
      .catch(() => setApiError(true));
  }, []);

  return (
    <div className="min-h-screen bg-canvas text-ink">
      <header className="border-b border-borderline bg-surface/70 backdrop-blur">
        <div className="mx-auto flex max-w-6xl items-center justify-between px-6 py-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-accent/15 text-accent">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <span className="text-sm font-semibold tracking-tight">
              PR Sentinel AI
            </span>
          </div>
          <nav className="flex items-center gap-4 text-sm">
            <Link
              href="/dashboard"
              className="text-ink-muted transition-colors hover:text-ink"
            >
              Dashboard
            </Link>
            <Link
              href="/reviews"
              className="text-ink-muted transition-colors hover:text-ink"
            >
              Scanner
            </Link>
            <Link href="/login" className="btn-secondary py-1.5 text-xs">
              Sign in
            </Link>
          </nav>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-6 py-16 lg:py-24">
        <div className="max-w-3xl space-y-6">
          <div className="inline-flex items-center gap-2 rounded-full border border-borderline bg-surface px-3 py-1 text-xs text-ink-muted">
            <span
              className={`h-2 w-2 rounded-full ${
                health
                  ? "bg-emerald-400"
                  : apiError
                    ? "bg-rose-400"
                    : "bg-amber-400"
              }`}
            />
            {health
              ? `Backend online · ${health.rules_loaded} active rules · DB ${health.database}`
              : apiError
                ? "Backend unreachable — start FastAPI on port 8000"
                : "Checking backend health..."}
          </div>

          <h1 className="text-4xl font-semibold tracking-tight text-ink sm:text-5xl">
            Catch vulnerabilities before pull requests reach production.
          </h1>
          <p className="max-w-2xl text-base leading-relaxed text-ink-muted sm:text-lg">
            PR Sentinel AI combines deterministic SAST rules, Python AST and
            taint analysis, and prompt-hardened Gemini AI reasoning into a
            unified GitHub pull request review platform.
          </p>

          <div className="flex flex-wrap items-center gap-3 pt-2">
            <Link href="/dashboard" className="btn-primary">
              Open Dashboard
              <ArrowRight className="h-4 w-4" />
            </Link>
            <Link href="/reviews" className="btn-secondary">
              Scan Code or PR
            </Link>
          </div>
        </div>

        <section className="mt-20 grid gap-5 sm:grid-cols-2 lg:grid-cols-3">
          {CAPABILITIES.map(({ icon: Icon, title, description }) => (
            <div key={title} className="card p-6">
              <div className="mb-4 flex h-9 w-9 items-center justify-center rounded-lg bg-accent/10 text-accent">
                <Icon className="h-4 w-4" />
              </div>
              <h2 className="text-sm font-semibold text-ink">{title}</h2>
              <p className="mt-2 text-sm leading-relaxed text-ink-muted">
                {description}
              </p>
            </div>
          ))}
        </section>

        <section className="mt-16 card flex flex-col items-start justify-between gap-6 p-8 sm:flex-row sm:items-center">
          <div>
            <h2 className="text-lg font-semibold text-ink">
              Human reviewers retain final authority.
            </h2>
            <p className="mt-1 max-w-xl text-sm text-ink-muted">
              PR Sentinel AI never automatically approves merges or posts
              external GitHub review comments without explicit authorization.
            </p>
          </div>
          <Link href="/settings" className="btn-secondary shrink-0">
            View Security Posture
          </Link>
        </section>
      </main>
    </div>
  );
}
