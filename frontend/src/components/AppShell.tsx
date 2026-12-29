"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  BarChart3,
  FolderGit2,
  GitPullRequest,
  LayoutDashboard,
  LogIn,
  LogOut,
  Settings,
  ShieldAlert,
  ShieldCheck,
  UserCircle2,
} from "lucide-react";
import { useAuth } from "@/lib/auth";

const NAV_ITEMS = [
  { href: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
  { href: "/repositories", label: "Repositories", icon: FolderGit2 },
  { href: "/reviews", label: "PR Reviews & Scan", icon: GitPullRequest },
  { href: "/findings", label: "Findings", icon: ShieldAlert },
  { href: "/analytics", label: "Analytics", icon: BarChart3 },
  { href: "/settings", label: "Settings & Rules", icon: Settings },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const { user, logout } = useAuth();

  return (
    <div className="flex min-h-screen bg-canvas text-ink">
      <aside className="sticky top-0 hidden h-screen w-64 shrink-0 flex-col border-r border-borderline bg-surface lg:flex">
        <div className="flex items-center gap-2.5 border-b border-borderline px-5 py-4">
          <Link href="/" className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-accent/15 text-accent">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <div className="text-sm font-semibold tracking-tight text-ink">
                PR Sentinel AI
              </div>
              <div className="text-[11px] text-ink-muted">Security Review</div>
            </div>
          </Link>
        </div>

        <nav className="flex-1 space-y-1 px-3 py-4">
          {NAV_ITEMS.map(({ href, label, icon: Icon }) => {
            const active =
              pathname === href || pathname.startsWith(`${href}/`);
            return (
              <Link
                key={href}
                href={href}
                className={`flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
                  active
                    ? "bg-accent/10 text-accent"
                    : "text-ink-muted hover:bg-surface-elevated hover:text-ink"
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{label}</span>
              </Link>
            );
          })}
        </nav>

        <div className="border-t border-borderline p-3 space-y-2.5">
          <div className="flex items-center gap-2 rounded-lg border border-emerald-500/20 bg-emerald-500/5 px-2.5 py-2 text-[11px] text-emerald-300/90">
            <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-accent" />
            <span>Advisory mode · Human approval required</span>
          </div>
          {user ? (
            <div className="space-y-2 rounded-lg bg-canvas/60 p-3">
              <div className="flex items-center gap-2.5">
                <UserCircle2 className="h-5 w-5 shrink-0 text-accent" />
                <div className="min-w-0">
                  <div className="truncate text-xs font-medium text-ink">
                    {user.full_name}
                  </div>
                  <div className="truncate text-[11px] text-ink-muted">
                    {user.email}
                  </div>
                </div>
              </div>
              <button
                type="button"
                onClick={logout}
                className="flex w-full items-center justify-center gap-1.5 rounded-md border border-borderline px-2 py-1 text-xs text-ink-muted transition-colors hover:border-slate-500 hover:text-ink"
              >
                <LogOut className="h-3.5 w-3.5" />
                Sign out
              </button>
            </div>
          ) : (
            <Link href="/login" className="btn-secondary w-full text-xs">
              <LogIn className="h-3.5 w-3.5" />
              Sign in / Register
            </Link>
          )}
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center justify-between gap-3 border-b border-borderline bg-surface px-4 py-3 lg:hidden">
          <Link href="/" className="flex shrink-0 items-center gap-2">
            <ShieldCheck className="h-5 w-5 text-accent" />
            <span className="text-sm font-semibold">PR Sentinel AI</span>
          </Link>
          <div className="flex items-center gap-3 overflow-x-auto text-xs">
            <Link href="/dashboard" className="whitespace-nowrap text-ink-muted hover:text-ink">
              Dashboard
            </Link>
            <Link href="/repositories" className="whitespace-nowrap text-ink-muted hover:text-ink">
              Repos
            </Link>
            <Link href="/reviews" className="whitespace-nowrap text-ink-muted hover:text-ink">
              Reviews
            </Link>
            <Link href="/findings" className="whitespace-nowrap text-ink-muted hover:text-ink">
              Findings
            </Link>
            <Link href="/analytics" className="whitespace-nowrap text-ink-muted hover:text-ink">
              Analytics
            </Link>
            <Link href="/settings" className="whitespace-nowrap text-ink-muted hover:text-ink">
              Settings
            </Link>
          </div>
        </header>

        <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6 lg:px-8">
          {children}
        </main>
      </div>
    </div>
  );
}
