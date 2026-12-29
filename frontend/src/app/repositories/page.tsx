"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import {
  ExternalLink,
  FolderGit2,
  GitPullRequest,
  Plus,
  Trash2,
} from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { api, ApiError } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import type { GitHubPullRequestItem, RepositoryItem } from "@/lib/types";

export default function RepositoriesPage() {
  const { user } = useAuth();
  const [repos, setRepos] = useState<RepositoryItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [owner, setOwner] = useState("");
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [syncFromGitHub, setSyncFromGitHub] = useState(false);
  const [saving, setSaving] = useState(false);

  const [activeRepo, setActiveRepo] = useState<RepositoryItem | null>(null);
  const [pulls, setPulls] = useState<GitHubPullRequestItem[]>([]);
  const [pullsLoading, setPullsLoading] = useState(false);
  const [pullsError, setPullsError] = useState<string | null>(null);

  function loadRepos() {
    setLoading(true);
    api
      .get<{ repositories: RepositoryItem[] }>("/api/repositories")
      .then((res) => setRepos(res.repositories))
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load repositories."))
      .finally(() => setLoading(false));
  }

  useEffect(() => {
    loadRepos();
  }, []);

  async function handleAdd(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSaving(true);
    try {
      await api.post<RepositoryItem>("/api/repositories", {
        owner: owner.trim(),
        name: name.trim(),
        description: description.trim() || null,
        sync_from_github: syncFromGitHub,
      });
      setOwner("");
      setName("");
      setDescription("");
      loadRepos();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Unable to add repository.");
    } finally {
      setSaving(false);
    }
  }

  async function handleDelete(repoId: number) {
    setError(null);
    try {
      await api.delete(`/api/repositories/${repoId}`);
      if (activeRepo?.id === repoId) setActiveRepo(null);
      loadRepos();
    } catch (err) {
      setError(
        err instanceof ApiError
          ? err.message
          : "Sign in to delete tracked repositories."
      );
    }
  }

  async function loadPulls(repo: RepositoryItem) {
    setActiveRepo(repo);
    setPulls([]);
    setPullsError(null);
    setPullsLoading(true);
    try {
      const res = await api.get<{ pull_requests: GitHubPullRequestItem[] }>(
        `/api/repositories/${repo.owner}/${repo.name}/pulls?state=open&per_page=15`
      );
      setPulls(res.pull_requests);
    } catch (err) {
      setPullsError(
        err instanceof ApiError ? err.message : "Could not fetch pull requests."
      );
    } finally {
      setPullsLoading(false);
    }
  }

  return (
    <AppShell>
      <div className="space-y-6">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-ink">
            Repositories
          </h1>
          <p className="mt-1 text-sm text-ink-muted">
            Register GitHub repositories to monitor security posture and inspect open pull requests.
          </p>
        </div>

        <form onSubmit={handleAdd} className="card p-5">
          <div className="mb-3 flex items-center gap-2 text-sm font-semibold text-ink">
            <Plus className="h-4 w-4 text-accent" />
            Track Repository
          </div>
          <div className="grid gap-3 sm:grid-cols-4">
            <input
              required
              value={owner}
              onChange={(e) => setOwner(e.target.value)}
              placeholder="owner (e.g. octocat)"
              className="input-field"
            />
            <input
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="repo (e.g. hello-world)"
              className="input-field"
            />
            <input
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Optional description"
              className="input-field"
            />
            <button type="submit" disabled={saving} className="btn-primary">
              {saving ? "Adding..." : "Add Repository"}
            </button>
          </div>
          <label className="mt-3 inline-flex items-center gap-2 text-xs text-ink-muted">
            <input
              type="checkbox"
              checked={syncFromGitHub}
              onChange={(e) => setSyncFromGitHub(e.target.checked)}
              className="rounded border-borderline bg-canvas accent-accent"
            />
            Sync metadata live from GitHub API
          </label>
        </form>

        {error && (
          <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-sm text-rose-300">
            {error}
          </div>
        )}

        {loading ? (
          <div className="card h-36 animate-pulse" />
        ) : repos.length === 0 ? (
          <div className="card px-6 py-12 text-center text-sm text-ink-muted">
            No repositories tracked yet. Add one above to get started.
          </div>
        ) : (
          <div className="grid gap-4 md:grid-cols-2">
            {repos.map((repo) => (
              <div key={repo.id} className="card p-5 space-y-4">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <FolderGit2 className="h-4 w-4 shrink-0 text-cyan" />
                      <h2 className="truncate text-sm font-semibold text-ink">
                        {repo.full_name}
                      </h2>
                    </div>
                    <p className="mt-1 text-xs text-ink-muted line-clamp-2">
                      {repo.description || "No description provided."}
                    </p>
                  </div>
                  <a
                    href={repo.html_url}
                    target="_blank"
                    rel="noreferrer"
                    className="text-ink-muted hover:text-ink"
                    aria-label={`Open ${repo.full_name} on GitHub`}
                  >
                    <ExternalLink className="h-4 w-4" />
                  </a>
                </div>

                <div className="grid grid-cols-3 gap-2 rounded-lg bg-canvas/70 p-3 text-center text-xs">
                  <div>
                    <div className="font-mono text-sm font-semibold text-ink">
                      {repo.review_count}
                    </div>
                    <div className="text-ink-muted">Reviews</div>
                  </div>
                  <div>
                    <div className="font-mono text-sm font-semibold text-ink">
                      {repo.open_findings}
                    </div>
                    <div className="text-ink-muted">Open</div>
                  </div>
                  <div>
                    <div className="font-mono text-sm font-semibold text-ink">
                      {repo.avg_security_score ?? "—"}
                    </div>
                    <div className="text-ink-muted">Avg Score</div>
                  </div>
                </div>

                <div className="flex items-center justify-between gap-2">
                  <button
                    type="button"
                    onClick={() => loadPulls(repo)}
                    className="btn-secondary py-1.5 text-xs"
                  >
                    <GitPullRequest className="h-3.5 w-3.5" />
                    Fetch Open PRs
                  </button>
                  {user && (
                    <button
                      type="button"
                      onClick={() => handleDelete(repo.id)}
                      className="btn-danger py-1.5 text-xs"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      Remove
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}

        {activeRepo && (
          <div className="card overflow-hidden">
            <div className="flex items-center justify-between border-b border-borderline px-5 py-3.5">
              <h3 className="text-sm font-semibold text-ink">
                Open Pull Requests — {activeRepo.full_name}
              </h3>
              <button
                type="button"
                onClick={() => setActiveRepo(null)}
                className="text-xs text-ink-muted hover:text-ink"
              >
                Close
              </button>
            </div>
            <div className="p-5">
              {pullsLoading ? (
                <p className="text-sm text-ink-muted">Loading pull requests from GitHub...</p>
              ) : pullsError ? (
                <p className="text-sm text-rose-300">{pullsError}</p>
              ) : pulls.length === 0 ? (
                <p className="text-sm text-ink-muted">No open pull requests found.</p>
              ) : (
                <ul className="divide-y divide-borderline">
                  {pulls.map((pr) => (
                    <li
                      key={pr.number}
                      className="flex flex-wrap items-center justify-between gap-3 py-3 text-sm"
                    >
                      <div>
                        <span className="font-mono text-xs text-ink-muted">
                          #{pr.number}
                        </span>{" "}
                        <span className="font-medium text-ink">{pr.title}</span>
                        <div className="text-xs text-ink-muted">
                          {pr.user || "unknown"} · {pr.head_branch} → {pr.base_branch}
                        </div>
                      </div>
                      <Link
                        href={`/reviews?owner=${encodeURIComponent(activeRepo.owner)}&repo=${encodeURIComponent(activeRepo.name)}&pr=${pr.number}`}
                        className="btn-primary py-1.5 text-xs"
                      >
                        Review PR
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        )}
      </div>
    </AppShell>
  );
}
