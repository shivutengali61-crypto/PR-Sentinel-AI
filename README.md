
# PR Sentinel AI

### AI-Powered GitHub Pull Request Review Platform

PR Sentinel AI is an intelligent code-review platform designed to analyse GitHub pull requests, identify potential bugs and security vulnerabilities, recommend test cases, and provide actionable review feedback.

## Problem Statement

Software development teams receive multiple pull requests every day. Manual code reviews can be time-consuming, inconsistent, and vulnerable to human oversight.

Developers need an intelligent system that can identify potential problems before code is merged.

## Proposed Solution

PR Sentinel AI combines static code analysis, AI-powered reasoning, code intelligence, and security scanning to assist developers during pull request reviews.

The platform generates structured findings containing:
- Issue title
- Severity
- Category
- File path and line number
- Evidence and explanation
- Suggested fix
- Recommended test case

## Core Features

- GitHub pull request integration
- Automated bug detection
- Security vulnerability analysis
- AI-powered code reasoning
- Automated test recommendations
- Finding validation and deduplication
- Review history and analytics

## Technology Stack

- Frontend: Next.js, TypeScript, Tailwind CSS
- Backend: Python, FastAPI
- Database: PostgreSQL
- Background Processing: Redis, Celery
- Code Intelligence: Tree-sitter
- Static Analysis: Semgrep, Ruff, Bandit
- AI: LLM provider abstraction
- DevOps: Docker, GitHub Actions

## Security Principles

- Verify GitHub webhook signatures.
- Apply minimum required GitHub permissions.
- Protect repository source code and credentials.
- Treat repository content as untrusted input.
- Defend against prompt injection.
- Never execute untrusted pull request code directly on the API server.

## Development Approach

This project follows a manual development approach with AI assistance.

Every component will be implemented, understood, tested, and improved before integration.

## Human Review Responsibility

PR Sentinel AI provides review assistance. It does not automatically approve or merge pull requests.

Human reviewers retain final decision-making responsibility.

## Project Status

Under active development.

---

**Built as part of the 30 Days – 30 GitHub Repositories Challenge.**
