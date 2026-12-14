---
name: github-issue-to-pr
description: >-
  Implements a GitHub issue end-to-end: read the issue, create a feature
  branch, implement and test, open a pull request with gh. Use for
  /github-issue-to-pr, an issue number or URL, "implement issue",
  "work on #N", or issue-driven delivery with a PR.
---

# GitHub issue to pull request

Deliver one GitHub issue as a merged-ready PR. Do not edit the issue body unless the user asks.

## Preconditions

- Git repo with `origin` on GitHub; authenticated `gh` CLI.
- On default branch (usually `main`) and up to date with `origin` before branching.
- Read project rules (e.g. `.cursor/rules/`, `ARCHITECTURE.md`) before coding.

## Workflow

```
- [ ] 1. Load issue
- [ ] 2. Branch
- [ ] 3. Implement
- [ ] 4. Verify
- [ ] 5. Commit (only if user asked to commit)
- [ ] 6. Push and open PR
```

### 1. Load issue

```bash
gh issue view <NUMBER> --json title,body,labels,state
gh issue list --state open --limit 30   # if number unknown
```

Extract: acceptance criteria, RFC/spec links, files or layers mentioned. If scope is ambiguous, ask one focused question before coding.

### 2. Branch

From updated default branch:

```bash
git fetch origin
git checkout main && git pull origin main   # or master
git checkout -b <type>/<number>-<short-slug>
```

**Branch slug:** lowercase, hyphenated, ≤40 chars from issue title (e.g. `feat/1-pkce`, `feat/2-token-revocation`).

Types: `feat/`, `fix/`, `docs/`, `chore/` by issue content.

### 3. Implement

- Minimal diff that satisfies the issue; match existing layout and conventions.
- go-auth: follow `.cursor/rules/go-coding-standards.mdc`; OAuth work should align with `ARCHITECTURE.md`.
- Update docs/tests when behavior changes.

### 4. Verify

```bash
unset GOROOT   # if mise/go-auth toolchain mismatch
go test ./...
go vet ./...
go build ./...
```

Fix failures before PR. Run extra checks the project uses (lint, integration) when present.

### 5. Commit

**Only commit when the user explicitly requests it** (see user commit rules). If they do:

```bash
git status
git diff
git log -3 --oneline
```

Stage relevant files only; never commit secrets. Message via HEREDOC; 1–2 sentences focused on **why**.

### 6. Push and open PR

Always use `gh` for the PR.

```bash
git status
git diff
git branch -vv
git log origin/main..HEAD --oneline
git diff origin/main...HEAD
```

```bash
git push -u origin HEAD
gh pr create --title "<clear title>" --body "$(cat <<'EOF'
## Summary
- …

## Issue
Closes #<NUMBER>

## Test plan
- [ ] …
EOF
)"
```

Use `Closes #N` when this PR should close the issue. Return the PR URL to the user.

## PR title

Prefer imperative, scoped titles: `Add PKCE support (RFC 7636)` or `Fix telemetry resource schema merge`.

## When implementation exceeds one PR

Comment on the issue with a short plan and ask whether to split into stacked PRs before large work.

## Additional reference

- Command snippets and edge cases: [reference.md](reference.md)