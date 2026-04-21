# AI Code Review Bot

> Claude-powered GitHub PR review bot — security scanning, performance analysis, code quality assessment, inline comments, and CI/CD integration. One workflow file = AI reviews on every PR.

[![CI](https://github.com/muruganparamasivan-automind/ai-code-review-bot/actions/workflows/ci.yml/badge.svg)](https://github.com/muruganparamasivan-automind/ai-code-review-bot/actions)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![Claude](https://img.shields.io/badge/powered%20by-Claude%20API-orange)](https://anthropic.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

---

## What it does

Every time a PR is opened or updated, the bot:

1. **Fetches the diff** — all changed files
2. **Runs static analysis** — 30+ security patterns, complexity, test coverage
3. **AI review with Claude** — correctness, architecture, maintainability, error handling
4. **Posts inline comments** — directly on the specific lines with issues
5. **Summary comment** — verdict, score bar, file table, security/performance badges
6. **Applies labels** — `review: critical issues`, `security: issues found`, etc.
7. **Optional CI failure** — fail the build on critical security issues

---

## Review dimensions

| Dimension | What it checks |
|---|---|
| 🔒 **Security** | OWASP Top 10, hardcoded secrets, SQL/command injection, XSS, weak crypto, JWT flaws |
| 🐛 **Correctness** | Logic bugs, edge cases, null handling, off-by-one errors, race conditions |
| ⚡ **Performance** | N+1 queries, O(n²) loops, string concat in loops, blocking calls, memory leaks |
| 🔧 **Maintainability** | DRY violations, naming, magic numbers, dead code, deep nesting |
| 🧪 **Test Quality** | Coverage gaps, missing assertions, brittle tests, no tests for new code |
| 🏗️ **Architecture** | SOLID violations, coupling, abstraction leaks, design patterns |
| 📝 **Documentation** | Missing docstrings, outdated comments, complex logic without explanation |

---

## Quickstart — Add to any repo in 2 minutes

### Step 1: Add secrets to your repository

Go to your repo → **Settings → Secrets → Actions** → add:
- `ANTHROPIC_API_KEY` — your Anthropic API key
- `GITHUB_TOKEN` — already available in GitHub Actions (no setup needed)

### Step 2: Copy the workflow file

Create `.github/workflows/code-review.yml` in your repo:

```yaml
name: AI Code Review

on:
  pull_request:
    types: [opened, synchronize, reopened]

concurrency:
  group: code-review-${{ github.event.pull_request.number }}
  cancel-in-progress: true

jobs:
  ai-review:
    name: Claude AI Code Review
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
      issues: write

    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"

      - name: Install AI Code Review Bot
        run: pip install git+https://github.com/muruganparamasivan-automind/ai-code-review-bot.git

      - name: Get PR diff
        run: |
          git fetch origin ${{ github.base_ref }}
          git diff origin/${{ github.base_ref }}...${{ github.sha }} > /tmp/pr.diff

      - name: Run AI Code Review
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
          PR_NUMBER: ${{ github.event.pull_request.number }}
          PR_TITLE: ${{ github.event.pull_request.title }}
          REPO: ${{ github.repository }}
          COMMIT_SHA: ${{ github.event.pull_request.head.sha }}
        run: python -m ai_code_review_bot.scripts.run_review
```

That's it. Open a PR → get a full AI review.

---

## Example review comment

```
## 🤖 AI Code Review — PR #42

> Powered by Claude | Model: claude-opus-4-5 | Tokens: 8,432

---

### ❌ Verdict: REQUEST_CHANGES | Quality Score: 61/100

🔴 ████████░░ 61%

---

### 📊 Issue Summary

| Severity | Count | Action |
|---|---|---|
| 🔴 Critical | 2 | Fix before merge |
| 🟠 High | 3 | Should fix |
| 🟡 Medium | 5 | Consider fixing |

### 🛡️ Security Check: ❌ FAILED
### ⚡ Performance Check: ⚠️ ISSUES FOUND

---

### 📝 Review Summary

This PR introduces a user authentication module with significant security
vulnerabilities that must be addressed before merging. The most critical 
issues are a hardcoded API key on line 12 and an SQL injection vulnerability 
on line 28...

### 👍 What's Good
- Clean separation of concerns in the module structure
- Good error handling in the network layer
- Comprehensive type hints throughout
```

---

## Inline comment example

```
🔴 CRITICAL — 🔒 Security: SQL query with f-string interpolation

f-string interpolation in SQL queries allows attackers to inject malicious
SQL. If `user_input` contains `' OR '1'='1`, the query will return all users.

Suggested fix:
```python
# Instead of:
query = f"SELECT * FROM users WHERE name = '{user_input}'"

# Use parameterized queries:
cursor.execute("SELECT * FROM users WHERE name = %s", (user_input,))
```
```

---

## Security patterns detected (30+)

| Pattern | Severity |
|---|---|
| Hardcoded passwords / API keys / tokens | 🔴 Critical |
| Private keys in source code | 🔴 Critical |
| SQL injection via f-strings or concatenation | 🔴 Critical |
| Command injection via shell=True | 🔴 Critical |
| JWT signature verification disabled | 🔴 Critical |
| eval() with user input | 🔴 Critical |
| SSL verification disabled | 🟠 High |
| innerHTML with dynamic content (XSS) | 🟠 High |
| Pickle deserialization | 🟠 High |
| yaml.load() without safe_load | 🟠 High |
| Weak cryptographic hashes (MD5/SHA1) | 🟡 Medium |
| CORS wildcard | 🟡 Medium |
| Logging sensitive data | 🟠 High |
| Path traversal patterns | 🟡 Medium |

---

## Configuration

Set these as GitHub Actions Variables (`Settings → Variables → Actions`):

| Variable | Default | Description |
|---|---|---|
| `REVIEW_MODEL` | `claude-opus-4-5` | Claude model to use |
| `SEVERITY_THRESHOLD` | `medium` | Minimum severity to report |
| `FAIL_ON_CRITICAL` | `false` | Fail CI on critical security issues |

Or use the `.env` file for local/webhook deployments:

```bash
cp .env.example .env
# Edit with your keys
```

---

## Local CLI usage

```bash
# Review a GitHub PR
python main.py --repo owner/repo --pr 42

# Review a local diff
git diff main...HEAD | python main.py --stdin

# Dry run (no GitHub posting)
python main.py --repo owner/repo --pr 42 --dry-run --output review.json

# Focus on specific areas
python main.py --repo owner/repo --pr 42 --focus security performance
```

---

## Webhook server (self-hosted)

```bash
# Start webhook server
uvicorn src.api.app:app --port 8005

# Configure GitHub webhook:
# URL: https://your-server.com/webhook
# Content type: application/json
# Events: Pull requests
# Secret: (set GITHUB_WEBHOOK_SECRET env var)
```

---

## Project structure

```
ai-code-review-bot/
├── main.py                          # CLI entry point
├── scripts/
│   └── run_review.py                # GitHub Actions runner
├── src/
│   ├── reviewers/
│   │   └── engine.py                # Core review orchestrator
│   ├── analyzers/
│   │   ├── diff_parser.py           # Unified diff parser
│   │   └── security.py              # Security + complexity + perf analyzers
│   ├── reporters/
│   │   └── github_commenter.py      # GitHub PR comment poster
│   └── api/
│       └── app.py                   # FastAPI webhook + REST API
├── .github/workflows/
│   ├── code-review.yml              # The review bot workflow
│   └── ci.yml                       # Bot's own CI
└── tests/
```

---

## Roadmap

- [ ] Support for GitLab and Bitbucket
- [ ] Custom rule definitions in `.code-review.yml`
- [ ] Language-specific linting integration (ESLint, Pylint, Rubocop)
- [ ] PR diff size limits and file exclusion patterns
- [ ] Review history and trend dashboard
- [ ] Slack/Teams notification on critical findings
- [ ] Self-review (bot reviews its own PRs)

---

## Author

Built by [Murugan Paramasivan](https://github.com/muruganparamasivan-automind) — AI/Agentic AI Solution Leader

---

## License

MIT License
