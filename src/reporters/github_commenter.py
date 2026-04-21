"""
GitHub PR Commenter
Posts review comments, inline suggestions, and summary to GitHub PRs via REST API.
"""

import os
import json
import httpx
from typing import Optional
from src.reviewers.engine import PRReview, ReviewComment
from src.utils.logger import get_logger

logger = get_logger(__name__)

SEVERITY_EMOJI = {
    "critical": "🔴",
    "high": "🟠",
    "medium": "🟡",
    "low": "🟢",
    "suggestion": "💡",
}

CATEGORY_EMOJI = {
    "security": "🔒",
    "performance": "⚡",
    "correctness": "🐛",
    "maintainability": "🔧",
    "test": "🧪",
    "architecture": "🏗️",
    "documentation": "📝",
}

RECOMMENDATION_EMOJI = {
    "APPROVE": "✅",
    "REQUEST_CHANGES": "❌",
    "COMMENT": "💬",
}


class GitHubCommenter:
    def __init__(self, token: Optional[str] = None):
        self.token = token or os.getenv("GITHUB_TOKEN", "")
        self.base_url = "https://api.github.com"
        self.headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github.v3+json",
            "Content-Type": "application/json",
            "User-Agent": "ai-code-review-bot/1.0",
        }

    async def post_review(
        self,
        owner: str,
        repo: str,
        pr_number: int,
        review: PRReview,
        commit_sha: str,
        post_inline: bool = True,
        post_summary: bool = True,
        dry_run: bool = False,
    ) -> dict:
        """Post the full PR review to GitHub."""
        results = {"inline_comments": 0, "summary_posted": False, "errors": []}

        summary_body = self._build_summary_comment(review)

        if dry_run:
            logger.info("[DRY RUN] Would post the following review:")
            logger.info(f"Summary ({len(summary_body)} chars)")
            logger.info(f"Inline comments: {len(review.comments)}")
            return {"dry_run": True, "summary_preview": summary_body[:500], "comment_count": len(review.comments)}

        async with httpx.AsyncClient(timeout=30) as client:
            # Post inline review comments (GitHub review API)
            if post_inline and review.comments:
                inline_comments = self._build_inline_comments(review.comments)
                review_payload = {
                    "commit_id": commit_sha,
                    "body": summary_body,
                    "event": review.summary.recommendation,  # APPROVE / REQUEST_CHANGES / COMMENT
                    "comments": inline_comments[:50],  # GitHub max 50 per review
                }

                try:
                    resp = await client.post(
                        f"{self.base_url}/repos/{owner}/{repo}/pulls/{pr_number}/reviews",
                        headers=self.headers,
                        json=review_payload,
                    )
                    if resp.status_code in (200, 201):
                        results["inline_comments"] = len(inline_comments)
                        results["summary_posted"] = True
                        results["review_id"] = resp.json().get("id")
                        logger.info(f"Review posted: {len(inline_comments)} inline comments")
                    else:
                        results["errors"].append(f"Review POST failed: {resp.status_code} {resp.text[:200]}")
                        # Fallback: post as issue comment
                        await self._post_issue_comment(client, owner, repo, pr_number, summary_body, results)

                except Exception as e:
                    results["errors"].append(str(e))
                    await self._post_issue_comment(client, owner, repo, pr_number, summary_body, results)

            elif post_summary:
                await self._post_issue_comment(client, owner, repo, pr_number, summary_body, results)

            # Add labels based on review result
            await self._apply_labels(client, owner, repo, pr_number, review)

        return results

    async def _post_issue_comment(self, client, owner, repo, pr_number, body, results):
        """Fallback: post as a regular PR comment."""
        try:
            resp = await client.post(
                f"{self.base_url}/repos/{owner}/{repo}/issues/{pr_number}/comments",
                headers=self.headers,
                json={"body": body},
            )
            results["summary_posted"] = resp.status_code in (200, 201)
        except Exception as e:
            results["errors"].append(f"Issue comment failed: {e}")

    async def _apply_labels(self, client, owner, repo, pr_number, review: PRReview):
        """Apply review labels to the PR."""
        labels_to_add = []
        if review.summary.critical_count > 0:
            labels_to_add.append("review: critical issues")
        elif review.summary.high_count > 0:
            labels_to_add.append("review: needs work")
        elif review.summary.recommendation == "APPROVE":
            labels_to_add.append("review: approved")

        if not review.summary.security_passed:
            labels_to_add.append("security: issues found")

        if labels_to_add:
            try:
                await client.post(
                    f"{self.base_url}/repos/{owner}/{repo}/issues/{pr_number}/labels",
                    headers=self.headers,
                    json={"labels": labels_to_add},
                )
            except Exception:
                pass

    def _build_inline_comments(self, comments: list[ReviewComment]) -> list[dict]:
        """Build GitHub inline review comment payloads."""
        inline = []
        for c in comments:
            emoji = SEVERITY_EMOJI.get(c.severity, "💬")
            cat_emoji = CATEGORY_EMOJI.get(c.category, "📌")
            body = f"{emoji} **{c.severity.upper()} — {cat_emoji} {c.category.title()}**: {c.title}\n\n{c.body}"
            if c.code_fix:
                body += f"\n\n**Suggested fix:**\n```\n{c.code_fix}\n```"

            inline.append({
                "path": c.file,
                "line": max(1, c.line),
                "side": "RIGHT",
                "body": body,
            })
        return inline

    def _build_summary_comment(self, review: PRReview) -> str:
        """Build the main PR review summary as a rich Markdown comment."""
        s = review.summary
        rec_emoji = RECOMMENDATION_EMOJI.get(s.recommendation, "💬")

        # Score bar
        score_bar = self._score_bar(s.overall_score)

        # Issue breakdown table
        issue_rows = ""
        if s.critical_count: issue_rows += f"| 🔴 Critical | {s.critical_count} | Fix before merge |\n"
        if s.high_count: issue_rows += f"| 🟠 High | {s.high_count} | Should fix |\n"
        if s.medium_count: issue_rows += f"| 🟡 Medium | {s.medium_count} | Consider fixing |\n"
        if s.low_count: issue_rows += f"| 🟢 Low | {s.low_count} | Minor improvements |\n"
        if s.suggestion_count: issue_rows += f"| 💡 Suggestion | {s.suggestion_count} | Optional |\n"

        # Security/performance badges
        security_badge = "✅ PASSED" if s.security_passed else "❌ FAILED"
        perf_badge = "✅ PASSED" if s.performance_passed else "⚠️ ISSUES FOUND"

        # File summary table
        file_table = ""
        for file_path, file_review in review.file_reviews.items():
            score = file_review.get("quality_score", "N/A")
            summary = file_review.get("summary", "")[:60]
            comment_count = len(file_review.get("comments", []))
            file_table += f"| `{file_path}` | {score}/100 | {comment_count} | {summary} |\n"

        # Praise section
        praise_text = ""
        if s.praise:
            praise_text = "\n### 👍 What's Good\n" + "\n".join(f"- {p}" for p in s.praise)

        return f"""## 🤖 AI Code Review — PR #{review.pr_number}

> Powered by Claude | Model: `{review.model}` | Tokens: {review.tokens_used:,}

---

### {rec_emoji} Verdict: **{s.recommendation}** | Quality Score: **{s.overall_score}/100**

{score_bar}

---

### 📊 Issue Summary

| Severity | Count | Action |
|---|---|---|
{issue_rows or "| ✅ No issues | 0 | LGTM! |"}

### 🛡️ Security Check: {security_badge}
### ⚡ Performance Check: {perf_badge}

---

### 📝 Review Summary

{s.summary_text}
{praise_text}

---

### 📁 Files Reviewed

| File | Score | Issues | Summary |
|---|---|---|---|
{file_table or "| No files changed | - | - | - |\n"}

---

### 🔬 Static Analysis

| Check | Result |
|---|---|
| Security Patterns | {review.static_analysis.get("security", {}).get("summary", "N/A")} |
| Complexity | {review.static_analysis.get("complexity", {}).get("summary", "N/A")} |
| Test Coverage | {review.static_analysis.get("test_coverage", {}).get("summary", "N/A")} |
| Performance Patterns | {review.static_analysis.get("performance", {}).get("summary", "N/A")} |

---

<details>
<summary>ℹ️ About this review</summary>

This review was generated automatically by [ai-code-review-bot](https://github.com/muruganparamasivan-automind/ai-code-review-bot).
- Reviews all changed files for security, performance, correctness, and maintainability
- Posts inline comments on specific lines
- Runs static analysis for common anti-patterns
- Uses Claude {review.model} for AI-powered analysis

</details>"""

    def _score_bar(self, score: int) -> str:
        """Generate a visual score bar."""
        filled = score // 10
        empty = 10 - filled
        bar = "█" * filled + "░" * empty
        color = "🟢" if score >= 80 else ("🟡" if score >= 60 else "🔴")
        return f"{color} `{bar}` {score}%"
