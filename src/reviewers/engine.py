"""
PR Review Engine
Orchestrates all review dimensions for a pull request diff.
"""

import anthropic
import json
import os
from dataclasses import dataclass, field, asdict
from typing import Optional
from src.analyzers.diff_parser import DiffParser, FileDiff
from src.analyzers.security import SecurityAnalyzer
from src.analyzers.complexity import ComplexityAnalyzer
from src.analyzers.test_coverage import TestCoverageAnalyzer
from src.analyzers.performance import PerformanceAnalyzer
from src.utils.logger import get_logger

logger = get_logger(__name__)

REVIEW_SYSTEM = """You are an elite senior software engineer and security expert conducting a thorough code review.

Your review must be:
- PRECISE: Reference specific line numbers and code snippets
- ACTIONABLE: Every issue must have a concrete fix suggestion with example code
- PRIORITIZED: Clearly mark severity (🔴 Critical / 🟠 High / 🟡 Medium / 🟢 Low / 💡 Suggestion)
- BALANCED: Acknowledge good patterns, not just problems
- LANGUAGE-AWARE: Apply language-specific best practices (Python PEP8, JS ESLint, etc.)

Review dimensions:
1. Correctness — Logic bugs, edge cases, off-by-one errors, null/undefined handling
2. Security — OWASP Top 10, injection, auth flaws, secrets exposure, input validation
3. Performance — O(n²) loops, N+1 queries, missing indexes, memory leaks, blocking calls
4. Maintainability — Code clarity, naming, DRY violations, dead code, magic numbers
5. Test Quality — Coverage gaps, missing assertions, brittle tests, test isolation
6. Architecture — SOLID violations, coupling, abstraction leaks, design patterns
7. Error Handling — Missing try/catch, swallowed exceptions, unhelpful error messages
8. Documentation — Missing docstrings, outdated comments, complex logic without explanation"""


@dataclass
class ReviewComment:
    file: str
    line: int
    severity: str  # critical / high / medium / low / suggestion
    category: str  # security / performance / correctness / maintainability / etc.
    title: str
    body: str
    suggestion: Optional[str] = None
    code_fix: Optional[str] = None


@dataclass
class ReviewSummary:
    overall_score: int  # 0-100
    recommendation: str  # APPROVE / REQUEST_CHANGES / COMMENT
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    suggestion_count: int = 0
    praise: list = field(default_factory=list)
    summary_text: str = ""
    security_passed: bool = True
    performance_passed: bool = True


@dataclass
class PRReview:
    pr_number: int
    repo: str
    comments: list[ReviewComment]
    summary: ReviewSummary
    file_reviews: dict
    static_analysis: dict
    tokens_used: int
    model: str


class PRReviewEngine:
    def __init__(self, model: str = "claude-opus-4-5"):
        self.client = anthropic.Anthropic()
        self.model = model
        self.diff_parser = DiffParser()
        self.security_analyzer = SecurityAnalyzer()
        self.complexity_analyzer = ComplexityAnalyzer()
        self.test_analyzer = TestCoverageAnalyzer()
        self.perf_analyzer = PerformanceAnalyzer()

    def review_pr(
        self,
        diff: str,
        pr_number: int,
        repo: str,
        pr_title: str = "",
        pr_description: str = "",
        base_branch: str = "main",
        config: Optional[dict] = None,
    ) -> PRReview:
        """
        Run comprehensive PR review. Returns structured PRReview object.
        """
        cfg = config or {}
        logger.info(f"Reviewing PR #{pr_number} in {repo}")

        # Parse diff into structured file diffs
        file_diffs = self.diff_parser.parse(diff)
        logger.info(f"Parsed {len(file_diffs)} changed files")

        # Static analysis (fast, no LLM needed)
        static_results = self._run_static_analysis(file_diffs)

        # LLM review per file (batched for efficiency)
        file_reviews = {}
        all_comments = []
        total_tokens = 0

        # Group small files for batch review
        batches = self._create_batches(file_diffs, max_chars_per_batch=12000)

        for batch_idx, batch in enumerate(batches):
            logger.info(f"  Reviewing batch {batch_idx + 1}/{len(batches)} ({len(batch)} files)")
            batch_result = self._review_file_batch(
                batch, pr_title, pr_description, cfg
            )
            for file_path, result in batch_result["file_reviews"].items():
                file_reviews[file_path] = result
                all_comments.extend(result.get("comments", []))
            total_tokens += batch_result["tokens"]

        # Convert raw comments to ReviewComment objects
        review_comments = self._parse_comments(all_comments, file_reviews)

        # Add static analysis findings
        review_comments.extend(self._static_to_comments(static_results))

        # Generate overall summary
        summary_result = self._generate_summary(
            review_comments, file_reviews, pr_title, pr_description, total_tokens
        )
        total_tokens += summary_result["tokens"]

        summary = ReviewSummary(
            overall_score=summary_result["score"],
            recommendation=summary_result["recommendation"],
            critical_count=sum(1 for c in review_comments if c.severity == "critical"),
            high_count=sum(1 for c in review_comments if c.severity == "high"),
            medium_count=sum(1 for c in review_comments if c.severity == "medium"),
            low_count=sum(1 for c in review_comments if c.severity == "low"),
            suggestion_count=sum(1 for c in review_comments if c.severity == "suggestion"),
            praise=summary_result.get("praise", []),
            summary_text=summary_result["summary"],
            security_passed=not any(c.severity == "critical" and c.category == "security" for c in review_comments),
            performance_passed=not any(c.severity in ("critical", "high") and c.category == "performance" for c in review_comments),
        )

        return PRReview(
            pr_number=pr_number,
            repo=repo,
            comments=review_comments,
            summary=summary,
            file_reviews=file_reviews,
            static_analysis=static_results,
            tokens_used=total_tokens,
            model=self.model,
        )

    def _review_file_batch(self, file_diffs: list[FileDiff], pr_title: str,
                            pr_description: str, config: dict) -> dict:
        """Review a batch of files in one LLM call."""
        files_text = "\n\n".join([
            f"=== FILE: {f.filename} ({f.language}) ===\n"
            f"Changed: +{f.additions} -{f.deletions} lines\n\n"
            f"{f.patch[:4000]}"
            for f in file_diffs
        ])

        focus_areas = config.get("focus_areas", ["security", "correctness", "performance", "maintainability"])
        severity_threshold = config.get("severity_threshold", "low")

        prompt = f"""Review these code changes from PR: "{pr_title}"

PR Description: {pr_description or 'No description provided'}

{files_text}

Review focus: {', '.join(focus_areas)}
Minimum severity to report: {severity_threshold}

For each issue found, provide a structured comment. Return JSON:
{{
  "file_reviews": {{
    "<filename>": {{
      "summary": "one-line summary of this file's changes",
      "quality_score": <0-100>,
      "good_practices": ["list of good patterns found"],
      "comments": [
        {{
          "line": <line number in diff>,
          "severity": "critical|high|medium|low|suggestion",
          "category": "security|performance|correctness|maintainability|test|architecture|documentation",
          "title": "short issue title",
          "body": "detailed explanation with why it matters",
          "code_fix": "corrected code snippet (optional)"
        }}
      ]
    }}
  }}
}}"""

        response = self.client.messages.create(
            model=self.model,
            max_tokens=4096,
            system=REVIEW_SYSTEM,
            messages=[{"role": "user", "content": prompt}]
        )

        raw = response.content[0].text.strip()
        try:
            if "```" in raw:
                raw = raw.split("```")[1].replace("json", "").strip()
            result = json.loads(raw)
        except Exception:
            import re
            m = re.search(r'\{[\s\S]*\}', raw)
            result = json.loads(m.group()) if m else {"file_reviews": {}}

        return {
            "file_reviews": result.get("file_reviews", {}),
            "tokens": response.usage.input_tokens + response.usage.output_tokens
        }

    def _generate_summary(self, comments: list[ReviewComment], file_reviews: dict,
                           pr_title: str, pr_description: str, tokens_so_far: int) -> dict:
        """Generate overall PR summary and recommendation."""
        comment_summary = "\n".join([
            f"- [{c.severity.upper()}] {c.file}:{c.line} — {c.title}"
            for c in comments[:30]
        ])

        file_scores = {f: r.get("quality_score", 0) for f, r in file_reviews.items() if "quality_score" in r}
        avg_score = int(sum(file_scores.values()) / max(len(file_scores), 1))

        prompt = f"""Summarize this code review for PR: "{pr_title}"

Issues found:
{comment_summary or "No significant issues found"}

File quality scores: {json.dumps(file_scores)}

Provide a JSON summary:
{{
  "score": <overall quality score 0-100>,
  "recommendation": "APPROVE|REQUEST_CHANGES|COMMENT",
  "summary": "2-3 paragraph professional summary of the PR quality, key issues, and overall assessment",
  "praise": ["specific good things about this PR"],
  "top_priorities": ["most important things to fix before merging"]
}}"""

        response = self.client.messages.create(
            model="claude-haiku-4-5-20251001",
            max_tokens=1024,
            messages=[{"role": "user", "content": prompt}]
        )

        raw = response.content[0].text.strip()
        try:
            if "```" in raw:
                raw = raw.split("```")[1].replace("json", "").strip()
            result = json.loads(raw)
        except Exception:
            result = {
                "score": avg_score,
                "recommendation": "COMMENT",
                "summary": raw[:500],
                "praise": [],
                "top_priorities": []
            }

        result["tokens"] = response.usage.input_tokens + response.usage.output_tokens
        return result

    def _run_static_analysis(self, file_diffs: list[FileDiff]) -> dict:
        """Fast static analysis without LLM."""
        results = {
            "security": self.security_analyzer.analyze(file_diffs),
            "complexity": self.complexity_analyzer.analyze(file_diffs),
            "test_coverage": self.test_analyzer.analyze(file_diffs),
            "performance": self.perf_analyzer.analyze(file_diffs),
        }
        return results

    def _parse_comments(self, raw_comments: list, file_reviews: dict) -> list[ReviewComment]:
        """Convert raw comment dicts to ReviewComment objects."""
        comments = []
        for file_path, review in file_reviews.items():
            for c in review.get("comments", []):
                try:
                    comments.append(ReviewComment(
                        file=file_path,
                        line=int(c.get("line", 1)),
                        severity=c.get("severity", "medium"),
                        category=c.get("category", "correctness"),
                        title=c.get("title", ""),
                        body=c.get("body", ""),
                        code_fix=c.get("code_fix"),
                    ))
                except Exception:
                    pass
        return comments

    def _static_to_comments(self, static_results: dict) -> list[ReviewComment]:
        """Convert static analysis findings to ReviewComment objects."""
        comments = []
        for category, findings in static_results.items():
            for finding in findings.get("findings", []):
                comments.append(ReviewComment(
                    file=finding.get("file", "unknown"),
                    line=finding.get("line", 1),
                    severity=finding.get("severity", "medium"),
                    category=category,
                    title=finding.get("title", ""),
                    body=finding.get("body", ""),
                    code_fix=finding.get("fix"),
                ))
        return comments

    def _create_batches(self, file_diffs: list[FileDiff], max_chars_per_batch: int) -> list[list[FileDiff]]:
        """Group files into batches by size."""
        batches, current_batch, current_size = [], [], 0
        for fd in file_diffs:
            size = len(fd.patch)
            if current_batch and current_size + size > max_chars_per_batch:
                batches.append(current_batch)
                current_batch, current_size = [], 0
            current_batch.append(fd)
            current_size += size
        if current_batch:
            batches.append(current_batch)
        return batches or [[]]
