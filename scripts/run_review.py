#!/usr/bin/env python3
"""
GitHub Actions runner script.
Reads PR context from environment, runs review, posts results.
"""

import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from src.reviewers.engine import PRReviewEngine
from src.reporters.github_commenter import GitHubCommenter
from src.utils.logger import get_logger

logger = get_logger("actions_runner")


async def main():
    # Read environment
    pr_number = int(os.getenv("PR_NUMBER", "0"))
    pr_title = os.getenv("PR_TITLE", "")
    repo = os.getenv("REPO", "")
    commit_sha = os.getenv("COMMIT_SHA", "")
    model = os.getenv("REVIEW_MODEL", "claude-opus-4-5")
    severity_threshold = os.getenv("SEVERITY_THRESHOLD", "medium")
    dry_run = os.getenv("DRY_RUN", "false").lower() == "true"
    github_token = os.getenv("GITHUB_TOKEN", "")

    if not pr_number or not repo:
        logger.error("PR_NUMBER and REPO must be set")
        sys.exit(1)

    owner, repo_name = repo.split("/", 1)

    # Read diff from file (set by GitHub Actions step)
    diff_path = "/tmp/pr.diff"
    if not os.path.exists(diff_path):
        logger.error(f"Diff file not found: {diff_path}")
        sys.exit(1)

    with open(diff_path) as f:
        diff = f.read()

    if not diff.strip():
        logger.info("Empty diff — nothing to review")
        return

    logger.info(f"Reviewing PR #{pr_number} in {repo} ({len(diff)} chars)")

    # Config from env / Actions variables
    config = {
        "model": model,
        "severity_threshold": severity_threshold,
        "focus_areas": ["security", "correctness", "performance", "maintainability", "test"],
        "dry_run": dry_run,
    }

    # Run review
    engine = PRReviewEngine(model=model)
    review = engine.review_pr(
        diff=diff,
        pr_number=pr_number,
        repo=repo,
        pr_title=pr_title,
        pr_description="",
        config=config,
    )

    # Post to GitHub
    commenter = GitHubCommenter(github_token)
    result = await commenter.post_review(
        owner=owner,
        repo=repo_name,
        pr_number=pr_number,
        review=review,
        commit_sha=commit_sha,
        dry_run=dry_run,
    )

    # Save results as artifact
    output = {
        "pr_number": pr_number,
        "repo": repo,
        "recommendation": review.summary.recommendation,
        "score": review.summary.overall_score,
        "critical": review.summary.critical_count,
        "high": review.summary.high_count,
        "medium": review.summary.medium_count,
        "low": review.summary.low_count,
        "total_comments": len(review.comments),
        "tokens_used": review.tokens_used,
        "model": model,
        "post_result": result,
    }

    with open("review_output.json", "w") as f:
        json.dump(output, f, indent=2)

    logger.info(f"Review complete: {review.summary.recommendation} (score: {review.summary.overall_score})")
    logger.info(f"Issues: {review.summary.critical_count} critical, {review.summary.high_count} high")

    # Fail CI on critical security issues (optional)
    fail_on_critical = os.getenv("FAIL_ON_CRITICAL", "false").lower() == "true"
    if fail_on_critical and review.summary.critical_count > 0:
        logger.error(f"Failing CI: {review.summary.critical_count} critical issues found")
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())
