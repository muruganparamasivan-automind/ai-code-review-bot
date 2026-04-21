#!/usr/bin/env python3
"""
AI Code Review Bot — CLI
Manually review PRs or local diffs from the terminal.

Usage:
    python main.py --repo owner/repo --pr 42
    python main.py --diff /path/to/changes.diff
    python main.py --repo owner/repo --pr 42 --dry-run
    git diff main...HEAD | python main.py --stdin
"""

import argparse
import asyncio
import json
import sys
import os

sys.path.insert(0, os.path.dirname(__file__))

from src.reviewers.engine import PRReviewEngine
from src.reporters.github_commenter import GitHubCommenter
from src.utils.logger import get_logger

logger = get_logger("cli")


async def main():
    parser = argparse.ArgumentParser(
        description="AI Code Review Bot — Claude-powered PR reviews",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--repo", help="GitHub repo (owner/repo)")
    parser.add_argument("--pr", type=int, help="PR number")
    parser.add_argument("--diff", help="Path to diff file")
    parser.add_argument("--stdin", action="store_true", help="Read diff from stdin")
    parser.add_argument("--model", default="claude-opus-4-5", help="Claude model to use")
    parser.add_argument("--dry-run", action="store_true", help="Don't post to GitHub")
    parser.add_argument("--output", default=None, help="Save review JSON to file")
    parser.add_argument("--severity", default="low", choices=["critical", "high", "medium", "low", "suggestion"])
    parser.add_argument("--focus", nargs="+", default=["security", "correctness", "performance", "maintainability"])
    args = parser.parse_args()

    diff = ""
    pr_title = "Local Review"

    if args.stdin:
        diff = sys.stdin.read()
    elif args.diff:
        with open(args.diff) as f:
            diff = f.read()
    elif args.repo and args.pr:
        import httpx
        token = os.getenv("GITHUB_TOKEN", "")
        owner, repo_name = args.repo.split("/", 1)
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.get(
                f"https://api.github.com/repos/{args.repo}/pulls/{args.pr}",
                headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github.v3.diff"}
            )
            diff = resp.text
            resp2 = await client.get(
                f"https://api.github.com/repos/{args.repo}/pulls/{args.pr}",
                headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github.v3+json"}
            )
            pr_data = resp2.json()
            pr_title = pr_data.get("title", "")
            commit_sha = pr_data.get("head", {}).get("sha", "")
    else:
        parser.error("Provide --repo + --pr, --diff, or --stdin")

    if not diff.strip():
        print("No diff content to review.")
        sys.exit(0)

    print(f"\n{'='*65}")
    print(f"  AI Code Review Bot — Claude {args.model}")
    print(f"{'='*65}")
    print(f"  PR     : {args.pr or 'local'}")
    print(f"  Repo   : {args.repo or 'local'}")
    print(f"  Focus  : {', '.join(args.focus)}")
    print(f"  Dry run: {args.dry_run}")
    print(f"{'='*65}\n")

    config = {
        "model": args.model,
        "focus_areas": args.focus,
        "severity_threshold": args.severity,
        "dry_run": args.dry_run,
    }

    engine = PRReviewEngine(model=args.model)
    review = engine.review_pr(
        diff=diff,
        pr_number=args.pr or 0,
        repo=args.repo or "local",
        pr_title=pr_title,
        config=config,
    )

    # Print summary
    print(f"\n{'='*65}")
    print(f"  VERDICT: {review.summary.recommendation}  |  Score: {review.summary.overall_score}/100")
    print(f"{'='*65}")
    print(f"  🔴 Critical : {review.summary.critical_count}")
    print(f"  🟠 High     : {review.summary.high_count}")
    print(f"  🟡 Medium   : {review.summary.medium_count}")
    print(f"  🟢 Low      : {review.summary.low_count}")
    print(f"  💡 Suggest  : {review.summary.suggestion_count}")
    print(f"  Tokens used : {review.tokens_used:,}")
    print(f"{'='*65}")

    if review.comments:
        print("\n📋 TOP ISSUES:")
        for c in sorted(review.comments, key=lambda x: ["critical","high","medium","low","suggestion"].index(x.severity))[:10]:
            sev_icons = {"critical":"🔴","high":"🟠","medium":"🟡","low":"🟢","suggestion":"💡"}
            print(f"  {sev_icons.get(c.severity,'•')} [{c.severity.upper()}] {c.file}:{c.line} — {c.title}")

    print(f"\n{review.summary.summary_text[:400]}\n")

    # Post to GitHub if not dry-run and we have a real PR
    if args.repo and args.pr and not args.dry_run:
        token = os.getenv("GITHUB_TOKEN", "")
        owner, repo_name = args.repo.split("/", 1)
        commenter = GitHubCommenter(token)
        result = await commenter.post_review(
            owner=owner, repo=repo_name, pr_number=args.pr,
            review=review, commit_sha=commit_sha, dry_run=False,
        )
        print(f"Posted to GitHub: {result}")

    # Save output
    if args.output:
        output = {
            "recommendation": review.summary.recommendation,
            "score": review.summary.overall_score,
            "comments": [
                {"file": c.file, "line": c.line, "severity": c.severity,
                 "category": c.category, "title": c.title, "body": c.body}
                for c in review.comments
            ],
        }
        with open(args.output, "w") as f:
            json.dump(output, f, indent=2)
        print(f"\nReview saved to: {args.output}")


if __name__ == "__main__":
    asyncio.run(main())
