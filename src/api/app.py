"""
AI Code Review Bot — FastAPI Backend
Handles GitHub webhooks and REST API for triggering reviews.
"""

import hashlib
import hmac
import json
import os
from typing import Optional
from fastapi import FastAPI, Request, HTTPException, BackgroundTasks, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from concurrent.futures import ThreadPoolExecutor
import httpx

from src.reviewers.engine import PRReviewEngine
from src.reporters.github_commenter import GitHubCommenter
from src.utils.logger import get_logger

logger = get_logger(__name__)

app = FastAPI(
    title="AI Code Review Bot API",
    description="Claude-powered PR review bot with security, performance, and quality analysis",
    version="1.0.0",
)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

executor = ThreadPoolExecutor(max_workers=4)
WEBHOOK_SECRET = os.getenv("GITHUB_WEBHOOK_SECRET", "")
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "")


def verify_signature(payload: bytes, signature: str) -> bool:
    """Verify GitHub webhook HMAC signature."""
    if not WEBHOOK_SECRET:
        return True
    expected = "sha256=" + hmac.new(WEBHOOK_SECRET.encode(), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


async def get_pr_diff(owner: str, repo: str, pr_number: int) -> tuple[str, str]:
    """Fetch PR diff and latest commit SHA from GitHub."""
    headers = {
        "Authorization": f"Bearer {GITHUB_TOKEN}",
        "Accept": "application/vnd.github.v3.diff",
        "User-Agent": "ai-code-review-bot/1.0",
    }
    async with httpx.AsyncClient(timeout=30) as client:
        # Get diff
        resp = await client.get(
            f"https://api.github.com/repos/{owner}/{repo}/pulls/{pr_number}",
            headers={**headers, "Accept": "application/vnd.github.v3.diff"},
        )
        diff = resp.text

        # Get commit SHA
        resp2 = await client.get(
            f"https://api.github.com/repos/{owner}/{repo}/pulls/{pr_number}",
            headers={**headers, "Accept": "application/vnd.github.v3+json"},
        )
        pr_data = resp2.json()
        commit_sha = pr_data.get("head", {}).get("sha", "")

    return diff, commit_sha


async def run_review(owner: str, repo: str, pr_number: int, pr_title: str,
                      pr_description: str, commit_sha: str, config: dict):
    """Execute full review pipeline asynchronously."""
    try:
        diff, sha = await get_pr_diff(owner, repo, pr_number)
        if not sha:
            sha = commit_sha

        engine = PRReviewEngine(model=config.get("model", "claude-opus-4-5"))
        review = engine.review_pr(
            diff=diff,
            pr_number=pr_number,
            repo=f"{owner}/{repo}",
            pr_title=pr_title,
            pr_description=pr_description,
            config=config,
        )

        commenter = GitHubCommenter(GITHUB_TOKEN)
        result = await commenter.post_review(
            owner=owner,
            repo=repo,
            pr_number=pr_number,
            review=review,
            commit_sha=sha,
            dry_run=config.get("dry_run", False),
        )

        logger.info(f"Review complete for PR #{pr_number}: {result}")
        return result

    except Exception as e:
        logger.error(f"Review failed for PR #{pr_number}: {e}")
        raise


# ── Webhook Handler ────────────────────────────────────────────────────────────
@app.post("/webhook")
async def github_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
    x_github_event: str = Header(default=""),
    x_hub_signature_256: str = Header(default=""),
):
    """GitHub webhook endpoint. Triggers review on PR opened/synchronized."""
    payload_bytes = await request.body()

    if WEBHOOK_SECRET and not verify_signature(payload_bytes, x_hub_signature_256):
        raise HTTPException(401, "Invalid webhook signature")

    if x_github_event not in ("pull_request",):
        return {"status": "ignored", "event": x_github_event}

    payload = json.loads(payload_bytes)
    action = payload.get("action", "")

    if action not in ("opened", "synchronize", "reopened"):
        return {"status": "ignored", "action": action}

    pr = payload["pull_request"]
    repo_data = payload["repository"]
    owner = repo_data["owner"]["login"]
    repo = repo_data["name"]
    pr_number = pr["number"]
    pr_title = pr.get("title", "")
    pr_description = pr.get("body", "") or ""
    commit_sha = pr["head"]["sha"]

    # Load config from .code-review.yml if present (use defaults)
    config = {
        "model": os.getenv("REVIEW_MODEL", "claude-opus-4-5"),
        "focus_areas": ["security", "correctness", "performance", "maintainability", "test"],
        "severity_threshold": os.getenv("SEVERITY_THRESHOLD", "low"),
        "dry_run": os.getenv("DRY_RUN", "false").lower() == "true",
    }

    background_tasks.add_task(
        lambda: executor.submit(
            lambda: __import__("asyncio").run(
                run_review(owner, repo, pr_number, pr_title, pr_description, commit_sha, config)
            )
        )
    )

    logger.info(f"Review triggered for {owner}/{repo} PR #{pr_number}")
    return {"status": "review_triggered", "pr": pr_number, "repo": f"{owner}/{repo}"}


# ── Manual Review API ─────────────────────────────────────────────────────────
class ReviewRequest(BaseModel):
    owner: str
    repo: str
    pr_number: int
    model: str = "claude-opus-4-5"
    dry_run: bool = False
    focus_areas: list = ["security", "correctness", "performance", "maintainability"]
    severity_threshold: str = "low"


class DiffReviewRequest(BaseModel):
    diff: str
    pr_title: str = "Manual Review"
    pr_description: str = ""
    model: str = "claude-opus-4-5"
    focus_areas: list = ["security", "correctness", "performance", "maintainability"]


@app.get("/health")
def health():
    return {"status": "ok", "service": "AI Code Review Bot"}


@app.post("/review/pr")
async def review_pr(request: ReviewRequest):
    """Manually trigger a review for any PR."""
    diff, commit_sha = await get_pr_diff(request.owner, request.repo, request.pr_number)
    config = request.dict()

    engine = PRReviewEngine(model=request.model)
    pr_data_resp = httpx.get(
        f"https://api.github.com/repos/{request.owner}/{request.repo}/pulls/{request.pr_number}",
        headers={"Authorization": f"Bearer {GITHUB_TOKEN}", "Accept": "application/vnd.github.v3+json"}
    ).json()

    review = engine.review_pr(
        diff=diff,
        pr_number=request.pr_number,
        repo=f"{request.owner}/{request.repo}",
        pr_title=pr_data_resp.get("title", ""),
        pr_description=pr_data_resp.get("body", "") or "",
        config=config,
    )

    commenter = GitHubCommenter(GITHUB_TOKEN)
    post_result = await commenter.post_review(
        owner=request.owner, repo=request.repo,
        pr_number=request.pr_number, review=review,
        commit_sha=commit_sha, dry_run=request.dry_run,
    )

    return {
        "pr_number": request.pr_number,
        "recommendation": review.summary.recommendation,
        "score": review.summary.overall_score,
        "critical_count": review.summary.critical_count,
        "high_count": review.summary.high_count,
        "total_comments": len(review.comments),
        "tokens_used": review.tokens_used,
        "post_result": post_result,
    }


@app.post("/review/diff")
def review_diff(request: DiffReviewRequest):
    """Review a raw diff string directly (no GitHub needed)."""
    engine = PRReviewEngine(model=request.model)
    review = engine.review_pr(
        diff=request.diff,
        pr_number=0,
        repo="local",
        pr_title=request.pr_title,
        pr_description=request.pr_description,
        config={"focus_areas": request.focus_areas},
    )

    from dataclasses import asdict
    return {
        "recommendation": review.summary.recommendation,
        "score": review.summary.overall_score,
        "summary": review.summary.summary_text,
        "critical_count": review.summary.critical_count,
        "high_count": review.summary.high_count,
        "comments": [
            {"file": c.file, "line": c.line, "severity": c.severity,
             "category": c.category, "title": c.title, "body": c.body}
            for c in review.comments
        ],
        "tokens_used": review.tokens_used,
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("src.api.app:app", host="0.0.0.0", port=8005, reload=True)
