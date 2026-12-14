from __future__ import annotations

import asyncio
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import os
from pathlib import Path
import sys
from typing import Any
from urllib.parse import urlparse

from celery import Celery
from playwright.sync_api import sync_playwright

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())

REDIS_URL = os.getenv("CELERY_BROKER_URL", os.getenv("REDIS_URL", "redis://localhost:6379/0"))
RESULT_BACKEND = os.getenv("CELERY_RESULT_BACKEND", REDIS_URL)
ARTIFACT_DIR = Path(os.getenv("SANDBOX_ARTIFACT_DIR", "data/sandbox_artifacts"))

celery_app = Celery(
    "shadowops_sandbox",
    broker=REDIS_URL,
    backend=RESULT_BACKEND,
)
celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    task_time_limit=60,
)


@dataclass
class DetonationResult:
    url: str
    final_url: str
    status_code: int | None
    title: str
    extracted_text: str
    external_domains: list[str] = field(default_factory=list)
    requested_urls_count: int = 0
    password_inputs_count: int = 0
    forms_count: int = 0
    screenshot_path: str | None = None
    error: str | None = None
    detonated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def detonate_url_sync(
    url: str,
    timeout_ms: int = 15000,
    max_text_chars: int = 4000,
    save_screenshot: bool = True,
    job_id: str | None = None,
) -> dict[str, Any]:
    parsed_initial = urlparse(url)
    initial_host = (parsed_initial.hostname or "").lower()
    external_hosts: set[str] = set()
    requested_urls: list[str] = []
    status_code: int | None = None
    screenshot_file: str | None = None

    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(
                viewport={"width": 1280, "height": 800},
                java_script_enabled=True,
            )
            page = context.new_page()
            page.set_default_timeout(timeout_ms)

            def _on_request(req: Any) -> None:
                req_url = req.url
                requested_urls.append(req_url)
                host = (urlparse(req_url).hostname or "").lower()
                if host and host != initial_host:
                    external_hosts.add(host)

            page.on("request", _on_request)

            response = page.goto(url, wait_until="domcontentloaded")
            if response is not None:
                status_code = response.status

            try:
                page.wait_for_load_state("networkidle", timeout=4000)
            except Exception:
                pass

            title = page.title()
            raw_text = page.evaluate(
                "() => (document.body ? document.body.innerText : '')"
            )
            cleaned_text = " ".join(str(raw_text).split())[:max_text_chars]

            dom_stats = page.evaluate(
                """() => {
                    const forms = document.querySelectorAll('form').length;
                    const pwInputs = document.querySelectorAll('input[type="password"]').length;
                    return { forms, pwInputs };
                }"""
            )

            if save_screenshot:
                stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                safe_name = f"{job_id or stamp}_{initial_host or 'target'}.png"
                out_path = ARTIFACT_DIR / safe_name
                page.screenshot(path=str(out_path), full_page=False)
                screenshot_file = str(out_path)

            final_url = page.url
            context.close()
            browser.close()

            return DetonationResult(
                url=url,
                final_url=final_url,
                status_code=status_code,
                title=title,
                extracted_text=cleaned_text,
                external_domains=sorted(external_hosts),
                requested_urls_count=len(requested_urls),
                password_inputs_count=int(dom_stats.get("pwInputs", 0)),
                forms_count=int(dom_stats.get("forms", 0)),
                screenshot_path=screenshot_file,
            ).to_dict()
    except Exception as exc:
        return DetonationResult(
            url=url,
            final_url=url,
            status_code=status_code,
            title="",
            extracted_text="",
            external_domains=sorted(external_hosts),
            requested_urls_count=len(requested_urls),
            screenshot_path=screenshot_file,
            error=str(exc),
        ).to_dict()


@celery_app.task(name="sandbox.detonate_url", bind=True)
def detonate_url_task(
    self: Any,
    url: str,
    timeout_ms: int = 15000,
    max_text_chars: int = 4000,
    save_screenshot: bool = True,
) -> dict[str, Any]:
    return detonate_url_sync(
        url=url,
        timeout_ms=timeout_ms,
        max_text_chars=max_text_chars,
        save_screenshot=save_screenshot,
        job_id=getattr(self.request, "id", None),
    )