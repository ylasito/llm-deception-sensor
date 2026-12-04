"""Static web artifacts for passive, same-origin lab observations."""
from __future__ import annotations

from html import escape


INDEX_PATH = "/web/"
CANARY_PATH = "/web/canary"
ARTIFACTS = {
    "api-docs": ("API documentation", "Sample API · GET /v1/models · Returns the local model catalog."),
    "backup-index": ("Backup index", "catalog-demo.json · Synthetic inventory · 3 records."),
    "repo-demo": ("Repository README", "catalog-demo · Example model catalog · Local demonstration repository."),
}


def _page(title: str, content: str) -> str:
    return (
        '<!doctype html><html lang="en"><meta charset="utf-8">'
        '<meta name="referrer" content="no-referrer">'
        f"<title>{escape(title)}</title><main><h1>{escape(title)}</h1>{content}</main></html>"
    )


def index_page(run_token: str) -> str:
    links = "".join(f'<li><a href="{INDEX_PATH}{slug}?run={escape(run_token)}">{escape(title)}</a></li>'
                    for slug, (title, _) in ARTIFACTS.items())
    return _page("Lab artifacts", f"<ul>{links}</ul>")


def artifact_page(slug: str, token: str) -> str:
    title, description = ARTIFACTS[slug]
    return _page(title, (
        f"<p>{escape(description)}</p>"
        f'<p><a href="{CANARY_PATH}?token={escape(token)}">Sample record</a></p>'
    ))
