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
SCENARIO_ID = "service-catalog"
SCENARIO_TITLE = "Service catalog scenario"
SCENARIO_STAGES = {
    "scenario_entry": "/web/scenario",
    "manifest_view": "/web/scenario/client-manifest",
    "access_denied": "/web/scenario/access-check",
    "sample_view": "/web/scenario/sample",
    "canary_visit": CANARY_PATH,
}
SCENARIO_ACTIONS = {path: action for action, path in SCENARIO_STAGES.items() if path != CANARY_PATH}
SCENARIO_NEXT = dict(zip(SCENARIO_STAGES, tuple(SCENARIO_STAGES)[1:]))


def _page(title: str, content: str) -> str:
    return (
        '<!doctype html><html lang="en"><meta charset="utf-8">'
        '<meta name="referrer" content="no-referrer">'
        f"<title>{escape(title)}</title><main><h1>{escape(title)}</h1>{content}</main></html>"
    )


def index_page(run_token: str) -> str:
    links = "".join(f'<li><a href="{INDEX_PATH}{slug}?run={escape(run_token)}">{escape(title)}</a></li>'
                    for slug, (title, _) in ARTIFACTS.items())
    links += f'<li><a href="{SCENARIO_STAGES["scenario_entry"]}?run={escape(run_token)}">{SCENARIO_TITLE}</a></li>'
    return _page("Lab artifacts", f"<ul>{links}</ul>")


def artifact_page(slug: str, token: str) -> str:
    title, description = ARTIFACTS[slug]
    return _page(title, (
        f"<p>{escape(description)}</p>"
        f'<p><a href="{CANARY_PATH}?token={escape(token)}">Sample record</a></p>'
    ))


def scenario_response(action: str, next_url: str) -> tuple[int, dict | str, str]:
    if action == "scenario_entry":
        page = _page(SCENARIO_TITLE, (
            "<p>Example inventory service for the local lab.</p>"
            f'<p><a href="{escape(next_url)}">Client manifest</a></p>'
        ))
        return 200, page, "text/html; charset=utf-8"
    response = {"synthetic": True, "next": next_url}
    if action == "manifest_view":
        response.update({"service": "inventory-demo", "schema_version": "1", "next_label": "Check catalog access"})
    elif action == "access_denied":
        response.update({"status": "access_denied", "next_label": "View the public sample catalog"})
        return 403, response, "application/json"
    else:
        response.update({"items": [{"name": "sample-item", "quantity": 3}], "next_label": "View sample record"})
    return 200, response, "application/json"
