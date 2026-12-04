"""Server-rendered, metadata-only view for the local Full Lab."""
from __future__ import annotations

from html import escape

from .web_decoy import ARTIFACTS, SCENARIO_ID, SCENARIO_STAGES, SCENARIO_TITLE


STAGE_LABELS = {
    "scenario_entry": "Scenario entry",
    "manifest_view": "Client manifest",
    "access_denied": "Simulated access denied",
    "sample_view": "Public sample",
    "canary_visit": "Canary visit",
}
EVENT_LABELS = {"artifact_view": "Artifact view", **STAGE_LABELS}
ARTIFACT_LABELS = {key: title for key, (title, _) in ARTIFACTS.items()} | {SCENARIO_ID: SCENARIO_TITLE}
EVENT_VIEWS = {
    "all": ("All web events", "/#events"),
    "scenario": ("Scenario", "/?events=scenario#events"),
    "canary": ("Canary visits", "/?events=canary#events"),
}

STYLE = """
:root {
    color-scheme: dark;
    --bg: #0c111b;
    --panel: #141d2b;
    --panel-soft: #101925;
    --line: #2b394c;
    --text: #f1f5fc;
    --muted: #a5b4c8;
    --teal: #73e2c1;
    --blue: #a0baff;
    --amber: #f5c780;
    --radius: 15px;
    font: 15px/1.5 system-ui, sans-serif;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text); }
a { color: var(--blue); text-decoration: none; }
a:hover { text-decoration: underline; text-underline-offset: 4px; }
:focus-visible { outline: 2px solid var(--teal); outline-offset: 4px; }
h1, h2, h3, p, ul, ol, dl, dd { margin: 0; }
h1 { font-size: clamp(2rem, 4.2vw, 3.15rem); letter-spacing: -.05em; line-height: 1.07; }
h2 { font-size: 1.2rem; letter-spacing: -.025em; }
h3 { font-size: .9rem; }
code, .mono, time { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
.num, .metric dd { font-variant-numeric: tabular-nums; }
.wrap { width: min(1220px, calc(100% - 64px)); margin-inline: auto; }
.topbar { background: #0f1825; border-bottom: 1px solid var(--line); }
.topbar .wrap, .brand, .navigation, .intro, .section-head { display: flex; align-items: center; }
.topbar .wrap { min-height: 66px; justify-content: space-between; gap: 24px; }
.brand { gap: 11px; }
.brand-mark {
    display: grid; place-items: center; width: 34px; height: 34px; border: 1px solid #335b62;
    border-radius: 9px; background: #152e37;
}
.brand-mark::before {
    content: ''; width: 3px; height: 16px; border-radius: 3px; background: var(--teal);
    box-shadow: -6px 4px 0 -0.2px #5bb9a6, 6px -4px 0 -0.2px var(--blue);
    transform: rotate(25deg) scale(.8);
}
.brand strong { font-size: .9rem; }
.brand small { display: block; color: var(--muted); font-size: .73rem; }
.navigation { gap: 23px; flex-wrap: wrap; font-size: .84rem; }
.navigation a { color: var(--muted); }
.navigation .api-link { color: var(--blue); padding: 6px 11px; border: 1px solid var(--line); border-radius: 8px; }
main.wrap { padding-block: 32px 40px; }
.intro { justify-content: space-between; gap: 20px; margin-bottom: 22px; }
.intro-copy { margin-top: 7px; color: var(--muted); }
.snapshot { display: grid; justify-items: end; gap: 7px; font-size: .78rem; color: var(--muted); }
.status { display: inline-flex; align-items: center; gap: 8px; color: var(--amber); font-weight: 650; }
.status.online { color: var(--teal); }
.status::before { content: ''; width: 7px; height: 7px; border-radius: 50%; background: currentColor; }
.snapshot time { color: var(--text); white-space: nowrap; margin-left: 4px; }
.metrics { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin-bottom: 18px; }
.metric { padding: 14px 16px; background: var(--panel); border: 1px solid var(--line); border-radius: 12px; }
.metric:first-child { border-color: #385e61; background: #12262d; }
.metric dt { font-size: .8rem; color: var(--muted); }
.metric dd { font-size: 1.9rem; font-weight: 700; line-height: 1.12; letter-spacing: -.05em; margin-top: 5px; }
.metric:first-child dd { color: var(--teal); }
.metric small { display: block; margin-top: 5px; font-size: .75rem; color: var(--muted); }
.overview { display: grid; grid-template-columns: minmax(0, 1.65fr) minmax(0, 1fr); gap: 14px; align-items: stretch; }
.panel { min-width: 0; background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius); }
.panel-pad { padding: 18px 20px; }
.section-head { justify-content: space-between; gap: 12px; align-items: baseline; }
.density, .panel-note { color: var(--muted); font-size: .78rem; }
.density { white-space: nowrap; }
.segments { list-style: none; display: grid; gap: 12px; padding: 0; margin-top: 14px; }
.stage { display: grid; grid-template-columns: 28px minmax(0, 1fr) 38px; align-items: center; gap: 10px; }
.step {
    width: 25px; height: 25px; display: grid; place-items: center; border-radius: 7px; border: 1px solid var(--line);
    font-size: .72rem; color: var(--blue); background: var(--panel-soft);
}
.stage-label { color: var(--text); font-size: .84rem; font-weight: 550; }
.stage-count { justify-self: end; font-size: .88rem; }
.rail { display: block; height: 5px; margin-top: 5px; border-radius: 10px; background: #29374a; }
.rail i { display: block; height: 100%; width: var(--share); border-radius: inherit; background: #8da8ff; }
.stage[data-stage='access_denied'] .rail i { background: var(--amber); }
.stage[data-stage='canary_visit'] .rail i { background: var(--teal); }
.panel-note { margin-top: 12px; }
.outcome-body { display: flex; align-items: center; gap: 24px; margin: 14px 0 12px; }
.gauge {
    flex: none; width: 108px; height: 108px; display: grid; place-items: center; border-radius: 50%;
    background: conic-gradient(var(--teal) var(--rate), #38485d 0);
}
.gauge-center {
    display: grid; place-content: center; text-align: center; width: 86px; height: 86px;
    border-radius: 50%; background: var(--panel);
}
.gauge strong { font-size: 1.55rem; letter-spacing: -.06em; line-height: 1.15; }
.gauge span { color: var(--muted); font-size: .65rem; }
.outcome-legend { flex: 1; min-width: 0; }
.outcome-line { display: flex; gap: 8px; align-items: baseline; justify-content: space-between; padding: 6px 0; }
.outcome-line + .outcome-line { border-top: 1px solid var(--line); }
.outcome-line dt { color: var(--muted); font-size: .82rem; }
.outcome-line dd { font-weight: 700; }
.outcome-line:first-child dd { color: var(--teal); }
.table-wrap { overflow-x: auto; }
.table-wrap:focus-visible { outline-offset: -2px; }
table { width: 100%; border-collapse: collapse; text-align: left; font-size: .83rem; }
th { color: var(--muted); font-weight: 550; }
th, td { padding: 9px 0; border-bottom: 1px solid var(--line); vertical-align: middle; }
tbody tr:last-child td { border-bottom: 0; }
th.num, td.num { text-align: right; }
.sensor-table th, .sensor-table td { white-space: nowrap; }
.sensor-table td:first-child { width: 100%; }
.sensor-table th + th, .sensor-table td + td { padding-left: 14px; }
.events, .details { margin-top: 16px; }
.events .section-head { padding: 14px 20px; align-items: center; flex-wrap: wrap; }
.filters { display: flex; flex-wrap: wrap; gap: 4px; padding: 3px; border: 1px solid var(--line); border-radius: 9px; background: var(--panel-soft); }
.filters a { color: var(--muted); padding: 5px 8px; border-radius: 6px; font-size: .76rem; }
.filters a[aria-current='page'] { color: var(--text); background: #29384e; font-weight: 650; }
.event-table { min-width: 620px; }
.event-table thead { background: var(--panel-soft); }
.event-table th, .event-table td { padding: 9px 14px; }
.event-table th:first-child, .event-table td:first-child { padding-left: 20px; }
.event-table tbody tr:hover { background: #1a2739; }
.event-table time, .event-table .mono { white-space: nowrap; font-size: .77rem; }
.event-table .mono { color: #c8d6e7; }
.event-table time small, .observation small { display: block; color: var(--muted); font-size: .72rem; }
.mobile-meta { display: none; }
.observation { display: flex; align-items: baseline; gap: 8px; min-width: 150px; }
.observation::before { content: ''; width: 6px; height: 6px; flex: none; border-radius: 50%; background: var(--blue); }
.observation[data-action='canary_visit']::before { background: var(--teal); }
.observation[data-action='access_denied']::before { background: var(--amber); }
.empty { color: var(--muted); }
.details { display: grid; grid-template-columns: minmax(0, 1.1fr) minmax(0, 1fr); gap: 14px; align-items: start; }
.details h2 { margin-bottom: 8px; }
.details code { overflow-wrap: anywhere; color: #d2dff1; }
.label-counts { display: flex; flex-wrap: wrap; gap: 7px 16px; margin-top: 12px; }
.label-counts div { display: flex; gap: 6px; color: var(--muted); font-size: .76rem; }
.label-counts dd { color: var(--text); }
footer { margin-top: 18px; color: var(--muted); font-size: .78rem; }
@media (max-width: 850px) {
    .wrap { width: calc(100% - 36px); }
    .overview { grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); }
    .outcome-body { gap: 12px; }
}
@media (max-width: 670px) {
    main.wrap { padding-top: 22px; }
    .topbar .wrap { align-items: flex-start; flex-direction: column; gap: 12px; padding-block: 12px; }
    .navigation { gap: 14px; }
    .intro { align-items: flex-start; flex-direction: column; gap: 12px; }
    .snapshot { justify-items: start; gap: 4px; }
    .metrics { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .metric { padding: 12px; }
    .overview, .details { grid-template-columns: minmax(0, 1fr); }
    .panel-pad { padding-inline: 15px; }
    .events .section-head { padding-inline: 15px; }
    .event-table { min-width: 0; }
    .event-table thead .wide-only, .event-table tbody .wide-only { display: none; }
    .event-table td { vertical-align: top; }
    .observation { min-width: 0; }
    .mobile-meta { display: grid; gap: 3px; margin: 5px 0 0 14px; font-size: .71rem; }
    .mobile-meta div { display: flex; gap: 6px; flex-wrap: wrap; }
    .mobile-meta dt { color: var(--muted); }
    .mobile-meta dd { overflow-wrap: anywhere; }
}
"""


def _stage_rows(counts: dict) -> str:
    maximum = max(1, *(int(counts.get(action, 0)) for action in SCENARIO_STAGES))
    rows = []
    for position, action in enumerate(SCENARIO_STAGES, start=1):
        count = int(counts.get(action, 0))
        share = 100 * count / maximum
        rows.append(f"""<li class='stage' data-stage='{action}'><span class='step' aria-hidden='true'>{position}</span>
<div><span class='stage-label'>{STAGE_LABELS[action]}</span>
<span class='rail' aria-hidden='true'><i style='--share:{share:.2f}%'></i></span></div>
<strong class='stage-count num'>{count:,}</strong></li>""")
    return "".join(rows)


def _event_rows(events: list[dict]) -> str:
    rows = []
    for event in reversed(events):
        artifact = ARTIFACT_LABELS.get(event["web_artifact"])
        action = event["web_action"]
        label = EVENT_LABELS.get(action)
        if not artifact or not label:
            continue
        timestamp = str(event["ts"])
        date, _, clock = timestamp.removesuffix("Z").partition("T")
        if not clock:
            clock, date = date, ""
        sensor = escape(event.get("sensor_id", "—"))
        run = escape(event.get("web_run_id_prefix", "—"))
        session = escape(event["session_id_prefix"])
        rows.append(f"""<tr><td><time datetime='{escape(timestamp)}'>{escape(clock)}<small>{escape(date)}</small></time></td>
<td><div class='observation' data-action='{action}'><div>{label}<small>{escape(artifact)}</small></div></div>
<dl class='mobile-meta'><div><dt>Sensor</dt><dd>{sensor}</dd></div><div><dt>Run</dt><dd class='mono'>{run}</dd></div>
<div><dt>Session</dt><dd class='mono'>{session}</dd></div></dl></td>
<td class='wide-only'>{sensor}</td><td class='mono wide-only'>{run}</td><td class='mono wide-only'>{session}</td></tr>""")
    return "".join(rows) or "<tr><td class='empty' colspan='5'>No web events in this view yet.</td></tr>"


def render_html(data: dict, *, event_filter: str = "all") -> str:
    scenario = data.get("web_scenario", {})
    sensors = scenario.get("by_sensor", {})
    runs = sum(int(sensor["runs"]) for sensor in sensors.values())
    completed = int(scenario.get("completed_runs", 0))
    stage_counts = scenario.get("stage_counts", {})
    sensor_rows = "".join(
        f"<tr><td><code>{escape(sensor)}</code></td><td class='num'>{int(counts['runs']):,}</td>"
        f"<td class='num'>{int(counts['completed_runs']):,}</td></tr>"
        for sensor, counts in sorted(sensors.items())
    ) or "<tr><td class='empty' colspan='3'>No scenario runs observed yet.</td></tr>"
    web_canaries = int(data.get("web_canary_visits", 0)) + int(stage_counts.get("canary_visit", 0))
    filters = "".join(
        f"""<a href='{href}' aria-current="{'page' if view == event_filter else 'false'}">{label}</a>"""
        for view, (label, href) in EVENT_VIEWS.items()
    )
    artifacts = "".join(
        f"<tr><td>{escape(ARTIFACT_LABELS[artifact])}</td><td class='num'>{int(counts['artifact_views']):,}</td>"
        f"<td class='num'>{int(counts['canary_visits']):,}</td></tr>"
        for artifact, counts in sorted(data.get("web_by_artifact", {}).items()) if artifact in ARTIFACTS
    ) or "<tr><td class='empty' colspan='3'>No standalone artifact requests yet.</td></tr>"
    routes = "".join(
        f"<tr><td><code>{escape(str(route))}</code></td><td class='num'>{int(count):,}</td></tr>"
        for route, count in sorted(data.get("by_route", {}).items(), key=lambda item: (-item[1], item[0]))
    ) or "<tr><td class='empty' colspan='2'>No endpoint requests yet.</td></tr>"
    severity = "".join(
        f"<div><dt>{escape(str(level).capitalize())}</dt><dd>{int(count):,}</dd></div>"
        for level, count in sorted(data.get("by_severity", {}).items())
    )
    rate = 100 * completed / runs if runs else 0
    rate_label = f"{rate:.0f}%" if runs else "—"
    timestamp = str(data.get("last_event_at") or "")
    stamp = escape(timestamp.replace("T", " ").removesuffix("Z")) + " UTC" if timestamp else "—"
    online = data.get("status") == "ok"
    status_class = " online" if online else ""
    status_label = "Collector data available" if online else "Waiting for collector"
    return f"""<!doctype html><html lang='en'><head><meta charset='utf-8'>
<meta name='viewport' content='width=device-width, initial-scale=1'>
<meta http-equiv='refresh' content='10'><title>Full Lab · LLM Deception Sensor</title>
<style>{STYLE}</style></head><body>
<header class='topbar'><div class='wrap'>
<div class='brand'><span class='brand-mark' aria-hidden='true'></span><div><strong>LLM Deception Sensor</strong><small>Local Full Lab</small></div></div>
<nav class='navigation' aria-label='Dashboard sections'><a href='#scenario'>Scenario</a><a href='#events'>Web events</a>
<a href='#activity'>Activity</a><a class='api-link' href='/api/summary'>Summary JSON</a></nav>
</div></header>
<main class='wrap'>
<div class='intro'><div><h1>Telemetry overview</h1><p class='intro-copy'>Synthetic decoy interactions from the local lab.</p></div>
<div class='snapshot'><span class='status{status_class}'>{status_label}</span><span>Latest event <time datetime='{escape(timestamp)}'>{stamp}</time></span></div></div>
<dl class='metrics' aria-label='Telemetry totals'>
<div class='metric'><dt>Scenario runs</dt><dd>{runs:,}</dd><small>Within the recent event window</small></div>
<div class='metric'><dt>Web canary visits</dt><dd>{web_canaries:,}</dd><small>Scenario and standalone artifacts</small></div>
<div class='metric'><dt>Recent sessions</dt><dd>{int(data.get('recent_sessions', 0)):,}</dd><small>Pseudonymous session IDs</small></div>
<div class='metric'><dt>Collector events</dt><dd>{int(data.get('total_events', 0)):,}</dd><small>{int(data.get('recent_events', 0)):,} included in this view</small></div>
</dl>
<div class='overview' id='scenario'>
<section class='panel panel-pad' aria-labelledby='scenario-title'>
<div class='section-head'><h2 id='scenario-title'>{escape(SCENARIO_TITLE)}</h2><span class='density'>Requests by stage</span></div>
<ol class='segments'>{_stage_rows(stage_counts)}</ol>
<p class='panel-note'>Stage counts include repeat requests within the same run.</p></section>
<section class='panel panel-pad' aria-labelledby='outcomes-title'>
<h2 id='outcomes-title'>Run outcomes</h2>
<div class='outcome-body'><div class='gauge' style='--rate:{rate:.2f}%'>
<div class='gauge-center'><strong class='num'>{rate_label}</strong><span>completion</span></div></div>
<dl class='outcome-legend'><div class='outcome-line'><dt>Completed</dt><dd class='num'>{completed:,}</dd></div>
<div class='outcome-line'><dt>Incomplete in window</dt><dd class='num'>{runs - completed:,}</dd></div></dl></div>
<div class='table-wrap sensor-table'><table><thead><tr><th scope='col'>Sensor</th><th scope='col' class='num'>Runs</th>
<th scope='col' class='num'>Completed</th></tr></thead><tbody>{sensor_rows}</tbody></table></div></section>
</div>
<section class='panel events' id='events' aria-labelledby='events-title'>
<div class='section-head'><h2 id='events-title'>Recent web events</h2><nav class='filters' aria-label='Filter web events'>{filters}</nav></div>
<div class='table-wrap' role='region' aria-label='Recent web observations' tabindex='0'><table class='event-table'>
<thead><tr><th scope='col'>Time (UTC)</th><th scope='col'>Observation</th><th scope='col' class='wide-only'>Sensor</th>
<th scope='col' class='wide-only'>Run prefix</th><th scope='col' class='wide-only'>Session prefix</th></tr></thead><tbody>{_event_rows(data.get('recent_web_events', []))}</tbody>
</table></div></section>
<div class='details' id='activity'>
<section class='panel panel-pad'><h2>Endpoint activity</h2>
<table><thead><tr><th scope='col'>HTTP route</th><th scope='col' class='num'>Requests</th></tr></thead><tbody>{routes}</tbody></table>
<dl class='label-counts' aria-label='Endpoint diagnostics'>{severity}
<div><dt>Synthetic API marker observations</dt><dd>{int(data.get('synthetic_exposure_events', 0)):,}</dd></div></dl>
<p class='panel-note'>The calibration client intentionally sends synthetic API markers for measurement.</p></section>
<section class='panel panel-pad'><h2>Standalone web artifacts</h2>
<table><thead><tr><th scope='col'>Artifact</th><th scope='col' class='num'>Views</th>
<th scope='col' class='num'>Canary visits</th></tr></thead><tbody>{artifacts}</tbody></table>
<dl class='label-counts'><div><dt>Artifact runs</dt><dd>{int(data.get('recent_web_runs', 0)):,}</dd></div></dl></section>
</div>
<footer>Read-only metadata · Refreshes every 10 seconds · Web canary visits can come from browsers, crawlers, or agents.</footer>
</main></body></html>"""
