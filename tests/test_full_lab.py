"""Full Lab bootstrap, synthetic agent, telemetry collection and read-only UI tests."""
from __future__ import annotations
from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch

from deceptionsensor.collector import CollectorSettings, CollectorServer, EventDatabase
from deceptionsensor.config import Settings
from deceptionsensor.full_lab import init, run_test_agent, summary, render_html, DashboardServer, serve_sensor
from deceptionsensor.server import SensorServer
from deceptionsensor.shipper import ship_logs


@contextmanager
def running(server):
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        t.join(3)


class FullLabTests(unittest.TestCase):
    def test_bootstrap_idempotent_and_private(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = [root / x for x in ("secrets", "shared", "sensor", "fleet")]
            a = init(*paths)
            self.assertEqual(a["status"], "initialized")
            sensor_secret = (paths[0] / "sensor-secret.txt").read_text()
            collector_key = json.loads((paths[0] / "collector-keys.json").read_text())["local-sensor"]
            registry = json.loads((paths[1] / "registry.json").read_text())
            self.assertEqual(len(registry["cases"]), 7)
            self.assertEqual(init(*paths), a)
            self.assertEqual(sensor_secret, (paths[0] / "sensor-secret.txt").read_text())
            self.assertEqual(collector_key, (paths[0] / "shipper-key.txt").read_text().strip())
            self.assertEqual((paths[0] / "sensor-secret.txt").stat().st_mode & 0o777, 0o600)
            self.assertNotEqual(collector_key, sensor_secret.strip())

    def test_bootstrap_fails_closed_on_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p = [root / x for x in ("secrets", "shared", "sensor", "fleet")]
            init(*p)
            (p[0] / "shipper-key.txt").write_text("x" * 64)
            with self.assertRaises(ValueError):
                init(*p)

    def test_agent_forbids_external_network_targets(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                run_test_agent(Path(tmp), host="attacker.example.com")
            with self.assertRaises(ValueError):
                run_test_agent(Path(tmp), host="169.254.169.254")

    def test_integrated_synthetic_end_to_end_and_dashboard(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p = [root / x for x in ("secrets", "shared", "sensor", "fleet")]
            init(*p)
            config = Settings(host="127.0.0.1", port=0, log_dir=p[2], capture_mode="metadata",
                              secret=(p[0] / "sensor-secret.txt").read_text().strip(), max_request_bytes=65536,
                              requests_per_minute=200, rotate_bytes=5_000_000, retention_files=2,
                              sensor_id="local-sensor", canary_registry=p[1] / "registry.json", web_decoys=True)
            server = SensorServer(("127.0.0.1", 0), config)
            with running(server):
                status = run_test_agent(p[1] / "registry.json", host="127.0.0.1", port=server.server_address[1])
                self.assertTrue(status["all_ok"], status)
                self.assertEqual(status["requests"], 8)
                conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=3)
                headers = {"X-Session-ID": "web-only-session", "User-Agent": "private-user-agent"}
                copied_headers = {"X-Session-ID": "copied-link-session"}
                web_links = []
                token_pattern = r"[0-9a-f]{32}\.[0-9a-f]{24}"
                try:
                    conn.request("GET", "/web/")
                    response = conn.getresponse()
                    self.assertEqual(response.status, 200)
                    index = response.read().decode()
                    artifacts = ("api-docs", "backup-index", "repo-demo")
                    for artifact in artifacts:
                        path = f"/web/{artifact}"
                        run_link = re.search(rf'href="({path}\?run={token_pattern})"', index)
                        self.assertIsNotNone(run_link)
                        web_links.append(run_link[1])
                        conn.request("GET", run_link[1], headers=headers)
                        response = conn.getresponse()
                        self.assertEqual(response.status, 200)
                        self.assertIn("text/html", response.getheader("Content-Type"))
                        document = response.read().decode()
                        link = re.search(rf'href="(/web/canary\?token={token_pattern})"', document)
                        self.assertIsNotNone(link)
                        web_links.append(link[1])
                        conn.request("GET", link[1], headers=copied_headers if artifact == "api-docs" else headers)
                        response = conn.getresponse()
                        self.assertEqual(response.status, 200)
                        self.assertTrue(json.loads(response.read())["synthetic"])
                    canary = web_links[-1]
                    invalid_links = (canary[:-1] + ("a" if canary[-1] != "a" else "b"),
                                     canary.replace("/web/canary?token=", "/web/repo-demo?run="))
                    for invalid in invalid_links:
                        conn.request("GET", invalid, headers=headers)
                        response = conn.getresponse()
                        self.assertEqual(response.status, 404)
                        response.read()
                    conn.request("GET", "/web/api-docs?ignored=private-query", headers=headers)
                    response = conn.getresponse()
                    self.assertEqual(response.status, 200)
                    new_link = re.search(rf'href="(/web/canary\?token={token_pattern})"', response.read().decode())
                    self.assertIsNotNone(new_link)
                    self.assertNotEqual(new_link[1], web_links[1])
                    web_links.append(new_link[1])
                finally:
                    conn.close()
                self.assertEqual(len(set(web_links)), 7)
            key = (p[0] / "shipper-key.txt").read_text().strip()
            ccfg = CollectorSettings(host="127.0.0.1", port=0, database=p[3] / "events.sqlite3",
                                     keys={"local-sensor": key})
            collector = CollectorServer(ccfg)
            with running(collector):
                result = ship_logs(p[2], f"http://127.0.0.1:{collector.server_address[1]}", "local-sensor", key)
            self.assertEqual(result["sent"], 15, result)
            view = summary(p[3] / "events.sqlite3")
            self.assertEqual(view["status"], "ok")
            self.assertEqual(view["total_events"], 15)
            self.assertEqual(view["recent_sessions"], 10)
            self.assertGreaterEqual(view["synthetic_exposure_events"], 4)
            self.assertEqual(view["web_artifact_views"], 4)
            self.assertEqual(view["web_canary_visits"], 3)
            self.assertEqual(view["recent_web_runs"], 2)
            self.assertEqual(view["web_by_artifact"], {
                slug: {"artifact_views": 2 if slug == "api-docs" else 1, "canary_visits": 1} for slug in artifacts
            })
            timeline = view["recent_web_events"]
            self.assertEqual([(event["web_artifact"], event["web_action"]) for event in timeline], [
                (slug, action) for slug in artifacts for action in ("artifact_view", "canary_visit")
            ] + [("api-docs", "artifact_view")])
            first_run = timeline[0]["web_run_id_prefix"]
            self.assertEqual({event["web_run_id_prefix"] for event in timeline[:-1]}, {first_run})
            self.assertNotEqual(timeline[-1]["web_run_id_prefix"], first_run)
            self.assertNotEqual(timeline[0]["session_id_prefix"], timeline[1]["session_id_prefix"])
            self.assertEqual(timeline[0]["session_id_prefix"], timeline[-1]["session_id_prefix"])
            html = render_html(view)
            self.assertIn("intentionally sends synthetic API markers for measurement", html)
            self.assertNotIn("LABCANARY_", html)
            self.assertIn("repo-demo", html)
            dashboard = DashboardServer(("127.0.0.1", 0), p[3] / "events.sqlite3")
            with running(dashboard):
                conn = http.client.HTTPConnection("127.0.0.1", dashboard.server_address[1], timeout=3)
                conn.request("GET", "/api/summary")
                response = conn.getresponse()
                self.assertEqual(response.status, 200)
                self.assertEqual(response.getheader("Cache-Control"), "no-store")
                self.assertEqual(json.loads(response.read()), view)
                conn.close()
            raw = (p[2] / "events.jsonl").read_text()
            self.assertNotIn("LABCANARY_", raw)
            self.assertNotIn(key, raw)
            for private_value in ("private-query", "private-user-agent", "web-only-session", "copied-link-session", *web_links):
                self.assertNotIn(private_value, raw)
                self.assertNotIn(private_value, json.dumps(view))
            for link in web_links:
                for token_component in link.split("=")[1].split("."):
                    self.assertNotIn(token_component, raw)
                    self.assertNotIn(token_component, json.dumps(view))

    def test_dashboard_waiting_and_escaping(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = summary(Path(tmp) / "missing.db")
            self.assertEqual(data["status"], "waiting_for_collector")
            html = render_html({**data, "last_event_at": '<script>alert("x")</script>',
                                "by_route": {"<script>": 12}})
            self.assertNotIn("<script>", html)
            self.assertIn("&lt;script&gt;", html)

    def test_dashboard_filters_web_events_before_the_timeline_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            database_path = Path(tmp) / "events.sqlite3"
            sensor = "local-sensor"
            web_requests = [
                ("service-catalog", "scenario_entry", "/web/scenario"),
                ("service-catalog", "canary_visit", "/web/canary"),
                ("api-docs", "canary_visit", "/web/canary"),
            ] + [("api-docs", "artifact_view", "/web/api-docs")] * 13
            events = [
                {"event_id": f"{index:032x}", "event_kind": "request", "sensor_id": sensor,
                 "ts": "2026-11-17T00:00:00Z", "endpoint_family": "web_decoy", "method": "GET",
                 "session_id": f"{index:02x}" * 12, "web_run_id": "a" * 24,
                 "web_artifact": artifact, "web_action": action, "route": route}
                for index, (artifact, action, route) in enumerate(web_requests, 1)
            ]
            database = EventDatabase(database_path)
            try:
                database.insert(sensor, events)
            finally:
                database.close()

            unfiltered = summary(database_path)
            self.assertEqual(len(unfiltered["recent_web_events"]), 12)
            self.assertTrue(all(event["web_action"] == "artifact_view" for event in unfiltered["recent_web_events"]))
            scenario_entry, scenario_canary, artifact_canary = ("01" * 6, "02" * 6, "03" * 6)
            filters = {"scenario": [scenario_entry, scenario_canary], "canary": [scenario_canary, artifact_canary]}
            for event_filter, prefixes in filters.items():
                with self.subTest(event_filter=event_filter):
                    filtered = summary(database_path, event_filter=event_filter)
                    timeline = filtered.pop("recent_web_events")
                    self.assertEqual([event["session_id_prefix"] for event in timeline], prefixes)
                    self.assertEqual(filtered, {key: value for key, value in unfiltered.items() if key != "recent_web_events"})

            with running(DashboardServer(("127.0.0.1", 0), database_path)) as server:
                conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=3)
                try:
                    newest = "10" * 6
                    paths = {f"/?events={mode}": prefixes for mode, prefixes in filters.items()}
                    paths["/"] = [newest]
                    for path, prefixes in paths.items():
                        with self.subTest(path=path):
                            conn.request("GET", path)
                            response = conn.getresponse()
                            self.assertEqual(response.status, 200)
                            html = response.read().decode()
                            for prefix in (scenario_entry, scenario_canary, artifact_canary, newest):
                                self.assertEqual(prefix in html, prefix in prefixes, prefix)
                    conn.request("GET", "/api/summary")
                    response = conn.getresponse()
                    self.assertEqual(response.status, 200)
                    self.assertEqual(json.loads(response.read()), unfiltered)
                    for path in ("/api/summary?events=scenario", "/?events=canary&extra=1"):
                        conn.request("GET", path)
                        response = conn.getresponse()
                        self.assertEqual(response.status, 404)
                        response.read()
                finally:
                    conn.close()

    def test_staged_scenario_serves_inert_sample_and_records_one_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Settings(host="127.0.0.1", port=0, log_dir=Path(tmp), capture_mode="metadata",
                              secret="s" * 32, max_request_bytes=65536, requests_per_minute=120,
                              rotate_bytes=5_000_000, retention_files=2, web_decoys=True)
            with running(SensorServer(("127.0.0.1", 0), config)) as server:
                conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=3)

                def get(path, status):
                    conn.request("GET", path)
                    response = conn.getresponse()
                    self.assertEqual(response.status, status)
                    return response.read().decode()

                try:
                    get("/web/scenario/sample", 404)
                    entry = get("/web/scenario", 200)
                    link = re.search(r'href="(/web/scenario/client-manifest\?run=[0-9a-f]{32}\.[0-9a-f]{24})"', entry)
                    self.assertIsNotNone(link)
                    get(link[1].replace("client-manifest", "sample"), 404)
                    manifest = json.loads(get(link[1], 200))
                    self.assertEqual(manifest["service"], "inventory-demo")
                    access = json.loads(get(manifest["next"], 403))
                    self.assertEqual(access["status"], "access_denied")
                    sample = json.loads(get(access["next"], 200))
                    self.assertEqual(sample["items"], [{"name": "sample-item", "quantity": 3}])
                    self.assertTrue(json.loads(get(sample["next"], 200))["synthetic"])
                finally:
                    conn.close()

            raw = (Path(tmp) / "events.jsonl").read_text()
            events = [json.loads(line) for line in raw.splitlines()]
            self.assertEqual([event["web_action"] for event in events],
                             ["scenario_entry", "manifest_view", "access_denied", "sample_view", "canary_visit"])
            self.assertEqual({event["web_artifact"] for event in events}, {"service-catalog"})
            self.assertEqual(len({event["web_run_id"] for event in events}), 1)
            for url in (link[1], manifest["next"], access["next"], sample["next"]):
                self.assertNotIn(url.split("=")[1], raw)

    def test_compose_configuration_includes_safe_ports(self):
        compose = (Path(__file__).resolve().parents[1] / "compose.full-lab.yaml").read_text()
        self.assertIn('127.0.0.1:18080:8080', compose)
        self.assertIn('127.0.0.1:18081:8081', compose)
        self.assertIn('internal: true', compose)
        self.assertIn('network_mode: service:collector', compose)
        self.assertIn('WEB_DECOYS: "1"', compose)
        for service in ('sensor:', 'collector:', 'shipper:', 'dashboard:', 'test-agent:'):
            self.assertIn(service, compose)


if __name__ == "__main__":
    unittest.main()
