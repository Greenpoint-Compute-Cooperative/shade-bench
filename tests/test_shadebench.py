"""Unit and end-to-end integration tests for shadebench (stdlib unittest only)."""

from __future__ import annotations

import json
import pathlib
import tempfile
import unittest

from shadebench.core import (
    classify_attempt,
    infer_reuse_mode,
    parse_shadenet_log_lines,
    redact_url,
)
from shadebench.report import generate_report, summarize_phases
from shadebench.sink import start_sink_background
from shadebench.stats import fleet_aggregate, percentile, summarize_values
from shadebench.suites.dataplane import run_dataplane
from shadebench.suites.doctor import run_doctor
from shadebench.suites.phases import run_phases
from shadebench.suites.providers import build_provider_snapshot, run_providers


class TestStats(unittest.TestCase):
    def test_percentile_and_summary(self):
        self.assertEqual(percentile([10, 20, 30, 40], 50), 25.0)
        self.assertEqual(percentile([5], 95), 5.0)
        self.assertIsNone(percentile([], 50))
        s = summarize_values([1.0, 2.0, 3.0, 4.0, 5.0])
        self.assertEqual(s["n"], 5)
        self.assertEqual(s["p50"], 3.0)
        self.assertEqual(s["min"], 1.0)
        self.assertEqual(s["max"], 5.0)

    def test_fleet_aggregate_excludes_failures_and_uses_node_medians(self):
        events = [
            # Fast node with 5 samples (median = 1.0)
            *[{"node_onion": "nodeA", "outcome": "OK", "v": 1.0} for _ in range(5)],
            # Slow node with 1 sample (median = 5.0) + 1 TIMEOUT that must NOT pollute latency
            {"node_onion": "nodeB", "outcome": "OK", "v": 5.0},
            {"node_onion": "nodeB", "outcome": "TIMEOUT", "v": 90.0},
            # Medium node (median = 3.0)
            {"node_onion": "nodeC", "outcome": "OK", "v": 3.0},
        ]
        agg = fleet_aggregate(events, lambda e: e["v"])
        self.assertEqual(agg["outcomes"]["total"], 8)
        self.assertEqual(agg["outcomes"]["ok"], 7)
        self.assertEqual(agg["outcomes"]["counts"]["TIMEOUT"], 1)
        # Per-node medians are [1.0, 3.0, 5.0] -> fleet median = 3.0 (pooled would be 1.0!)
        self.assertEqual(agg["fleet"]["p50"], 3.0)
        self.assertEqual(agg["pooled"]["p50"], 1.0)
        self.assertEqual(agg["fleet"]["max"], 5.0)


class TestLogParserAndTaxonomy(unittest.TestCase):
    def test_parse_pr532_json_logs(self):
        lines = [
            json.dumps({
                "timestamp": "2026-12-28T20:00:01Z",
                "level": "INFO",
                "fields": {"message": "member set fetched", "ms": 412, "live": 18, "root": "0xabc", "tag": "finalized"},
            }),
            json.dumps({
                "timestamp": "2026-12-28T20:00:05Z",
                "level": "DEBUG",
                "fields": {
                    "message": "admission timing",
                    "kind": "session",
                    "gateway": "node1.onion",
                    "slot_ms": 1.2,
                    "prove_ms": 410.5,
                    "dial_ms": 920.3,
                    "ack_ms": 385.1,
                    "node": '{"path":"session","read":12.4,"verify":18.1,"connect":22.0,"total":55.2}',
                },
            }),
            json.dumps({
                "timestamp": "2026-12-28T20:00:08Z",
                "level": "DEBUG",
                "fields": {
                    "message": "admission timing",
                    "kind": "ticket",
                    "gateway": "node1.onion",
                    "dial_ms": 610.0,
                    "ack_ms": 210.4,
                    "node": '{"path":"ticket","read":5.0,"dns":1.2,"connect":15.0,"total":22.5}',
                },
            }),
        ]
        parsed = parse_shadenet_log_lines(lines)
        self.assertEqual(parsed["member_set_fetches"][0]["ms"], 412.0)
        self.assertEqual(len(parsed["admission_timings"]), 2)
        t0, t1 = parsed["admission_timings"]
        self.assertEqual(t0["kind"], "session")
        self.assertEqual(t0["prove_ms"], 410.5)
        self.assertEqual(t0["node_timing"]["verify"], 18.1)
        self.assertEqual(t1["kind"], "ticket")
        self.assertEqual(t1["node_timing"]["total"], 22.5)
        self.assertEqual(infer_reuse_mode("shadenet", 1, {"admission_timings": [t0]}), "book_open")
        self.assertEqual(infer_reuse_mode("shadenet", 1, {"admission_timings": [t1]}), "ticket_spend")
        self.assertEqual(infer_reuse_mode("shadenet", 0, {}, call_index=2), "keepalive_reuse")

    def test_outcome_taxonomy(self):
        oc, ref, blk, _ = classify_attempt(28, 0, "Operation timed out", timed_out=True)
        self.assertEqual(oc, "TIMEOUT")

        oc, ref, blk, _ = classify_attempt(
            56, 0, "proxy 503",
            log_slice={"node_refused": [{"reason": "root-not-recent"}]},
        )
        self.assertEqual((oc, ref), ("NODE_REFUSED", "root-not-recent"))

        oc, ref, blk, _ = classify_attempt(
            0, 403, "", body_snippet="<html>Just a moment... cf-browser-verification</html>"
        )
        self.assertEqual((oc, blk), ("HTTP_BLOCK", "challenge"))

        oc, ref, blk, _ = classify_attempt(0, 429, "")
        self.assertEqual((oc, blk), ("HTTP_BLOCK", "rate_limited"))

        oc, ref, blk, _ = classify_attempt(0, 200, "", expected_bytes=1000, actual_bytes=500)
        self.assertEqual(oc, "TRANSPORT_ERR")

        oc, ref, blk, _ = classify_attempt(0, 200, "", expected_bytes=1000, actual_bytes=1000)
        self.assertEqual(oc, "OK")

    def test_redact_url(self):
        self.assertEqual(
            redact_url("https://eth-sepolia.g.alchemy.com/v2/AbCdEfGhIjKlMnOpQrStUvWx1234"),
            "https://eth-sepolia.g.alchemy.com/v2/<redacted>",
        )
        self.assertEqual(
            redact_url("http://user:secret@127.0.0.1:8546/?key=abc"),
            "http://<redacted>@127.0.0.1:8546/?<redacted>",
        )


class TestEndToEndLocalSink(unittest.TestCase):
    def setUp(self):
        self.srv, self.base_url = start_sink_background()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def test_doctor_against_local_sink(self):
        rc = run_doctor(target=self.base_url, json_out=True)
        self.assertEqual(rc, 0)

    def test_dataplane_and_report_e2e(self):
        with tempfile.TemporaryDirectory() as td:
            run_dir = pathlib.Path(td) / "run_dp"
            run_dataplane(
                run_dir=run_dir,
                target=self.base_url,
                arms=("direct",),
                workloads_override={
                    "fresh_10k": {"bytes": 10_000, "repeats": 2, "timeout_s": 15},
                    "keepalive_10k": {"bytes": 10_000, "calls": 4, "timeout_s": 15},
                    "dl_100k": {"bytes": 100_000, "repeats": 1, "timeout_s": 15},
                    "ul_450k": {"bytes": 450_000, "repeats": 1, "timeout_s": 15},
                    "fanout_4x100k": {"bytes": 100_000, "concurrency": 4, "rounds": 1, "timeout_s": 15},
                },
                selected_workloads=("fresh_10k", "keepalive_10k", "dl_100k", "ul_450k", "fanout_4x100k"),
                quiet=True,
            )
            summary = generate_report(run_dir, write_files=True, print_terminal=False)
            self.assertTrue((run_dir / "meta.json").exists())
            self.assertTrue((run_dir / "events.jsonl").exists())
            self.assertTrue((run_dir / "summary.json").exists())
            self.assertTrue((run_dir / "report.html").exists())

            events = [json.loads(l) for l in (run_dir / "events.jsonl").read_text().splitlines() if l.strip()]
            # Verify destination_ip/remote_ip recorded for direct transfers and exit_ip stays None unless directly probed
            self.assertTrue(all(e["remote_ip"] == "127.0.0.1" for e in events if e["workload"] != "fanout_4x100k"))
            self.assertTrue(all(e["destination_ip"] == "127.0.0.1" for e in events if e["workload"] != "fanout_4x100k"))
            self.assertTrue(all(e["exit_ip"] is None for e in events))
            # Verify HTTP/1.1 keep-alive actually reused socket (num_connects == 0 on calls 2..4)
            ka_reuse = [e for e in events if e["workload"] == "keepalive_10k_reuse"]
            self.assertEqual(len(ka_reuse), 3)
            self.assertTrue(all(e["reuse_mode"] == "keepalive_reuse" for e in ka_reuse))
            self.assertTrue(all(e["curl"]["num_connects"] == 0 for e in ka_reuse))
            # Verify upload succeeded and recorded up_mbps
            ul_evs = [e for e in events if e["workload"] == "ul_450k"]
            self.assertEqual(ul_evs[0]["outcome"], "OK")
            self.assertGreater(ul_evs[0]["up_mbps"], 0)
            # Verify single-request downloads were SHA-256 content-verified on real loopback
            dl_evs = [e for e in events if e["workload"] in ("fresh_10k", "dl_100k")]
            self.assertTrue(dl_evs)
            self.assertTrue(all(e["content_verified"] is True for e in dl_evs))
            self.assertIn("fresh_10k", summary["workloads"])

    def test_loopback_corrupted_download_rejected(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import threading

        class CorruptHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                body = b"Z" * 10_000
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), CorruptHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                run_dir = pathlib.Path(td) / "run_corrupt"
                run_dataplane(
                    run_dir=run_dir,
                    target=f"http://127.0.0.1:{port}",
                    arms=("direct",),
                    workloads_override={"fresh_10k": {"bytes": 10_000, "repeats": 1, "timeout_s": 10}},
                    selected_workloads=("fresh_10k",),
                    quiet=True,
                )
                events = [json.loads(l) for l in (run_dir / "events.jsonl").read_text().splitlines() if l.strip()]
                self.assertTrue(events)
                self.assertEqual(events[0]["outcome"], "TRANSPORT_ERR")
                self.assertFalse(events[0]["content_verified"])
                self.assertIn("hash mismatch", events[0]["error"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_r3_regressions(self):
        from shadebench.curlrun import _transfer_config, parse_proxy_cfg
        from shadebench.report import _fmt_stability_short, _integrity
        from shadebench.suites.providers import _normalize_ip_class, _normalize_iso_timestamp, _normalize_region_bucket
        from shadebench.suites import dataplane as dp

        # A2: shadenet connect-timeout uses full timeout_s (> 45s) and _window preserves queue_waits
        with tempfile.TemporaryDirectory() as td:
            cfg = _transfer_config(0, "http://127.0.0.1:8787/bytes/10", None, 90.0, pathlib.Path(td), connect_timeout_s=90.0)
            self.assertIn("connect-timeout = 90.000", cfg)
        ev = dp._base({"suite": "dataplane", "block": 1, "node_onion": "x"}, "shadenet", "fresh_10k")
        dp._window(ev, {"queue_waits": [{"target": "sink", "wait_s": 12.0}]}, "single_window")
        self.assertTrue(ev["budget_held"])
        self.assertEqual(ev["queued_tunnel_count"], 1)

        # B1: state-prefixed US locations map to US, while non-US prefixes stay intact
        for raw, expected in [
            ("IN-Indianapolis", "US"),
            ("IL-Chicago", "US"),
            ("CO-Denver", "US"),
            ("CA-Los Angeles", "US"),
            ("in-mumbai", "APAC"),
            ("de-fra", "EU"),
            ("ca_tor", "CA"),
        ]:
            self.assertEqual(_normalize_region_bucket(raw), expected, raw)

        # P2-3 & P2-9: whole-token IP class + timestamp overflow safety + URL rsplit
        self.assertEqual(_normalize_ip_class("non-residential"), "other")
        self.assertEqual(_normalize_ip_class("address"), "other")
        self.assertIsNone(_normalize_iso_timestamp("0001-01-01T00:00:00+14:00"))
        self.assertEqual(redact_url("https://user:p@ss@rpc.example.com/v2"), "https://<redacted>@rpc.example.com/v2")

        # B2: stability display uses checks_with_known_matches as denominator
        s_txt = _fmt_stability_short({
            "stable": 1, "rotated": 0, "checks_total": 100,
            "checks_with_known_matches": 10, "checks_matched": 10, "check_match_rate": 1.0,
        })
        self.assertIn("10/10 chk 100%", s_txt)

        # P2-6 / Astra P1-2: missing sealed client.log is flagged as withheld (not verified=True)
        with tempfile.TemporaryDirectory() as td:
            rdir = pathlib.Path(td)
            (rdir / "meta.json").write_text("{}\n")
            (rdir / "events.jsonl").write_text("")
            from shadebench.provenance import sha256_file
            (rdir / "state.json").write_text(json.dumps({
                "state": "complete",
                "sha256": {
                    "meta.json": sha256_file(rdir / "meta.json"),
                    "events.jsonl": sha256_file(rdir / "events.jsonl"),
                    "client.log": "deadbeef" * 8,
                },
            }))
            integ = _integrity(rdir, "dataplane")
            self.assertTrue(integ["log_withheld"])
            self.assertFalse(integ["verified"])

    def test_phases_and_deltas(self):
        with tempfile.TemporaryDirectory() as td:
            run_dir = pathlib.Path(td) / "run_ph"
            run_phases(
                run_dir=run_dir,
                target=self.base_url,
                arms_override=("direct",),
                repeats=3,
                payload_bytes=10_000,
                quiet=True,
            )
            summary = generate_report(run_dir, write_files=True, print_terminal=False)
            self.assertEqual(summary["arms"]["direct"]["outcomes"]["ok"], 3)
            self.assertTrue((run_dir / "report.html").exists())

        # Synthetic 4-arm phase delta verification:
        # 1) Unmatched Tor impl / unobserved exit_ip must suppress protocol_isolation claims
        confounded_events = [
            {"arm": "direct", "block": 1, "repeat": 1, "call_index": 0, "schedule": "parallel", "tor_impl": "none", "outcome": "OK", "reuse_mode": "new_connection", "curl": {"total_s": 0.05, "ttfb_s": 0.04, "tls_s": 0.02}},
            {"arm": "tor", "block": 1, "repeat": 1, "call_index": 0, "schedule": "parallel", "tor_impl": "c-tor-3hop", "outcome": "OK", "reuse_mode": "new_connection", "curl": {"total_s": 0.40, "ttfb_s": 0.35, "tls_s": 0.25}},
            {"arm": "plain_onion", "block": 1, "repeat": 1, "call_index": 0, "schedule": "parallel", "tor_impl": "c-tor-6hop-onion", "outcome": "OK", "reuse_mode": "new_connection", "curl": {"total_s": 1.10, "ttfb_s": 1.00, "tls_s": 0.80}},
            {"arm": "shadenet", "block": 1, "repeat": 1, "call_index": 0, "schedule": "parallel", "tor_impl": "arti-6hop-onion", "outcome": "OK", "reuse_mode": "new_connection", "admission_mode": "ticket_spend", "curl": {"total_s": 1.35, "ttfb_s": 1.25, "tls_s": 1.00}},
        ]
        sc = summarize_phases({"arms": ["direct", "tor", "plain_onion", "shadenet"]}, confounded_events)
        self.assertFalse(sc["protocol_isolation"]["supported"])
        self.assertEqual(sc["layer_deltas_ms"], {})
        self.assertAlmostEqual(sc["paired_deltas_ms"]["tor_over_direct_ms"]["diff_ms"]["p50"], 350.0, places=3)
        self.assertAlmostEqual(sc["paired_deltas_ms"]["plain_onion_over_tor_ms"]["diff_ms"]["p50"], 700.0, places=3)

        # 2) Matched Tor impl, matched verified exit_ip, known equal tor_state_mode, parallel schedule, verified ticket_spend, n=20 -> supported
        isolated_events = []
        for rep in range(1, 21):
            isolated_events.append({"arm": "plain_onion", "block": 1, "repeat": rep, "call_index": 0, "schedule": "parallel", "tor_impl": "arti-6hop-onion", "tor_state_mode": "warm", "exit_ip": "198.51.100.7", "outcome": "OK", "reuse_mode": "new_connection", "admission_mode": "not_applicable", "timing_correlation": "verified", "curl": {"total_s": 1.10, "ttfb_s": 1.00, "tls_s": 0.80}})
            isolated_events.append({"arm": "shadenet", "block": 1, "repeat": rep, "call_index": 0, "schedule": "parallel", "tor_impl": "arti-6hop-onion", "tor_state_mode": "warm", "exit_ip": "198.51.100.7", "outcome": "OK", "reuse_mode": "new_connection", "admission_mode": "ticket_spend", "timing_correlation": "verified", "curl": {"total_s": 1.35, "ttfb_s": 1.25, "tls_s": 1.00}})
        si_unverified_state = summarize_phases({"arms": ["plain_onion", "shadenet"]}, [{k: v for k, v in e.items() if k != "tor_state_mode"} for e in isolated_events])
        self.assertFalse(si_unverified_state["protocol_isolation"]["supported"])
        si_small = summarize_phases({"arms": ["plain_onion", "shadenet"]}, isolated_events[:2])
        self.assertFalse(si_small["protocol_isolation"]["supported"])
        si = summarize_phases({"arms": ["plain_onion", "shadenet"]}, isolated_events)
        self.assertTrue(si["protocol_isolation"]["supported"])
        self.assertAlmostEqual(si["layer_deltas_ms"]["shadenet_ticket_over_plain_onion_ms"]["p50_ms"], 250.0, places=3)
        self.assertEqual(si["layer_deltas_ms"]["shadenet_ticket_over_plain_onion_ms"]["n_pairs"], 20)

    def test_integration_slot_safety_and_tail_drain(self):
        from contextlib import ExitStack
        from unittest.mock import Mock
        from shadebench.core import LIVE_BLOCK_MESSAGE, SlotStateError
        from shadebench.suites import dataplane as dp

        with tempfile.TemporaryDirectory() as td:
            log_path = pathlib.Path(td) / "client.log"
            # Unterminated final line must be drained on shutdown via final=True
            unterminated = json.dumps({
                "timestamp": "2026-12-28T20:00:08Z",
                "level": "DEBUG",
                "fields": {"message": "admission timing", "kind": "ticket", "dial_ms": 100.0, "ack_ms": 50.0},
            })
            events = []
            writer = Mock(client_log_path=log_path)
            writer.write_event.side_effect = events.append

            class FakeClient:
                ready_ms = 12.0
                version = "0.8.0-test"

                def __init__(self, **kw):
                    self.kw = kw

                def start(self, **kw):
                    log_path.write_text(unterminated, encoding="utf-8")
                    return "127.0.0.1:19999", pathlib.Path(td)

                def proxy_token(self):
                    return "tok"

                def stop(self):
                    pass

            ctx = {"suite": "dataplane", "block": 1, "node_onion": "a" * 56 + ".onion"}
            with ExitStack() as stack:
                dp._configure(stack, writer, ctx, ["shadenet"], None, 5.0, client_cls=FakeClient, slot_key="123")
            # Bootstrap consumed no newline; shutdown drain_tail(final=True) must capture the line
            tail_evs = [e for e in events if e["workload"] == "admission_window"]
            self.assertEqual(len(tail_evs), 1)
            self.assertEqual(len(tail_evs[0]["admission_timings"]), 1)

            # SlotStateError must NEVER be swallowed by _configure
            class BadSlotClient(FakeClient):
                def start(self, **kw):
                    raise SlotStateError("cursor missing")

            with self.assertRaises(SlotStateError):
                with ExitStack() as stack:
                    dp._configure(stack, writer, ctx, ["shadenet"], None, 5.0, client_cls=BadSlotClient)

            # Missing slot_key on real ShadeNetClient must raise SlotStateError (never swallowed)
            with self.assertRaises(SlotStateError):
                with ExitStack() as stack:
                    dp._configure(stack, writer, ctx, ["shadenet"], None, 5.0)


class TestProvidersAnonymization(unittest.TestCase):
    def test_anonymize_real_or_synthetic_pane(self):
        pane = {
            "generated_at": "2026-12-28T19:40:00Z",
            "providers": [
                {
                    "id": "acmeproxies",
                    "name": "AcmeProxies",
                    "url": "https://www.acmeproxies.io",
                    "our_status": "in use, 5 IPs from AcmeProxies",
                    "price_tiers": [{"qty": 5, "unit_usd": 2.5, "term": "30 days", "source_url": "https://acmeproxies.io/pricing"}],
                    "reliability": {"checks": 100, "ok": 95, "nodes": 5, "basis": "AcmeProxies exit watch"},
                    "speed": {
                        "small_fetch_s": {"value": 0.9, "min": 0.6, "max": 1.2, "n": 5, "unit": "s"},
                        "download_mbit": {"value": 30.0, "min": 20.0, "max": 40.0, "n": 5, "unit": "Mbit/s"},
                        "tunnel_first_s": {"value": 24.0, "min": 18.0, "max": 30.0, "n": 5, "unit": "s"},
                        "tunnel_warm_s": {"value": 2.4, "min": 1.9, "max": 3.1, "n": 5, "unit": "s"},
                    },
                    "site_access": {
                        "google": {"ok": 8, "captcha": 2, "block": 0, "error": 0, "other": 0, "n": 10, "runs": 5},
                        "reddit_deep_link": {"ok": 0, "captcha": 10, "block": 0, "error": 0, "other": 0, "n": 10, "runs": 5},
                    },
                }
            ],
            "nodes": [
                {
                    "id": 1,
                    "provider": "acmeproxies",
                    "status": "public",
                    "declared_type": {"value": "isp_proxy"},
                    "inferred_type": {"value": "Residential"},
                    "region": {"value": "New York"},
                    "isp": {"value": "Comcast"},
                    "price": {"value": 2.5, "approx": False},
                    "reliability": {"exit_ip_stable": {"value": True}},
                }
            ],
        }
        snap, key_map = build_provider_snapshot(pane, anonymize=True)
        serialized = json.dumps(snap).lower()
        self.assertNotIn("acmeproxies", serialized)
        self.assertEqual(key_map["Provider A"], "acmeproxies")
        p0 = snap["providers"][0]
        self.assertEqual(p0["label"], "Provider A")
        self.assertIn("google", p0["site_access"])
        self.assertNotIn("reddit_deep_link", p0["site_access"])
        self.assertIn("reddit_deep_link", p0["site_access_confounded"])

        # Also test full CLI run_providers + report
        with tempfile.TemporaryDirectory() as td:
            pane_path = pathlib.Path(td) / "pane.json"
            pane_path.write_text(json.dumps(pane), encoding="utf-8")
            run_dir = pathlib.Path(td) / "run_prov"
            run_providers(run_dir=run_dir, from_pane=pane_path, anonymize=True, quiet=True)
            generate_report(run_dir, write_files=True, print_terminal=False)
            html_out = (run_dir / "report.html").read_text(encoding="utf-8").lower()
            self.assertNotIn("acmeproxies", html_out)
            self.assertIn("provider a", html_out)


if __name__ == "__main__":
    unittest.main()
