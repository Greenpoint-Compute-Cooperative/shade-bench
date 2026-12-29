"""Offline synthetic unit tests for shadebench v2 stats, reporting, and provider confidentiality."""

from __future__ import annotations

import json
import os
import pathlib
import stat
import tempfile
import unittest

from shadebench.report import (
    format_terminal_report,
    generate_report,
    render_html_report,
    summarize_dataplane,
    summarize_phases,
    summarize_providers,
)
from shadebench.stats import (
    fleet_aggregate,
    outcome_counts,
    paired_differences,
    paired_fleet_differences,
    retry_summary,
    summarize_values,
)
from shadebench.suites.providers import (
    build_provider_snapshot,
    load_label_map,
    run_providers,
)


class TestStatsV2(unittest.TestCase):
    def test_outcome_counts_explicit_funnel_and_observation_exclusion(self):
        events = [
            {"outcome": "OK"},
            {"outcome": "OK"},
            {"outcome": "TIMEOUT"},
            {"outcome": "NODE_REFUSED", "refusal_reason": "root-not-recent"},
            {"outcome": "MISSING"},
            {"outcome": "OBSERVATION"},
            {"outcome": "OBSERVATION"},
        ]
        oc = outcome_counts(events)
        self.assertEqual(oc["total"], 5)
        self.assertEqual(oc["scheduled"], 5)
        self.assertEqual(oc["attempted"], 4)
        self.assertEqual(oc["completed"], 2)
        self.assertEqual(oc["ok"], 2)
        self.assertEqual(oc["failed"], 2)
        self.assertEqual(oc["missing"], 1)
        self.assertEqual(oc["observations"], 2)
        self.assertEqual(oc["ok_rate"], 0.4)
        self.assertEqual(oc["attempted_ok_rate"], 0.5)
        self.assertEqual(oc["counts"]["MISSING"], 1)
        self.assertEqual(oc["refusal_reasons"]["root-not-recent"], 1)

    def test_summarize_values_small_sample_gating_and_p99(self):
        s0 = summarize_values([])
        self.assertEqual(s0["n"], 0)
        self.assertIsNone(s0["p50"])
        self.assertFalse(s0["p95_supported"])
        self.assertFalse(s0["p99_supported"])
        self.assertTrue(s0["small_sample_warning"])

        s3 = summarize_values([1.0, 2.0, 3.0, None, float("nan"), float("inf")])
        self.assertEqual(s3["n"], 3)
        self.assertEqual(s3["p50"], 2.0)
        self.assertIsNone(s3["p95"])
        self.assertIsNone(s3["p99"])
        self.assertFalse(s3["p95_supported"])
        self.assertIn("very small sample", s3["small_sample_warning"])

        s20 = summarize_values([float(i) for i in range(1, 21)])
        self.assertTrue(s20["p95_supported"])
        self.assertIsNotNone(s20["p95"])
        self.assertFalse(s20["p99_supported"])
        self.assertIsNone(s20["p99"])
        self.assertIsNone(s20["small_sample_warning"])

        s100 = summarize_values([float(i) for i in range(1, 101)])
        self.assertTrue(s100["p95_supported"])
        self.assertTrue(s100["p99_supported"])
        self.assertIsNotNone(s100["p99"])
        self.assertEqual(s100["warnings"], [])

    def test_retry_summary_supported_vs_unsupported(self):
        r_unsup = retry_summary([{"outcome": "OK", "client_retries": None}, {"outcome": "OK"}])
        self.assertFalse(r_unsup["supported"])
        self.assertIsNone(r_unsup["total_retries"])

        r_zero = retry_summary([{"outcome": "OK", "client_retries": 0}, {"outcome": "OK", "client_retries": 0}])
        self.assertTrue(r_zero["supported"])
        self.assertEqual(r_zero["total_retries"], 0)
        self.assertEqual(r_zero["events_with_retries"], 0)

        r_pos = retry_summary([
            {"outcome": "OK", "client_retries": 0},
            {"outcome": "OK", "client_retries": 2},
            {"outcome": "TIMEOUT", "client_retries": 1},
        ])
        self.assertTrue(r_pos["supported"])
        self.assertEqual(r_pos["events_with_telemetry"], 3)
        self.assertEqual(r_pos["total_retries"], 3)
        self.assertEqual(r_pos["events_with_retries"], 2)
        self.assertEqual(r_pos["max_retries"], 2)

    def test_paired_differences_and_fleet_pairing(self):
        evs_a = [
            {"block": 1, "node_onion": "n1", "repeat": 1, "call_index": 0, "outcome": "OK", "v": 1.5},
            {"block": 1, "node_onion": "n1", "repeat": 2, "call_index": 0, "outcome": "OK", "v": 1.7},
            {"block": 1, "node_onion": "n1", "repeat": 3, "call_index": 0, "outcome": "TIMEOUT", "v": 99.0},
            {"block": 2, "node_onion": "n2", "repeat": 1, "call_index": 0, "outcome": "OK", "v": 2.4},
            # Missing repeat key -> must not pair
            {"block": 3, "node_onion": "n3", "outcome": "OK", "v": 5.0},
        ]
        evs_b = [
            {"block": 1, "node_onion": "n1", "repeat": 1, "call_index": 0, "outcome": "OK", "v": 0.5},
            {"block": 1, "node_onion": "n1", "repeat": 2, "call_index": 0, "outcome": "OK", "v": 0.5},
            {"block": 1, "node_onion": "n1", "repeat": 3, "call_index": 0, "outcome": "OK", "v": 0.5},
            {"block": 2, "node_onion": "n2", "repeat": 1, "call_index": 0, "outcome": "OK", "v": 0.4},
            {"block": 3, "node_onion": "n3", "outcome": "OK", "v": 0.1},
        ]
        pd = paired_differences(evs_a, evs_b, lambda e: e["v"])
        # Matched pairs: (1,1,0) diff=1.0, (1,2,0) diff=1.2, (2,1,0) diff=2.0
        self.assertEqual(pd["n_pairs"], 3)
        self.assertEqual(pd["unkeyed_a"], 1)
        self.assertEqual(pd["unkeyed_b"], 1)
        self.assertEqual(pd["diff"]["p50"], 1.2)

        pfd = paired_fleet_differences(evs_a, evs_b, lambda e: e["v"])
        # n1 median diff = 1.1, n2 median diff = 2.0 -> fleet p50 = 1.55
        self.assertEqual(pfd["n_pairs"], 3)
        self.assertEqual(pfd["n_nodes_paired"], 2)
        self.assertEqual(pfd["fleet_diff"]["p50"], 1.55)
        self.assertEqual(pfd["pooled_diff"]["p50"], 1.2)

        # Duplicate ambiguous keys are dropped rather than arbitrarily paired
        dup_a = [
            {"block": 1, "repeat": 1, "call_index": 0, "outcome": "OK", "v": 1.0},
            {"block": 1, "repeat": 1, "call_index": 0, "outcome": "OK", "v": 2.0},
        ]
        dup_b = [{"block": 1, "repeat": 1, "call_index": 0, "outcome": "OK", "v": 0.5}]
        pd_dup = paired_differences(dup_a, dup_b, lambda e: e["v"])
        self.assertEqual(pd_dup["n_pairs"], 0)
        self.assertEqual(pd_dup["ambiguous_keys"], 1)


class TestDataplaneReportV2(unittest.TestCase):
    def _synthetic_dataplane_run(self):
        meta = {
            "suite": "dataplane",
            "created_at": "2026-12-28T23:00:00Z",
            "shadebench_version": "0.2.0",
            "target": "https://sink.example.invalid",
            "arms": ["direct", "shadenet"],
            "nodes": [
                {"onion": "node1.onion", "directory_version": "0.7.5"},
                {"onion": "node2.onion", "directory_version": "0.7.5"},
                {"onion": "node3.onion", "directory_version": "0.7.5"},
            ],
        }
        events = [
            # Bootstrap: node1 OK, node2 OK, node3 FAILED
            {
                "block": 1, "node_onion": "node1.onion", "arm": "shadenet",
                "tor_impl": "unknown", "workload": "client_bootstrap", "scored": False,
                "outcome": "OK", "bootstrap_s": 4.2, "client_retries": 0,
                "timing_scope": "bootstrap_window", "timing_correlation": "unverified",
            },
            {
                "block": 2, "node_onion": "node2.onion", "arm": "shadenet",
                "tor_impl": "unknown", "workload": "client_bootstrap", "scored": False,
                "outcome": "OK", "bootstrap_s": 5.1, "client_retries": 0,
                "timing_scope": "bootstrap_window", "timing_correlation": "unverified",
            },
            {
                "block": 3, "node_onion": "node3.onion", "arm": "shadenet",
                "tor_impl": "unknown", "workload": "client_bootstrap", "scored": False,
                "outcome": "TRANSPORT_ERR", "bootstrap_s": 30.0, "client_retries": 1,
                "timing_scope": "bootstrap_window", "timing_correlation": "unverified",
            },
            # Warmup (unscored)
            {
                "block": 1, "node_onion": "node1.onion", "arm": "direct",
                "tor_impl": "none", "workload": "warmup", "scored": False, "repeat": 0,
                "outcome": "OK", "schedule": "parallel", "start_skew_s": 0.002,
                "curl": {"total_s": 0.05, "ttfb_s": 0.04, "http_code": 200, "num_connects": 1},
                "reuse_mode": "new_connection", "admission_mode": "not_applicable",
            },
            {
                "block": 1, "node_onion": "node1.onion", "arm": "shadenet",
                "tor_impl": "unknown", "workload": "warmup", "scored": False, "repeat": 0,
                "outcome": "OK", "schedule": "parallel", "start_skew_s": 0.002,
                "curl": {"total_s": 2.40, "ttfb_s": 2.30, "http_code": 200, "num_connects": 1},
                "reuse_mode": "new_connection", "admission_mode": "book_open",
                "admission_phases": None, "node_timing": None,
                "timing_scope": "single_window", "timing_correlation": "unverified",
                "admission_timings": [{"kind": "session", "prove_ms": 380.0, "dial_ms": 900.0, "ack_ms": 310.0}],
                "client_retries": 0,
            },
            # Scored fresh_10k across node1 & node2 (node2 repeat 2 MISSING with total_s=None)
            {
                "block": 1, "node_onion": "node1.onion", "arm": "direct",
                "tor_impl": "none", "workload": "fresh_10k", "scored": True, "repeat": 1, "call_index": 0,
                "outcome": "OK", "schedule": "parallel", "start_skew_s": 0.001,
                "curl": {"total_s": 0.04, "ttfb_s": 0.03, "http_code": 200, "num_connects": 1},
                "reuse_mode": "new_connection", "admission_mode": "not_applicable",
                "destination_ip": "198.51.100.10",
            },
            {
                "block": 1, "node_onion": "node1.onion", "arm": "shadenet",
                "tor_impl": "unknown", "workload": "fresh_10k", "scored": True, "repeat": 1, "call_index": 0,
                "outcome": "OK", "schedule": "parallel", "start_skew_s": 0.001,
                "curl": {"total_s": 1.24, "ttfb_s": 1.15, "http_code": 200, "num_connects": 1},
                "reuse_mode": "new_connection", "admission_mode": "ticket_spend",
                "admission_phases": None, "node_timing": None,
                "timing_scope": "single_window", "timing_correlation": "unverified",
                "admission_timings": [{"kind": "ticket", "dial_ms": 500.0, "ack_ms": 200.0}],
                "client_retries": 1,
            },
            {
                "block": 2, "node_onion": "node2.onion", "arm": "direct",
                "tor_impl": "none", "workload": "fresh_10k", "scored": True, "repeat": 1, "call_index": 0,
                "outcome": "OK", "schedule": "parallel", "start_skew_s": 0.002,
                "curl": {"total_s": 0.06, "ttfb_s": 0.05, "http_code": 200, "num_connects": 1},
                "reuse_mode": "new_connection", "admission_mode": "not_applicable",
            },
            {
                "block": 2, "node_onion": "node2.onion", "arm": "shadenet",
                "tor_impl": "unknown", "workload": "fresh_10k", "scored": True, "repeat": 1, "call_index": 0,
                "outcome": "MISSING", "schedule": "parallel", "start_skew_s": 0.002,
                "curl": {"total_s": None},
                "reuse_mode": "unknown", "admission_mode": "unknown",
                "client_retries": 0,
            },
            # Keep-alive: 1 confirmed reuse, 1 mislabeled reconnect (num_connects=1), 1 unverified
            {
                "block": 1, "node_onion": "node1.onion", "arm": "shadenet",
                "tor_impl": "unknown", "workload": "keepalive_10k_reuse", "scored": True,
                "repeat": 1, "call_index": 1, "outcome": "OK", "schedule": "parallel",
                "curl": {"total_s": 0.32, "ttfb_s": 0.30, "http_code": 200, "num_connects": 0},
                "reuse_mode": "keepalive_reuse", "admission_mode": "unknown",
            },
            {
                "block": 1, "node_onion": "node1.onion", "arm": "shadenet",
                "tor_impl": "unknown", "workload": "keepalive_10k_reuse", "scored": True,
                "repeat": 1, "call_index": 2, "outcome": "OK", "schedule": "parallel",
                "curl": {"total_s": 1.50, "ttfb_s": 1.40, "http_code": 200, "num_connects": 1},
                "reuse_mode": "new_connection", "admission_mode": "unknown",
            },
            {
                "block": 1, "node_onion": "node1.onion", "arm": "shadenet",
                "tor_impl": "unknown", "workload": "keepalive_10k_reuse", "scored": True,
                "repeat": 1, "call_index": 3, "outcome": "OK", "schedule": "parallel",
                "curl": {"total_s": 0.90, "ttfb_s": 0.85, "http_code": 200, "num_connects": None},
                "reuse_mode": "unknown", "admission_mode": "unknown",
            },
            # Unscored OBSERVATION admission_window for keepalive series
            {
                "block": 1, "node_onion": "node1.onion", "arm": "shadenet",
                "tor_impl": "unknown", "workload": "admission_window", "source_workload": "keepalive_10k",
                "scored": False, "outcome": "OBSERVATION",
                "timing_scope": "series_window", "timing_correlation": "unverified",
                "admission_timings": [{"kind": "ticket", "dial_ms": 480.0, "ack_ms": 190.0}],
                "client_retries": 0,
            },
            # Fanout round (no TTFB, aggregate goodput over round_wall_s, serial_rotating)
            {
                "block": 1, "node_onion": "node1.onion", "arm": "direct",
                "tor_impl": "none", "workload": "fanout_4x100k", "scored": True,
                "repeat": 1, "call_index": 0, "outcome": "OK",
                "schedule": "serial_rotating", "timing_unit": "round",
                "curl": {"total_s": 0.20}, "round_wall_s": 0.20,
                "down_mbps": 16.0, "reuse_mode": "unknown", "admission_mode": "not_applicable",
            },
            # Download (serial_rotating)
            {
                "block": 1, "node_onion": "node1.onion", "arm": "direct",
                "tor_impl": "none", "workload": "dl_100k", "scored": True,
                "repeat": 1, "call_index": 0, "outcome": "OK",
                "schedule": "serial_rotating",
                "curl": {"total_s": 0.10, "ttfb_s": 0.04, "http_code": 200, "num_connects": 1},
                "down_mbps": 8.0, "reuse_mode": "new_connection", "admission_mode": "not_applicable",
            },
        ]
        return meta, events

    def test_dataplane_funnel_verified_reuse_pairing_and_labels(self):
        meta, events = self._synthetic_dataplane_run()
        summary = summarize_dataplane(meta, events)

        # Selected/bootstrapped/attempted/completed/failed funnel
        self.assertEqual(summary["selected_nodes"], 3)
        sh_fn = summary["funnel"]["shadenet"]
        self.assertEqual(sh_fn["nodes"]["selected"], 3)
        self.assertEqual(sh_fn["nodes"]["bootstrapped"], 2)
        self.assertEqual(sh_fn["bootstrap"]["failed"], 1)
        self.assertEqual(sh_fn["nodes"]["attempted"], 1)  # node2 only had MISSING in scored workloads
        self.assertEqual(sh_fn["nodes"]["completed"], 1)
        self.assertEqual(sh_fn["nodes"]["failed"], 2)  # node2 missing + node3 bootstrap fail
        self.assertEqual(sh_fn["scored_attempts"]["missing"], 1)
        self.assertEqual(sh_fn["scored_attempts"]["observations"], 0)
        self.assertTrue(sh_fn["retries"]["supported"])
        self.assertEqual(sh_fn["retries"]["total_retries"], 2)  # 1 bootstrap + 1 fresh_10k

        # Verified reuse enforcement: only call_index=1 stays in keepalive_10k_reuse
        ka_reuse = summary["workloads"]["keepalive_10k_reuse"]["arms"]["shadenet"]
        self.assertEqual(ka_reuse["outcomes"]["completed"], 1)
        self.assertEqual(ka_reuse["latency_s_fleet"]["p50"], 0.32)
        self.assertEqual(ka_reuse["verified_reuse_count"], 1)
        self.assertIn("keepalive_10k_reconnect", summary["workloads"])
        self.assertEqual(
            summary["workloads"]["keepalive_10k_reconnect"]["arms"]["shadenet"]["latency_s_fleet"]["p50"],
            1.5,
        )
        self.assertIn("keepalive_10k_unknown", summary["workloads"])
        self.assertEqual(
            summary["workloads"]["keepalive_10k_unknown"]["arms"]["shadenet"]["latency_s_fleet"]["p50"],
            0.9,
        )

        # Paired differences by (block, repeat)
        pd = summary["workloads"]["fresh_10k"]["paired_diffs_s"]["shadenet_over_direct_s"]
        self.assertEqual(pd["n_pairs"], 1)
        self.assertEqual(pd["n_nodes_paired"], 1)
        self.assertAlmostEqual(pd["fleet_diff"]["p50"], 1.2, places=4)

        # Timing & throughput labels, TTFB exclusion on fanout
        fo = summary["workloads"]["fanout_4x100k"]
        self.assertEqual(fo["timing_label"], "round_wall_s")
        self.assertIn("Aggregate fan-out goodput", fo["throughput_label"])
        self.assertFalse(fo["arms"]["direct"]["ttfb_supported"])
        self.assertEqual(fo["arms"]["direct"]["down_mbps_fleet"]["p50"], 16.0)

        dl = summary["workloads"]["dl_100k"]
        self.assertIn("Download goodput", dl["throughput_label"])
        self.assertTrue(dl["arms"]["direct"]["ttfb_supported"])
        self.assertEqual(dl["schedule"]["schedule"], "serial_rotating")

        # Uncorrelated log-window admission timings kept separate from correlated phases
        ap = summary["admission_phases"]
        self.assertFalse(ap["correlation_verified"])
        self.assertEqual(ap["client_ms"], {})
        self.assertIn("session", ap["uncorrelated_window_client_ms"])
        self.assertIn("ticket", ap["uncorrelated_window_client_ms"])

        # Metadata integrity: directory_version is metadata only, not observed node_version
        obs = summary["observed_metadata"]
        self.assertEqual(obs["observed_node_versions"], [])
        self.assertEqual(obs["directory_versions_metadata_only"], ["0.7.5"])

        # Terminal and HTML rendering
        term = format_terminal_report(summary)
        html_out = render_html_report(summary)
        self.assertIn("UNCORRELATED", term)
        self.assertIn("Paired diffs by (block, repeat)", term)
        self.assertIn("Aggregate fan-out goodput", html_out)
        self.assertNotIn("3-hop, C Tor", html_out)
        self.assertNotIn("6-hop onion, Arti", html_out)


class TestPhasesReportV2(unittest.TestCase):
    def test_suppresses_unsupported_protocol_isolation_and_unpaired_deltas(self):
        # Case 1: Arti vs C Tor mismatch + unverified exit IP + warmup & bootstrap present
        events = [
            {"block": 1, "arm": "shadenet", "workload": "client_bootstrap", "scored": False, "outcome": "OK", "bootstrap_s": 6.0},
            {"block": 1, "arm": "plain_onion", "workload": "warmup", "scored": False, "repeat": 0, "outcome": "OK", "curl": {"total_s": 2.0, "ttfb_s": 1.9, "http_code": 200}},
            {"block": 1, "arm": "shadenet", "workload": "warmup", "scored": False, "repeat": 0, "outcome": "OK", "curl": {"total_s": 3.0, "ttfb_s": 2.9, "http_code": 200}},
            # Repeat 1: paired, but different tor_impl and no exit_ip
            {"block": 1, "arm": "plain_onion", "tor_impl": "c-tor-6hop-onion", "workload": "phase_probe", "scored": True, "repeat": 1, "call_index": 0, "schedule": "parallel", "outcome": "OK", "curl": {"total_s": 1.0, "ttfb_s": 0.9, "http_code": 200}},
            {"block": 1, "arm": "shadenet", "tor_impl": "arti-6hop-onion", "workload": "phase_probe", "scored": True, "repeat": 1, "call_index": 0, "schedule": "parallel", "outcome": "OK", "admission_mode": "ticket_spend", "curl": {"total_s": 1.3, "ttfb_s": 1.2, "http_code": 200}, "client_retries": 0},
        ]
        s = summarize_phases({"arms": ["plain_onion", "shadenet"], "repeats": 1}, events)
        # Warmup and bootstrap excluded from scored totals
        self.assertEqual(s["arms"]["shadenet"]["outcomes"]["completed"], 1)
        self.assertEqual(s["arms"]["plain_onion"]["outcomes"]["completed"], 1)
        self.assertEqual(s["warmup_unscored"]["shadenet"]["outcomes"]["completed"], 1)
        # Protocol isolation MUST be suppressed due to tor_impl mismatch & exit_ip unverified
        self.assertFalse(s["protocol_isolation"]["supported"])
        self.assertEqual(s["layer_deltas_ms"], {})
        pd = s["paired_deltas_ms"]["shadenet_ticket_over_plain_onion_ms"]
        self.assertEqual(pd["n_pairs"], 1)
        self.assertEqual(pd["diff_ms"]["p50"], 300.0)
        self.assertFalse(pd["protocol_isolation_supported"])
        self.assertEqual(pd["claim_label"], "confounded_end_to_end_paired_diff")
        self.assertTrue(any("tor_impl_mismatch" in c for c in pd["confounders"]))
        self.assertIn("exit_ip_unverified", pd["confounders"])

        html_out = render_html_report(s)
        self.assertIn("Protocol isolation NOT supported", html_out)
        self.assertNotIn("All arms executed in parallel batches against the same fixed-region neutral target", html_out)

        # Case 2: Unkeyed events (no repeat/block) -> n_pairs must be 0, never unpaired subtraction
        unkeyed = [
            {"arm": "direct", "tor_impl": "none", "outcome": "OK", "curl": {"total_s": 0.1, "ttfb_s": 0.08, "http_code": 200}},
            {"arm": "tor", "tor_impl": "unknown", "outcome": "OK", "curl": {"total_s": 0.5, "ttfb_s": 0.45, "http_code": 200}},
        ]
        s_unkeyed = summarize_phases({"arms": ["direct", "tor"]}, unkeyed)
        self.assertEqual(s_unkeyed["paired_deltas_ms"]["tor_over_direct_ms"]["n_pairs"], 0)
        self.assertIsNone(s_unkeyed["paired_deltas_ms"]["tor_over_direct_ms"]["diff_ms"]["p50"])

    def test_supports_protocol_isolation_and_p99_when_all_controls_verified(self):
        events = []
        for rep in range(1, 101):
            events.append({
                "block": 1, "repeat": rep, "call_index": 0,
                "arm": "plain_onion", "tor_impl": "arti-6hop-onion", "tor_state_mode": "warm",
                "exit_ip": "203.0.113.42", "schedule": "parallel",
                "workload": "phase_probe", "scored": True, "outcome": "OK",
                "curl": {"total_s": 1.0 + rep * 0.001, "ttfb_s": 0.9 + rep * 0.001, "tls_s": 0.2, "http_code": 200},
            })
            events.append({
                "block": 1, "repeat": rep, "call_index": 0,
                "arm": "shadenet", "tor_impl": "arti-6hop-onion", "tor_state_mode": "warm",
                "exit_ip": "203.0.113.42", "schedule": "parallel",
                "workload": "phase_probe", "scored": True, "outcome": "OK",
                "admission_mode": "ticket_spend", "timing_correlation": "verified", "client_retries": 1 if rep == 5 else 0,
                "curl": {"total_s": 1.2 + rep * 0.001, "ttfb_s": 1.1 + rep * 0.001, "tls_s": 0.2, "http_code": 200},
            })
        s = summarize_phases({"arms": ["plain_onion", "shadenet"], "repeats": 100}, events)
        self.assertTrue(s["protocol_isolation"]["supported"])
        self.assertEqual(s["protocol_isolation"]["reasons"], [])
        self.assertEqual(s["layer_deltas_ms"]["shadenet_ticket_over_plain_onion_ms"]["p50_ms"], 200.0)
        self.assertEqual(s["layer_deltas_ms"]["shadenet_ticket_over_plain_onion_ms"]["n_pairs"], 100)
        self.assertTrue(s["arms"]["shadenet"]["total_ms"]["p99_supported"])
        self.assertIsNotNone(s["arms"]["shadenet"]["total_ms"]["p99"])
        self.assertTrue(s["arms"]["shadenet"]["ttfb_supported"])
        self.assertTrue(s["arms"]["shadenet"]["retries"]["supported"])
        self.assertEqual(s["arms"]["shadenet"]["retries"]["total_retries"], 1)

        term = format_terminal_report(s)
        html_out = render_html_report(s)
        self.assertIn("p99", term)
        self.assertIn("TTFB p50", term)
        self.assertIn("Retries", term)
        self.assertIn("protocol_isolation_supported", term)
        self.assertIn("Phase Isolation Comparison", html_out)


class TestProvidersConfidentialityV2(unittest.TestCase):
    def _synthetic_pane(self):
        return {
            "generated_at": "2026-12-28T23:00:00Z",
            "providers": [
                {
                    "id": "zephyrgate",
                    "name": "ZephyrGate (formerly WindHop)",
                    "aliases": ["WindHop", "ZGate"],
                    "url": "https://www.zephyrgate.example",
                    "our_status": "PRIVATE NOTE: account #9912 ZephyrGate trial",
                    "price_tiers": [{"qty": 10, "unit_usd": 3.0, "term": "30 days", "source_url": "https://billing.zephyrgate.example/plans"}],
                    "reliability_by_basis": {
                        "direct_proxy": {
                            "checks": 50, "ok": 45, "nodes": 4,
                            "failure_categories": {"timeout": 3, "auth_err": 1},
                        },
                        "shadenet_tunnel": {
                            "checks": 20, "ok": 17, "nodes": 4,
                            "failure_categories": {"node_refused": 2, "transport_err": 1},
                        },
                    },
                    "speed": {
                        "small_fetch_s": {"value": 0.75, "min": 0.5, "max": 1.1, "n": 4, "unit": "s"},
                        "download_mbit": {"value": 42.0, "min": 30.0, "max": 55.0, "n": 4, "unit": "Mbit/s"},
                        "tunnel_first_s": {"value": 19.0, "min": 14.0, "max": 25.0, "n": 4, "unit": "s"},
                        "tunnel_warm_s": {"value": 2.1, "min": 1.6, "max": 2.8, "n": 4, "unit": "s"},
                    },
                    "site_access": {
                        "example_search": {
                            "ok": 6, "captcha": 1, "block": 1, "challenge": 0, "rate_limited": 0,
                            "timeout": 1, "error": 1, "other": 0, "n": 10, "runs": 5,
                            "method": "ZephyrGate custom browser run",
                        },
                        "reddit_deep_link": {
                            "ok": 0, "captcha": 4, "block": 0, "error": 1, "other": 0, "n": 5,
                        },
                    },
                },
                {
                    "id": "cobaltmesh",
                    "name": "CobaltMesh",
                    "url": "https://cobaltmesh.example",
                    "our_status": "PRIVATE NOTE: CobaltMesh reserve",
                    "reliability": {"checks": 10, "ok": 9, "nodes": 1, "basis": "CobaltMesh exit watch"},
                    "speed": {},
                    "site_access": {},
                },
            ],
            "nodes": [
                # Node 1: 5 checks, 5 matches -> stable (verified multi-check)
                {
                    "id": 1, "provider": "zephyrgate", "status": "public",
                    "hostname": "zg-nyc-01.internal.example", "exit_ip": "198.51.100.21",
                    "declared_type": {"value": "isp_proxy"},
                    "inferred_type": {"value": "Residential"},
                    "region": {"value": "New York"},
                    "isp": {"value": "Comcast Cable"},
                    "price": {"value": 3.0, "approx": False},
                    "reliability": {"exit_ip_stable": {"value": True, "checks": 5, "matches": 5}},
                },
                # Node 2: ONLY 1 check, value=True -> MUST be insufficient_checks, NOT stable!
                {
                    "id": 2, "provider": "zephyrgate", "status": "public",
                    "declared_type": {"value": "isp_proxy"},
                    "inferred_type": {"value": "Residential"},
                    "region": {"value": "Ashburn"},
                    "isp": {"value": "Comcast Cable"},
                    "price": {"value": 3.0, "approx": False},
                    "reliability": {"exit_ip_stable": {"value": True, "checks": 1, "matches": 1}},
                },
                # Node 3: rotated (unique_ips=2, matches < checks)
                {
                    "id": 3, "provider": "zephyrgate", "status": "public",
                    "declared_type": {"value": "residential"},
                    "inferred_type": {"value": "Residential"},
                    "region": {"value": "Frankfurt"},
                    "isp": {"value": "Deutsche Telekom"},
                    "price": {"value": 3.5, "approx": False},
                    "reliability": {"exit_ip_stable": {"value": False, "checks": 4, "matches": 2, "unique_ips": 2}},
                },
                # Node 4: untested (checks=0)
                {
                    "id": 4, "provider": "zephyrgate", "status": "private",
                    "declared_type": {"value": "datacenter"},
                    "inferred_type": {"value": "Hosting"},
                    "region": {"value": "Tokyo"},
                    "isp": {"value": "Vultr Hosting"},
                    "price": {"value": 2.0, "approx": False},
                    "reliability": {"exit_ip_stable": {"value": None, "checks": 0}},
                },
                # CobaltMesh node: untested
                {
                    "id": 5, "provider": "cobaltmesh", "status": "public",
                    "declared_type": {"value": "mobile"},
                    "inferred_type": {"value": "Mobile"},
                    "region": {"value": "London"},
                    "isp": {"value": "Vodafone Mobile"},
                    "price": {"value": 5.0, "approx": True},
                    "reliability": {},
                },
            ],
        }

    def test_no_hardcoded_vendor_brands_in_providers_source(self):
        src = (
            pathlib.Path(__file__).resolve().parent.parent
            / "shadebench"
            / "suites"
            / "providers.py"
        ).read_text(encoding="utf-8").lower()
        self.assertNotIn("_extra_brand_tokens", src)
        # Ensure no legacy hardcoded brand list remains
        for marker in ("pingproxies", "iproyal", "proxyseller", "rayobyte", "smartproxy", "webshare"):
            self.assertNotIn(marker, src)

    def test_whitelist_export_zero_leaks_and_separated_bases_and_failures(self):
        pane = self._synthetic_pane()
        snap, key_map = build_provider_snapshot(
            pane, anonymize=True, label_salt="synthetic-test-salt-v2"
        )
        serialized = json.dumps(snap).lower()
        # Zero vendor names, aliases, domains, prose notes, raw ISPs, cities, hostnames, IPs
        for forbidden in (
            "zephyrgate", "windhop", "zgate", "cobaltmesh",
            "account #9912", "our_status", "comcast", "new york",
            "ashburn", "frankfurt", "zg-nyc-01", "198.51.100.21",
        ):
            self.assertNotIn(forbidden, serialized)

        self.assertEqual(snap["export_policy"], "strict_whitelist")
        self.assertEqual(snap["label_mode"], "private_salted_hmac")

        # Locate zephyrgate by key_map
        zg_label = next(lbl for lbl, pid in key_map.items() if pid == "zephyrgate")
        zg = next(p for p in snap["providers"] if p["label"] == zg_label)
        self.assertNotIn("our_status", zg)
        self.assertNotIn("carriers_observed", zg)
        self.assertEqual(zg["regions"], {"APAC": 1, "EU": 1, "US": 2})
        self.assertEqual(zg["carrier_tiers"]["cable_isp"], 2)
        self.assertEqual(zg["carrier_tiers"]["hosting_datacenter"], 1)

        # Measurement bases strictly separated (never merged!)
        rel = zg["reliability"]
        self.assertEqual(rel["measurement_basis"], "multiple_separated")
        self.assertIsNone(rel["ok_rate"])
        self.assertIn("direct_proxy", rel["by_basis"])
        self.assertIn("shadenet_tunnel", rel["by_basis"])
        # Failure categories include both categorized and uncategorized remainder
        dp_cats = rel["by_basis"]["direct_proxy"]["failure_categories"]
        self.assertEqual(dp_cats["timeout"], 3)
        self.assertEqual(dp_cats["auth_err"], 1)
        self.assertEqual(dp_cats["uncategorized"], 1)  # 5 failed - (3 + 1)
        sh_cats = rel["by_basis"]["shadenet_tunnel"]["failure_categories"]
        self.assertEqual(sh_cats["node_refused"], 2)
        self.assertEqual(sh_cats["transport_err"], 1)
        self.assertEqual(sh_cats["uncategorized"], 0)

        # Site access separates anti-bot from transport/runtime errors
        sa = zg["site_access"]["example_search"]
        self.assertEqual(sa["anti_bot_total"], 2)
        self.assertEqual(sa["anti_bot_rate"], 0.2)
        self.assertEqual(sa["transport_error_total"], 2)
        self.assertEqual(sa["transport_error_rate"], 0.2)
        self.assertEqual(sa["ok_rate"], 0.6)
        self.assertEqual(sa["measurement_basis"], "browser_direct_proxy")
        self.assertIn("reddit_deep_link", zg["site_access_confounded"])

        # Exit IP stability: single-check node is insufficient_checks, NOT stable!
        stab = rel["exit_ip_stability"]
        self.assertEqual(stab["nodes_total"], 4)
        self.assertEqual(stab["stable"], 1)
        self.assertEqual(stab["rotated"], 1)
        self.assertEqual(stab["insufficient_checks"], 1)
        self.assertEqual(stab["untested"], 1)
        self.assertEqual(stab["tested_nodes"], 2)
        self.assertEqual(stab["stable_node_rate"], 0.5)
        self.assertEqual(stab["checks_total"], 10)  # 5 + 1 + 4
        self.assertEqual(stab["checks_matched"], 8)  # 5 + 1 + 2
        self.assertEqual(stab["check_match_rate"], 0.8)
        self.assertEqual(stab["verified_multi_check_nodes"], 1)

        # Report rendering reflects separated bases, failure categories, and stability details
        rep_summary = summarize_providers({"suite": "providers"}, snap)
        term = format_terminal_report(rep_summary)
        html_out = render_html_report(rep_summary)
        self.assertIn("1 <2chk", term)
        self.assertIn("1 untested", term)
        self.assertIn("anti-bot: 1 cap, 1 blk", html_out)
        self.assertIn("transport/err: 1 to, 1 err", html_out)
        self.assertIn("Reliability by Measurement Basis", html_out)

    def test_private_stable_labels_across_snapshots_and_path_guard(self):
        pane = self._synthetic_pane()
        # Salted HMAC labels stay stable when provider order/subset changes
        _, km1 = build_provider_snapshot(pane, anonymize=True, label_salt="salt-alpha")
        pane_subset = {
            "generated_at": pane["generated_at"],
            "providers": [pane["providers"][1]],
            "nodes": [n for n in pane["nodes"] if n["provider"] == "cobaltmesh"],
        }
        _, km2 = build_provider_snapshot(pane_subset, anonymize=True, label_salt="salt-alpha")
        lbl1 = next(k for k, v in km1.items() if v == "cobaltmesh")
        lbl2 = next(k for k, v in km2.items() if v == "cobaltmesh")
        self.assertEqual(lbl1, lbl2)

        # Different salt produces different label
        _, km3 = build_provider_snapshot(pane_subset, anonymize=True, label_salt="salt-beta")
        lbl3 = next(k for k, v in km3.items() if v == "cobaltmesh")
        self.assertNotEqual(lbl1, lbl3)

        # Persistent private label_map_path outside run_dir + refusal inside run_dir
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            pane_path = td_path / "pane.json"
            pane_path.write_text(json.dumps(pane), encoding="utf-8")
            run_dir = td_path / "public_run"
            priv_map = td_path / "private_labels.json"

            # Refuses private map inside run_dir
            with self.assertRaises(ValueError):
                run_providers(
                    run_dir=run_dir,
                    from_pane=pane_path,
                    anonymize=True,
                    save_key_map=run_dir / "leak.json",
                    quiet=True,
                )
            with self.assertRaises(ValueError):
                run_providers(
                    run_dir=run_dir,
                    from_pane=pane_path,
                    anonymize=True,
                    label_map_path=run_dir / "labels.json",
                    quiet=True,
                )

            # Valid run with private label_map_path outside run_dir
            run_providers(
                run_dir=run_dir,
                from_pane=pane_path,
                anonymize=True,
                label_map_path=priv_map,
                quiet=True,
            )
            self.assertTrue(priv_map.exists())
            mode = stat.S_IMODE(os.stat(priv_map).st_mode)
            self.assertEqual(mode, 0o600)
            loaded = load_label_map(priv_map)
            self.assertIn("zephyrgate", loaded)
            self.assertIn("cobaltmesh", loaded)

            # Re-run with an added third provider: existing two MUST keep exact labels
            pane["providers"].append({
                "id": "amberlink",
                "name": "AmberLink",
                "reliability": {},
                "speed": {},
                "site_access": {},
            })
            pane_path2 = td_path / "pane2.json"
            pane_path2.write_text(json.dumps(pane), encoding="utf-8")
            run_dir2 = td_path / "public_run_2"
            run_providers(
                run_dir=run_dir2,
                from_pane=pane_path2,
                anonymize=True,
                label_map_path=priv_map,
                quiet=True,
            )
            loaded2 = load_label_map(priv_map)
            self.assertEqual(loaded2["zephyrgate"], loaded["zephyrgate"])
            self.assertEqual(loaded2["cobaltmesh"], loaded["cobaltmesh"])
            self.assertIn("amberlink", loaded2)
            self.assertNotIn(loaded2["amberlink"], {loaded["zephyrgate"], loaded["cobaltmesh"]})

            # End-to-end report generation on public run_dir2
            generate_report(run_dir2, write_files=True, print_terminal=False)
            html_out = (run_dir2 / "report.html").read_text(encoding="utf-8").lower()
            self.assertNotIn("zephyrgate", html_out)
            self.assertNotIn("amberlink", html_out)
            self.assertIn(loaded2["zephyrgate"].lower(), html_out)
            self.assertIn("providers.json", html_out)

    def test_extra_redact_tokens_catches_leak_and_single_check_rotation(self):
        pane = {
            "generated_at": "2026-12-28T23:00:00Z",
            "providers": [
                {
                    "id": "synthprov",
                    "name": "SynthProv",
                    "reliability": {"checks": 5, "ok": 7, "nodes": 1},  # corrupt ok > checks
                    "speed": {},
                    "site_access": {
                        "secretbrand_portal": {"ok": 1, "captcha": 0, "block": 0, "error": 0, "other": 0, "n": 1},
                    },
                }
            ],
            "nodes": [
                {
                    "id": 1,
                    "provider": "synthprov",
                    "status": "public",
                    "reliability": {"exit_ip_stable": {"value": False, "checks": 1}},
                }
            ],
        }
        # Unknown site key is dropped up front by ALLOWED_SITE_KEYS (never enters output)
        snap_drop, _ = build_provider_snapshot(pane, anonymize=True, extra_redact_tokens=["secretbrand"])
        self.assertEqual(snap_drop["providers"][0]["dropped_unknown_site_keys"], 1)
        self.assertNotIn("secretbrand", json.dumps(snap_drop).lower())

        # Leak audit still catches caller-provided secret token if injected into an allowed field (e.g. custom label_map)
        with self.assertRaises(RuntimeError):
            build_provider_snapshot(
                pane,
                anonymize=True,
                label_map={"synthprov": "Provider secretbrand"},
                extra_redact_tokens=["secretbrand"],
            )

        # Single-check mismatch is classified as insufficient_checks + single_check_mismatch (needs >= 2 checks for rotated)
        pane["providers"][0]["site_access"] = {}
        snap, _ = build_provider_snapshot(pane, anonymize=True, extra_redact_tokens=["secretbrand"])
        p0 = snap["providers"][0]
        self.assertEqual(p0["reliability"]["exit_ip_stability"]["rotated"], 0)
        self.assertEqual(p0["reliability"]["exit_ip_stability"]["insufficient_checks"], 1)
        self.assertEqual(p0["reliability"]["exit_ip_stability"]["single_check_mismatch"], 1)
        self.assertEqual(p0["reliability"]["by_basis"]["unknown"]["count_mismatch"], True)
        self.assertEqual(p0["reliability"]["ok_rate"], 1.0)


class TestReviewGates(unittest.TestCase):
    def test_strict_keys(self):
        for fn in (paired_differences, paired_fleet_differences):
            for field in ('block', 'repeat', 'call_index'):
                ev = dict(outcome='OK', block=1, repeat=1, call_index=0)
                del ev[field]
                self.assertEqual(fn([ev], [ev], lambda e: 1)['n_pairs'], 0)
                if field != 'repeat':
                    self.assertEqual(fn([ev], [ev], lambda e: 1, allow_legacy_keys=True)['n_pairs'], 1)
                for value in (False, 1.0, '1'):
                    ev[field] = value
                    self.assertEqual(fn([ev], [ev], lambda e: 1)['n_pairs'], 0)

    def test_pair_evidence(self):
        meta = dict(arms=['plain_onion', 'shadenet'])
        events = [dict(arm=arm, block=1, repeat=i, call_index=0, schedule='parallel',
                       admission_mode='ticket_spend', timing_correlation='verified', tor_impl='arti',
                       tor_state_mode='cold', routing_mode='pinned',
                       exit_ip='192.0.2.1', curl=dict(total_s=1), outcome='OK', workload='phase_probe')
                  for i in range(20) for arm in meta['arms']]
        summary = summarize_phases(meta, events)
        self.assertTrue(summary['protocol_isolation']['supported'])
        # Pinning limits the scope of the claim, so it is disclosed and never dropped
        ticket = summary['paired_deltas_ms']['shadenet_ticket_over_plain_onion_ms']
        self.assertEqual((ticket['confounders'], ticket['scope_notes']), ([], ['pinned_no_failover']))
        self.assertEqual(summary['protocol_isolation']['scope_notes'], ['pinned_no_failover'])
        for render in (format_terminal_report, render_html_report):
            self.assertIn('pinned_no_failover', render(summary))
        self.assertIn('pinned_no_failover',
                      summary['paired_deltas_ms']['shadenet_over_plain_onion_ms']['confounders'])
        self.assertFalse(summary['paired_deltas_ms']['shadenet_over_plain_onion_ms']['protocol_isolation_supported'])
        self.assertIn('insufficient verified pairs (n < 20)',
                      summarize_phases(meta, events[:-2])['protocol_isolation']['reasons'])
        for key, value in [('exit_ip', None), ('tor_impl', 'unknown'), ('schedule', None),
                           ('timing_correlation', None), ('admission_mode', 'book_open'),
                           ('tor_state_mode', 'warm')]:
            changed = events[:-1] + [dict(events[-1], **{key: value})]
            self.assertFalse(summarize_phases(meta, changed)['protocol_isolation']['supported'])
        # Equal but unknown state on both arms is not a match
        for value in ('unknown', None, 'mixed'):
            changed = [dict(e, tor_state_mode=value) for e in events]
            iso = summarize_phases(meta, changed)['protocol_isolation']
            self.assertFalse(iso['supported'])
            self.assertIn('tor_state_unverified', iso['reasons'])
        books = [dict(e, admission_mode='book_open') for e in events]
        self.assertFalse(summarize_phases(meta, books)['protocol_isolation']['supported'])

    def test_quality(self):
        from shadebench.report import _is_verified_keepalive_reuse
        for value in (None, False, 0.0):
            self.assertFalse(_is_verified_keepalive_reuse(dict(outcome='OK', reuse_mode='keepalive_reuse',
                                                                 curl=dict(num_connects=value))))
        ev = dict(arm='direct', workload='fresh_10k', outcome='OK', curl=dict(total_s=1))
        events = [ev, dict(ev, queued_tunnel_count=1, curl=dict(total_s=99), content_verified=True)]
        s = summarize_dataplane(dict(arms=['direct']), events)
        self.assertEqual(s['workloads']['fresh_10k']['arms']['direct']['latency_s_pooled']['p50'], 1)
        for render in (format_terminal_report, render_html_report):
            for text in ('content_verified=1', 'length_only=1', 'queued attempts excluded'):
                self.assertIn(text, render(s))

    def test_integrity_and_private_title(self):
        from shadebench.provenance import sha256_file
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d)
            (path / 'meta.json').write_text('{"suite":"providers"}')
            (path / 'providers.json').write_text('{"anonymized":false}')
            (path / 'events.jsonl').write_text('')
            hashes = {p.name: sha256_file(p) for p in path.iterdir()}
            for state, change in [(None, None), ('failed', None), ('complete', None),
                                  *[('complete', name) for name in hashes]]:
                if state:
                    digests = hashes.copy()
                    if change:
                        digests[change] = 'bad'
                    (path / 'state.json').write_text(json.dumps(dict(state=state, sha256=digests)))
                s = generate_report(path, print_terminal=False)
                good = state == 'complete' and not change
                self.assertEqual(json.loads((path / 'summary.json').read_text())['integrity']['verified'], good)
                for render in (format_terminal_report, render_html_report):
                    self.assertEqual('WARNING: Run integrity' in render(s), not good)
                    self.assertIn('Private Unmasked Provider Snapshot', render(s))

    def test_admission_stratification_transfer_goodput_and_state_confounders(self):
        # 1. stats.py paired_differences / paired_fleet_differences state confounders
        evs_a = [
            {"block": 1, "node_onion": "n1", "repeat": 1, "call_index": 0, "arm": "shadenet",
             "tor_impl": "arti", "tor_state_mode": "cold", "routing_mode": "pinned",
             "outcome": "OK", "v": 2.0},
        ]
        evs_b = [
            {"block": 1, "node_onion": "n1", "repeat": 1, "call_index": 0, "arm": "tor",
             "tor_impl": "c_tor", "tor_state_mode": "warm", "routing_mode": "pinned",
             "outcome": "OK", "v": 1.0},
        ]
        pd = paired_differences(evs_a, evs_b, lambda e: e["v"])
        pfd = paired_fleet_differences(evs_a, evs_b, lambda e: e["v"])
        for res in (pd, pfd):
            self.assertIn("cold_vs_warm_tor_state", res["confounders"])
            self.assertIn("pinned_no_failover", res["confounders"])

        # Matched warm + canopy emits neither confounder
        evs_a_clean = [dict(evs_a[0], tor_state_mode="warm", routing_mode="canopy")]
        evs_b_clean = [dict(evs_b[0], tor_state_mode="warm", routing_mode="canopy")]
        self.assertEqual(paired_differences(evs_a_clean, evs_b_clean, lambda e: e["v"])["confounders"], [])

        # 2. summarize_dataplane: by_admission_mode + transfer_down_mbps + confounders
        meta = {
            "suite": "dataplane",
            "routing_mode": "pinned",
            "arms": ["tor", "shadenet"],
            "nodes": [{"onion": "n1.onion"}],
        }
        events = [
            # fresh_10k: 1 book_open_and_ticket (2.4s) + 2 ticket_spend (0.8s, 1.0s)
            {"block": 1, "node_onion": "n1.onion", "arm": "tor", "tor_impl": "c_tor",
             "tor_state_mode": "warm", "routing_mode": "pinned", "workload": "fresh_10k",
             "scored": True, "repeat": 1, "call_index": 0, "schedule": "parallel",
             "outcome": "OK", "curl": {"total_s": 0.6, "ttfb_s": 0.55, "http_code": 200, "num_connects": 1}},
            {"block": 1, "node_onion": "n1.onion", "arm": "shadenet", "tor_impl": "arti",
             "tor_state_mode": "cold", "routing_mode": "pinned", "workload": "fresh_10k",
             "scored": True, "repeat": 1, "call_index": 0, "schedule": "parallel",
             "admission_mode": "book_open_and_ticket", "admission_source": "v075_events",
             "outcome": "OK", "curl": {"total_s": 2.4, "ttfb_s": 2.3, "http_code": 200, "num_connects": 1}},
            {"block": 1, "node_onion": "n1.onion", "arm": "shadenet", "tor_impl": "arti",
             "tor_state_mode": "cold", "routing_mode": "pinned", "workload": "fresh_10k",
             "scored": True, "repeat": 2, "call_index": 0, "schedule": "parallel",
             "admission_mode": "ticket_spend", "admission_source": "v075_events",
             "outcome": "OK", "curl": {"total_s": 0.8, "ttfb_s": 0.75, "http_code": 200, "num_connects": 1}},
            {"block": 1, "node_onion": "n1.onion", "arm": "shadenet", "tor_impl": "arti",
             "tor_state_mode": "cold", "routing_mode": "pinned", "workload": "fresh_10k",
             "scored": True, "repeat": 3, "call_index": 0, "schedule": "parallel",
             "admission_mode": "ticket_spend", "admission_source": "v075_events",
             "outcome": "OK", "curl": {"total_s": 1.0, "ttfb_s": 0.95, "http_code": 200, "num_connects": 1}},
            # dl_1m with separate end-to-end down_mbps and post-TTFB transfer_down_mbps
            {"block": 1, "node_onion": "n1.onion", "arm": "shadenet", "tor_impl": "arti",
             "tor_state_mode": "cold", "routing_mode": "pinned", "workload": "dl_1m",
             "scored": True, "repeat": 1, "call_index": 0, "schedule": "serial_rotating",
             "admission_mode": "ticket_spend", "admission_source": "v075_events",
             "outcome": "OK", "down_mbps": 4.0, "transfer_s": 1.0, "transfer_down_mbps": 8.0,
             "curl": {"total_s": 2.0, "ttfb_s": 1.0, "http_code": 200, "num_connects": 1}},
        ]
        summary = summarize_dataplane(meta, events)
        self.assertEqual(summary["routing_mode"], "pinned")
        self.assertEqual(summary["funnel"]["tor"]["tor_impl"], "c_tor")
        self.assertEqual(summary["funnel"]["tor"]["tor_state_mode"], "warm")
        self.assertEqual(summary["funnel"]["shadenet"]["tor_impl"], "arti")
        self.assertEqual(summary["funnel"]["shadenet"]["tor_state_mode"], "cold")

        sh_fresh = summary["workloads"]["fresh_10k"]["arms"]["shadenet"]
        by_adm = sh_fresh["by_admission_mode"]
        self.assertEqual(set(by_adm.keys()), {"book_open", "ticket_spend", "book_open_and_ticket", "plain_tunnel", "unknown"})
        self.assertEqual(by_adm["book_open_and_ticket"]["n"], 1)
        self.assertEqual(by_adm["book_open_and_ticket"]["latency_s_fleet"]["p50"], 2.4)
        self.assertEqual(by_adm["ticket_spend"]["n"], 2)
        self.assertEqual(by_adm["ticket_spend"]["latency_s_fleet"]["p50"], 0.9)

        sh_dl = summary["workloads"]["dl_1m"]["arms"]["shadenet"]
        self.assertEqual(sh_dl["down_mbps_fleet"]["p50"], 4.0)
        self.assertEqual(sh_dl["transfer_down_mbps_fleet"]["p50"], 8.0)
        self.assertEqual(sh_dl["transfer_down_mbps_pooled"]["p50"], 8.0)

        pdiff = summary["workloads"]["fresh_10k"]["paired_diffs_s"]["shadenet_over_tor_s"]
        self.assertIn("cold_vs_warm_tor_state", pdiff["confounders"])
        self.assertIn("pinned_no_failover", pdiff["confounders"])

        term = format_terminal_report(summary)
        html_out = render_html_report(summary)
        self.assertIn("Routing: pinned", term)
        self.assertIn("post-TTFB xfer", term)
        self.assertIn("admission=book_open_and_ticket", term)
        self.assertIn("post-TTFB 8.0 Mbit/s", html_out)
        self.assertNotIn("\u2014", term)
        self.assertNotIn("\u2014", html_out)

        # 3. summarize_phases rejects protocol_isolation when cold_vs_warm_tor_state mismatch exists
        ph_events = []
        for rep in range(1, 25):
            ph_events.append({
                "block": 1, "repeat": rep, "call_index": 0, "arm": "plain_onion",
                "tor_impl": "arti", "tor_state_mode": "warm", "exit_ip": "203.0.113.42",
                "schedule": "parallel", "workload": "phase_probe", "scored": True,
                "outcome": "OK", "curl": {"total_s": 1.0, "ttfb_s": 0.9, "http_code": 200},
            })
            ph_events.append({
                "block": 1, "repeat": rep, "call_index": 0, "arm": "shadenet",
                "tor_impl": "arti", "tor_state_mode": "cold", "exit_ip": "203.0.113.42",
                "schedule": "parallel", "workload": "phase_probe", "scored": True,
                "outcome": "OK", "admission_mode": "ticket_spend", "timing_correlation": "verified",
                "curl": {"total_s": 1.2, "ttfb_s": 1.1, "http_code": 200},
            })
        ph_summary = summarize_phases({"arms": ["plain_onion", "shadenet"], "repeats": 24}, ph_events)
        self.assertFalse(ph_summary["protocol_isolation"]["supported"])
        self.assertIn("cold_vs_warm_tor_state", ph_summary["protocol_isolation"]["reasons"])


def _ev(arm, block, total_s, repeat=1, **kw):
    return dict(dict(arm=arm, block=block, repeat=repeat, call_index=0, workload="fresh_10k", scored=True,
                     schedule="parallel", outcome="OK", curl=dict(total_s=total_s, http_code=200)), **kw)


class TestEstimands(unittest.TestCase):
    ARMS = ("direct", "tor", "shadenet")

    def _events(self, routing, exits):
        """Three blocks of two repeats. ShadeNet takes 1, 2 and 9 s in blocks 1, 2 and 3."""
        events = []
        for block, gateway in enumerate(exits, 1):
            for repeat in (1, 2):
                for arm, total in (("direct", 0.1), ("tor", 0.5), ("shadenet", (1, 2, 9)[block - 1])):
                    shade = arm == "shadenet"
                    events.append(_ev(
                        arm, block, total, repeat, routing_mode=routing,
                        node_onion=gateway if shade or routing == "pinned" else None,
                        observed_gateway=gateway if shade else None,
                        observed_gateways=[gateway] if shade and gateway else []))
        return events

    def test_canopy_groups_every_arm_by_block(self):
        # Blocks 1 and 2 were served by one exit; grouping by exit would merge them
        events = self._events("canopy", ["x.onion", "x.onion", "y.onion"])
        s = summarize_dataplane(dict(arms=self.ARMS, routing_mode="canopy", blocks=3), events)
        self.assertEqual((s["aggregation_unit"], s["selection_unit"]), ("block", "block"))
        wl = s["workloads"]["fresh_10k"]
        self.assertEqual({a: st["latency_s_fleet"]["n"] for a, st in wl["arms"].items()}, dict.fromkeys(self.ARMS, 3))
        self.assertEqual(wl["arms"]["shadenet"]["latency_s_fleet"]["p50"], 2)
        self.assertEqual(wl["arms"]["shadenet"]["by_admission_mode"]["unknown"]["latency_s_fleet"]["n"], 3)
        for pair in wl["paired_diffs_s"].values():
            self.assertEqual(set(pair["per_node_median_diffs"]), {"block-1", "block-2", "block-3"})
        self.assertEqual(wl["paired_diffs_s"]["shadenet_over_tor_s"]["fleet_diff"]["p50"], 1.5)
        self.assertIn("per-block median", format_terminal_report(s))
        self.assertIn("Block range", render_html_report(s))

    def test_pinned_and_legacy_group_by_exit(self):
        for routing in ("pinned", None):
            events = self._events("pinned", ["x.onion", "x.onion", "y.onion"])
            events = [dict(e, routing_mode=routing) for e in events]
            s = summarize_dataplane(dict(arms=self.ARMS), events)
            self.assertEqual(s["routing_mode"], routing or "unknown")
            self.assertEqual(s["aggregation_unit"], "exit")
            shade = s["workloads"]["fresh_10k"]["arms"]["shadenet"]["latency_s_fleet"]
            self.assertEqual((shade["n"], shade["p50"]), (2, 5.25))  # medians 1.5 and 9

    def test_observed_exits(self):
        events = self._events("canopy", ["x.onion", "x.onion", None])
        events[-1].update(observed_gateways=["x.onion", "z.onion"], gateway_ambiguous=True)
        events.append(_ev("shadenet", 1, 50, workload="dl_10m", observed_gateway="x.onion"))
        events.append(_ev("shadenet", 1, 7, workload="warmup", scored=False, observed_gateway="w.onion"))
        events.append(_ev("shadenet", 1, None, repeat=3, outcome="TIMEOUT", observed_gateway="x.onion"))
        s = summarize_dataplane(dict(arms=self.ARMS, routing_mode="canopy", blocks=3), events)
        exits = s["observed_exits"]
        self.assertEqual({k: exits[k] for k in ("distinct_count", "attributed_ok", "ambiguous_ok",
                                                "unattributed_ok", "total_ok")},
                         dict(distinct_count=1, attributed_ok=5, ambiguous_ok=1, unattributed_ok=1, total_ok=7))
        # The slow 10 MB download counts in n, but is not mixed into the 10 KB latency
        self.assertEqual(exits["latency_workload"], "fresh_10k")
        self.assertEqual(exits["by_exit"], {"x.onion": dict(n=5, latency_n=4, p50=1.5, min=1, max=2)})
        self.assertIn("Observed exits", render_html_report(s))
        # Canopy runs always say how much was attributed, even when nothing was
        blind = summarize_dataplane(dict(arms=["shadenet"], routing_mode="canopy"), [_ev("shadenet", 1, 1)])
        self.assertEqual((blind["observed_exits"]["unattributed_ok"], blind["observed_exits"]["by_exit"]), (1, {}))
        plain = summarize_dataplane(dict(arms=["direct"]), [_ev("direct", 1, 1)])
        self.assertNotIn("observed_exits", plain)

    def test_transfer_metrics_and_exclusions(self):
        def dl(repeat, **kw):
            return _ev("direct", 1, 2, repeat, workload="dl_1m", down_mbps=4.0, payload_bytes_down=1_000_000, **kw)

        good = dict(transfer_s=1.0, transfer_down_mbps=8.0)
        events = [
            dl(1, **good),
            dl(2, transfer_s=None, transfer_down_mbps=None, transfer_excluded_reason="invalid_ttfb"),
            dl(3, transfer_s=0.01, transfer_down_mbps=800.0),  # recorded before the floors existed
            dict(dl(4, **good), payload_bytes_down=10_000),
            dl(5, transfer_excluded_reason="below_min_window", outcome="TIMEOUT"),
        ]
        s = summarize_dataplane(dict(arms=["direct"]), events)
        st = s["workloads"]["dl_1m"]["arms"]["direct"]
        self.assertEqual(st["transfer_excluded_count"], 3)
        self.assertEqual(st["transfer_excluded_reasons"],
                         dict(below_min_bytes=1, below_min_window=1, invalid_ttfb=1))
        for suffix in ("fleet", "pooled"):
            self.assertEqual(st["transfer_down_mbps_" + suffix]["p50"], 8.0)
            self.assertEqual(st["transfer_s_" + suffix]["p50"], 1.0)
        self.assertEqual(st["down_mbps_pooled"]["n"], 4)
        html_out = render_html_report(s)
        self.assertIn("3 excluded", html_out)
        self.assertIn("Post-TTFB transfer rate", html_out)
        self.assertIn("post-TTFB transfer rate (direct): 3 OK download(s) excluded", format_terminal_report(s))
        self.assertEqual(html_out, render_html_report(json.loads(json.dumps(s))))
        for text in ("\u2014", "/" + "home/", "pure link"):
            self.assertNotIn(text, html_out)

    def test_confounders_come_from_matched_pairs_only(self):
        def run(shade_states, tor_state):
            events = [_ev("tor", 1, 1, tor_state_mode=tor_state)]
            events += [_ev("shadenet", b, 2, tor_state_mode=m) for b, m in enumerate(shade_states, 1)]
            s = summarize_dataplane(dict(arms=["tor", "shadenet"]), events)
            return s, s["workloads"]["fresh_10k"]["paired_diffs_s"]["shadenet_over_tor_s"]

        # Block 2 is warm but has no Tor partner, so the one matched pair is clean
        s, pair = run(["cold", "warm"], "cold")
        self.assertEqual(s["arms_info"]["shadenet"]["tor_state_mode"], "mixed")
        self.assertEqual(pair["n_pairs"], 1)
        self.assertNotIn("cold_vs_warm_tor_state", pair["confounders"])
        self.assertNotIn("tor_state_unverified", pair["confounders"])
        self.assertIn("cold_vs_warm_tor_state", run(["warm"], "cold")[1]["confounders"])
        self.assertIn("tor_state_unverified", run(["cold"], "unknown")[1]["confounders"])

    def test_phases_stratify_every_admission_mode(self):
        modes = ("book_open", "book_open_and_ticket", "ticket_spend", "plain_tunnel", "unknown")
        events = [_ev("shadenet", 1, i, i, workload="phase_probe", admission_mode=m) for i, m in enumerate(modes, 1)]
        events[-1].update(client_retries=1, gateway_ambiguous=True)
        st = summarize_phases(dict(arms=["shadenet"]), events)["arms"]["shadenet"]
        self.assertEqual(tuple(st["by_admission_mode"]), modes)
        unknown = st["by_admission_mode"]["unknown"]
        self.assertEqual((unknown["n"], unknown["retry_events"], unknown["ambiguous_events"]), (1, 1, 1))
        self.assertEqual(st["unverified_admission_mode_ok_count"], 1)  # the combined mode is known

    def test_operator_declared_tor_is_labeled(self):
        event = _ev("tor", 1, 1, tor_impl="c_tor", tor_impl_source="operator_declared",
                    tor_state_mode="warm", tor_state_source="operator_declared")
        s = summarize_dataplane(dict(arms=["tor"]), [event])
        info = s["arms_info"]["tor"]
        self.assertEqual((info["tor_impl_source"], info["tor_state_source"]), ("operator_declared",) * 2)
        self.assertFalse(info["tor_impl_verified"])
        self.assertIn("warm, declared", render_html_report(s))


if __name__ == "__main__":
    unittest.main()
