"""Offline Round 3 regression tests for providers confidentiality/stats, CLI flags, and docs."""

from __future__ import annotations

import hashlib
import io
import json
import os
import pathlib
import stat
import tempfile
import unittest
from contextlib import redirect_stderr
from unittest import mock

from shadebench import cli
from shadebench import core as core_mod
from shadebench.suites.providers import (
    ALLOWED_PRICE_BANDS,
    ALLOWED_SITE_KEYS,
    _compute_exit_ip_stability,
    _normalize_iso_timestamp,
    _normalize_region_bucket,
    _price_band,
    build_provider_snapshot,
    load_label_salt_file,
    run_providers,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def _minimal_pane(providers, nodes=None, generated_at="2026-12-28T20:00:00Z"):
    return {
        "generated_at": generated_at,
        "providers": providers,
        "nodes": nodes or [],
    }


class TestP03NonReversibleLabels(unittest.TestCase):
    def test_no_unsalted_sha256_sorting_and_csprng_shuffle(self):
        src = (REPO_ROOT / "shadebench" / "suites" / "providers.py").read_text(encoding="utf-8")
        self.assertNotIn("hashlib.sha256(s.encode", src)
        self.assertIn("secrets.SystemRandom().shuffle", src)

        pids = [f"northstar_{i:02d}" for i in range(12)]
        pane = _minimal_pane(
            [{"id": pid, "name": f"Northstar {i:02d}", "reliability": {}, "speed": {}, "site_access": {}} for i, pid in enumerate(pids)]
        )

        # Across multiple runs without salt/map, CSPRNG shuffle must not reproduce a fixed unsalted hash order.
        unsalted_order = sorted(pids, key=lambda s: hashlib.sha256(s.encode("utf-8")).hexdigest())
        observed_orders = set()
        for _ in range(15):
            snap, key_map = build_provider_snapshot(pane, anonymize=True)
            self.assertEqual(snap["label_mode"], "ephemeral_random")
            # Reconstruct pid order by Provider A..L
            ordered = [key_map[f"Provider {chr(ord('A') + i)}"] for i in range(len(pids))]
            observed_orders.add(tuple(ordered))

        self.assertGreater(len(observed_orders), 1)
        self.assertNotEqual(observed_orders, {tuple(unsalted_order)})

        # Single-provider pane still maps cleanly to Provider A
        single_pane = _minimal_pane(
            [{"id": "solitarygate", "name": "SolitaryGate", "reliability": {}, "speed": {}, "site_access": {}}]
        )
        snap1, km1 = build_provider_snapshot(single_pane, anonymize=True)
        self.assertEqual(km1["Provider A"], "solitarygate")
        self.assertEqual(snap1["providers"][0]["label"], "Provider A")

    def test_label_salt_file_guards_and_env_var(self):
        pane = _minimal_pane(
            [
                {"id": "alphagate", "name": "AlphaGate", "reliability": {}, "speed": {}, "site_access": {}},
                {"id": "betamesh", "name": "BetaMesh", "reliability": {}, "speed": {}, "site_access": {}},
            ]
        )
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            pane_path = td_path / "pane.json"
            pane_path.write_text(json.dumps(pane), encoding="utf-8")
            run_dir = td_path / "pub_run"

            # World-readable salt file MUST be refused
            world_salt = td_path / "world.salt"
            world_salt.write_text("super-secret-salt\n", encoding="utf-8")
            os.chmod(world_salt, 0o644)
            with self.assertRaises(ValueError):
                load_label_salt_file(world_salt, run_dir=run_dir)
            with self.assertRaises(ValueError):
                run_providers(
                    run_dir=run_dir,
                    from_pane=pane_path,
                    anonymize=True,
                    label_salt_file=world_salt,
                    ephemeral_labels=False,
                    quiet=True,
                )

            # Salt file inside run_dir MUST be refused
            inside_salt = run_dir / "salt.txt"
            run_dir.mkdir(parents=True, exist_ok=True)
            inside_salt.write_text("super-secret-salt\n", encoding="utf-8")
            os.chmod(inside_salt, 0o600)
            with self.assertRaises(ValueError):
                load_label_salt_file(inside_salt, run_dir=run_dir)

            # Empty salt file MUST be refused
            empty_salt = td_path / "empty.salt"
            empty_salt.write_text("   \n", encoding="utf-8")
            os.chmod(empty_salt, 0o600)
            with self.assertRaises(ValueError):
                load_label_salt_file(empty_salt, run_dir=run_dir)

            # Proper 0600 salt file outside run_dir succeeds and matches SHADEBENCH_LABEL_SALT
            good_salt = td_path / "good.salt"
            good_salt.write_text("top-secret-r3-salt\n", encoding="utf-8")
            os.chmod(good_salt, 0o600)
            run_file = td_path / "run_salt_file"
            run_providers(
                run_dir=run_file,
                from_pane=pane_path,
                anonymize=True,
                label_salt_file=good_salt,
                ephemeral_labels=False,
                quiet=True,
            )
            snap_file = json.loads((run_file / "providers.json").read_text(encoding="utf-8"))
            self.assertEqual(snap_file["label_mode"], "private_salted_hmac")

            run_env = td_path / "run_salt_env"
            with mock.patch.dict(os.environ, {"SHADEBENCH_LABEL_SALT": "top-secret-r3-salt"}):
                run_providers(
                    run_dir=run_env,
                    from_pane=pane_path,
                    anonymize=True,
                    ephemeral_labels=False,
                    quiet=True,
                )
            snap_env = json.loads((run_env / "providers.json").read_text(encoding="utf-8"))
            self.assertEqual(snap_env["label_mode"], "private_salted_hmac")
            self.assertEqual(
                [p["label"] for p in snap_file["providers"]],
                [p["label"] for p in snap_env["providers"]],
            )

            # Passing both label_salt and label_salt_file is rejected
            with self.assertRaises(ValueError):
                run_providers(
                    run_dir=td_path / "run_both",
                    from_pane=pane_path,
                    anonymize=True,
                    label_salt="x",
                    label_salt_file=good_salt,
                    quiet=True,
                )

    def test_cli_providers_label_requirements_and_no_cli_salt_flag(self):
        pane = _minimal_pane(
            [{"id": "granitegate", "name": "GraniteGate", "reliability": {}, "speed": {}, "site_access": {}}]
        )
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            pane_path = td_path / "pane.json"
            pane_path.write_text(json.dumps(pane), encoding="utf-8")

            # Legacy --label-salt CLI arg MUST NOT exist (prevents secret leak via ps)
            with redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as cm:
                    cli.main([
                        "providers",
                        "--from-pane", str(pane_path),
                        "--label-salt", "leaked-in-ps",
                        "--out", str(td_path / "r_bad"),
                        "--quiet",
                    ])
            self.assertEqual(cm.exception.code, 2)

            # Without --label-map, --label-salt-file, SHADEBENCH_LABEL_SALT, or --ephemeral-labels -> refused
            clean_env = {k: v for k, v in os.environ.items() if k != "SHADEBENCH_LABEL_SALT"}
            with mock.patch.dict(os.environ, clean_env, clear=True):
                with redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as cm2:
                        cli.main([
                            "providers",
                            "--from-pane", str(pane_path),
                            "--anonymize",
                            "--out", str(td_path / "r_missing"),
                            "--quiet",
                        ])
                self.assertEqual(cm2.exception.code, 2)

                # Explicit --ephemeral-labels succeeds
                out_eph = td_path / "r_eph"
                rc = cli.main([
                    "providers",
                    "--from-pane", str(pane_path),
                    "--anonymize",
                    "--ephemeral-labels",
                    "--out", str(out_eph),
                    "--quiet",
                ])
                self.assertEqual(rc, 0)
                snap_eph = json.loads((out_eph / "providers.json").read_text(encoding="utf-8"))
                self.assertEqual(snap_eph["label_mode"], "ephemeral_random")

                # Direct library call with ephemeral_labels=False refuses missing map/salt
                with self.assertRaises(ValueError):
                    run_providers(
                        run_dir=td_path / "r_lib_fail",
                        from_pane=pane_path,
                        anonymize=True,
                        ephemeral_labels=False,
                        quiet=True,
                    )

                # --no-anonymize works without label flags
                out_unmasked = td_path / "r_unmasked"
                rc2 = cli.main([
                    "providers",
                    "--from-pane", str(pane_path),
                    "--no-anonymize",
                    "--out", str(out_unmasked),
                    "--quiet",
                ])
                self.assertEqual(rc2, 0)


class TestP04StrictWhitelist(unittest.TestCase):
    def test_strict_iso8601_timestamps_canonicalized_and_free_text_dropped(self):
        self.assertEqual(_normalize_iso_timestamp("2026-12-28"), "2026-12-28T00:00:00Z")
        self.assertEqual(_normalize_iso_timestamp("2026-12-28T19:40:00Z"), "2026-12-28T19:40:00Z")
        self.assertEqual(_normalize_iso_timestamp("2026-12-28T19:40:00.123Z"), "2026-12-28T19:40:00Z")
        self.assertEqual(_normalize_iso_timestamp("2026-12-28T19:40:00.123456789+00:00"), "2026-12-28T19:40:00Z")
        self.assertEqual(_normalize_iso_timestamp("2026-12-28T14:40:00-05:00"), "2026-12-28T19:40:00Z")

        for bad in (
            None,
            "",
            12345,
            "pulled by bob from 10.1.2.3",
            "via Denver Comcast 203.0.113.9",
            "2026-12-28T19:40:00Z pulled by bob",
            "2026-12-28 19:40:00",
            "2026-12-28T19:40:00",
            "2026-02-30",
        ):
            self.assertIsNone(_normalize_iso_timestamp(bad), f"expected None for {bad!r}")

        pane = _minimal_pane(
            [
                {
                    "id": "cobalttime",
                    "name": "CobaltTime",
                    "reliability": {
                        "checks": 10,
                        "ok": 9,
                        "nodes": 1,
                        "observed_at": "via Denver Comcast 203.0.113.9",
                    },
                    "speed": {
                        "small_fetch_s": {
                            "value": 0.5,
                            "unit": "s",
                            "n": 1,
                            "observed_at": "2026-12-28T14:40:00.500-05:00",
                        },
                        "download_mbit": {
                            "value": 25.0,
                            "unit": "Mbit/s",
                            "n": 1,
                            "observed_at": "pulled by bob from 10.1.2.3",
                        },
                    },
                    "site_access": {
                        "google": {
                            "ok": 2,
                            "n": 2,
                            "observed_at": "run on laptop-bob 192.168.1.9",
                        },
                    },
                }
            ],
            generated_at="pulled by bob from 10.1.2.3",
        )
        snap, _ = build_provider_snapshot(pane, anonymize=True, label_salt="ts-salt")
        serialized = json.dumps(snap).lower()
        for leak in ("bob", "10.1.2.3", "denver", "comcast", "203.0.113.9", "192.168.1.9"):
            self.assertNotIn(leak, serialized)
        self.assertIsNone(snap["source_snapshot_at"])
        p0 = snap["providers"][0]
        self.assertIsNone(p0["reliability"]["observed_at"])
        self.assertEqual(p0["speed_direct"]["small_fetch_s"]["observed_at"], "2026-12-28T19:40:00Z")
        self.assertIsNone(p0["speed_direct"]["download_mbit"]["observed_at"])
        self.assertIsNone(p0["site_access"]["google"]["observed_at"])

    def test_site_key_allowlist_drops_unknown_keys_and_records_count(self):
        self.assertIsInstance(ALLOWED_SITE_KEYS, frozenset)
        for expected in (
            "google", "cloudflare", "wikipedia", "amazon", "reddit", "youtube",
            "github", "nytimes", "craigslist", "zillow", "ticketmaster",
            "x", "twitter", "instagram", "linkedin",
            "reddit_deep_link", "google_repeated_query", "httpbin", "example",
        ):
            self.assertIn(expected, ALLOWED_SITE_KEYS)

        pane = _minimal_pane(
            [
                {
                    "id": "emberlink",
                    "name": "EmberLink",
                    "reliability": {},
                    "speed": {},
                    "site_access": {
                        "google": {"ok": 5, "n": 5},
                        "reddit_deep_link": {"ok": 0, "captcha": 3, "n": 3},
                        "client-acme.internal": {"ok": 1, "n": 1},
                        "secret_corp_staging.local": {"ok": 2, "n": 2},
                    },
                }
            ]
        )
        snap, _ = build_provider_snapshot(pane, anonymize=True, label_salt="sa-salt")
        serialized = json.dumps(snap).lower()
        self.assertNotIn("client-acme", serialized)
        self.assertNotIn("secret_corp_staging", serialized)
        self.assertEqual(snap["dropped_unknown_site_keys"], 2)
        p0 = snap["providers"][0]
        self.assertEqual(p0["dropped_unknown_site_keys"], 2)
        self.assertEqual(list(p0["site_access"].keys()), ["google"])
        self.assertEqual(list(p0["site_access_confounded"].keys()), ["reddit_deep_link"])


class TestP112ProviderStatsAndDeFingerprinting(unittest.TestCase):
    def test_whole_word_region_matching_indiana_not_india(self):
        self.assertEqual(_normalize_region_bucket("Indiana"), "US")
        self.assertEqual(_normalize_region_bucket("Indianapolis"), "US")
        self.assertEqual(_normalize_region_bucket("Indiana, US"), "US")
        self.assertEqual(_normalize_region_bucket("India"), "APAC")
        self.assertEqual(_normalize_region_bucket("Mumbai, India"), "APAC")
        self.assertEqual(_normalize_region_bucket("Australia"), "APAC")
        self.assertEqual(_normalize_region_bucket("Austria"), "EU")
        self.assertEqual(_normalize_region_bucket("Rio de Janeiro"), "LATAM")
        self.assertEqual(_normalize_region_bucket("San Diego, CA"), "US")
        self.assertEqual(_normalize_region_bucket("ca-central-1"), "CA")
        self.assertEqual(_normalize_region_bucket("de-fra-01"), "EU")
        self.assertEqual(_normalize_region_bucket("us-east-1"), "US")

        pane = _minimal_pane(
            [{"id": "quartzgeo", "name": "QuartzGeo", "reliability": {}, "speed": {}, "site_access": {}}],
            nodes=[
                {"id": 1, "provider": "quartzgeo", "region": {"value": "Indiana"}},
                {"id": 2, "provider": "quartzgeo", "region": {"value": "India"}},
            ],
        )
        snap, _ = build_provider_snapshot(pane, anonymize=True, label_salt="geo-salt")
        self.assertEqual(snap["providers"][0]["regions"], {"APAC": 1, "US": 1})

    def test_reliability_basis_collision_never_overwrites(self):
        pane = _minimal_pane(
            [
                {
                    "id": "onyxbasis",
                    "name": "OnyxBasis",
                    "reliability_by_basis": {
                        "alpha_custom_probe": {"checks": 100, "ok": 10, "nodes": 2},
                        "beta_custom_probe": {"checks": 5, "ok": 5, "nodes": 1},
                        "gamma_custom_probe": {"checks": 20, "ok": 15, "nodes": 1},
                    },
                    "speed": {},
                    "site_access": {},
                }
            ]
        )
        snap, _ = build_provider_snapshot(pane, anonymize=True, label_salt="col-salt")
        rel = snap["providers"][0]["reliability"]
        self.assertEqual(rel["measurement_basis"], "multiple_separated")
        self.assertIsNone(rel["ok_rate"])
        by_basis = rel["by_basis"]
        self.assertEqual(sorted(by_basis.keys()), ["other", "other_2", "other_3"])
        self.assertEqual((by_basis["other"]["ok"], by_basis["other"]["checks"]), (10, 100))
        self.assertEqual((by_basis["other_2"]["ok"], by_basis["other_2"]["checks"]), (5, 5))
        self.assertEqual((by_basis["other_3"]["ok"], by_basis["other_3"]["checks"]), (15, 20))

    def test_exit_ip_stability_two_check_min_known_matches_and_multi_check(self):
        # Case 1: checks is None with value=True MUST NOT be classified as stable
        st_bare = _compute_exit_ip_stability(
            [{"reliability": {"exit_ip_stable": {"value": True}}}]
        )
        self.assertEqual(st_bare["stable"], 0)
        self.assertEqual(st_bare["insufficient_checks"], 1)
        self.assertEqual(st_bare["multi_check_nodes"], 0)
        self.assertIsNone(st_bare["check_match_rate"])

        # Case 2: rotated multi-check node with unknown matches must NOT produce fake 0.0 check_match_rate
        st_rot_only = _compute_exit_ip_stability(
            [{"reliability": {"exit_ip_stable": {"value": False, "checks": 4}}}]
        )
        self.assertEqual(st_rot_only["rotated"], 1)
        self.assertEqual(st_rot_only["stable"], 0)
        self.assertEqual(st_rot_only["multi_check_nodes"], 1)
        self.assertEqual(st_rot_only["verified_multi_check_nodes"], 0)
        self.assertEqual(st_rot_only["checks_total"], 4)
        self.assertEqual(st_rot_only["checks_with_known_matches"], 0)
        self.assertEqual(st_rot_only["checks_matched"], 0)
        self.assertIsNone(st_rot_only["check_match_rate"])

        # Case 3: combined nodes verify denominator uses ONLY checks_with_known_matches
        st_mix = _compute_exit_ip_stability(
            [
                {"reliability": {"exit_ip_stable": {"value": True}}},                  # checks=None -> insufficient_checks
                {"reliability": {"exit_ip_stable": {"value": True, "checks": 1}}},     # checks=1, matches=None -> insufficient_checks
                {"reliability": {"exit_ip_stable": {"value": False, "checks": 4}}},    # rotated, matches=None, multi-check
                {"reliability": {"exit_ip_stable": {"value": True, "checks": 5}}},     # stable, verified 0-rotation, multi-check
            ]
        )
        self.assertEqual(st_mix["nodes_total"], 4)
        self.assertEqual(st_mix["stable"], 1)
        self.assertEqual(st_mix["rotated"], 1)
        self.assertEqual(st_mix["insufficient_checks"], 2)
        self.assertEqual(st_mix["untested"], 0)
        self.assertEqual(st_mix["multi_check_nodes"], 2)
        self.assertEqual(st_mix["verified_multi_check_nodes"], 1)
        self.assertEqual(st_mix["checks_total"], 10)
        self.assertEqual(st_mix["checks_with_known_matches"], 5)
        self.assertEqual(st_mix["checks_matched"], 5)
        self.assertEqual(st_mix["check_match_rate"], 1.0)

    def test_price_bands_anonymized_vs_exact_unmasked(self):
        self.assertEqual(_price_band(1.49), "<$2")
        self.assertEqual(_price_band(2.0), "$2-$5")
        self.assertEqual(_price_band(4.99), "$2-$5")
        self.assertEqual(_price_band(5.0), "$5-$10")
        self.assertEqual(_price_band(12.34), "$10-$25")
        self.assertEqual(_price_band(25.0), "$25+")
        self.assertEqual(_price_band(None), "unknown")

        pane = _minimal_pane(
            [
                {
                    "id": "jaspercost",
                    "name": "JasperCost",
                    "price_tiers": [{"qty": 5, "unit_usd": 3.47, "term": "30 days"}],
                    "reliability": {},
                    "speed": {},
                    "site_access": {},
                }
            ],
            nodes=[
                {"id": 1, "provider": "jaspercost", "price": {"value": 3.47, "approx": False}},
            ],
        )
        snap_anon, _ = build_provider_snapshot(pane, anonymize=True, label_salt="price-salt")
        cost_anon = snap_anon["providers"][0]["cost_usd_per_ip_mo"]
        self.assertEqual(cost_anon["band"], "$2-$5")
        self.assertIn(cost_anon["band"], ALLOWED_PRICE_BANDS)
        self.assertNotIn("min", cost_anon)
        self.assertNotIn("max", cost_anon)
        self.assertNotIn("3.47", json.dumps(snap_anon))

        snap_priv, _ = build_provider_snapshot(pane, anonymize=False)
        cost_priv = snap_priv["providers"][0]["cost_usd_per_ip_mo"]
        self.assertEqual(cost_priv["min"], 3.47)
        self.assertEqual(cost_priv["max"], 3.47)
        self.assertEqual(cost_priv["band"], "$2-$5")


class TestP2CliAndDocs(unittest.TestCase):
    def test_cli_pace_neutral_phases_help_and_termination_handlers(self):
        parser = cli.build_parser()
        # --pace defaults to 0.0 and accepts floats on dataplane and phases
        dp_args = parser.parse_args(["dataplane", "--target", "http://127.0.0.1:8787", "--pace", "0.75"])
        self.assertEqual(dp_args.pace, 0.75)
        ph_args = parser.parse_args(["phases", "--target", "http://127.0.0.1:8787", "--pace", "1.25"])
        self.assertEqual(ph_args.pace, 1.25)
        self.assertEqual(parser.parse_args(["dataplane", "--target", "http://127.0.0.1:8787"]).pace, 0.0)
        self.assertEqual(parser.parse_args(["phases", "--target", "http://127.0.0.1:8787"]).pace, 0.0)

        # Negative --pace is rejected
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                cli.main(["dataplane", "--target", "http://127.0.0.1:8787", "--pace", "-0.5"])
        self.assertEqual(cm.exception.code, 2)

        # Neutralized phases help text (no hardcoded 6-hop Tor onion routing claim)
        help_text = " ".join(parser.format_help().split())
        self.assertNotIn("6-hop Tor onion routing", help_text)
        self.assertIn("compare Direct, Tor, plain onion, and ShadeNet arms with paired timing", help_text)

        # cli.main invokes install_termination_handlers when present on core
        called = []
        with mock.patch.object(core_mod, "install_termination_handlers", lambda: called.append(True), create=True):
            with mock.patch.object(cli, "run_doctor", return_value=0):
                rc = cli.main(["doctor"])
        self.assertEqual(rc, 0)
        self.assertEqual(called, [True])

    def test_docs_updated_for_round_3(self):
        methodology = (REPO_ROOT / "METHODOLOGY.md").read_text(encoding="utf-8")
        self.assertNotIn("Status: Draft for review", methodology)
        self.assertNotIn("Prometheus", methodology)
        self.assertIn("`exit_ip` (`null` unless directly probed", methodology)
        self.assertIn("SHA-256", methodology)
        self.assertIn("price bands", methodology)
        self.assertIn("ISO-8601", methodology)
        self.assertIn("epoch-wait", methodology)
        self.assertIn("--slot-key", methodology)
        self.assertIn("0.7.2", methodology)
        self.assertIn("timing_correlation", methodology)

        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertNotIn("BENCH_SCHEMA_NOTES.md", readme)
        self.assertNotIn("--label-salt <secret>", readme)
        self.assertIn("--label-salt-file", readme)
        self.assertIn("--pace", readme)
        self.assertIn("--slot-key", readme)
        self.assertIn("0.7.2", readme)
        self.assertIn("epoch-wait", readme)
        self.assertIn("price bands", readme)
        self.assertIn("SHA-256", readme)


if __name__ == "__main__":
    unittest.main()
