"""Synthetic workloads only. No client, credential, proxy or network needed."""
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import Mock, patch

from shadebench.suites import dataplane as dp


CTX = dict(block=1, suite='dataplane', node_onion='synthetic')


def metrics(n=10000, connects=1):
    return dict(http_code=200, curl_exit=0, num_connects=connects, size_download=n,
                size_upload=0, remote_ip='127.0.0.1', time_total=0.5)


class Workloads(unittest.TestCase):
    def test_upload(self):
        good = '{"ok":true,"bytes_received":10}'
        for body, count in [(good, 10), (good, 9), ('{}', 10), ('oops', 10),
                            (good.replace('true', 'false'), 10),
                            (good.replace('10', '"10"'), 10),
                            (good.replace('10', '9,"bytes_received":10'), 10)]:
            m = dict(metrics(len(body)), size_upload=count)
            ev = dp._transfer(dp._base(CTX, 'tor', 'ul_1m'), 'test', (m, body, False), 10, True)
            valid = body == good and count == 10
            self.assertEqual(ev['outcome'] == 'OK', valid)
            self.assertEqual(ev['up_mbps'], .00016 if valid else None)
            self.assertIsNone(ev['down_mbps'])
            self.assertIsNone(ev['exit_ip'])
            self.assertIsNone(ev['destination_ip'])
            self.assertEqual(ev['curl_peer_ip'], '127.0.0.1')

    def test_series(self):
        rows = [metrics(), metrics(connects=0), metrics()]
        for timeout in (True, False):
            with patch.object(dp, 'run_curl_keepalive_series', return_value=(rows, timeout)):
                events = dp._series(CTX, 'direct', 1, '', 'test', dict(bytes=10000, calls=5, timeout_s=1))
            self.assertEqual([e['outcome'] for e in events], ['OK']*3 + ['TIMEOUT' if timeout else 'MISSING', 'MISSING'])
            self.assertEqual([e['workload'].split('_')[-1] for e in events],
                             ['first', 'reuse', 'reconnect', 'unknown', 'unknown'])
            self.assertIsNone(events[-1]['curl']['total_s'])

    def test_aligned_and_serial(self):
        events = []
        writer = Mock()
        writer.write_event.side_effect = events.append
        dp._run_block(writer, CTX, {'direct': '', 'tor': ''}, 0, 'test',
                      {w: dp.DEFAULT_WORKLOADS[w] for w in ('fresh_10k','dl_100k')}, {}, True,
                      lambda **kw: (metrics(int(kw['url'].split('/')[-1])), '', False))
        self.assertEqual([e['arm'] for e in events[-4:]], ['direct','tor','tor','direct'])
        self.assertFalse(events[0]['scored'])
        for i in range(0, len(events), 2):
            a, b = events[i:i+2]
            self.assertEqual(a['repeat'], b['repeat'])
            self.assertEqual(a['start_skew_s'], abs(a['started_monotonic_s']-b['started_monotonic_s']))
            if a['schedule'] == 'serial_rotating':
                self.assertLessEqual(a['ended_monotonic_s'], b['started_monotonic_s'])
            if i:
                self.assertLessEqual(max(e['ended_monotonic_s'] for e in events[:i]),
                                     min(e['started_monotonic_s'] for e in (a,b)))

    def test_window(self):
        ev = dp._base(CTX, 'shadenet', 'fresh_10k')
        timings = [{'kind':'ticket'}, {'kind':'session','node_timing':{'total':1}}]
        dp._window(ev, {'admission_timings':timings}, 'single_window')
        self.assertEqual(ev['admission_timings'], timings)
        self.assertEqual(ev['admission_mode'], 'unknown')
        self.assertIsNone(ev['node_timing'])
        self.assertIsNone(ev['admission_phases'])

    def test_bootstrap_cleanup(self):
        writer = Mock(client_log_path=Path('nonexistent-synthetic.log'))
        client = Mock()
        client.start.side_effect = RuntimeError('failed')
        with ExitStack() as resources:
            configs, _ = dp._configure(resources, writer, CTX, ['shadenet','direct'],
                                       None, 1, client_cls=Mock(return_value=client))
        self.assertEqual(configs, {'direct':''})
        client.stop.assert_called_once()
        ev = writer.write_event.call_args.args[0]
        self.assertEqual(ev['outcome'], 'TRANSPORT_ERR')
        self.assertIsNone(ev['curl']['total_s'])

    def test_phase_first_request_separate(self):
        from shadebench.suites import phases
        events = []
        writer = Mock(client_log_path=Path('nonexistent-synthetic.log'))
        writer.write_event.side_effect = events.append
        with patch.object(phases, 'RunWriter', return_value=writer), patch.object(
                phases, 'run_curl_single', return_value=(metrics(), '', False)):
            phases.run_phases(run_dir=Path('.'), target='test', arms_override=['direct'],
                              repeats=2, quiet=True)
        self.assertEqual([e['scored'] for e in events], [False, True, True])
        self.assertEqual([e['first_request'] for e in events], [True, False, False])
        writer.close.assert_called_once()

    def test_fanout_round(self):
        _, _, events = dp._measure(CTX, 'direct', '', 'test', 'fanout_4x100k',
                                    dp.DEFAULT_WORKLOADS['fanout_4x100k'], 1, None,
                                    lambda **kw: (metrics(100000), '', False), None)
        self.assertEqual(len(events), 5)
        self.assertEqual(sum(e['scored'] for e in events), 1)
        self.assertAlmostEqual(events[-1]['down_mbps'] * events[-1]['round_wall_s'], 3.2)
        self.assertNotIn('curl_exit', events[-1]['curl'])

    def test_watchdog_states_and_unknown_reuse(self):
        rows = [metrics(), metrics(connects=None), metrics(connects=False), metrics(connects=0.0)]
        rows += [dict(missing_record=True, curl_exit=28, transfer_state=state)
                 for state in ('timed_out', 'not_attempted')]
        with patch.object(dp, 'run_curl_keepalive_series', return_value=(rows, True)):
            events = dp._series(CTX, 'direct', 1, '', 'test', dict(bytes=10000, calls=7, timeout_s=1))
        self.assertEqual([e['reuse_mode'] for e in events[1:4]], ['unknown'] * 3)
        self.assertEqual([e['outcome'] for e in events[4:]], ['TIMEOUT', 'MISSING', 'MISSING'])
        self.assertEqual(events[5]['transfer_state'], 'not_attempted')

    def test_download_and_queue(self):
        from shadebench.sink import _PATTERN
        for valid in (False, True):
            def single(save_body_path, **kw):
                save_body_path.write_bytes(_PATTERN[:10000] if valid else b'x' * 10000)
                return dict(metrics(), x_shadenet_queued='1.25'), '', False
            _, _, (event,) = dp._measure(CTX, 'direct', '', 'test', 'fresh_10k',
                                         dp.DEFAULT_WORKLOADS['fresh_10k'], 1, None, single, None)
            self.assertEqual(event['content_verified'], valid)
            self.assertEqual(event['outcome'], 'OK' if valid else 'TRANSPORT_ERR')
            if not valid:
                self.assertEqual(event['error'], 'download content hash mismatch')
            dp._window(event, {'queued_tunnels': [{}, {}]}, 'single_window')
            self.assertEqual((event['queued_tunnel_count'], event['queued_s']), (2, 1.25))

    def test_warmup_and_pace(self):
        writer = Mock(client_log_path=Path('nonexistent-synthetic.log'))
        events = []
        writer.write_event.side_effect = events.append
        def single(arm, timeout_s, **kw):
            if arm == 'shadenet':
                self.assertGreaterEqual(timeout_s, 120)
                return None, '', True
            return metrics(), '', False
        with patch.object(dp.time, 'sleep') as sleep:
            dp._run_block(writer, CTX, {'direct': '', 'shadenet': ''}, {'offset': 0}, 'test',
                          {'fresh_10k': dict(bytes=10000, repeats=1, timeout_s=1)}, {}, True, single, .5)
        sleep.assert_called_once_with(.5)
        shade, missing = [e for e in events if e['arm'] == 'shadenet']
        self.assertTrue(shade['warmup_failed'])
        self.assertFalse(shade['scored'])
        # The slot it can no longer run stays in the denominator
        self.assertEqual((missing['outcome'], missing['scored'], missing['workload'], missing['repeat']),
                         ('MISSING', True, 'fresh_10k', 1))
        self.assertEqual(missing['error'], 'warmup_failed: TIMEOUT')
        self.assertEqual(events[-1]['arm'], 'direct')

    def test_failed_arms_owe_every_scheduled_slot(self):
        workloads = {k: dp.DEFAULT_WORKLOADS[k] for k in ('fresh_10k', 'keepalive_10k', 'dl_100k', 'fanout_4x100k')}
        want = sorted(s for k, spec in workloads.items() for s in dp.scheduled_slots(k, spec))
        self.assertEqual(len(want), dp.schedule_meta(1, ['shadenet'], workloads)['scheduled_scored_rows'])
        for how in ('bootstrap', 'warmup'):
            events = []
            writer = Mock(client_log_path=Path('nonexistent-synthetic.log'))
            writer.write_event.side_effect = events.append
            cursor, configs = {'offset': 0}, {'shadenet': ''}
            if how == 'bootstrap':
                cursor['bootstrap_failed'], configs = {'shadenet': 'RuntimeError'}, {}
            dp._run_block(writer, CTX, configs, cursor, 'test', workloads, {}, True, lambda **kw: (None, '', True))
            missing = [e for e in events if e['scored']]
            self.assertEqual(sorted((e['workload'], e['repeat'], e['call_index']) for e in missing), want)
            self.assertEqual({e['outcome'] for e in missing}, {'MISSING'})
            self.assertTrue(all(e['error'].startswith(how + '_failed: ') for e in missing))
            self.assertTrue(all(e['curl']['total_s'] is None for e in missing))

    def test_cold_then_warm_blocks_report_mixed_state(self):
        import json
        import tempfile
        from shadebench import core
        from shadebench.report import format_terminal_report, generate_report

        class FakeClient:
            ready_ms, tor_ready, version = 5.0, True, 'shadenet 0.7.5'

            def __init__(self, warm_state_dir, **kw):
                self.warm = warm_state_dir

            def proxy_token(self): return 'tok'

            def start(self, onion=None, no_warm=False):
                (self.warm / 'state').mkdir(parents=True, exist_ok=True)
                core.write_arti_marker(self.warm, None)
                return '127.0.0.1:18888', None

            def stop(self): pass

        with tempfile.TemporaryDirectory() as td, patch.object(dp, 'ShadeNetClient', FakeClient), \
                patch.object(dp, '_build_proxy_config', return_value=''), \
                patch.object(dp, 'run_curl_single', return_value=(metrics(), '', False)):
            warm = Path(td) / 'warm'
            (warm / 'state').mkdir(parents=True)  # exists, but nothing ever bootstrapped in it
            summaries = []
            for name in ('first', 'second'):
                dp.run_dataplane(run_dir=Path(td) / name, target='https://sink.example', arms=('shadenet',),
                                 blocks=2, selected_workloads=('fresh_10k',), warm_state_dir=warm, quiet=True)
                summaries.append(generate_report(Path(td) / name, print_terminal=False))
            meta = json.loads((Path(td) / 'first' / 'meta.json').read_text())
        self.assertEqual([h['tor_state_mode'] for h in meta['tor_state_by_block']['shadenet']], ['cold', 'warm'])
        self.assertEqual(meta['tor_state_mode_by_arm']['shadenet'], 'mixed')
        first, second = (s['arms_info']['shadenet'] for s in summaries)
        self.assertEqual((first['tor_state_mode'], first['tor_state_blocks']), ('mixed', {'cold': 1, 'warm': 1}))
        self.assertEqual((second['tor_state_mode'], second['tor_state_source']), ('warm', 'observed'))
        self.assertEqual((first['tor_impl'], first['tor_impl_source']), ('arti', 'verified'))
        self.assertIn('arti (mixed)', format_terminal_report(summaries[0]))

    def test_phase_stop_failure(self):
        import json
        import tempfile
        from shadebench.suites import phases
        client = Mock(ready_ms=5, version='test', tor_ready=True)
        client.start.return_value = ('localhost', None)
        client.stop.side_effect = dp.SlotStateError('synthetic')
        with tempfile.TemporaryDirectory() as d, patch.object(phases, 'ShadeNetClient', return_value=client), \
                patch.object(dp, '_build_proxy_config', return_value=''), patch.object(phases, '_run_block'):
            path = Path(d) / 'run'
            with self.assertRaises(dp.SlotStateError):
                phases.run_phases(run_dir=path, target='test', onion='test', arms_override=['shadenet'])
            self.assertEqual(json.loads((path / 'state.json').read_text())['state'], 'failed')
            self.assertTrue(json.loads((path / 'events.jsonl').read_text())['tor_ready'])

    def test_canopy_vs_pinned_routing_and_cli_flags(self):
        import json
        import tempfile
        from shadebench.cli import build_parser
        from shadebench.report import generate_report

        # Routing resolution and conflict checks
        self.assertEqual(dp.resolve_routing(None, None), 'canopy')
        self.assertEqual(dp.resolve_routing(None, 'a' * 56 + '.onion'), 'pinned')
        self.assertEqual(dp.resolve_routing('pinned', None, mode='full'), 'pinned')
        with self.assertRaises(ValueError):
            dp.resolve_routing('canopy', 'a' * 56 + '.onion')
        with self.assertRaises(ValueError):
            dp.resolve_routing('canopy', None, mode='full')
        with self.assertRaises(ValueError):
            dp.resolve_routing('canopy', None, node_count=2, blocks=3)
        with self.assertRaises(ValueError):
            dp.resolve_routing('pinned', None, blocks=2)

        # CLI parser accepts new flags
        args = build_parser().parse_args([
            'dataplane', '--target', 'https://sink.example',
            '--routing', 'canopy', '--blocks', '3',
            '--warm-state-dir', '/tmp/arti-cache', '--shuffle-workloads',
        ])
        self.assertEqual((args.routing, args.blocks, args.warm_state_dir, args.shuffle_workloads),
                         ('canopy', 3, '/tmp/arti-cache', True))

        gw1 = 'a' * 56 + '.onion'
        gw2 = 'b' * 56 + '.onion'
        started_onions = []

        class FakeClient:
            def __init__(self, log_path, **kw):
                self.log_path = log_path
                self.ready_ms = 12.0
                self.tor_ready = True
                self.version = 'shadenet 0.7.5'
                self.warm_state_dir = kw.get('warm_state_dir')

            def proxy_token(self):
                return 'tok'

            def start(self, onion=None, no_warm=False):
                started_onions.append((onion, no_warm))
                with open(self.log_path, 'a', encoding='utf-8') as fh:
                    fh.write(json.dumps({'fields': {'message': 'embedded Arti bootstrap complete'}}) + '\n')
                return '127.0.0.1:18888', None

            def stop(self):
                pass

        # Canopy mode: no --onion pinning, observes served gateway from client.log without fabricating
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td) / 'canopy_run'
            call_num = {'n': 0}

            def fake_curl(**kw):
                call_num['n'] += 1
                # Write a v0.7.5 ticket-accepted log line for first scored call, omit on second
                if call_num['n'] == 2:
                    with open(run_dir / 'client.log', 'a', encoding='utf-8') as fh:
                        fh.write(json.dumps({'fields': {
                            'message': 'ticket accepted',
                            'gateway': f'{gw1}:9443',
                            'target': 'sink:443',
                            'ticket': 1,
                        }}) + '\n')
                return dict(metrics(10_000), time_starttransfer=0.2), '', False

            with patch.object(dp, 'ShadeNetClient', FakeClient), \
                    patch.object(dp, 'discover_canopy_nodes', side_effect=AssertionError('must not discover in canopy')), \
                    patch.object(dp, 'run_curl_single', side_effect=fake_curl), \
                    patch.object(dp, '_build_proxy_config', return_value=''):
                dp.run_dataplane(
                    run_dir=run_dir,
                    target='https://sink.example',
                    arms=('shadenet',),
                    blocks=2,
                    selected_workloads=('fresh_10k',),
                    workloads_override={'fresh_10k': {'bytes': 10_000, 'repeats': 1, 'timeout_s': 10}},
                    quiet=True,
                )
            self.assertEqual(started_onions, [(None, False), (None, False)])
            meta = json.loads((run_dir / 'meta.json').read_text())
            self.assertEqual(meta['routing_mode'], 'canopy')
            self.assertEqual(meta['blocks'], 2)
            self.assertEqual(meta['nodes'], [])
            self.assertEqual(meta['tor_impl_by_arm']['shadenet'], 'arti')
            self.assertEqual(meta['tor_state_mode_by_arm']['shadenet'], 'cold')
            self.assertEqual(meta['shadenet_version'], 'shadenet 0.7.5')

            events = [json.loads(line) for line in (run_dir / 'events.jsonl').read_text().splitlines() if line.strip()]
            self.assertTrue(all(e['routing_mode'] == 'canopy' for e in events))
            fresh = [e for e in events if e['workload'] == 'fresh_10k']
            self.assertEqual(len(fresh), 2)
            self.assertEqual(fresh[0]['observed_gateway'], gw1)
            self.assertEqual(fresh[0]['node_onion'], gw1)
            # Second block logged no gateway -> must remain None, never fabricated
            self.assertIsNone(fresh[1]['observed_gateway'])
            self.assertIsNone(fresh[1]['node_onion'])
            summary = generate_report(run_dir, write_files=True, print_terminal=False)
            self.assertEqual(summary['routing_mode'], 'canopy')
            self.assertEqual(summary['observed_gateways'], [gw1])
            # Two blocks were selected and both ran, although only one exit was identified
            self.assertEqual((summary['selection_unit'], summary['selected_nodes']), ('block', 2))
            nodes = summary['funnel']['shadenet']['nodes']
            self.assertEqual((nodes['bootstrapped'], nodes['attempted'], nodes['completed'], nodes['unreached']),
                             (2, 2, 2, 0))

        # Pinned mode: explicit --routing pinned --mode quick samples exits and passes onion
        started_onions.clear()
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td) / 'pinned_run'
            discovered = [{'onion': gw1, 'version': '0.7.5', 'region': 'US', 'admit': ['staked']},
                          {'onion': gw2, 'version': '0.7.5', 'region': 'EU', 'admit': ['staked']}]
            with patch.object(dp, 'ShadeNetClient', FakeClient), \
                    patch.object(dp, 'discover_canopy_nodes', return_value=discovered) as disc, \
                    patch.object(dp, 'run_curl_single', return_value=(metrics(10_000), '', False)), \
                    patch.object(dp, '_build_proxy_config', return_value=''):
                dp.run_dataplane(
                    run_dir=run_dir,
                    target='https://sink.example',
                    routing='pinned',
                    mode='quick',
                    node_count=2,
                    arms=('shadenet',),
                    selected_workloads=('fresh_10k',),
                    workloads_override={'fresh_10k': {'bytes': 10_000, 'repeats': 1, 'timeout_s': 10}},
                    quiet=True,
                )
            disc.assert_called_once()
            self.assertEqual({o for o, _ in started_onions}, {gw1, gw2})
            meta = json.loads((run_dir / 'meta.json').read_text())
            self.assertEqual(meta['routing_mode'], 'pinned')
            summary = generate_report(run_dir, write_files=True, print_terminal=False)
            self.assertEqual(summary['routing_mode'], 'pinned')

    def test_v075_window_admission_mode_and_gateway_inference(self):
        canopy_ctx = dict(block=1, suite='dataplane', routing_mode='canopy', node_onion=None)
        gw = 'c' * 56 + '.onion'

        # v0.7.5 book open only
        ev1 = dp._base(canopy_ctx, 'shadenet', 'fresh_10k')
        dp._window(ev1, {'session_books_opened': [{'gateway': f'{gw}:9443', 'preopened': False}],
                         'tickets_accepted': []}, 'single_window')
        self.assertEqual(ev1['admission_mode'], 'book_open')
        self.assertEqual(ev1['admission_source'], 'v075_events')
        self.assertEqual(ev1['observed_gateways'], [gw])
        self.assertEqual(ev1['timing_correlation'], 'unverified')
        self.assertEqual(ev1['observed_gateway'], gw)
        self.assertEqual(ev1['node_onion'], gw)

        # v0.7.5 ticket spend only
        ev2 = dp._base(canopy_ctx, 'shadenet', 'fresh_10k')
        dp._window(ev2, {'session_books_opened': [],
                         'tickets_accepted': [{'gateway': f'{gw}:9443', 'ticket': 2}]}, 'single_window')
        self.assertEqual(ev2['admission_mode'], 'ticket_spend')
        self.assertEqual(ev2['observed_gateway'], gw)

        # v0.7.5 book open + first ticket spend in same window
        ev3 = dp._base(canopy_ctx, 'shadenet', 'fresh_10k')
        dp._window(ev3, {'session_books_opened': [{'gateway': f'{gw}:9443', 'preopened': False}],
                         'tickets_accepted': [{'gateway': f'{gw}:9443', 'ticket': 0}]}, 'single_window')
        self.assertEqual(ev3['admission_mode'], 'book_open_and_ticket')

        # Pre-opened book does not count as request-triggered book_open
        ev4 = dp._base(canopy_ctx, 'shadenet', 'fresh_10k')
        dp._window(ev4, {'session_books_opened': [{'gateway': f'{gw}:9443', 'preopened': True}],
                         'tickets_accepted': []}, 'single_window')
        self.assertEqual(ev4['admission_mode'], 'unknown')
        self.assertIsNone(ev4['admission_source'])
        self.assertEqual(ev4['observed_gateways'], [])
        self.assertIsNone(ev4['observed_gateway'])
        self.assertIsNone(ev4['node_onion'])

        # Retries keep admission_mode unknown
        ev5 = dp._base(canopy_ctx, 'shadenet', 'fresh_10k')
        dp._window(ev5, {'tickets_accepted': [{'gateway': f'{gw}:9443'}], 'client_retries': 1}, 'single_window')
        self.assertEqual(ev5['admission_mode'], 'unknown')
        self.assertIsNone(ev5['admission_source'])

        # PR #532 single admission_timings still wins cleanly
        ev6 = dp._base(canopy_ctx, 'shadenet', 'fresh_10k')
        dp._window(ev6, {'admission_timings': [{'kind': 'ticket', 'gateway': f'{gw}:9443'}]}, 'single_window')
        self.assertEqual(ev6['admission_mode'], 'ticket_spend')
        self.assertEqual(ev6['admission_source'], 'admission_timing')
        self.assertEqual(ev6['observed_gateway'], gw)

        # Several gateways in one window: all are listed, none is claimed as the serving exit
        other = 'd' * 56 + '.onion'
        ev7 = dp._base(canopy_ctx, 'shadenet', 'fanout_4x100k')
        dp._window(ev7, {'tickets_accepted': [{'gateway': f'{gw}:9443'}, {'gateway': other}]}, 'round_window')
        self.assertEqual(ev7['observed_gateways'], [gw, other])
        self.assertIsNone(ev7['node_onion'])
        self.assertEqual(ev7['admission_mode'], 'unknown')

        # One request window with several gateways or several admissions of one kind stays unknown
        for parsed in (
            {'tickets_accepted': [{'gateway': gw}], 'session_books_opened': [{'gateway': other}]},
            {'admission_timings': [{'kind': 'ticket', 'gateway': gw}, {'kind': 'ticket', 'gateway': gw}]},
            {'tickets_accepted': [{'gateway': gw}, {'gateway': gw}]},
            {'admission_timings': [{'gateway': gw}]},
        ):
            ev = dp._base(canopy_ctx, 'shadenet', 'fresh_10k')
            dp._window(ev, parsed, 'single_window')
            self.assertEqual((ev['admission_mode'], ev['admission_source']), ('unknown', None), parsed)
            several = len(ev['observed_gateways']) > 1
            self.assertEqual(ev['gateway_ambiguous'], several)
            self.assertEqual(ev['observed_gateway'], None if several else gw)

    def test_shuffle_workloads_determinism(self):
        import json
        import tempfile
        names = list(dp.DEFAULT_WORKLOADS.keys())
        self.assertEqual(dp.workload_order(names, 42, 1, False), names)
        o1a = dp.workload_order(names, 42, 1, True)
        o1b = dp.workload_order(names, 42, 1, True)
        o2 = dp.workload_order(names, 42, 2, True)
        self.assertEqual(o1a, o1b)
        self.assertEqual(sorted(o1a), sorted(names))
        self.assertNotEqual(o1a, o2)

        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td) / 'shuffled'
            sel = ('fresh_10k', 'dl_100k', 'ul_450k')
            with patch.object(dp, 'run_curl_single', side_effect=lambda **kw: (
                dict(metrics(10_000 if '10000' in kw['url'] else 100_000 if '100000' in kw['url'] else len('{"ok":true,"bytes_received":450000}')),
                     size_upload=450_000 if kw.get('method') == 'POST' else 0),
                '{"ok":true,"bytes_received":450000}' if kw.get('method') == 'POST' else '',
                False,
            )):
                dp.run_dataplane(
                    run_dir=run_dir,
                    target='https://sink.example',
                    arms=('direct',),
                    blocks=2,
                    seed=99,
                    shuffle_workloads=True,
                    selected_workloads=sel,
                    workloads_override={
                        'fresh_10k': {'bytes': 10_000, 'repeats': 1, 'timeout_s': 10},
                        'dl_100k': {'bytes': 100_000, 'repeats': 1, 'timeout_s': 10},
                        'ul_450k': {'bytes': 450_000, 'repeats': 1, 'timeout_s': 10},
                    },
                    quiet=True,
                )
            meta = json.loads((run_dir / 'meta.json').read_text())
            self.assertTrue(meta['shuffle_workloads'])
            self.assertEqual(meta['workload_orders'], [
                dp.workload_order(sel, 99, 1, True),
                dp.workload_order(sel, 99, 2, True),
            ])
            events = [json.loads(l) for l in (run_dir / 'events.jsonl').read_text().splitlines() if l.strip()]
            b1_wls = [e['workload'] for e in events if e['block'] == 1 and e['scored']]
            b2_wls = [e['workload'] for e in events if e['block'] == 2 and e['scored']]
            self.assertEqual(b1_wls, meta['workload_orders'][0])
            self.assertEqual(b2_wls, meta['workload_orders'][1])

    def test_transfer_down_mbps_separation(self):
        # OK download with total_s > ttfb_s records transfer_s and transfer_down_mbps
        m_dl = dict(metrics(100_000), time_starttransfer=0.25, time_total=0.75)
        ev_dl = dp._transfer(dp._base(CTX, 'shadenet', 'dl_100k'), 'https://sink/bytes/100000',
                             (m_dl, '', False), 100_000, upload=False)
        self.assertEqual(ev_dl['outcome'], 'OK')
        self.assertAlmostEqual(ev_dl['down_mbps'], 100_000 * 8 / 0.75 / 1_000_000, places=6)
        self.assertEqual(ev_dl['transfer_s'], 0.5)
        self.assertAlmostEqual(ev_dl['transfer_down_mbps'], 1.6, places=6)

        # Small downloads are excluded: the body can arrive together with the first byte
        m_small = dict(metrics(10_000), time_starttransfer=0.1, time_total=0.5)
        ev_small = dp._transfer(dp._base(CTX, 'shadenet', 'fresh_10k'), 'https://sink/bytes/10000',
                                (m_small, '', False), 10_000, upload=False)
        self.assertIsNone(ev_small['transfer_s'])
        self.assertIsNone(ev_small['transfer_down_mbps'])
        self.assertEqual(ev_small['transfer_excluded_reason'], 'below_min_bytes')
        self.assertIsNotNone(ev_small['down_mbps'])

        # Both floors are inclusive
        n = dp.MIN_TRANSFER_BYTES
        self.assertEqual((n, dp.MIN_TRANSFER_WINDOW_S), (100_000, 0.05))
        self.assertEqual(dp._transfer_window(n, 0.55, 0.5), (0.05, None))
        self.assertEqual(dp._transfer_window(n - 1, 0.55, 0.5), (None, 'below_min_bytes'))
        self.assertEqual(dp._transfer_window(n, 0.549, 0.5), (None, 'below_min_window'))
        for ttfb in (None, 0, -1, float('nan'), True, 0.6):
            self.assertEqual(dp._transfer_window(n, 0.55, ttfb), (None, 'invalid_ttfb'))

        # total_s <= ttfb_s does not record transfer_down_mbps
        m_eq = dict(metrics(100_000), time_starttransfer=0.5, time_total=0.5)
        ev_eq = dp._transfer(dp._base(CTX, 'shadenet', 'dl_100k'), 'https://sink/bytes/100000',
                             (m_eq, '', False), 100_000, upload=False)
        self.assertIsNone(ev_eq['transfer_s'])
        self.assertIsNone(ev_eq['transfer_down_mbps'])

    def test_verified_tor_impl_versions_and_state_modes(self):
        import os
        from shadebench.core import verified_shadenet_tor_impl, verified_tor_impl

        self.assertEqual(verified_shadenet_tor_impl('shadenet 0.7.5', False), 'arti')
        self.assertEqual(verified_shadenet_tor_impl(None, True), 'arti')
        self.assertEqual(verified_shadenet_tor_impl('shadenet 0.7.0', False), 'unknown')
        self.assertEqual(verified_shadenet_tor_impl(None, False), 'unknown')

        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop('TOR_IMPL', None)
            self.assertEqual(verified_tor_impl('Tor version 0.4.8.10.', launched=True), 'c_tor')
            self.assertEqual(verified_tor_impl('Tor version 0.4.8.10.', launched=False), 'unknown')
            self.assertEqual(verified_tor_impl('arti 1.2.0', launched=True), 'unknown')
        with patch.dict(os.environ, {'TOR_IMPL': 'c_tor'}, clear=False):
            self.assertEqual(verified_tor_impl('Tor version 0.4.8.10.', launched=False), 'c_tor')
            self.assertEqual(verified_tor_impl('other 1.0', launched=False), 'unknown')

        # _configure records tor_state_mode and versions. External Tor state is only what is declared.
        class FakeTorExt:
            external = True
            tor_version = 'Tor version 0.4.8.10.'
            def start(self): return '127.0.0.1:9050'
            def stop(self): pass

        class FakeShade:
            ready_ms = 20.0
            tor_ready = True
            version = 'shadenet 0.7.5'
            def __init__(self, **kw): pass
            def proxy_token(self): return 'tok'
            def start(self, onion=None, no_warm=False): return '127.0.0.1:18888', None
            def stop(self): pass

        writer = Mock(client_log_path=Path('nonexistent-synthetic.log'))
        boot_events = []
        writer.write_event.side_effect = boot_events.append

        def configure(declared):
            boot_events.clear()
            with patch.dict(os.environ, {'TOR_IMPL': 'c_tor', 'TOR_STATE_MODE': declared}), ExitStack() as stack:
                return dp._configure(
                    stack, writer, CTX, ['tor', 'shadenet'], None, 10, warm=None,
                    client_cls=FakeShade, tor_cls=FakeTorExt,
                )

        for declared in ('', 'lukewarm'):
            info = configure(declared)[1]['arm_info']['tor']
            self.assertEqual((info['tor_state_mode'], info['tor_state_source']), ('unknown', 'unknown'))
        configs, cursor = configure('warm')
        self.assertEqual(cursor['arm_info']['tor']['tor_state_source'], 'operator_declared')
        self.assertEqual(cursor['arm_info']['tor']['tor_impl_source'], 'operator_declared')
        self.assertEqual(cursor['arm_info']['shadenet']['tor_state_source'], 'observed')
        self.assertEqual(set(configs), {'tor', 'shadenet'})
        self.assertEqual(cursor['arm_info']['tor']['tor_impl'], 'c_tor')
        self.assertEqual(cursor['arm_info']['tor']['tor_state_mode'], 'warm')
        self.assertEqual(cursor['arm_info']['tor']['tor_version'], 'Tor version 0.4.8.10.')
        self.assertEqual(cursor['arm_info']['shadenet']['tor_impl'], 'arti')
        self.assertEqual(cursor['arm_info']['shadenet']['tor_state_mode'], 'cold')
        self.assertEqual(cursor['arm_info']['shadenet']['shadenet_version'], 'shadenet 0.7.5')
        by_arm = {e['arm']: e for e in boot_events}
        self.assertEqual(by_arm['tor']['tor_state_mode'], 'warm')
        self.assertEqual(by_arm['shadenet']['tor_state_mode'], 'cold')
        self.assertEqual(by_arm['shadenet']['shadenet_version'], 'shadenet 0.7.5')
