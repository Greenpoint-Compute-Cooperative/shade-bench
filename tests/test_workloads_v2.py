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
        shade, = [e for e in events if e['arm'] == 'shadenet']
        self.assertTrue(shade['warmup_failed'])
        self.assertFalse(shade['scored'])
        self.assertEqual(events[-1]['arm'], 'direct')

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
