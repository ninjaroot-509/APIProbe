import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import MagicMock, patch

from apiprobe.__main__ import run_item


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith('/json'):
            body = {'/json': b'{"message":"private-value","ok":true}',
                    '/json-pointer': b'{"a/b":{"~key":[null,"private-value"]}}',
                    '/json-duplicate': b'{"ok":false,"ok":true}',
                    '/json-nested-duplicate': b'{"nested":{"ok":false,"ok":true}}',
                    '/json-invalid': b'{bad', '/json-large': b' ' * (1024 * 1024 + 1)}[self.path]
            self.send_response(200)
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        if self.path == '/slow':
            time.sleep(0.3)
        self.send_response(204 if self.headers.get('Authorization') == 'Bearer secret-token' else 401)
        self.send_header('X-Probe', 'secret-header-value')
        self.end_headers()

    def log_message(self, *args):
        pass


class CLITest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def run_cli(self, requests, *options):
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8') as file:
            json.dump({'requests': requests}, file)
            file.flush()
            return subprocess.run([sys.executable, '-B', '-m', 'apiprobe', *options, file.name],
                                  capture_output=True, text=True,
                                  env={**os.environ, 'TEST_TOKEN': 'secret-token'})

    def test_success_and_timeout_do_not_expose_token(self):
        base = f'http://127.0.0.1:{self.server.server_port}'
        result = self.run_cli([
            {'url': base, 'expect_status': 204, 'bearer_token_env': 'TEST_TOKEN'},
            {'url': base + '/slow', 'timeout': 0.05, 'bearer_token_env': 'TEST_TOKEN'},
        ])
        self.assertEqual(result.returncode, 1)
        self.assertIn('Request 1: PASS', result.stdout)
        self.assertIn('Request 2: FAIL - Request timed out', result.stdout)
        self.assertNotIn('secret-token', result.stdout + result.stderr)

    def test_rejects_remote_and_hostname(self):
        for url in ('http://example.com/', 'http://localhost/', 'http://192.168.1.1/'):
            with self.subTest(url=url):
                self.assertEqual(self.run_cli([{'url': url}]).returncode, 1)

    def test_status_mismatch(self):
        result = self.run_cli([{'url': f'http://127.0.0.1:{self.server.server_port}', 'expect_status': 204}])
        self.assertEqual(result.returncode, 1)
        self.assertIn('HTTP 401; expected 204', result.stdout)

    def test_port_zero_is_rejected_without_connecting(self):
        with patch('apiprobe.__main__.http.client.HTTPConnection') as connection:
            ok, _ = run_item({'url': 'http://127.0.0.1:0/'})
        self.assertFalse(ok)
        connection.assert_not_called()

    def test_control_characters_in_url_do_not_connect(self):
        for url in ('http://127.0.0.1/\nsecret', '\thttp://127.0.0.1/',
                    'http://127.0.0.1/has space', 'http://127.0.0.1/\x7f'):
            with self.subTest(url=url), patch('apiprobe.__main__.http.client.HTTPConnection') as connection:
                ok, _ = run_item({'url': url})
                self.assertFalse(ok)
                connection.assert_not_called()

    def test_response_header_assertions(self):
        url = f'http://127.0.0.1:{self.server.server_port}'
        for headers, code in [({'x-probe': 'secret-header-value'}, 0),
                              ({'X-Probe': 'wrong'}, 1), ({'Missing': 'x'}, 1)]:
            with self.subTest(headers=headers):
                result = self.run_cli([{'url': url, 'expect_status': 401, 'expect_headers': headers}])
                self.assertEqual(result.returncode, code)
                self.assertNotIn('secret-header-value', result.stdout + result.stderr)

    def test_unknown_request_fields_fail_without_connection(self):
        item = {'url': 'http://127.0.0.1/', 'expect_staus': 500}
        with patch('apiprobe.__main__.http.client.HTTPConnection') as connection:
            self.assertFalse(run_item(item)[0])
            self.assertFalse(run_item(item, validate_only=True)[0])
            connection.assert_not_called()
        for options in (('--validate',), ('--check-env',), ('--json',)):
            result = self.run_cli([item], *options)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn('expect_staus', result.stdout + result.stderr)

    def test_invalid_header_assertions_do_not_connect(self):
        for headers in ([], {'X-Probe': 1}, {'': 'value'}, {'bad name': 'x'},
                        {'bad\nname': 'x'}, {'é': 'x'}, {'bad:name': 'x'}):
            with self.subTest(headers=headers), patch('apiprobe.__main__.http.client.HTTPConnection') as connection:
                ok, _ = run_item({'url': 'http://127.0.0.1/', 'expect_headers': headers})
                self.assertFalse(ok)
                connection.assert_not_called()
                self.assertFalse(run_item({'url': 'http://127.0.0.1/', 'expect_headers': headers}, validate_only=True)[0])
        self.assertTrue(run_item({'url': 'http://127.0.0.1/',
                                  'expect_headers': {"!#$%&'*+-.^_`|~09AZaz": 'x'}}, validate_only=True)[0])

    def test_invalid_token_environment_settings_do_not_connect(self):
        for name in ('', None, False, 0, 'BAD=NAME', 'BAD\x00NAME', 'MISSING_TEST_TOKEN'):
            with self.subTest(name=name), patch('apiprobe.__main__.http.client.HTTPConnection') as connection:
                ok, _ = run_item({'url': 'http://127.0.0.1/', 'bearer_token_env': name})
                self.assertFalse(ok)
                connection.assert_not_called()

    def test_deeply_nested_json_is_reported_as_invalid(self):
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8') as file:
            file.write('[' * 2000 + '0' + ']' * 2000)
            file.flush()
            result = subprocess.run([sys.executable, '-B', '-m', 'apiprobe', file.name],
                                    capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stderr.strip(), 'Could not read a valid collection')
        self.assertNotIn('Traceback', result.stderr)

    def test_duplicate_collection_keys_are_rejected_before_requests(self):
        base = f'http://127.0.0.1:{self.server.server_port}'
        for content in (
            '{"requests": [], "requests": [{"url": "' + base + '"}]}',
            '{"requests": [{"url": "' + base + '", "url": "' + base + '/secret"}]}',
            '{"requests": [{"url": "' + base + '", "expect_json": {"x": 1, "x": 2}}]}',
        ):
            with self.subTest(content=content), tempfile.NamedTemporaryFile(mode='w', encoding='utf-8') as file:
                file.write(content)
                file.flush()
                result = subprocess.run([sys.executable, '-B', '-m', 'apiprobe', file.name],
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, '')
                self.assertEqual(result.stderr.strip(), 'Could not read a valid collection')

    def test_json_body_assertions(self):
        base = f'http://127.0.0.1:{self.server.server_port}'
        cases = [('/json', {'ok': True, 'message': 'private-value'}, 0),
                 ('/json', {'ok': 1, 'message': 'private-value'}, 1),
                 ('/json-invalid', {}, 1), ('/json-large', {}, 1),
                 ('/json-duplicate', {'ok': True}, 1),
                 ('/json-nested-duplicate', {'nested': {'ok': True}}, 1)]
        for path, expected, code in cases:
            with self.subTest(path=path, expected=expected):
                result = self.run_cli([{'url': base + path, 'expect_json': expected}])
                self.assertEqual(result.returncode, code)
                self.assertNotIn('private-value', result.stdout + result.stderr)

    def test_json_report_redacts_sensitive_data_and_preserves_failures(self):
        base = f'http://127.0.0.1:{self.server.server_port}'
        result = self.run_cli([
            {'url': base + '/json', 'bearer_token_env': 'TEST_TOKEN',
             'expect_json': {'message': 'expected-secret'}},
            {'url': base + '/?query-secret', 'expect_status': 401},
        ], '--json')
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        self.assertFalse(report['passed'])
        self.assertEqual([row['passed'] for row in report['results']], [False, True])
        self.assertEqual([row['request'] for row in report['results']], [1, 2])
        self.assertTrue(all(isinstance(row['elapsed_ms'], (int, float)) and row['elapsed_ms'] >= 0
                            for row in report['results']))
        for secret in ('query-secret', 'secret-token', 'expected-secret', 'secret-header-value', 'private-value'):
            self.assertNotIn(secret, result.stdout + result.stderr)

    def test_json_report_success(self):
        result = self.run_cli([{'url': f'http://127.0.0.1:{self.server.server_port}',
                                'expect_status': 401}], '--json')
        self.assertEqual(result.returncode, 0)
        self.assertTrue(json.loads(result.stdout)['passed'])

    def test_html_report_redacts_values_and_reports_failure(self):
        base = f'http://127.0.0.1:{self.server.server_port}'
        result = self.run_cli([{'url': base + '/json', 'bearer_token_env': 'TEST_TOKEN',
                                'expect_json': {'message': 'expected-secret'}},
                               {'url': base + '/?query-secret', 'expect_status': 401}], '--html')
        self.assertEqual(result.returncode, 1)
        self.assertIn('<!doctype html>', result.stdout)
        self.assertIn('Overall: FAIL', result.stdout)
        self.assertIn('Request 1: FAIL', result.stdout)
        self.assertIn('Request 2: PASS', result.stdout)
        self.assertIn(' ms)</li>', result.stdout)
        for secret in ('query-secret', 'secret-token', 'expected-secret', 'secret-header-value', 'private-value'):
            self.assertNotIn(secret, result.stdout + result.stderr)

    def test_html_report_success_and_exclusive_formats(self):
        item = {'url': f'http://127.0.0.1:{self.server.server_port}', 'expect_status': 401}
        result = self.run_cli([item], '--html')
        self.assertEqual(result.returncode, 0)
        self.assertIn('Overall: PASS', result.stdout)
        self.assertEqual(self.run_cli([item], '--html', '--json').returncode, 2)

    def test_saved_report_renders_offline_and_rejects_untrusted_fields(self):
        from apiprobe.__main__ import main
        report = {'passed': False, 'results': [{'request': 1, 'passed': False,
                  'message': 'HTTP 503; expected 200', 'elapsed_ms': 1.2}]}
        with tempfile.NamedTemporaryFile(mode='w+', encoding='utf-8') as file:
            json.dump(report, file); file.flush()
            with patch('sys.argv', ['apiprobe', '--html-from-json', file.name]), \
                 patch('apiprobe.__main__.http.client.HTTPConnection') as connection, \
                 patch('builtins.print') as output:
                self.assertEqual(main(), 1)
                connection.assert_not_called()
                self.assertIn('HTTP 503; expected 200', str(output.call_args_list))
            for change in ({'url': 'secret'}, {'message': '<script>alert(1)</script>'},
                           {'elapsed_ms': -1}):
                invalid = {'passed': False, 'results': [{**report['results'][0], **change}]}
                file.seek(0); file.truncate(); json.dump(invalid, file); file.flush()
                result = subprocess.run([sys.executable, '-B', '-m', 'apiprobe', '--html-from-json', file.name],
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 2)
                self.assertNotIn('secret', result.stdout + result.stderr)
                self.assertNotIn('<script>', result.stdout + result.stderr)

    def test_html_renderer_escapes_messages(self):
        from apiprobe.__main__ import render_html
        with patch('builtins.print') as output:
            render_html({'passed': False, 'results': [{'request': 1, 'passed': False,
                        'message': '<script>&', 'elapsed_ms': 0}]})
        self.assertIn('&lt;script&gt;&amp;', str(output.call_args_list))

    def test_offline_consumers_reject_contradictory_results(self):
        consumers = [('--html-from-json',), ('--junit-from-json',),
                     ('--history',), ('--compare-reports',)]
        for passed, message in [(True, 'HTTP 500; expected 200'),
                                (False, 'HTTP 200; expected 200'),
                                (True, 'Request timed out')]:
            report = {'passed': passed, 'results': [{'request': 1, 'id': 'health',
                      'passed': passed, 'message': message, 'elapsed_ms': 1}]}
            with tempfile.NamedTemporaryFile(mode='w+', encoding='utf-8') as saved:
                json.dump(report, saved); saved.flush()
                for consumer in consumers:
                    paths = [saved.name, saved.name] if consumer[0] == '--compare-reports' else [saved.name]
                    result = subprocess.run([sys.executable, '-B', '-m', 'apiprobe', *consumer, *paths],
                                            capture_output=True, text=True)
                    self.assertEqual(result.returncode, 2, (consumer, report, result.stderr))
                    self.assertEqual(result.stdout, '')

    def test_compare_saved_reports_offline(self):
        from apiprobe.__main__ import main
        def report(states):
            return {'passed': all(states), 'results': [
                {'request': i, 'passed': state, 'message': 'HTTP 200; expected 200' if state else 'HTTP 500; expected 200', 'elapsed_ms': 1}
                for i, state in enumerate(states, 1)]}
        with tempfile.NamedTemporaryFile(mode='w+', encoding='utf-8') as before, \
             tempfile.NamedTemporaryFile(mode='w+', encoding='utf-8') as after:
            json.dump(report([True, False, True]), before); before.flush()
            for states, code, expected in [([False, True, True], 1, 'Regressions: 1'),
                                            ([True, True, True], 0, 'Regressions: none')]:
                after.seek(0); after.truncate(); json.dump(report(states), after); after.flush()
                with patch('sys.argv', ['apiprobe', '--compare-reports', before.name, after.name]), \
                     patch('apiprobe.__main__.http.client.HTTPConnection') as connection, \
                     patch('builtins.print') as output:
                    self.assertEqual(main(), code)
                    connection.assert_not_called()
                    output.assert_called_once_with(expected)
            after.seek(0); after.truncate(); json.dump(report([True]), after); after.flush()
            result = subprocess.run([sys.executable, '-B', '-m', 'apiprobe', '--compare-reports',
                                     before.name, after.name], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, '')
            self.assertEqual(self.run_cli([{'url': 'http://127.0.0.1/'}], '--compare-reports').returncode, 2)

    def test_identified_reports_compare_after_reordering(self):
        def report(rows):
            return {'passed': all(state for _, state in rows), 'results': [
                {'request': i, 'id': name, 'passed': state, 'message': 'HTTP 200; expected 200' if state else 'HTTP 500; expected 200', 'elapsed_ms': 1}
                for i, (name, state) in enumerate(rows, 1)]}
        with tempfile.NamedTemporaryFile(mode='w+', encoding='utf-8') as before, \
             tempfile.NamedTemporaryFile(mode='w+', encoding='utf-8') as after:
            json.dump(report([('alpha', True), ('beta', False)]), before); before.flush()
            for rows, code, expected in [([('beta', False), ('alpha', False)], 1, 'Regressions: 2'),
                                          ([('beta', True), ('alpha', True)], 0, 'Regressions: none'),
                                          ([('beta', True), ('beta', False)], 2, ''),
                                          ([('beta', True), ('other', False)], 2, '')]:
                after.seek(0); after.truncate(); json.dump(report(rows), after); after.flush()
                result = subprocess.run([sys.executable, '-B', '-m', 'apiprobe', '--compare-reports',
                                         before.name, after.name], capture_output=True, text=True)
                self.assertEqual(result.returncode, code)
                self.assertEqual(result.stdout.strip(), expected)
            legacy = report([('beta', True), ('alpha', True)])
            for row in legacy['results']: row.pop('id')
            after.seek(0); after.truncate(); json.dump(legacy, after); after.flush()
            result = subprocess.run([sys.executable, '-B', '-m', 'apiprobe', '--compare-reports',
                                     before.name, after.name], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)

    def test_collection_identifiers_are_unique_and_complete(self):
        url = f'http://127.0.0.1:{self.server.server_port}'
        result = self.run_cli([{'url': url, 'id': 'health', 'expect_status': 401}], '--json')
        self.assertEqual(json.loads(result.stdout)['results'][0]['id'], 'health')
        for requests in ([{'url': url, 'id': 'same'}, {'url': url, 'id': 'same'}],
                         [{'url': url, 'id': 'one'}, {'url': url}],
                         [{'url': url, 'id': '<secret>'}]):
            result = self.run_cli(requests, '--json')
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, '')

    def test_latency_threshold_with_reordered_reports(self):
        def report(rows):
            return {'passed': True, 'results': [
                {'request': i, 'id': name, 'passed': True, 'message': 'HTTP 200; expected 200', 'elapsed_ms': elapsed}
                for i, (name, elapsed) in enumerate(rows, 1)]}
        with tempfile.NamedTemporaryFile(mode='w+', encoding='utf-8') as before, \
             tempfile.NamedTemporaryFile(mode='w+', encoding='utf-8') as after:
            json.dump(report([('alpha', 100), ('beta', 20)]), before); before.flush()
            json.dump(report([('beta', 71), ('alpha', 150)]), after); after.flush()
            base = [sys.executable, '-B', '-m', 'apiprobe', '--compare-reports']
            for extra, code, expected in [([], 0, ''), (['--latency-increase-ms', '50'], 1, 'Latency increases: 1'),
                                           (['--latency-increase-ms', '51'], 0, 'Latency increases: none'),
                                           (['--latency-increase-ms', '-1'], 2, ''),
                                           (['--latency-increase-ms', 'nan'], 2, '')]:
                result = subprocess.run(base + extra + [before.name, after.name], capture_output=True, text=True)
                self.assertEqual(result.returncode, code)
                self.assertIn(expected, result.stdout)
            invalid = report([('beta', 71), ('alpha', 150)])
            del invalid['results'][0]['elapsed_ms']
            after.seek(0); after.truncate(); json.dump(invalid, after); after.flush()
            result = subprocess.run(base + ['--latency-increase-ms', '0', before.name, after.name],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)

    def test_elapsed_budget_deterministic_and_report_formats(self):
        from apiprobe.__main__ import main
        with tempfile.NamedTemporaryFile(mode='w+', encoding='utf-8') as file:
            json.dump({'requests': [{'url': 'http://127.0.0.1/', 'max_elapsed_ms': 50}]}, file); file.flush()
            for option, elapsed, expected in [('--json', 0.05, 0), ('--json', 0.051, 1), ('--html', 0.051, 1)]:
                with patch('sys.argv', ['apiprobe', option, file.name]), \
                     patch('apiprobe.__main__.time.monotonic', side_effect=[0, elapsed]), \
                     patch('apiprobe.__main__.run_item', return_value=(True, 'HTTP 200; expected 200')), \
                     patch('builtins.print') as output:
                    self.assertEqual(main(), expected)
                    text = ' '.join(str(call) for call in output.call_args_list)
                    if expected: self.assertIn('Elapsed time budget exceeded', text)
            for budget in (-1, None, True, '50'):
                file.seek(0); file.truncate(); json.dump({'requests': [{'url': 'http://127.0.0.1/', 'max_elapsed_ms': budget}]}, file); file.flush()
                with patch('sys.argv', ['apiprobe', '--json', file.name]), \
                     patch('apiprobe.__main__.time.monotonic', side_effect=[0, 0]), \
                     patch('apiprobe.__main__.run_item') as request, patch('builtins.print'):
                    self.assertEqual(main(), 1)
                    request.assert_not_called()

    def test_offline_html_duration_summary_and_missing_duration(self):
        def report(durations):
            return {'passed': True, 'results': [
                {'request': i, 'passed': True, 'message': 'HTTP 200; expected 200', 'elapsed_ms': duration}
                for i, duration in enumerate(durations, 1)]}
        with tempfile.NamedTemporaryFile(mode='w+', encoding='utf-8') as file:
            for durations, summary in [([0], 'median 0 ms; maximum 0 ms'),
                                       ([0, 4], 'median 2.0 ms; maximum 4 ms'),
                                       ([9, 0, 3], 'median 3 ms; maximum 9 ms'),
                                       ([1e308, 1e308], 'median 1e+308 ms; maximum 1e+308 ms')]:
                file.seek(0); file.truncate(); json.dump(report(durations), file); file.flush()
                result = subprocess.run([sys.executable, '-B', '-m', 'apiprobe', '--html-from-json', file.name],
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 0)
                self.assertIn(summary, result.stdout)
            missing = report([0]); del missing['results'][0]['elapsed_ms']
            file.seek(0); file.truncate(); json.dump(missing, file); file.flush()
            result = subprocess.run([sys.executable, '-B', '-m', 'apiprobe', '--html-from-json', file.name],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, '')

    def test_nonfinite_response_json_fails_partial_and_whole_assertions(self):
        for constant in (b'NaN', b'Infinity', b'-Infinity'):
            response = MagicMock(status=200)
            response.read.return_value = b'{"wanted":1,"secret":' + constant + b'}'
            connection = MagicMock()
            connection.getresponse.return_value = response
            for assertion in ({'expect_json_pointers': {'/wanted': 1}},
                              {'expect_json': {'wanted': 1}}):
                with self.subTest(constant=constant, assertion=assertion), \
                     patch('apiprobe.__main__.http.client.HTTPConnection', return_value=connection):
                    ok, message = run_item({'url': 'http://127.0.0.1/', **assertion})
                    self.assertFalse(ok)
                    self.assertEqual(message, 'Response JSON assertion failed')

    def test_json_pointer_assertions(self):
        url = f'http://127.0.0.1:{self.server.server_port}/json-pointer'
        cases = [({'/a~1b/~0key/0': None}, 0), ({'/a~1b/~0key/1': 'private-value'}, 0),
                 ({'/a~1b/~0key/2': None}, 1), ({'/a~1b/~0key/01': None}, 1),
                 ({'/missing': None}, 1), ({'/a~2b': None}, 1), ({'': {'a/b': {'~key': [None, 'private-value']}}}, 0)]
        for pointers, code in cases:
            with self.subTest(pointers=pointers):
                result = self.run_cli([{'url': url, 'expect_json_pointers': pointers}], '--json')
                self.assertEqual(result.returncode, code)
                self.assertNotIn('private-value', result.stdout + result.stderr)
                self.assertNotIn('/a~1b', result.stdout + result.stderr)
        with patch('apiprobe.__main__.http.client.HTTPConnection') as connection:
            ok, _ = run_item({'url': url, 'expect_json_pointers': {'/bad~2': 0}})
            self.assertFalse(ok)
            connection.assert_not_called()

    def test_validate_collection_offline_without_credentials(self):
        from apiprobe.__main__ import main
        request = {'url': 'http://127.0.0.1/?private-query', 'bearer_token_env': 'MISSING_TOKEN',
                   'expect_json_pointers': {'/private-path': 'private-value'}, 'max_elapsed_ms': 0}
        with tempfile.NamedTemporaryFile(mode='w+', encoding='utf-8') as file:
            json.dump({'requests': [request]}, file); file.flush()
            with patch('sys.argv', ['apiprobe', '--validate', file.name]), \
                 patch('apiprobe.__main__.http.client.HTTPConnection') as connection, \
                 patch('apiprobe.__main__.os.environ.get', wraps=os.environ.get) as secrets, \
                 patch('builtins.print') as output:
                self.assertEqual(main(), 0)
                connection.assert_not_called(); self.assertNotIn('MISSING_TOKEN', [call.args[0] for call in secrets.call_args_list])
                self.assertNotIn('private', str(output.call_args_list))
            request['expect_json_pointers'] = {'/bad~2': 'private-value'}
            file.seek(0); file.truncate(); json.dump({'requests': [request]}, file); file.flush()
            result = subprocess.run([sys.executable, '-B', '-m', 'apiprobe', '--validate', file.name],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn('private', result.stdout + result.stderr)

    def test_junit_saved_report_offline(self):
        from apiprobe.__main__ import main
        report = {'passed': False, 'results': [
            {'request': 1, 'id': 'private_label', 'passed': True, 'message': 'HTTP 200; expected 200', 'elapsed_ms': 0},
            {'request': 2, 'id': 'other', 'passed': False, 'message': 'Request timed out', 'elapsed_ms': 1500}]}
        with tempfile.NamedTemporaryFile(mode='w+', encoding='utf-8') as file:
            json.dump(report, file); file.flush()
            with patch('sys.argv', ['apiprobe', '--junit-from-json', file.name]), \
                 patch('apiprobe.__main__.http.client.HTTPConnection') as connection, \
                 patch('builtins.print') as output:
                self.assertEqual(main(), 1); connection.assert_not_called()
                xml = output.call_args.args[0]
            root = ET.fromstring(xml)
            self.assertEqual((root.attrib['tests'], root.attrib['failures']), ('2', '1'))
            cases = root.findall('testcase')
            self.assertEqual([case.attrib['name'] for case in cases], ['Request 1', 'Request 2'])
            self.assertEqual(cases[1].attrib['time'], '1.5')
            self.assertEqual(cases[1].find('failure').attrib['message'], 'Request timed out')
            self.assertNotIn('private_label', xml)
            report['results'][1]['message'] = '<secret>'
            file.seek(0); file.truncate(); json.dump(report, file); file.flush()
            result = subprocess.run(
                [sys.executable, '-B', '-m', 'apiprobe', '--junit-from-json', file.name], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn('secret', result.stdout + result.stderr)

    def test_check_env_is_offline_and_redacted(self):
        from apiprobe.__main__ import main
        name, secret = 'SYNTHETIC_PRIVATE_TOKEN_NAME', 'synthetic-private-value'
        with tempfile.NamedTemporaryFile(mode='w+', encoding='utf-8') as file:
            json.dump({'requests': [{'url': 'http://127.0.0.1/', 'bearer_token_env': name}]}, file); file.flush()
            for environment, expected in [({}, 1), ({name: ''}, 1), ({name: secret}, 0)]:
                with patch.dict(os.environ, environment, clear=True), \
                     patch('sys.argv', ['apiprobe', '--check-env', file.name]), \
                     patch('apiprobe.__main__.http.client.HTTPConnection') as connection, \
                     patch('builtins.print') as output:
                    self.assertEqual(main(), expected); connection.assert_not_called()
                    rendered = str(output.call_args_list)
                    self.assertNotIn(name, rendered); self.assertNotIn(secret, rendered)
            with patch.dict(os.environ, {}, clear=True), patch('sys.argv', ['apiprobe', '--validate', file.name]), \
                 patch('apiprobe.__main__.http.client.HTTPConnection') as connection, patch('builtins.print'):
                self.assertEqual(main(), 0); connection.assert_not_called()

    def test_identified_history_offline_and_bounded(self):
        from apiprobe.__main__ import main
        def report(rows):
            return {'passed': all(state for _, state in rows), 'results': [
                {'request': i, 'id': name, 'passed': state, 'message': 'HTTP 200; expected 200' if state else 'HTTP 500; expected 200', 'elapsed_ms': 1}
                for i, (name, state) in enumerate(rows, 1)]}
        with tempfile.NamedTemporaryFile(mode='w+', encoding='utf-8') as first, \
             tempfile.NamedTemporaryFile(mode='w+', encoding='utf-8') as second:
            json.dump(report([('alpha', True), ('beta', False)]), first); first.flush()
            json.dump(report([('alpha', False)]), second); second.flush()
            with patch('sys.argv', ['apiprobe', '--history', first.name, second.name]), \
                 patch('apiprobe.__main__.http.client.HTTPConnection') as connection, \
                 patch('builtins.print') as output:
                self.assertEqual(main(), 0); connection.assert_not_called()
                self.assertEqual([call.args[0] for call in output.call_args_list], [
                    'alpha: passed=1 failed=1 missing=0 success_rate=50.00% durations=2 median_ms=1.0 maximum_ms=1 p95_ms=1 latest=fail consecutive_failures=1',
                    'beta: passed=0 failed=1 missing=1 success_rate=0.00% durations=1 median_ms=1 maximum_ms=1 p95_ms=1 latest=missing consecutive_failures=0'])
            second.seek(0); second.truncate(); second.write('x' * (1024 * 1024 + 1)); second.flush()
            result = subprocess.run([sys.executable, '-B', '-m', 'apiprobe', '--history', first.name, second.name],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 2); self.assertEqual(result.stdout, '')
            second.seek(0); second.truncate(); legacy = report([('alpha', True)])
            del legacy['results'][0]['id']; json.dump(legacy, second); second.flush()
            result = subprocess.run([sys.executable, '-B', '-m', 'apiprobe', '--history', first.name, second.name],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 2); self.assertEqual(result.stdout, '')

    def test_history_html_offline_thresholds_and_redaction(self):
        class Document(HTMLParser):
            def __init__(self):
                super().__init__()
                self.tags = []
            def handle_starttag(self, tag, attrs):
                self.tags.append(tag)
        with tempfile.NamedTemporaryFile(mode='w+', encoding='utf-8') as report:
            data = {'passed': False, 'results': [{'request': 1, 'id': 'health', 'passed': False,
                    'message': 'Response JSON assertion failed', 'elapsed_ms': 3}]}
            json.dump(data, report); report.flush()
            command = [sys.executable, '-B', '-m', 'apiprobe', '--history', report.name, '--history-html']
            result = subprocess.run(command + ['--expect-id', 'missing', '--min-success-percent', '100'],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn('missing: no observations; missing=1', result.stdout)
            self.assertIn('health: passed=0 failed=1', result.stdout)
            self.assertIn('History exit code: 1', result.stdout)
            self.assertNotIn('Response JSON assertion failed', result.stdout)
            parser = Document(); parser.feed(result.stdout)
            for tag in ('html', 'title', 'main', 'h1', 'ul', 'li'):
                self.assertIn(tag, parser.tags)
            success = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(success.returncode, 0)
            self.assertIn('History exit code: 0', success.stdout)
            threshold = subprocess.run(command + ['--min-success-percent', '100'], capture_output=True, text=True)
            self.assertEqual(threshold.returncode, 1)
            self.assertIn('History exit code: 1', threshold.stdout)
            data['results'][0]['message'] = 'secret-marker'
            report.seek(0); report.truncate(); json.dump(data, report); report.flush()
            invalid = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(invalid.returncode, 2)
            self.assertEqual(invalid.stdout, '')
            self.assertNotIn('secret-marker', invalid.stderr)
            without_history = subprocess.run([sys.executable, '-B', '-m', 'apiprobe', '--history-html', report.name],
                                             capture_output=True, text=True)
            self.assertEqual(without_history.returncode, 2)

    def test_history_expected_identifiers(self):
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8') as report:
            json.dump({'passed': True, 'results': [{'request': 1, 'id': 'health', 'passed': True,
                      'message': 'HTTP 200; expected 200', 'elapsed_ms': 0}]}, report)
            report.flush()
            def invoke(*options):
                return subprocess.run([sys.executable, '-B', '-m', 'apiprobe', '--history', report.name, *options],
                                      capture_output=True, text=True)
            baseline = invoke()
            self.assertEqual(baseline.returncode, 0)
            present = invoke('--expect-id', 'health')
            self.assertEqual(present.returncode, 0)
            self.assertEqual(present.stdout, baseline.stdout)
            missing = invoke('--expect-id', 'health', '--expect-id', 'payments', '--min-coverage-percent', '0')
            self.assertEqual(missing.returncode, 1)
            self.assertIn('payments: no observations; missing=1', missing.stdout)
            self.assertIn(baseline.stdout, missing.stdout)
            self.assertNotIn('payments: passed=', missing.stdout)
            for options in [('--expect-id', 'bad id'), ('--expect-id', ''),
                            ('--expect-id', 'health', '--expect-id', 'health')]:
                result = invoke(*options)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, '')
            result = subprocess.run([sys.executable, '-B', '-m', 'apiprobe', '--validate', '--expect-id',
                                     'health', report.name], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)

    def test_history_coverage_threshold(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = []
            for index, rows in enumerate([[('alpha', True), ('beta', True)], [('beta', False)]]):
                results = [{'request': n, 'id': name, 'passed': passed,
                            'message': 'HTTP 200; expected 200' if passed else 'HTTP 500; expected 200', 'elapsed_ms': 0}
                           for n, (name, passed) in enumerate(rows, 1)]
                path = os.path.join(directory, str(index))
                with open(path, 'w', encoding='utf-8') as report:
                    json.dump({'passed': all(row['passed'] for row in results), 'results': results}, report)
                paths.append(path)
            def invoke(*options):
                return subprocess.run([sys.executable, '-B', '-m', 'apiprobe', '--history', *paths, *options],
                                      capture_output=True, text=True)
            default = invoke()
            self.assertEqual(default.returncode, 0)
            self.assertIn('alpha: passed=1 failed=0 missing=1 success_rate=100.00%', default.stdout)
            for options, code in [
                (('--min-coverage-percent', '0'), 0),
                (('--min-coverage-percent', '50'), 0),
                (('--min-coverage-percent', '50.001'), 1),
                (('--min-coverage-percent', '100'), 1),
                (('--min-coverage-percent', '50', '--min-success-percent', '50'), 0),
                (('--min-coverage-percent', '50', '--min-success-percent', '51'), 1),
                (('--min-coverage-percent', '51', '--min-success-percent', '0'), 1),
            ]:
                result = invoke(*options)
                self.assertEqual(result.returncode, code)
                self.assertEqual(result.stdout, default.stdout)
            for value in ['-1', '101', 'nan', 'inf', 'invalid']:
                self.assertEqual(invoke('--min-coverage-percent', value).returncode, 2)
            result = subprocess.run([sys.executable, '-B', '-m', 'apiprobe', '--validate',
                                     '--min-coverage-percent', '50', paths[0]], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)

    def test_history_success_threshold(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = []
            for index, rows in enumerate([[('alpha', True), ('beta', True)], [('alpha', False)], [('beta', True)]]):
                results = [{'request': n, 'id': name, 'passed': passed,
                            'message': 'HTTP 200; expected 200' if passed else 'HTTP 500; expected 200', 'elapsed_ms': 0}
                           for n, (name, passed) in enumerate(rows, 1)]
                path = os.path.join(directory, str(index))
                with open(path, 'w', encoding='utf-8') as report:
                    json.dump({'passed': all(row['passed'] for row in results), 'results': results}, report)
                paths.append(path)
            def invoke(*options):
                return subprocess.run([sys.executable, '-B', '-m', 'apiprobe', '--history', *paths, *options],
                                      capture_output=True, text=True)
            default = invoke()
            self.assertEqual(default.returncode, 0)
            self.assertIn('alpha: passed=1 failed=1 missing=1 success_rate=50.00%', default.stdout)
            for threshold, code in [('0', 0), ('50', 0), ('50.001', 1), ('100', 1)]:
                result = invoke('--min-success-percent', threshold)
                self.assertEqual(result.returncode, code)
                self.assertEqual(result.stdout, default.stdout)
            for threshold in ['-1', '101', 'nan', 'inf', 'invalid']:
                self.assertEqual(invoke('--min-success-percent', threshold).returncode, 2)
            result = subprocess.run([sys.executable, '-B', '-m', 'apiprobe', '--validate',
                                     '--min-success-percent', '50', paths[0]], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)

    def test_history_recent_failures_and_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = []
            for index, rows in enumerate([
                [('recovered', False), ('gap', False), ('missing', False), ('failing', True)],
                [('recovered', False), ('missing', False), ('failing', False)],
                [('recovered', True), ('gap', False), ('failing', False)],
            ]):
                results = [{'request': n, 'id': name, 'passed': passed,
                            'message': 'HTTP 200; expected 200' if passed else 'HTTP 500; expected 200', 'elapsed_ms': 0}
                           for n, (name, passed) in enumerate(rows, 1)]
                path = os.path.join(directory, str(index))
                with open(path, 'w', encoding='utf-8') as report:
                    json.dump({'passed': all(row['passed'] for row in results), 'results': results}, report)
                paths.append(path)
            result = subprocess.run([sys.executable, '-B', '-m', 'apiprobe', '--history', *paths],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0)
            lines = {line.split(':')[0]: line for line in result.stdout.splitlines()}
            self.assertTrue(lines['recovered'].endswith('latest=pass consecutive_failures=0'))
            self.assertTrue(lines['gap'].endswith('latest=fail consecutive_failures=1'))
            self.assertTrue(lines['missing'].endswith('latest=missing consecutive_failures=0'))
            self.assertTrue(lines['failing'].endswith('latest=fail consecutive_failures=2'))

    def test_history_p95_nearest_rank_and_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = []
            for index in range(20):
                rows = [{'request': 1, 'id': 'alpha', 'passed': True,
                         'message': 'HTTP 200; expected 200', 'elapsed_ms': 1000 if index == 19 else index}]
                if index < 2:
                    rows.append({'request': 2, 'id': 'beta', 'passed': True,
                                 'message': 'HTTP 200; expected 200', 'elapsed_ms': index * 8})
                path = os.path.join(directory, str(index))
                with open(path, 'w', encoding='utf-8') as report:
                    json.dump({'passed': True, 'results': rows}, report)
                paths.append(path)
            result = subprocess.run([sys.executable, '-B', '-m', 'apiprobe', '--history', *paths],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0)
            self.assertIn('durations=20 median_ms=9.5 maximum_ms=1000 p95_ms=18', result.stdout)
            self.assertIn('beta: passed=2 failed=0 missing=18 success_rate=100.00% durations=2 median_ms=4.0 maximum_ms=8 p95_ms=8', result.stdout)

    def test_history_duration_stats_reordered_and_missing(self):
        def report(rows):
            return {'passed': all(state for _, state, _ in rows), 'results': [
                {'request': i, 'id': name, 'passed': state, 'message': 'HTTP 200; expected 200' if state else 'HTTP 500; expected 200', 'elapsed_ms': duration}
                for i, (name, state, duration) in enumerate(rows, 1)]}
        with tempfile.NamedTemporaryFile(mode='w+', encoding='utf-8') as first, \
             tempfile.NamedTemporaryFile(mode='w+', encoding='utf-8') as second:
            json.dump(report([('alpha', True, 0), ('beta', True, 4)]), first); first.flush()
            json.dump(report([('beta', False, 10), ('alpha', False, 8)]), second); second.flush()
            result = subprocess.run([sys.executable, '-B', '-m', 'apiprobe', '--history', first.name, second.name],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0)
            self.assertIn('alpha: passed=1 failed=1 missing=0 success_rate=50.00% durations=2 median_ms=4.0 maximum_ms=8', result.stdout)
            self.assertIn('beta: passed=1 failed=1 missing=0 success_rate=50.00% durations=2 median_ms=7.0 maximum_ms=10', result.stdout)
            missing = report([('alpha', True, 0)]); del missing['results'][0]['elapsed_ms']
            second.seek(0); second.truncate(); json.dump(missing, second); second.flush()
            result = subprocess.run([sys.executable, '-B', '-m', 'apiprobe', '--history', first.name, second.name],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 2); self.assertEqual(result.stdout, '')


if __name__ == '__main__':
    unittest.main()
