"""Run a JSON collection against explicitly local HTTP servers."""
import argparse
import html
import http.client
import ipaddress
import json
import os
import math
import re
import socket
import sys
import time
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

MAX_BODY_BYTES = 1024 * 1024
REQUEST_FIELDS = {'url', 'id', 'timeout', 'expect_status', 'expect_headers',
                  'expect_json', 'expect_json_pointers', 'bearer_token_env', 'max_elapsed_ms'}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON object key')
        result[key] = value
    return result


def reject_json_constant(value):
    raise ValueError('Invalid JSON constant')


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def pointer_tokens(pointer):
    if not isinstance(pointer, str) or (pointer and not pointer.startswith('/')):
        raise ValueError('Invalid JSON pointer')
    if not pointer:
        return []
    tokens = pointer[1:].split('/')
    if any(re.search(r'~(?![01])', token) for token in tokens):
        raise ValueError('Invalid JSON pointer')
    return [token.replace('~1', '/').replace('~0', '~') for token in tokens]


def resolve_pointer(value, tokens):
    for token in tokens:
        if isinstance(value, dict):
            value = value[token]
        elif isinstance(value, list) and re.fullmatch(r'0|[1-9][0-9]*', token):
            value = value[int(token)]
        else:
            raise ValueError('Missing JSON pointer')
    return value


def run_item(item, validate_only=False, check_env=False):
    try:
        if set(item) - REQUEST_FIELDS:
            raise ValueError('Unknown request field')
        raw_url = item['url']
        if not isinstance(raw_url, str) or any(ord(char) <= 32 or ord(char) == 127 for char in raw_url):
            raise ValueError('Invalid URL characters')
        url = urlsplit(raw_url)
        address = ipaddress.ip_address(url.hostname or '')
        if url.scheme != 'http' or not address.is_loopback or url.username or url.password or url.fragment:
            raise ValueError('Only literal loopback HTTP URLs are allowed')
        port = url.port
        if port == 0:
            raise ValueError('Port zero is not a valid destination')
        timeout = float(item.get('timeout', 5))
        if not 0 < timeout <= 60:
            raise ValueError('Timeout must be between 0 and 60 seconds')
        expected = item.get('expect_status', 200)
        if type(expected) is not int or not 100 <= expected <= 599:
            raise ValueError('Invalid expected status')
        expected_headers = item.get('expect_headers', {})
        if not isinstance(expected_headers, dict) or any(
            not isinstance(name, str) or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name) or not isinstance(value, str)
            for name, value in expected_headers.items()
        ):
            raise ValueError('Invalid expected headers')
        expected_json = canonical_json(item['expect_json']) if 'expect_json' in item else None
        pointers = item.get('expect_json_pointers', {})
        if not isinstance(pointers, dict):
            raise ValueError('Invalid JSON pointers')
        expected_pointers = [(pointer_tokens(key), canonical_json(value)) for key, value in pointers.items()]
        headers = {}
        if 'bearer_token_env' in item:
            token_env = item['bearer_token_env']
            if not isinstance(token_env, str) or not token_env or '=' in token_env or '\x00' in token_env:
                raise ValueError('Invalid token environment variable name')
            if not validate_only or check_env:
                token = os.environ.get(token_env)
                if not token:
                    raise ValueError('Token environment variable is missing')
                if not validate_only:
                    headers['Authorization'] = 'Bearer ' + token
        if validate_only:
            return True, 'Valid request'
        path = url.path or '/'
        if url.query:
            path += '?' + url.query
        connection = http.client.HTTPConnection(str(address), 80 if port is None else port, timeout=timeout)
        try:
            connection.request('GET', path, headers=headers)
            response = connection.getresponse()
            status = response.status
            headers_match = all(value in response.headers.get_all(name, [])
                                for name, value in expected_headers.items())
            body_matches = True
            if expected_json is not None or expected_pointers:
                body = response.read(MAX_BODY_BYTES + 1)
                if len(body) > MAX_BODY_BYTES:
                    return False, 'Response JSON assertion failed'
                try:
                    decoded = json.loads(body, object_pairs_hook=unique_object, parse_constant=reject_json_constant)
                    body_matches = ((expected_json is None or canonical_json(decoded) == expected_json)
                                    and all(canonical_json(resolve_pointer(decoded, tokens)) == expected
                                            for tokens, expected in expected_pointers))
                except (ValueError, UnicodeError, RecursionError, KeyError, IndexError, OverflowError):
                    body_matches = False
        finally:
            connection.close()
        if not headers_match:
            return False, 'Response header assertion failed'
        if not body_matches:
            return False, 'Response JSON assertion failed'
        return status == expected, f'HTTP {status}; expected {expected}'
    except socket.timeout:
        return False, 'Request timed out'
    except (AttributeError, KeyError, TypeError, ValueError, OverflowError, RecursionError, OSError, http.client.HTTPException):
        # Do not include exception text: URLs, headers and token values may be sensitive.
        return False, 'Invalid request, connection error, or timeout'


def duration_summary(values):
    durations = sorted(values)
    middle = len(durations) // 2
    median = durations[middle] if len(durations) % 2 else durations[middle - 1] / 2 + durations[middle] / 2
    return median, durations[-1]


def render_html(report):
    print('<!doctype html><html lang="en"><head><meta charset="utf-8">'
          '<title>APIProbe report</title></head><body><h1>APIProbe report</h1>')
    median, maximum = duration_summary(row['elapsed_ms'] for row in report['results'])
    print(f'<p>Overall: {"PASS" if report["passed"] else "FAIL"}</p>')
    print(f'<p>Elapsed time: median {median} ms; maximum {maximum} ms</p><ol>')
    for result in report['results']:
        status = 'PASS' if result['passed'] else 'FAIL'
        print(f'<li>Request {result["request"]}: {status} - {html.escape(result["message"])} '
              f'({result["elapsed_ms"]} ms)</li>')
    print('</ol></body></html>')


def render_junit(report):
    rows = report['results']
    suite = ET.Element('testsuite', name='APIProbe', tests=str(len(rows)),
                       failures=str(sum(not row['passed'] for row in rows)))
    for row in rows:
        case = ET.SubElement(suite, 'testcase', name=f"Request {row['request']}",
                             time=str(row['elapsed_ms'] / 1000))
        if not row['passed']:
            ET.SubElement(case, 'failure', message=row['message'])
    print(ET.tostring(suite, encoding='unicode', xml_declaration=True))


def valid_id(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,63}", value) is not None


def validate_report(report):
    messages = {'Invalid request', 'Request timed out', 'Invalid request, connection error, or timeout',
                'Response header assertion failed', 'Response JSON assertion failed',
                'Elapsed time budget exceeded'}
    if not isinstance(report, dict) or set(report) != {'passed', 'results'} or type(report['passed']) is not bool or not isinstance(report['results'], list) or not report['results']:
        raise ValueError('Invalid report')
    ids = set()
    identified = 'id' in report['results'][0] if isinstance(report['results'][0], dict) else False
    for index, row in enumerate(report['results'], 1):
        fields = {'request', 'passed', 'message', 'elapsed_ms'} | ({'id'} if identified else set())
        if not isinstance(row, dict) or set(row) != fields:
            raise ValueError('Invalid report')
        if identified:
            if not valid_id(row['id']) or row['id'] in ids:
                raise ValueError('Invalid report identifiers')
            ids.add(row['id'])
        message, elapsed = row['message'], row['elapsed_ms']
        if (type(row['request']) is not int or row['request'] != index or type(row['passed']) is not bool
                or not isinstance(message, str) or (message not in messages and not re.fullmatch(r'HTTP [1-9][0-9]{2}; expected [1-5][0-9]{2}', message))
                or type(elapsed) not in (int, float) or not 0 <= elapsed or not math.isfinite(elapsed)):
            raise ValueError('Invalid report')
        http_message = re.fullmatch(r'HTTP ([1-9][0-9]{2}); expected ([1-5][0-9]{2})', message)
        if row['passed'] != (http_message is not None and http_message.group(1) == http_message.group(2)):
            raise ValueError('Inconsistent report result')
    if report['passed'] != all(row['passed'] for row in report['results']):
        raise ValueError('Invalid report')


def valid_budget(value):
    try:
        return type(value) in (int, float) and value >= 0 and math.isfinite(value)
    except OverflowError:
        return False


def main():
    parser = argparse.ArgumentParser(description='Validate a local HTTP collection')
    output = parser.add_mutually_exclusive_group()
    output.add_argument('--history', nargs='+', metavar='REPORT', help='Summarize saved reports offline (maximum 100)')
    output.add_argument('--validate', action='store_true', help='Validate collection offline without reading credentials')
    output.add_argument('--check-env', action='store_true', help='Validate offline and check required token variables')
    output.add_argument('--json', action='store_true', help='Write a redacted JSON report to stdout')
    output.add_argument('--html', action='store_true', help='Write a redacted HTML report to stdout')
    output.add_argument('--html-from-json', action='store_true', help='Render a saved JSON report without network access')
    output.add_argument('--junit-from-json', action='store_true', help='Render a saved JSON report as JUnit XML offline')
    output.add_argument('--compare-reports', action='store_true', help='Compare two saved JSON reports offline')
    parser.add_argument('--latency-increase-ms', type=float, help='Flag increases greater than this many milliseconds')
    parser.add_argument('--min-success-percent', type=float, help='Fail history if any success rate is below this percentage')
    parser.add_argument('--min-coverage-percent', type=float, help='Fail history if any identifier occurs in fewer reports than this percentage')
    parser.add_argument('--expect-id', action='append', metavar='ID', help='Require a public identifier to appear in history; repeat for each ID')
    parser.add_argument('--history-html', action='store_true', help='Render the history summary as standalone HTML')
    parser.add_argument('collection', nargs='?', help='Path to a JSON collection or saved report')
    parser.add_argument('current_report', nargs='?', help='Current report for comparison')
    args = parser.parse_args()
    if args.history_html and not args.history:
        parser.error('--history-html requires --history')
    if args.expect_id is not None and (not args.history or any(not valid_id(value) for value in args.expect_id)
                                       or len(set(args.expect_id)) != len(args.expect_id)):
        parser.error('--expect-id requires --history and distinct valid public identifiers')
    if args.min_success_percent is not None and (not args.history or not math.isfinite(args.min_success_percent)
                                                 or not 0 <= args.min_success_percent <= 100):
        parser.error('--min-success-percent requires --history and a finite percentage from 0 to 100')
    if args.min_coverage_percent is not None and (not args.history or not math.isfinite(args.min_coverage_percent)
                                                  or not 0 <= args.min_coverage_percent <= 100):
        parser.error('--min-coverage-percent requires --history and a finite percentage from 0 to 100')
    if args.history:
        if args.collection or args.current_report or args.latency_increase_ms is not None or len(args.history) > 100:
            parser.error('--history accepts at most 100 report paths')
        try:
            history = {}
            for report_index, path in enumerate(args.history):
                with open(path, 'rb') as source:
                    content = source.read(MAX_BODY_BYTES + 1)
                if len(content) > MAX_BODY_BYTES:
                    raise ValueError('Report too large')
                report = json.loads(content, object_pairs_hook=unique_object)
                validate_report(report)
                if 'id' not in report['results'][0]:
                    raise ValueError('Report lacks identifiers')
                for row in report['results']:
                    counts = history.setdefault(row['id'], [0, 0, [], -2, 0, None])
                    counts[0 if row['passed'] else 1] += 1
                    counts[2].append(row['elapsed_ms'])
                    counts[4] = 0 if row['passed'] else (counts[4] if counts[3] == report_index - 1 else 0) + 1
                    counts[3], counts[5] = report_index, row['passed']
            below_threshold = False
            lines = []
            for identifier in sorted(set(args.expect_id or ()) - history.keys()):
                lines.append(f'{identifier}: no observations; missing={len(args.history)}')
                below_threshold = True
            for identifier, (passed, failed, durations, last_index, streak, last_passed) in sorted(history.items()):
                missing = len(args.history) - passed - failed
                rate = 100 * passed / (passed + failed)
                if args.min_success_percent is not None and rate < args.min_success_percent:
                    below_threshold = True
                if args.min_coverage_percent is not None and 100 * (passed + failed) / len(args.history) < args.min_coverage_percent:
                    below_threshold = True
                median, maximum = duration_summary(durations)
                p95 = sorted(durations)[(95 * len(durations) + 99) // 100 - 1]
                latest = 'missing' if last_index != len(args.history) - 1 else ('pass' if last_passed else 'fail')
                if latest == 'missing':
                    streak = 0
                lines.append(f'{identifier}: passed={passed} failed={failed} missing={missing} success_rate={rate:.2f}% '
                      f'durations={len(durations)} median_ms={median} maximum_ms={maximum} p95_ms={p95} '
                      f'latest={latest} consecutive_failures={streak}')
            if args.history_html:
                print('<!doctype html><html lang="en"><head><meta charset="utf-8">'
                      '<title>APIProbe history summary</title></head><body><main>'
                      '<h1>APIProbe history summary</h1>')
                print(f'<p>History exit code: {1 if below_threshold else 0}</p><ul>')
                for line in lines:
                    print(f'<li>{html.escape(line)}</li>')
                print('</ul></main></body></html>')
            else:
                for line in lines:
                    print(line)
            return 1 if below_threshold else 0
        except (OSError, ValueError, UnicodeError, RecursionError, OverflowError):
            print('Could not read valid identified reports', file=sys.stderr)
            return 2
    if not args.collection:
        parser.error('a collection or report path is required')
    if args.latency_increase_ms is not None and (not args.compare_reports or not math.isfinite(args.latency_increase_ms) or args.latency_increase_ms < 0):
        parser.error('--latency-increase-ms requires --compare-reports and a finite non-negative value')
    if bool(args.current_report) != args.compare_reports:
        parser.error('--compare-reports requires exactly two report paths')
    try:
        with open(args.collection, encoding='utf-8') as source:
            collection = json.load(source, object_pairs_hook=unique_object)
        if args.compare_reports:
            validate_report(collection)
            with open(args.current_report, encoding='utf-8') as source:
                current = json.load(source, object_pairs_hook=unique_object)
            validate_report(current)
            if len(collection['results']) != len(current['results']):
                raise ValueError('Incompatible reports')
            old_rows, new_rows = collection['results'], current['results']
            old_identified, new_identified = 'id' in old_rows[0], 'id' in new_rows[0]
            if old_identified != new_identified:
                raise ValueError('Incompatible reports')
            if old_identified:
                old_by_id = {row['id']: row for row in old_rows}
                if set(old_by_id) != {row['id'] for row in new_rows}:
                    raise ValueError('Incompatible reports')
                pairs = ((old_by_id[row['id']], row) for row in new_rows)
            else:
                pairs = zip(old_rows, new_rows)
            pairs = list(pairs)
            regressions = [new['request'] for old, new in pairs if old['passed'] and not new['passed']]
            latency = [new['request'] for old, new in pairs
                       if args.latency_increase_ms is not None
                       and new['elapsed_ms'] - old['elapsed_ms'] > args.latency_increase_ms]
            print('Regressions: ' + (', '.join(map(str, regressions)) if regressions else 'none'))
            if args.latency_increase_ms is not None:
                print('Latency increases: ' + (', '.join(map(str, latency)) if latency else 'none'))
            return 1 if regressions or latency else 0
        if args.html_from_json or args.junit_from_json:
            validate_report(collection)
            if args.html_from_json:
                render_html(collection)
            else:
                render_junit(collection)
            return 0 if collection['passed'] else 1
        if not isinstance(collection, dict) or not isinstance(collection.get('requests'), list) or not collection['requests']:
            raise ValueError('Invalid collection')
        ids = [item.get('id') for item in collection['requests'] if isinstance(item, dict) and 'id' in item]
        if ids and (len(ids) != len(collection['requests']) or any(not valid_id(value) for value in ids) or len(set(ids)) != len(ids)):
            raise ValueError('Invalid request identifiers')
    except (OSError, ValueError, UnicodeError, RecursionError, OverflowError):
        print('Could not read a valid collection', file=sys.stderr)
        return 2
    passed = True
    results = []
    for index, item in enumerate(collection['requests'], 1):
        start = time.monotonic()
        budget = item.get('max_elapsed_ms') if isinstance(item, dict) else None
        if not isinstance(item, dict):
            ok, message = False, 'Invalid request'
        elif 'max_elapsed_ms' in item and not valid_budget(budget):
            ok, message = False, 'Invalid request'
        else:
            ok, message = (run_item(item, validate_only=True, check_env=args.check_env)
                           if args.validate or args.check_env else run_item(item))
        elapsed_ms = round((time.monotonic() - start) * 1000, 3)
        if ok and not (args.validate or args.check_env) and budget is not None and elapsed_ms > budget:
            ok, message = False, 'Elapsed time budget exceeded'
        if args.json or args.html:
            row = {'request': index, 'passed': ok, 'message': message, 'elapsed_ms': elapsed_ms}
            if isinstance(item, dict) and 'id' in item:
                row['id'] = item['id']
            results.append(row)
        else:
            print(f'Request {index}: {"PASS" if ok else "FAIL"} - {message}')
        passed = passed and ok
    if args.json:
        print(json.dumps({'passed': passed, 'results': results}))
    elif args.html:
        render_html({'passed': passed, 'results': results})
    return 0 if passed else 1


if __name__ == '__main__':
    sys.exit(main())
