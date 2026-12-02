"""Reconcile the archived inventory with nextest JUnit and the fixture launcher's receipt."""
import json
import xml.etree.ElementTree as ET


def planned_entries(batch):
    return [dict(binary=test['binary'], name=test['name'], status='not-run') for test in batch['tests']]


def record_junit(path, entries):
    """Only persist identities and verdicts. Test output can contain fixture credentials."""
    expected = {(entry['binary'], entry['name']): entry for entry in entries}
    seen = set()
    try:
        root = ET.parse(path).getroot()
        if root.tag != 'testsuites':
            raise ValueError('unexpected JUnit root')
        for suite in root.findall('testsuite'):
            for case in suite.findall('testcase'):
                # ref: nextest 0.9.137 reporter/aggregator/junit.rs, TestFinished.
                key = (case.get('classname'), case.get('name'))
                if key not in expected or key in seen or key[0] != suite.get('name'):
                    raise ValueError('unexpected or duplicate JUnit entry')
                seen.add(key)
                if case.find('skipped') is not None:
                    verdict = 'not-run'
                elif case.find('failure') is not None or case.find('error') is not None:
                    verdict = 'failed'
                else:
                    verdict = 'passed'
                expected[key]['status'] = verdict
    except (ET.ParseError, OSError, ValueError):
        return 'missing-or-invalid'
    if seen != expected.keys():
        return 'incomplete'
    return None


def fixture_receipt(path):
    value = json.loads(path.read_text())
    if (not isinstance(value, dict) or set(value) != {'preparation', 'execution_error', 'child_exit', 'cleanup'}
            or value['cleanup'] not in ('success', 'failed', 'timeout')):
        raise ValueError('invalid launcher receipt')
    preparation, error, code = value['preparation'], value['execution_error'], value['child_exit']
    if preparation == 'ready' and error is None and type(code) is int and code >= 0:
        return value
    if code is None and (preparation, error) in (('failed', 'fixture-startup-error'), ('ready', 'child-execution-error')):
        return value
    raise ValueError('inconsistent launcher receipt')


def batch_passed(batch, outcome):
    if (outcome['archive'] != batch['archive'] or outcome['role'] != batch['role']
            or type(outcome['exit']) is not int or outcome['exit'] != 0
            or outcome.get('receipt_error') or outcome.get('junit_error')):
        return False
    fixture = outcome['fixture']
    if batch['launcher']:
        if fixture != dict(preparation='ready', execution_error=None, child_exit=0, cleanup='success'):
            return False
    elif fixture is not None:
        return False
    return outcome['entries'] == [dict(binary=t['binary'], name=t['name'], status='passed') for t in batch['tests']]
