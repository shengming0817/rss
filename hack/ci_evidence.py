"""Reconcile the archived inventory with nextest JUnit and the fixture launcher's receipt."""
import json
import xml.etree.ElementTree as ET


def planned_entries(batch):
    return [dict(binary=test['binary'], name=test['name'], status='not-run') for test in batch['tests']]


def record_junit(path, entries):
    """Only persist identities and verdicts. Test output can contain fixture credentials."""
    expected = {(entry['binary'], entry['name']): entry for entry in entries}
    verdicts = {}
    try:
        root = ET.parse(path).getroot()
        if root.tag != 'testsuites':
            raise ValueError('unexpected JUnit root')
        for suite in root.findall('testsuite'):
            for case in suite.findall('testcase'):
                # ref: nextest 0.9.137 reporter/aggregator/junit.rs, TestFinished.
                key = (case.get('classname'), case.get('name'))
                if key not in expected or key in verdicts or key[0] != suite.get('name'):
                    raise ValueError('unexpected or duplicate JUnit entry')
                if case.find('skipped') is not None:
                    verdict = 'not-run'
                elif (error := case.find('error')) is not None and error.get('type') == 'execution failure':
                    verdict = 'execution-error'
                elif case.find('failure') is not None or case.find('error') is not None:
                    verdict = 'failed'
                else:
                    verdict = 'passed'
                verdicts[key] = verdict
    except (ET.ParseError, OSError, ValueError):
        return 'missing-or-invalid'
    for key, verdict in verdicts.items():
        expected[key]['status'] = verdict
    if verdicts.keys() != expected.keys():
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


def reconcile(batch, outcome, receipt, report):
    if batch['launcher']:
        try:
            outcome['fixture'] = fixture_receipt(receipt)
        except (OSError, ValueError):
            outcome['receipt_error'] = 'missing-or-invalid'
    if outcome['fixture'] and outcome['fixture']['preparation'] == 'failed':
        return
    for entry in outcome['entries']:
        entry['status'] = 'unconfirmed'
    outcome['junit_error'] = record_junit(report, outcome['entries'])


def batch_passed(batch, outcome):
    if (outcome['archive'] != batch['archive'] or outcome['role'] != batch['role']
            or type(outcome['exit']) is not int or outcome['exit'] != 0
            or outcome.get('receipt_error') or outcome.get('junit_error')):
        return False
    fixture = outcome['fixture']
    if batch['launcher']:
        if not isinstance(fixture, dict) or type(fixture.get('child_exit')) is not int:
            return False
        if fixture != dict(preparation='ready', execution_error=None, child_exit=0, cleanup='success'):
            return False
    elif fixture is not None:
        return False
    return outcome['entries'] == [dict(binary=t['binary'], name=t['name'], status='passed') for t in batch['tests']]
