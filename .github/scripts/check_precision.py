#!/usr/bin/env python3
"""Precision gate: what does a CLEAN host raise, per ruleId?

A detection rule is only as good as its silence on a machine nobody attacked.
This gate reads the findings of a run on a known-clean host and compares them,
rule by rule, with tests/fixtures/precision-baseline.json:

  * a High finding whose ruleId the baseline does not allow on that host fails
    (a clean host must not raise an unexplained High);
  * a ruleId that fires but is not in the host's baseline fails: a new or
    changed rule that is noisy on a clean machine is named the first time it
    happens, instead of after a release;
  * a ruleId that fires more often than its recorded ceiling fails, and the
    rule is named. Counts are per rule, so one rule that got noisier cannot
    hide behind another that got quieter while the total stays the same.

A rule that fires LESS often, or not at all, passes: the gate measures noise,
not coverage (coverage is what docs/VALIDATION.md and the lab stand-ins are for).

The baseline stores only ruleIds, severities and counts - no message, path or
host name - so a corpus can be recorded on any machine without putting
personal data in the repository.

Usage:
  check_precision.py --host NAME [--baseline FILE] [--allow-unrecorded] [--record] RUN
    RUN   an evidence folder, a findings.json or a summary.json
  --record            print the baseline entry for this run (ceiling = count + max(2, count/2))
  --allow-unrecorded  a host with no baseline entry passes with a warning (first run of a new runner)
Exit: 0 = within the baseline, 1 = a rule is over it, 2 = unreadable input, 3 = host not recorded.
"""
import argparse
import json
import os
import sys
from collections import Counter

DEFAULT_BASELINE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..',
                                'tests', 'fixtures', 'precision-baseline.json')


def load_findings(path):
    if os.path.isdir(path):
        cands = []
        for root, _dirs, files in os.walk(path):
            if 'findings.json' in files:
                cands.append(os.path.join(root, 'findings.json'))
        if len(cands) != 1:
            raise ValueError('%s: expected one findings.json below it, found %d' % (path, len(cands)))
        path = cands[0]
    with open(path, encoding='utf-8-sig') as fh:
        doc = json.load(fh)
    f = doc.get('findings')
    if not isinstance(f, list):
        raise ValueError('%s: no findings array' % path)
    if not doc.get('version'):
        # findings.json does not carry the tool version; summary.json beside it does
        try:
            with open(os.path.join(os.path.dirname(path), 'summary.json'), encoding='utf-8-sig') as fh:
                doc['version'] = json.load(fh).get('version', '')
        except (OSError, ValueError):
            pass
    return doc, f


def ceiling(n):
    return n + max(2, n // 2)


def main(argv=None):
    ap = argparse.ArgumentParser(description='Compare a clean-host run with the precision baseline, per ruleId.')
    ap.add_argument('run')
    ap.add_argument('--host', required=True)
    ap.add_argument('--baseline', default=DEFAULT_BASELINE)
    ap.add_argument('--allow-unrecorded', action='store_true')
    ap.add_argument('--record', action='store_true')
    o = ap.parse_args(argv)
    try:
        doc, findings = load_findings(o.run)
        with open(o.baseline, encoding='utf-8') as fh:
            base = json.load(fh)
    except (OSError, ValueError) as e:
        print('check_precision: %s' % e, file=sys.stderr)
        return 2

    active = [x for x in findings if isinstance(x, dict) and not x.get('suppressed')]
    missing = [str(x.get('id')) for x in active if not x.get('ruleId')]
    counts = Counter(x.get('ruleId') for x in active if x.get('ruleId'))
    highs = Counter(x.get('ruleId') for x in active if x.get('ruleId') and x.get('severity') == 'High')

    if o.record:
        entry = {'version': doc.get('version', ''), 'allowHigh': sorted(highs),
                 'max': {k: ceiling(v) for k, v in sorted(counts.items())}}
        print(json.dumps({o.host: entry}, indent=2))
        return 0

    rows, errors = [], []
    host = base.get('hosts', {}).get(o.host)
    if missing:
        errors.append('%d finding(s) carry no ruleId (a collector older than 1.19.0?): %s' % (len(missing), ', '.join(missing[:5])))
    if host is None:
        for k, v in sorted(counts.items()):
            rows.append((k, v, '-', 'unrecorded'))
        status = 'unrecorded'
    else:
        mx = host.get('max', {})
        allow_high = set(host.get('allowHigh', []))
        for k, v in sorted(counts.items()):
            verdict = 'ok'
            if k not in mx:
                verdict = 'NEW'
                errors.append('%s fires %d time(s) on the clean host %s but is not in its baseline' % (k, v, o.host))
            elif v > mx[k]:
                verdict = 'OVER'
                errors.append('%s fires %d time(s) on %s, above its ceiling of %d' % (k, v, o.host, mx[k]))
            if highs.get(k) and k not in allow_high:
                verdict = 'HIGH'
                errors.append('%s raises %d High finding(s) on the clean host %s' % (k, highs[k], o.host))
            rows.append((k, v, mx.get(k, '-'), verdict))
        status = 'checked'

    lines = ['Precision gate: host %s, %d active finding(s), %d rule(s)' % (o.host, len(active), len(counts)),
             '', '| ruleId | count | ceiling | verdict |', '|---|---:|---:|---|']
    lines += ['| %s | %s | %s | %s |' % r for r in rows] or ['| (none) | 0 | - | ok |']
    print('\n'.join(lines))
    summ = os.environ.get('GITHUB_STEP_SUMMARY')
    if summ:
        try:
            with open(summ, 'a', encoding='utf-8') as fh:
                fh.write('\n'.join(lines) + '\n\n')
        except OSError:
            pass

    for e in errors:
        print('FAIL  ' + e)
    if errors:
        return 1
    if status == 'unrecorded':
        msg = 'host %s has no baseline entry; record it with --record and add it to %s' % (o.host, os.path.basename(o.baseline))
        if o.allow_unrecorded:
            print('::warning::' + msg)
            return 0
        print('FAIL  ' + msg)
        return 3
    print('OK: every rule is within the baseline of %s' % o.host)
    return 0


if __name__ == '__main__':
    sys.exit(main())
