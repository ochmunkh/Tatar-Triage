#!/usr/bin/env python3
"""Tests for .github/scripts/check_precision.py (the clean-host precision gate)."""
import json, os, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
GATE = os.path.join(HERE, '..', '.github', 'scripts', 'check_precision.py')
ok = bad = 0
def check(name, cond, extra=''):
    global ok, bad
    if cond: ok += 1; print('  ok   ' + name)
    else: bad += 1; print('  FAIL %s %s' % (name, extra))
d = tempfile.mkdtemp()
def f(rid, sev='Review', sup=False, i=[0]):
    i[0] += 1
    return {'id': 'TTR-F-%03d' % i[0], 'ruleId': rid, 'severity': sev, 'suppressed': sup, 'message': 'm'}
def run(findings, *args, base=None):
    p = os.path.join(d, 'findings.json'); json.dump({'version': '1.19.0', 'findings': findings}, open(p, 'w'))
    b = os.path.join(d, 'base.json')
    json.dump(base if base is not None else {'hosts': {'h': {'allowHigh': ['WIN-RMM-USER-PATH'], 'max': {'WIN-OBF-PATTERN': 3, 'WIN-RMM-USER-PATH': 1}}}}, open(b, 'w'))
    env = dict(os.environ); env.pop('GITHUB_STEP_SUMMARY', None)
    return subprocess.run([sys.executable, '-I', GATE, '--baseline', b, p] + list(args), capture_output=True, text=True, env=env)
r = run([f('WIN-OBF-PATTERN'), f('WIN-OBF-PATTERN')], '--host', 'h')
check('within the ceiling passes', r.returncode == 0, r.stdout)
r = run([f('WIN-OBF-PATTERN')] * 4, '--host', 'h')
check('over the ceiling fails and names the rule', r.returncode == 1 and 'WIN-OBF-PATTERN fires 4' in r.stdout, r.stdout)
r = run([f('WIN-UA-RUNMRU')], '--host', 'h')
check('a rule not in the baseline fails as NEW', r.returncode == 1 and 'WIN-UA-RUNMRU' in r.stdout and 'NEW' in r.stdout, r.stdout)
r = run([f('WIN-OBF-PATTERN', 'High')], '--host', 'h')
check('a High the baseline does not allow fails', r.returncode == 1 and 'raises 1 High' in r.stdout, r.stdout)
r = run([f('WIN-RMM-USER-PATH', 'High')], '--host', 'h')
check('an allowed High passes', r.returncode == 0, r.stdout)
r = run([f('WIN-UA-RUNMRU', sup=True), f('WIN-OBF-PATTERN')], '--host', 'h')
check('suppressed findings are not counted', r.returncode == 0, r.stdout)
r = run([{'id': 'TTR-F-001', 'severity': 'Review', 'message': 'm'}], '--host', 'h')
check('a finding without ruleId fails', r.returncode == 1 and 'no ruleId' in r.stdout, r.stdout)
# one rule quieter, another noisier, total unchanged: still caught
r = run([f('WIN-OBF-PATTERN')] + [f('WIN-RMM-USER-PATH')] * 2, '--host', 'h')
check('a noisier rule cannot hide behind a quieter one', r.returncode == 1 and 'WIN-RMM-USER-PATH fires 2' in r.stdout, r.stdout)
r = run([f('WIN-OBF-PATTERN')], '--host', 'other')
check('an unrecorded host exits 3', r.returncode == 3, r.stdout)
r = run([f('WIN-OBF-PATTERN')], '--host', 'other', '--allow-unrecorded')
check('--allow-unrecorded passes with a warning', r.returncode == 0 and '::warning::' in r.stdout, r.stdout)
r = run([f('WIN-OBF-PATTERN')] * 6 + [f('WIN-RMM-USER-PATH', 'High')], '--host', 'new', '--record')
j = json.loads(r.stdout)['new']
check('--record proposes ceilings and the allowed Highs', j['max'] == {'WIN-OBF-PATTERN': 9, 'WIN-RMM-USER-PATH': 3} and j['allowHigh'] == ['WIN-RMM-USER-PATH'], j)
os.makedirs(os.path.join(d, 'ev', 'HOST_1'))
json.dump({'findings': [f('WIN-OBF-PATTERN')]}, open(os.path.join(d, 'ev', 'HOST_1', 'findings.json'), 'w'))
b = os.path.join(d, 'base.json')
r = subprocess.run([sys.executable, '-I', GATE, '--baseline', b, '--host', 'h', os.path.join(d, 'ev')], capture_output=True, text=True)
check('an evidence folder is accepted', r.returncode == 0, r.stdout + r.stderr)
r = subprocess.run([sys.executable, '-I', GATE, '--baseline', b, '--host', 'h', os.path.join(d, 'nope')], capture_output=True, text=True)
check('a missing path is exit 2', r.returncode == 2)
print('RESULT  passed: %d  failed: %d' % (ok, bad))
sys.exit(1 if bad else 0)
