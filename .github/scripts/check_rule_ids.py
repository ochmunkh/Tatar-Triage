#!/usr/bin/env python3
"""Fail if the collectors and schema/rules.json disagree about ruleIds.

A ruleId names the check that raised a finding and does not change when the
message wording does. Allowlist rules, tools/tatar-diff.py and the precision
gate key on it, so it has to be stable, unique and complete:

  * every Add-Finding call in Tatar.ps1 passes -RuleId, and every add_finding
    call in linux/tatar-linux.sh is prefixed with RULE_ID=;
  * every id the collectors can emit is listed in schema/rules.json, and every
    listed id is emitted somewhere: neither side can drift ahead of the other;
  * ids are unique, match the pattern both schemas declare, carry the prefix
    of their edition (WIN-, LNX-), and each entry has a severity and a title.

The collectors refuse a malformed id at run time; this check is what keeps an
id nobody listed, or a call that passes none, from reaching a release.

Usage:  python3 .github/scripts/check_rule_ids.py [repo_root]
Exit:   0 = consistent, 1 = a mismatch was found.
"""
import json
import os
import re
import sys

ROOT = sys.argv[1] if len(sys.argv) > 1 else '.'
PATTERN = r'^(WIN|LNX)-[A-Z0-9]+(-[A-Z0-9]+)*$'
errors = []


def read(rel):
    with open(os.path.join(ROOT, rel), encoding='utf-8') as f:
        return f.read()


def code_lines(text, comment):
    for n, line in enumerate(text.split('\n'), 1):
        if line.lstrip().startswith(comment):
            continue
        yield n, line


# --- Windows -----------------------------------------------------------------
ps1 = read('Tatar.ps1')
win_ids = set()
for n, line in code_lines(ps1, '#'):
    if 'Add-Finding ' in line and 'function Add-Finding' not in line:
        if '-RuleId ' not in line:
            errors.append('Tatar.ps1:%d: Add-Finding without -RuleId' % n)
    win_ids.update(re.findall(r"'(WIN-[A-Z0-9]+(?:-[A-Z0-9]+)*)'", line))

# --- Linux -------------------------------------------------------------------
sh = read('linux/tatar-linux.sh')
lnx_ids = set()
for n, line in code_lines(sh, '#'):
    if re.search(r'(^|[\s;&|(])add_finding\s+"', line):
        if not re.search(r'RULE_ID=LNX-[A-Z0-9-]+\s+add_finding\s', line):
            errors.append('linux/tatar-linux.sh:%d: add_finding without RULE_ID=' % n)
    lnx_ids.update(re.findall(r'(?:(?<=\\t)|(?<![A-Za-z0-9_-]))(LNX-[A-Z0-9]+(?:-[A-Z0-9]+)*)', line))

# --- registry ----------------------------------------------------------------
reg = json.loads(read('schema/rules.json'))
seen = {}
for r in reg.get('rules', []):
    rid = r.get('id', '')
    if rid in seen:
        errors.append('schema/rules.json: duplicate id %s' % rid)
    seen[rid] = r
    if not re.match(PATTERN, rid):
        errors.append('schema/rules.json: %r does not match %s' % (rid, PATTERN))
    want = {'WIN': 'windows', 'LNX': 'linux'}.get(rid.split('-')[0])
    if r.get('edition') != want:
        errors.append('schema/rules.json: %s has edition %r, expected %r' % (rid, r.get('edition'), want))
    if r.get('severity') not in ('High', 'Review', 'varies'):
        errors.append('schema/rules.json: %s has severity %r' % (rid, r.get('severity')))
    if not str(r.get('title', '')).strip():
        errors.append('schema/rules.json: %s has no title' % rid)

for edition, ids in (('windows', win_ids), ('linux', lnx_ids)):
    listed = {k for k, v in seen.items() if v.get('edition') == edition}
    for rid in sorted(ids - listed):
        errors.append('%s emits %s, which schema/rules.json does not list' % (edition, rid))
    for rid in sorted(listed - ids):
        errors.append('schema/rules.json lists %s, which the %s collector never emits' % (rid, edition))

# --- chain rules name real rules ---------------------------------------------
# A chain rule (COR-04 and after) raises one finding because another fired. A
# ruleId in its Trigger or Raise list that no collector emits makes that half
# of the chain silently never fire, so every name there must be a listed id.
chain = re.search(r"\$script:ChainRules\s*=\s*@\((.*?)\n\)", read('Tatar.ps1'), re.S)
if not chain:
    errors.append('Tatar.ps1: could not read $script:ChainRules')
else:
    for m in re.finditer(r"Id\s*=\s*'(COR-\d+)'.*?Trigger\s*=\s*@\(([^)]*)\).*?Raise\s*=\s*@\(([^)]*)\)", chain.group(1), re.S):
        for side, body in (('Trigger', m.group(2)), ('Raise', m.group(3))):
            names = re.findall(r"'([^']+)'", body)
            if not names:
                errors.append('Tatar.ps1: %s has an empty %s list' % (m.group(1), side))
            for rid in names:
                if rid not in seen:
                    errors.append('Tatar.ps1: %s %s names %s, which schema/rules.json does not list' % (m.group(1), side, rid))

# --- schemas declare the same pattern ----------------------------------------
for rel in ('schema/findings.schema.json', 'schema/summary.schema.json'):
    s = json.loads(read(rel))
    prop = s['properties']['findings']['items']['properties'].get('ruleId')
    if not prop or prop.get('pattern') != PATTERN:
        errors.append('%s: findings[].ruleId missing or its pattern is not %s' % (rel, PATTERN))
    if reg.get('schemaVersion') not in s['properties']['schemaVersion']['enum']:
        errors.append('%s: schemaVersion enum lacks %s' % (rel, reg.get('schemaVersion')))

if errors:
    for e in errors:
        print('FAIL  ' + e)
    print('rule ids: %d problem(s)' % len(errors))
    sys.exit(1)
print('rule ids: ok (%d Windows, %d Linux, all listed in schema/rules.json)' % (len(win_ids), len(lnx_ids)))
