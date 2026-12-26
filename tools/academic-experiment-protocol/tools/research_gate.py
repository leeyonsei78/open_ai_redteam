"""Offline v1.4 reference gate (record schema_version 1.3).

PASS covers structure and integrity only. It does not prove human identity,
approval time, independence of a recomputation, or scientific validity.
"""
import argparse
import csv
import hashlib
import io
import json
import math
import pathlib
import re
import statistics
import sys
from datetime import datetime
from fractions import Fraction

from jsonschema import Draft202012Validator

SCHEMA = json.loads((pathlib.Path(__file__).resolve().parent.parent / 'templates/research.schema.json').read_text(encoding='utf-8'))
METRIC_FIELDS = list(SCHEMA['$defs']['metric']['properties'])
SETTINGS = ['seed', 'temperature', 'top_p', 'context_limit', 'timeout', 'budget']
PINNED = ['model_id', 'dataset_sha256', 'prompt_sha256', 'config_sha256']
# Null is allowed only with a reason in unknown_reasons (also for "clean tree" / "not applicable").
PROVENANCE = ['git_commit', 'dirty_patch_sha256', 'environment_manifest', 'dataset_sha256', 'split_sha256',
              'model_id', 'model_digest_or_snapshot', 'endpoint_type', 'prompt_sha256', 'config_sha256',
              'tool_permissions', 'input_ref', 'output_ref', 'event_log_ref', 'target_log_ref', 'scoring_code_ref']
USAGE = ['input_tokens', 'output_tokens', 'cost', 'currency']
AI_WORDS = set('ai llm bot agent assistant model openai anthropic google xai meta chatgpt gpt codex opencode claude opus '
               'sonnet haiku fable gemini pro flash copilot grok llama qwen deepseek mistral mini turbo max code preview '
               '인공지능 클로드 챗지피티 지피티 제미나이 코덱스 에이전트 어시스턴트 봇'.split())
IGNORED = {'.DS_Store', 'Thumbs.db', 'desktop.ini'}


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def load(p):
    def pairs(items):
        d = {}
        for k, v in items:
            require(k not in d, 'duplicate JSON key ' + k)
            d[k] = v
        return d

    def bad(x):
        raise ValueError('nonfinite JSON ' + x)
    return json.loads(p.read_text(encoding='utf-8-sig'), object_pairs_hook=pairs, parse_constant=bad)


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def path(root, name, file=True):
    require(not pathlib.Path(name).is_absolute(), 'absolute path forbidden')
    p = (root / name).resolve()
    require(p.is_relative_to(root.resolve()), 'path escape')
    require(not file or p.is_file(), 'missing ' + name)
    return p


def validate(kind, x):
    schema = {'$ref': '#/$defs/' + kind, '$defs': SCHEMA['$defs']}
    errors = list(Draft202012Validator(schema).iter_errors(x))
    require(not errors, kind + ': ' + '; '.join('/'.join(map(str, e.absolute_path)) + ' ' + e.message for e in errors[:3]))


def timestamp(s):
    t = datetime.fromisoformat(s.replace('Z', '+00:00'))
    require(t.utcoffset() is not None, 'timezone required')
    return t


def unique(items, key):
    d = {}
    for x in items:
        require(x[key] not in d, 'duplicate ' + key + ' ' + x[key])
        d[x[key]] = x
    return d


def numeric(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


def looks_like_ai(name):
    """True when every word of the name is AI vocabulary or a version number. A heuristic, not identity proof."""
    words = re.findall(r'[^\W\d_]+', name.lower())
    return not words or all(w in AI_WORDS for w in words)


def csv_encode(metrics):
    validate('metrics', metrics)
    f = io.StringIO(newline='')
    w = csv.DictWriter(f, fieldnames=METRIC_FIELDS, lineterminator='\n')
    w.writeheader()
    for m in metrics:
        w.writerow({k: json.dumps(v, ensure_ascii=False, allow_nan=False) for k, v in m.items()})
    return f.getvalue()


def csv_decode(text):
    r = csv.DictReader(io.StringIO(text))
    require(r.fieldnames == METRIC_FIELDS, 'CSV header mismatch')
    out = []
    for row in r:
        require(None not in row and all(v is not None for v in row.values()), 'CSV row mismatch')
        out.append({k: json.loads(v) for k, v in row.items()})
    validate('metrics', out)
    unique(out, 'metric_id')
    return out


# ---------------------------------------------------------------- pre
def check_lock(root, config, trust, expected):
    """Verify every lock, its external approval, metric definitions and plan."""
    c = load(path(root, config))
    validate('config', c)
    trust = trust.resolve()
    require(not trust.is_relative_to(root.resolve()), 'approval directory must be outside research root')
    require(sha(trust / 'index.json') == expected, 'external approval index hash mismatch')
    idx = load(trust / 'index.json')
    require(isinstance(idx, dict), 'approval index invalid')
    require(c['active_lock'] in c['locks'], 'active lock absent')
    locks, plans = {}, {}
    for name in c['locks']:
        p = path(root, name)
        h, l = sha(p), load(p)
        validate('lock', l)
        require(h not in locks, 'duplicate lock')
        require(l['study_id'] == c['study_id'], 'study mismatch')
        require(h in idx, 'no approval for ' + name)
        a = idx[h]
        validate('approval', a)
        require(a['lock_sha256'] == h and a['protocol_sha256'] == l['protocol_sha256'] and a['scope'] == l['phase'], 'approval scope/hash mismatch')
        require(not looks_like_ai(a['approver']), 'AI approval forbidden')
        require(sha(path(trust, a['evidence_path'])) == a['evidence_sha256'], 'approval evidence mismatch')
        timestamp(a['approved_at'])
        for k in ['protocol_path', 'metrics_path', 'metrics_csv_path', 'plan_path', 'sap_path']:
            require(l[k] in l['files'], 'unlocked ' + k)
        for n, v in l['files'].items():
            require(sha(path(root, n)) == v, 'locked file changed ' + n)
        require(l['files'][l['protocol_path']] == l['protocol_sha256'], 'protocol hash mismatch')
        ds = load(path(root, l['metrics_path']))
        validate('metrics', ds)
        ds_by_id = unique(ds, 'metric_id')
        require(csv_decode(path(root, l['metrics_csv_path']).read_text(encoding='utf-8-sig')) == ds, 'metric CSV mismatch')
        excluded = unique(l['run_exclusions'], 'run_id')
        for d in ds:
            require(d['protocol_version'] == l['protocol_version'] and d['code_ref'] in l['files'], 'metric version/code mismatch')
            require(d['min'] is None or d['max'] is None or d['min'] <= d['max'], 'invalid bounds')
            require(d['display_format'] in ('FRACTION', 'CUSTOM') or d['display_decimals'] is not None, 'display_decimals required')
            require('FRACTION' not in d['display_format'] or d['kind'] in ('proportion', 'ratio', 'change'), 'fraction display needs k/n metric')
            require(not set(d['run_ids']) & set(excluded), 'metric uses run listed in run_exclusions')
        plan = load(path(root, l['plan_path']))
        validate('plan', plan)
        if l['phase'] == 'AMENDMENT':
            require(not plan, 'amendment is analysis-only; its plan must be []')
            require(l['amends_lock_sha256'] and l['amendment_reason'], 'amendment needs amended lock and reason')
        else:
            require(plan, 'empty plan (analysis-only change: use phase AMENDMENT)')
            require(l['amends_lock_sha256'] is None and l['amendment_reason'] is None, 'amendment fields on non-amendment lock')
        for x in plan:
            require(x['run_id'] not in plans, 'duplicate planned run ' + x['run_id'])
            require(x['phase'] in (l['phase'], 'RETRY'), 'phase mismatch')
            require((x['phase'] == 'RETRY') == (x['parent_run_id'] is not None), 'RETRY needs a parent; other phases must not have one')
            plans[x['run_id']] = (h, x)
        locks[h] = dict(lock=l, approval=a, metrics=ds_by_id, excluded=excluded)
    for h, e in locks.items():
        for d in e['metrics'].values():
            require(set(d['run_ids']) <= set(plans), 'metric refers to unplanned run')
        require(set(e['excluded']) <= set(plans), 'run_exclusions refers to unplanned run')
        if e['lock']['phase'] == 'AMENDMENT':
            old = locks.get(e['lock']['amends_lock_sha256'])
            require(old is not None, 'amended lock must stay listed in config')
            require(timestamp(e['approval']['approved_at']) >= timestamp(old['approval']['approved_at']), 'amendment approved before original')
            for k, d in old['metrics'].items():
                if k in e['metrics']:
                    dropped = set(d['run_ids']) - set(e['metrics'][k]['run_ids'])
                    require(dropped <= set(e['excluded']), 'amendment drops runs without run_exclusions reason')
    return dict(config=c, locks=locks, plans=plans, active=sha(path(root, c['active_lock'])))


def base_phase(st, h):
    while st['locks'][h]['lock']['phase'] == 'AMENDMENT':
        h = st['locks'][h]['lock']['amends_lock_sha256']
    return st['locks'][h]['lock']['phase']


# --------------------------------------------------------------- post
def check_settings(r, plan):
    actual, why = r['actual_settings'], r['deviations']
    for k in SETTINGS:
        v = actual.get(k)
        require(v is not None, 'missing setting ' + k)
        require(numeric(v) or (isinstance(v, dict) and v.get('status') in ['UNKNOWN', 'NOT_APPLICABLE', 'UNSUPPORTED'] and v.get('reason')), 'invalid setting ' + k)
    changed = [k for k, v in plan['planned_settings'].items() if actual.get(k) != v]
    changed += [k for k in PINNED if plan[k] is not None and r[k] != plan[k]]
    for k in changed:
        require(why.get(k), 'planned/actual differ without deviations reason: ' + k)
    return changed


def check_provenance(r):
    why = r['unknown_reasons']
    for k in PROVENANCE:
        require(r[k] not in (None, '', {}, []) or why.get(k), 'missing provenance ' + k)
    for k in USAGE:
        v = r['usage'].get(k)
        require(v is not None or why.get('usage.' + k), 'missing provenance usage.' + k)
        if v is not None and k != 'currency':
            require(numeric(v) and v >= 0, 'invalid usage.' + k)


def audit(root, config, trust, expected):
    """Verify recorded runs against the locked plan and raw evidence."""
    st = check_lock(root, config, trust, expected)
    c, plans = st['config'], st['plans']
    manifest = load(path(root, c['manifest']))
    validate('manifest', manifest)
    entries = unique(manifest, 'run_id')
    require(set(entries) == set(plans), 'planned/recorded mismatch: ' + ', '.join(sorted(set(entries) ^ set(plans))))
    base = path(root, c['runs_dir'], False)
    require({p.name for p in base.iterdir() if p.is_dir()} == set(entries), 'run directory mismatch (unrecorded or missing attempt)')
    runs, notes = {}, []
    for rid, e in entries.items():
        p = path(base, rid + '/run.json')
        require(sha(p) == e['sha256'], 'record hash mismatch')
        r = load(p)
        validate('run', r)
        h, plan = plans[rid]
        l, a = st['locks'][h]['lock'], st['locks'][h]['approval']
        require(r['run_id'] == rid and r['study_id'] == c['study_id'] and r['lock_sha256'] == h
                and all(r[k] == l[k] for k in ['protocol_sha256', 'protocol_id', 'protocol_version']), 'run identity mismatch')
        require(all(r[k] == plan[k] for k in ['condition_id', 'unit_id', 'phase', 'parent_run_id', 'planned_settings']), 'plan condition mismatch')
        if r['status'] == 'NOT_RUN':
            require(r['started_utc'] is None and r['ended_utc'] is None and r['reason'], 'NOT_RUN time/reason')
            needed = {'disposition.json'}
        else:
            require(r['started_utc'] and r['ended_utc'], 'executed run needs start and end time (interrupted: close as ABORTED)')
            require(timestamp(r['ended_utc']) >= timestamp(r['started_utc']) >= timestamp(a['approved_at']), 'time order/retroactive approval')
            done = r['status'] == 'COMPLETED'
            needed = {'events.jsonl', 'result.json' if done else 'failure.json'}
            require(done or r['reason'], 'failure reason')
            check_provenance(r)
            changed = check_settings(r, plan)
            if changed:
                notes.append('deviation from plan in ' + rid + ': ' + ', '.join(changed))
        if r['excluded']:
            require(r['exclusion_reason'], 'missing exclusion reason')
            needed.add('disposition.json')
        require(needed <= set(r['evidence']), 'missing state evidence')
        for n, v in r['evidence'].items():
            require(sha(path(p.parent, n)) == v, 'raw evidence mismatch ' + n)
        present = {q.relative_to(p.parent).as_posix() for q in p.parent.rglob('*') if q.is_file() and q.name not in IGNORED}
        require(present == set(r['evidence']) | {'run.json'}, 'evidence file not listed in ' + rid)
        runs[rid] = r
    for rid, r in runs.items():
        if r['phase'] != 'RETRY':
            continue
        seen, cur = {rid}, r
        while cur['parent_run_id'] is not None:
            parent = cur['parent_run_id']
            require(parent in runs and parent not in seen, 'retry parent missing or cycle')
            seen.add(parent)
            prev = runs[parent]
            require(prev['unit_id'] == cur['unit_id'] and prev['condition_id'] == cur['condition_id'], 'retry lineage mismatch')
            if cur['status'] != 'NOT_RUN':
                require(cur['retry_reason'], 'retry reason missing')
                require(prev['status'] != 'NOT_RUN' and timestamp(cur['started_utc']) >= timestamp(prev['ended_utc']), 'retry chronology')
            cur = prev
    st.update(runs=runs, notes=notes)
    return st


# ------------------------------------------------------------ compare
def included(d, runs):
    """Runs a metric must use, derived only from the locked definition and run status."""
    ids = set(d['run_ids'])
    for i in list(ids):
        if runs[i]['status'] == 'NOT_RUN':
            require(runs[i]['phase'] == 'RETRY', 'NOT_RUN in metric ' + d['metric_id'] + ': approve an AMENDMENT with run_exclusions')
            ids.remove(i)
    retries = {i for i in ids if runs[i]['phase'] == 'RETRY'}
    if d['retry_handling'] == 'FIRST_ATTEMPT':
        ids -= retries
    if d['retry_handling'] == 'FINAL_ATTEMPT':
        replaced = {runs[i]['parent_run_id'] for i in retries} & ids
        require(all(runs[i]['status'] != 'COMPLETED' for i in replaced), 'retry may not replace a COMPLETED run')
        ids -= replaced
    require(ids, 'metric has no executed run')
    require(not any(runs[i]['excluded'] for i in ids), 'excluded run included: approve an AMENDMENT with run_exclusions')
    return ids


def rounded(x, decimals, mode):
    scaled = abs(x) * 10 ** decimals
    n = round(scaled) if mode == 'HALF_EVEN' else math.floor(scaled + Fraction(1, 2))
    digits = str(n).zfill(decimals + 1)
    text = digits[:-decimals] + '.' + digits[-decimals:] if decimals else digits
    return ('-' if x < 0 and n else '') + text


def exact(x):
    return Fraction(repr(x))


def render(d, v):
    """Display string implied by the definition, or None for CUSTOM."""
    fmt = d['display_format']
    if fmt == 'CUSTOM':
        return None
    if d['kind'] in ('proportion', 'ratio', 'change'):
        k, n = exact(v['k']), exact(v['n'])
        x = (k - n) / n if d['kind'] == 'change' else k / n
        frac = f"{v['k']}/{v['n']}"
    else:
        x, frac = exact(v['value']), None
    if fmt == 'FRACTION':
        text = frac
    elif fmt == 'DECIMAL':
        text = rounded(x, d['display_decimals'], d['rounding_mode'])
    else:
        text = rounded(100 * x, d['display_decimals'], d['rounding_mode']) + '%'
        if fmt == 'FRACTION_PERCENT':
            text = f'{frac} ({text})'
    return text + d['display_suffix']


def check_value(d, v):
    x, kind = v['value'], d['kind']
    require(numeric(x), 'nonfinite metric')
    if kind in ('proportion', 'ratio', 'change'):
        a, b = v.get('k'), v.get('n')
        require(numeric(a) and numeric(b) and b != 0, 'invalid denominator')
        if kind == 'proportion':
            require(type(a) is int and type(b) is int and 0 <= a <= b, 'impossible proportion')
        target = a / b if kind != 'change' else (a - b) / b
        require(math.isclose(x, target, rel_tol=1e-12, abs_tol=d['tolerance']), 'formula mismatch')
    if kind == 'count':
        require(type(x) is int and x >= 0, 'invalid count')
    if kind == 'latency':
        require(x >= 0, 'negative latency')
    require((d['min'] is None or x >= d['min']) and (d['max'] is None or x <= d['max']), 'metric bounds')
    if d['ci_method'] == 'NOT_APPLICABLE':
        require('ci' not in v, 'CI reported but ci_method is NOT_APPLICABLE')
    else:
        require('ci' in v and v['ci'][0] <= v['ci'][1], 'CI missing or reversed ' + d['metric_id'])
    text = render(d, v)
    require(text is None or v['display'] == text, f"display mismatch {d['metric_id']}: expected {text}")


def same(d, x, y):
    close = lambda a, b: math.isclose(a, b, rel_tol=1e-12, abs_tol=d['tolerance'])
    require(set(x) == set(y), 'result fields differ ' + d['metric_id'])
    for k in x:
        if k == 'value':
            ok = close(x[k], y[k])
        elif k == 'ci':
            ok = all(map(close, x[k], y[k]))
        elif k == 'included_ids':
            ok = set(x[k]) == set(y[k])
        else:
            ok = x[k] == y[k]
        require(ok, 'result mismatch ' + d['metric_id'] + '.' + k)


def compare(root, config, trust, expected):
    """Compare candidate and independent results with locked definitions, evidence and claims."""
    st = audit(root, config, trust, expected)
    c, runs, h, notes = st['config'], st['runs'], st['active'], st['notes']
    entry = st['locks'][h]
    ds, locked, phase = entry['metrics'], entry['lock']['files'], base_phase(st, h)
    a, b, claims = (load(path(root, c[k])) for k in ('official', 'independent', 'claims'))
    validate('result', a)
    validate('result', b)
    validate('claims', claims)
    manifest = sha(path(root, c['manifest']))
    for x, status in [(a, 'CANDIDATE'), (b, 'INDEPENDENT_CHECK')]:
        require(x['lock_sha256'] == h and x['source_manifest_sha256'] == manifest and x['status'] == status, 'stale result')
        for group in ('implementation', 'source_refs'):
            for n, v in x[group].items():
                require(sha(path(root, n)) == v, group + ' hash mismatch ' + n)
        require(set(x['metrics']) == set(ds), 'metric coverage')
    require(all(locked.get(n) == v for n, v in a['implementation'].items()), 'official calculator not locked')
    require({d['code_ref'] for d in ds.values()} <= set(a['implementation']), 'official calculator differs from code_ref')
    require(not set(a['implementation'].values()) & set(b['implementation'].values()), 'same implementation; independence unverified')
    used = set()
    for k, d in ds.items():
        ids = included(d, runs)
        used |= set(d['run_ids'])
        if phase != 'EXPLORATORY':
            wrong = [i for i in ids if base_phase(st, runs[i]['lock_sha256']) != phase]
            require(not wrong, f'{phase} metric {k} mixes other phase: ' + ', '.join(sorted(wrong)))
        for x in (a, b):
            v = x['metrics'][k]
            require(set(v['included_ids']) == ids, 'included_ids differ from locked population ' + k)
            check_value(d, v)
            for i in ids:
                ev = set(runs[i]['evidence'])
                want = set(d['source_refs']) if runs[i]['status'] == 'COMPLETED' else (set(d['source_refs']) & ev or {'failure.json'})
                require(want <= ev, 'source_refs not in run evidence ' + i)
                for n in want:
                    require(x['source_refs'].get(f"{c['runs_dir'].rstrip('/')}/{i}/{n}") == runs[i]['evidence'][n], f'raw source not cited: {i}/{n}')
        same(d, a['metrics'][k], b['metrics'][k])
        if d['display_format'] == 'CUSTOM':
            notes.append('CUSTOM display needs manual check: ' + k)
    if phase != 'EXPLORATORY':
        left = {i for i, r in runs.items() if r['status'] != 'NOT_RUN' and base_phase(st, r['lock_sha256']) == phase} - used - set(entry['excluded'])
        require(not left, 'executed runs neither used nor in run_exclusions: ' + ', '.join(sorted(left)))
    for q in claims:
        require(q['metric_id'] in ds and q['value'] == a['metrics'][q['metric_id']]['display'], 'claim mismatch ' + q['location'])
    require({q['metric_id'] for q in claims} == set(ds), 'claim coverage')
    if entry['lock']['phase'] == 'AMENDMENT':
        notes.append('active lock is a post-hoc AMENDMENT; disclose it: ' + entry['lock']['amendment_reason'])
        dropped = set(st['locks'][entry['lock']['amends_lock_sha256']]['metrics']) - set(ds)
        if dropped:
            notes.append('metrics removed by amendment: ' + ', '.join(sorted(dropped)))
    for i, e in entry['excluded'].items():
        notes.append(f"excluded run {i}: {e['reason']}")
    return st


def reference(method, values):
    require(values and all(numeric(x) for x in values), 'invalid sample')
    if method == 'median':
        return statistics.median(values)
    if method in ('nearest_rank_p50', 'nearest_rank_p95'):
        q = 50 if method.endswith('50') else 95
        return sorted(values)[math.ceil(Fraction(q * len(values), 100)) - 1]
    if method == 'binary_rate':
        require(all(x in (0, 1) for x in values), 'nonbinary')
        return sum(values) / len(values)
    raise ValueError('unsupported reference method')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('stage', choices=['pre', 'post', 'compare'])
    p.add_argument('root', type=pathlib.Path)
    p.add_argument('--config', default='research-config.json')
    p.add_argument('--trust', required=True, type=pathlib.Path, help='approval folder outside the research root')
    p.add_argument('--approval-index-sha', required=True)
    a = p.parse_args()
    try:
        st = {'pre': check_lock, 'post': audit, 'compare': compare}[a.stage](a.root, a.config, a.trust, a.approval_index_sha)
    except Exception as e:
        print('HOLD:', f'missing key {e}' if isinstance(e, KeyError) else e, file=sys.stderr)
        return 1
    for n in st.get('notes', []):
        print('NOTE:', n)
    print('PASS: structural/integrity checks only; human approval authenticity, independent recomputation, semantic/visual review UNVERIFIED')
    return 0


if __name__ == '__main__':
    sys.exit(main())
