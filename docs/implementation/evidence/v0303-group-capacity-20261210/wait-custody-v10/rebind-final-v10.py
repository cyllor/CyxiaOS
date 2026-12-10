#!/usr/bin/env python3
"""Bind reviewed source bytes without changing runtime acceptance or capacity."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import subprocess

ROOT = Path('/workspace/scratch/a1c55827eee0/CyxiaOS')
OUT = Path('/tmp/cyxiaos-v10')
PREFIX = 'kernel/src/arch/aarch64/production/signed_business/'
FROZEN = {'kernel/src/arch/aarch64/production/signed_business/task_services.rs': '850cfa0fdd608f7c2e368f70749f480751143fe4849e5131a607289803702e47', 'kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime.rs': '5b6be682f134d864fa8b5bb9d1bdb79e76d8e0bb8be7d1e54989065ee74e26e8'}
REASONS = {'kernel/src/arch/aarch64/production/signed_business/task_services.rs': 'record the actual retired child receipt in a bounded optional diagnostic without replacing its authoritative D02 lifecycle', 'kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime.rs': 'retain the original wait and status copy on transient Retained or EAGAIN; keep futex identity, bitset and deadline until resolution; reap only after actual copyout completion; charge the optional 256-byte observation'}


def digest(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def load(name):
    return json.loads((ROOT / name).read_text())


def write(name, value):
    (ROOT / name).write_text(json.dumps(value, indent=2, ensure_ascii=False) + '\n')


assert {name: digest(ROOT / name) for name in FROZEN} == FROZEN
profiles_name = 'ports/chromium/sandbox_profiles.json'
lock_name = 'ports/chromium/upstream.lock.json'
candidates_name = 'ports/chromium/profile_binding_candidates.json'
profiles, lock, candidates = map(load, (profiles_name, lock_name, candidates_name))
old_candidates = deepcopy(candidates)
old_profiles_digest, old_lock_digest = digest(ROOT / profiles_name), digest(ROOT / lock_name)
changed = {}
for item in profiles['reference_backend']['source_evidence']:
    name = item['path']
    if name in FROZEN:
        previous = item['sha256']
        assert previous != FROZEN[name]
        changed[name] = {'previous_sha256': previous, 'sha256': FROZEN[name]}
        item['sha256'] = FROZEN[name]
        reason = ('2026-12-10 PR298 8690ce65 wait custody follow-up: ' + REASONS[name] +
                  '. Default revision-1 capacity, nine CANDIDATE values, 29 UNBOUND entries, '
                  'NOT_RUN/blocked states and browser gates remain unchanged. Previous digest ' + previous + '.')
        item['drift_reason'] = (item.get('drift_reason', '') + ' ' + reason).strip()
assert set(changed) == set(FROZEN)
write(profiles_name, profiles)
lock['sandbox_profiles']['sha256'] = digest(ROOT / profiles_name)
write(lock_name, lock)
for name, previous in ((profiles_name, old_profiles_digest), (lock_name, old_lock_digest)):
    changed[name] = {'previous_sha256': previous, 'sha256': digest(ROOT / name)}

rebound_refs = []


def rebind(node):
    if isinstance(node, dict):
        if node.get('path') in changed and 'sha256' in node:
            name = node['path']
            assert node['sha256'] == changed[name]['previous_sha256']
            node['sha256'] = changed[name]['sha256']
            rebound_refs.append(name)
        for key, value in node.items():
            if key not in ('source_rebindings', 'historical_sources'):
                rebind(value)
    elif isinstance(node, list):
        for value in node:
            rebind(value)


rebind(candidates)
candidates['source_rebindings'].append({
    'date': '2026-12-10',
    'worktree_base_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
    'reason': 'PR298 8690ce65 wait custody follow-up: bind the actual wait4 and futex retry custody repair and bounded non-authoritative wait diagnostics; preserve permanent errors, original child receipts and exact resume delivery. The 256-byte observation is included in KernelMetadata; historical fork-vm failure causality remains unproven until target diagnostics are collected. No local Guest execution or browser qualification is claimed. Preserve historical identities/evidence, nine CANDIDATE values, 29 UNBOUND entries, default revision-1 capacity, NOT_RUN and blocked runtime/gate states.',
    'changed_sources': changed,
})
assert candidates['summary'] == old_candidates['summary']
for name, binding in candidates['bindings'].items():
    old = old_candidates['bindings'][name]
    assert {k: v for k, v in binding.items() if k != 'evidence_refs'} == {
        k: v for k, v in old.items() if k != 'evidence_refs'}
write(candidates_name, candidates)
receipt = {'kind': 'SOURCE_REBINDING_ONLY', 'changed_sources': changed,
           'candidate_reference_updates': rebound_refs, 'summary': candidates['summary'],
           'guest_execution': False, 'candidate_values_and_gate_states_unchanged': True,
           'written_files': {name: digest(ROOT / name) for name in
                             (profiles_name, lock_name, candidates_name)}}
with (OUT / 'final-rebinding-v10.json').open('x') as stream:
    stream.write(json.dumps(receipt, indent=2) + '\n')
print(json.dumps(receipt, indent=2))
