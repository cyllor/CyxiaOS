"""Merge the latest published V0.30.3 integration tip into validation in a disposable bare repo."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

REPOSITORY = 'cyllor/CyxiaOS'
ANCHOR = 'deee167189cb4f8ad486bb037cd1e74202bb7ce2'
SOURCE = 'work/v0303-unified-integration'
TARGET = 'validation/v0303-pr'
SOURCE_REF = 'refs/heads/' + SOURCE
TARGET_REF = 'refs/heads/' + TARGET
WORKFLOWS = ('v0302-development.yml', 'v0303-lac-security-host.yml', 'v0303-realtime-trial.yml')
X86_STEPS = ('Collect paused x86 AP paging structures (development evidence)',
             'Independently replay x86 active-root capture identity and physical aliases')


def git(repo, *args):
    result = subprocess.run(['git', '-C', repo, *args], text=True, capture_output=True, timeout=180)
    if result.returncode:
        if args[0] == 'merge-base' and result.returncode == 1:
            return False
        if args[0] == 'merge-tree' and result.returncode == 1:
            paths = ', '.join(result.stdout.splitlines()[1:15])
            raise RuntimeError(f'Merge conflict in {paths}')
        command = args[2] if args[0] == '-c' else args[0]
        raise RuntimeError(f'git {command} failed. {result.stderr.strip()}')
    return True if args[0] == 'merge-base' else result.stdout.strip()


def read_workflow(content):
    # The runner and macOS both ship Ruby's YAML parser. No dependency install or YAML execution.
    parsed = subprocess.run(
        ['ruby', '-ryaml', '-rjson', '-e', 'print JSON.generate(YAML.safe_load(STDIN.read))'],
        input=content, text=True, capture_output=True, timeout=10)
    if parsed.returncode:
        raise RuntimeError('Invalid workflow YAML')
    data = json.loads(parsed.stdout)
    if not isinstance(data, dict):
        raise RuntimeError('Expected a workflow mapping')
    if 'true' in data:  # YAML 1.1 reads the unquoted key on as true.
        data['on'] = data.pop('true')
    return data


def check_workflows(repo, tree):
    for name in WORKFLOWS:
        path = '.github/workflows/' + name
        try:
            data = read_workflow(git(repo, 'show', tree + ':' + path))
            branches = data['on']['pull_request']['branches']
            if not isinstance(branches, list) or TARGET not in branches:
                raise RuntimeError('Missing validation PR filter')
            if name == 'v0302-development.yml':
                steps = data['jobs']['reference-registers']['steps']
                for required in X86_STEPS:
                    clauses = [str(step.get('if')).split(' || ') for step in steps if step.get('name') == required]
                    if len(clauses) != 1 or f"github.base_ref == '{TARGET}'" not in clauses[0]:
                        raise RuntimeError(f'Missing validation condition for {required}')
        except (KeyError, TypeError, AttributeError, RuntimeError) as error:
            raise RuntimeError(f'Invalid {path}. {error}') from error


def live_heads(repo):
    rows = git(repo, 'ls-remote', '--refs', 'github', SOURCE_REF, TARGET_REF)
    refs = {ref: oid for oid, ref in (row.split() for row in rows.splitlines())}
    if SOURCE_REF not in refs or TARGET_REF not in refs:
        raise RuntimeError('Missing integration or validation branch')
    return refs[SOURCE_REF], refs[TARGET_REF]


def publish(repo, target, merged):
    # An ordinary push can recreate a deleted branch. Match the server's advertised
    # old OID at push time too. This hook exists only in our disposable bare repo.
    with tempfile.TemporaryDirectory(dir=repo) as hooks:
        hook = Path(hooks, 'pre-push')
        hook.write_text(f"""#!/bin/sh
read local_ref local_oid remote_ref remote_oid &&
test "$remote_ref" = "{TARGET_REF}" &&
test "$remote_oid" = "{target}"
""")
        hook.chmod(0o700)
        git(repo, '-c', f'core.hooksPath={hooks}', 'push', '--no-follow-tags',
            '--recurse-submodules=no', 'github', merged + ':' + TARGET_REF)


def synchronize(remote, anchor):
    with tempfile.TemporaryDirectory() as repo:
        git(repo, 'init', '--bare')
        git(repo, 'config', 'user.name', 'github-actions[bot]')
        git(repo, 'config', 'user.email', '41898282+github-actions[bot]@users.noreply.github.com')
        git(repo, 'config', 'credential.https://github.com.helper', '!gh auth git-credential')
        git(repo, 'remote', 'add', 'github', remote)
        for _ in range(3):
            git(repo, 'fetch', '--atomic', '--no-tags', '--filter=blob:none', 'github', SOURCE_REF, TARGET_REF)
            source = git(repo, 'rev-parse', 'refs/remotes/github/' + SOURCE)
            target = git(repo, 'rev-parse', 'refs/remotes/github/' + TARGET)
            if anchor not in git(repo, 'rev-list', target).splitlines():
                raise RuntimeError('Validation history is missing the CI anchor')
            current = git(repo, 'merge-base', '--is-ancestor', source, target)
            tree = target if current else git(repo, 'merge-tree', '--write-tree', '--name-only',
                                              '--no-messages', target, source)
            check_workflows(repo, tree)
            if live_heads(repo) != (source, target):
                continue
            if current:
                return source, target
            merged = git(repo, 'commit-tree', tree, '-p', target, '-p', source, '-m',
                         f'ci: sync {SOURCE} at {source[:12]} into {TARGET}')
            publish(repo, target, merged)
            if live_heads(repo) == (source, merged):
                return source, merged
        raise RuntimeError('Remote tips kept changing. Retry validation sync.')


if __name__ == '__main__':
    if (os.getenv('GITHUB_EVENT_NAME') != 'push' or os.getenv('GITHUB_REPOSITORY') != REPOSITORY
            or os.getenv('GITHUB_REF') != SOURCE_REF):
        raise SystemExit('Only an integration push may publish to validation.')
    try:
        source, validation = synchronize(f'https://github.com/{REPOSITORY}.git', ANCHOR)
    except RuntimeError as error:
        detail = ' '.join(str(error).splitlines()).replace('%', '%25')
        raise SystemExit(f'::error::Validation sync stopped. {detail}')
    print(f'{TARGET} at {validation} includes {SOURCE} at {source}')
