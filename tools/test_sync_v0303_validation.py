"""Exercise the validation publisher against disposable file-only Git servers."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tools import sync_v0303_validation as sync

ROOT = Path(__file__).resolve().parents[1]
SOURCE = 'work/v0303-unified-integration'
TARGET = 'validation/v0303-pr'
WORKFLOWS = ('.github/workflows/v0302-development.yml',
             '.github/workflows/v0303-lac-security-host.yml',
             '.github/workflows/v0303-realtime-trial.yml')
FILTER = "on:\n  pull_request:\n    branches: ['work/v0303-unified-integration', 'validation/v0303-pr']\n"


def git(repo, *args):
    return subprocess.check_output(
        ['git', '-C', repo, '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
         *args], text=True, stderr=subprocess.STDOUT).strip()


class ValidationSync(unittest.TestCase):
    def setUp(self):
        environment = patch.dict(os.environ, clear=True, PATH=os.environ['PATH'], GIT_ALLOW_PROTOCOL='file',
                                 GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1')
        environment.start()
        self.addCleanup(environment.stop)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.repo = Path(temp.name)
        self.server = self.repo / 'server.git'
        git(self.repo, 'init', '--bare', self.server)
        git(self.server, 'config', 'uploadpack.allowFilter', 'true')
        git(self.repo, 'init', '-b', SOURCE)
        git(self.repo, 'remote', 'add', 'github', self.server)
        self.change('shared', 'base')
        git(self.repo, 'switch', '-c', TARGET)
        (self.repo / '.github/workflows').mkdir(parents=True)
        for name in WORKFLOWS:
            (self.repo / name).write_bytes((ROOT / name).read_bytes())
        git(self.repo, 'add', '.github')
        self.anchor = self.change('validation-only', 'CI setup')
        git(self.repo, 'switch', SOURCE)

    def change(self, name, content):
        (self.repo / name).write_text(content)
        git(self.repo, 'add', name)
        git(self.repo, 'commit', '-m', 'fixture')
        git(self.repo, 'push', 'github', 'HEAD')
        return git(self.repo, 'rev-parse', 'HEAD')

    def remote(self, branch=TARGET):
        return git(self.server, 'rev-parse', 'refs/heads/' + branch)

    def synchronize(self):
        sync.synchronize(self.server.as_uri(), self.anchor)

    def assert_stopped(self, reason):
        before = git(self.server, 'show-ref', '--heads')
        with self.assertRaisesRegex(RuntimeError, reason):
            self.synchronize()
        self.assertEqual(git(self.server, 'show-ref', '--heads'), before)

    def test_latest_published_source_only_and_idempotence(self):
        self.synchronize()
        self.assertEqual(self.remote(), self.anchor)
        self.change('shared', 'previous')
        source = self.change('shared', 'latest')
        (self.repo / 'shared').write_text('unpublished')
        self.synchronize()
        merged = self.remote()
        self.assertEqual(git(self.server, 'show', '-s', '--format=%P', merged),
                         self.anchor + ' ' + source)
        self.assertEqual(git(self.server, 'show', merged + ':shared'), 'latest')
        for name in WORKFLOWS:
            self.assertEqual(git(self.server, 'show', merged + ':' + name), (ROOT / name).read_text().strip())
        self.assertEqual(self.remote(SOURCE), source)
        self.synchronize()
        self.assertEqual(self.remote(), merged)

    def test_replaced_validation_history_is_rejected(self):
        git(self.server, 'update-ref', 'refs/heads/' + TARGET, self.remote(SOURCE))
        self.assert_stopped('anchor')

    def test_missing_validation_branch_is_not_created(self):
        git(self.server, 'update-ref', '-d', 'refs/heads/' + TARGET)
        self.assert_stopped('fetch')

    def test_conflict_identifies_path_and_leaves_both_tips_untouched(self):
        self.change('shared', 'integration edit')
        git(self.repo, 'switch', TARGET)
        self.change('shared', 'validation edit')
        self.assert_stopped('conflict.*shared')

    def test_candidate_cannot_drop_validation_filter(self):
        self.change('shared', 'ready')
        git(self.repo, 'switch', TARGET)
        self.change(WORKFLOWS[1], FILTER.replace(", 'validation/v0303-pr'", ''))
        self.assert_stopped(WORKFLOWS[1])

    def test_push_only_filter_never_substitutes_for_pr_filter(self):
        git(self.repo, 'switch', TARGET)
        for name in WORKFLOWS:
            with self.subTest(workflow=name):
                self.change(name, FILTER.replace('pull_request:', 'push:'))
                self.assert_stopped(name)
                self.change(name, (ROOT / name).read_text())

    def test_both_x86_steps_need_live_conditions_even_on_noop(self):
        git(self.repo, 'switch', TARGET)
        clause = "github.base_ref == 'validation/v0303-pr'"
        for index in (0, 1):
            with self.subTest(step=index):
                steps = (ROOT / WORKFLOWS[0]).read_text().splitlines()
                line = [i for i, step in enumerate(steps) if clause in step][index]
                steps[line] = steps[line].replace(clause, 'false') + ' # ' + clause
                self.change(WORKFLOWS[0], '\n'.join(steps) + '\n')
                self.assert_stopped('x86')

    def test_boolean_condition_and_malformed_trigger_are_rejected(self):
        git(self.repo, 'switch', TARGET)
        name = WORKFLOWS[0]
        lines = (ROOT / name).read_text().splitlines()
        line = next(i for i, row in enumerate(lines) if "github.base_ref == 'validation/v0303-pr'" in row)
        lines[line] = '        if: false'
        self.change(name, '\n'.join(lines) + '\n')
        self.assert_stopped('x86')
        self.change(name, 'on: push\n')
        self.assert_stopped(name)

    def test_push_rejection_is_visible(self):
        self.change('shared', 'ready')
        hook = self.server / 'hooks/pre-receive'
        hook.write_text('#!/bin/sh\necho "workflow write denied" >&2\nexit 1\n')
        hook.chmod(0o700)
        self.assert_stopped('workflow write denied')

    def test_new_integration_tip_arriving_during_push_is_also_published(self):
        self.change('shared', 'current')
        git(self.repo, 'switch', '-c', 'queued')
        latest = self.change('shared', 'queued')
        hook = self.server / 'hooks/post-receive'
        hook.write_text('#!/bin/sh\ngit update-ref refs/heads/' + SOURCE + ' ' + latest + '\n')
        hook.chmod(0o700)
        self.synchronize()
        self.assertEqual(self.remote(SOURCE), latest)
        self.assertEqual(git(self.server, 'show', self.remote() + ':shared'), 'queued')

    def test_deletion_after_tip_check_cannot_bypass_push_guard(self):
        current = self.change('shared', 'ready')
        repo = self.repo / 'isolated.git'
        git(self.repo, 'init', '--bare', repo)
        git(repo, 'remote', 'add', 'github', self.server)
        git(repo, 'fetch', 'github', SOURCE, TARGET)
        git(self.server, 'update-ref', '-d', 'refs/heads/' + TARGET)
        git(repo, 'config', 'core.hooksPath', str(self.repo / 'unrelated-hooks'))
        with self.assertRaisesRegex(RuntimeError, 'push'):
            sync.publish(repo, self.anchor, current)
        self.assertEqual(git(self.server, 'branch', '--list', TARGET), '')
        self.assertFalse((self.repo / 'unrelated-hooks').exists())

    def test_target_deleted_after_fetch_is_not_recreated(self):
        self.change('shared', 'current')
        template = self.repo / 'template'
        hook = template / 'hooks/reference-transaction'
        hook.parent.mkdir(parents=True)
        hook.write_text("""#!/bin/sh
if test "$1" = committed && grep -q 'refs/remotes/github/validation/v0303-pr'; then
    git --git-dir="$SERVER" update-ref -d refs/heads/validation/v0303-pr
fi
""")
        hook.chmod(0o700)
        with patch.dict(os.environ, GIT_TEMPLATE_DIR=str(template), SERVER=str(self.server)):
            with self.assertRaises(RuntimeError):
                self.synchronize()
        self.assertEqual(git(self.server, 'branch', '--list', TARGET), '')


class Workflow(unittest.TestCase):
    def test_cli_rejects_untrusted_events_before_network_access(self):
        trusted = dict(GITHUB_EVENT_NAME='push', GITHUB_REPOSITORY='cyllor/CyxiaOS',
                       GITHUB_REF='refs/heads/' + SOURCE)
        for override in (dict(GITHUB_EVENT_NAME='pull_request'), dict(GITHUB_REPOSITORY='fork/CyxiaOS'),
                         dict(GITHUB_REF='refs/heads/' + TARGET)):
            with self.subTest(context=override):
                env = dict(os.environ, **trusted, GIT_ALLOW_PROTOCOL='file')
                env.update(override)
                result = subprocess.run([sys.executable, '-I', '-B', sync.__file__],
                                        env=env, text=True, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('integration push', result.stdout + result.stderr)

    def test_write_job_isolated_from_pr_tests(self):
        path = ROOT / '.github/workflows/v0303-validation-sync.yml'
        self.assertTrue(path.exists(), 'Missing push-triggered validation publisher')
        workflow = sync.read_workflow(path.read_text())
        self.assertEqual(set(workflow['on']), {'pull_request', 'push'})
        self.assertEqual(workflow['on']['push'], {'branches': [SOURCE]})
        self.assertEqual(workflow['permissions'], {'contents': 'read'})
        jobs = workflow['jobs'].values()
        writers = [job for job in jobs if job.get('permissions', {}).get('contents') == 'write']
        self.assertEqual(len(writers), 1)
        self.assertIn("github.event_name == 'push'", writers[0]['if'])
        self.assertIn("github.ref == 'refs/heads/" + SOURCE + "'", writers[0]['if'])
        self.assertIn('!github.event.deleted', writers[0]['if'])
        self.assertTrue(any(job.get('if') == "github.event_name == 'pull_request'" for job in jobs))
        for job in jobs:
            for step in job['steps']:
                if 'uses' in step:
                    self.assertRegex(step['uses'], r'^actions/checkout@[0-9a-f]{40}$')
                    self.assertFalse(step['with']['persist-credentials'])


if __name__ == '__main__':
    unittest.main()
