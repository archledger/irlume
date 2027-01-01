#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Pin the hosted coverage lane's shape and execute its guards on fixtures.

The previous hosted coverage job (removed 2026-08-10, #409) degraded silently:
its --fail-under-lines flag was dropped in a refactor and it ran zero tests
while staying green. This contract fails the `units` job when
.github/workflows/coverage.yml loses any of the properties that make such a
silent degradation impossible again. Fixtures only: no tool install, no
Rust build, no hardware.
"""
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github/workflows/coverage.yml'

# The instrumented lanes the workflow must run across its sharded jobs: the
# workspace lane, ci.yml's five TPM-gated swtpm lanes, its four loopback-camera
# lanes and the PAM FFI lane. A lane deleted from the workflow must fail here,
# not vanish quietly.
EXPECTED_INSTRUMENTED_LANES = 11
EXPECTED_SHARD_JOBS = ('coverage-workspace', 'coverage-camera', 'coverage-tpm-pam')

# Independently pin the existing daemon swtpm suite, not the contents of
# either workflow or libtest's current --list output. Losing a name in both
# workflows at once must still fail this contract.
DAEMON_SWTPM_TESTS = (
    'tpm_a_checked_arm_never_replaces_a_token_with_another_kind',
    'tpm_a_checked_arm_never_seals_over_an_unreadable_envelope',
    'tpm_a_checked_new_password_rewraps_the_token',
    'tpm_a_checked_token_arm_never_mints_over_an_unreadable_envelope',
    'tpm_a_first_arm_on_an_oo7_home_seals_the_login_password',
    'tpm_an_arm_on_an_oo7_home_keeps_an_armed_token',
    'tpm_endorsement_report_keeps_its_deadline_and_notes_progress',
    'tpm_owner_reseal_leaves_the_token_envelope_unchanged',
    'tpm_readiness_report_carries_the_lockout_state',
    'tpm_refused_eyes_open_off_keeps_the_enrollment_and_key_unmoved',
    'tpm_reseal_with_a_wrong_login_password_leaves_the_envelope_unchanged',
    'tpm_seal_and_unseal_keyring_release_the_secret_to_root_only',
    'tpm_split_whole_broken_credential_envelope_refuses_release_and_keeps_charge',
    'tpm_split_whole_centroid_identity_releases_once_at_each_skew',
    'tpm_split_whole_reset_preserves_template_key_and_next_authenticate_routes',
    'tpm_split_whole_unseal_releases_once_at_each_skew_and_resets_only_after_delivery',
    'tpm_split_whole_unwritten_credential_keeps_the_charge_after_one_real_release',
    'tpm_unverified_owner_seal_leaves_the_token_envelope_unchanged',
    'tpm_unverified_reseal_rewraps_the_token_under_the_new_password',
    'tpm_unverified_root_seal_leaves_the_token_envelope_unchanged',
)


def workflow_text(workflow=WORKFLOW):
    text = workflow.read_text()
    # Join shell continuations so one lane spanning several lines is checked
    # as the single command the guard actually sees.
    return text.replace('\\\n', ' ')


def load_workflow(workflow=WORKFLOW):
    return yaml.safe_load(workflow.read_text())


def step_lines(step):
    run = step.get('run', '')
    return [line.strip() for line in run.replace('\\\n', ' ').splitlines() if line.strip()]


def instrumented_lanes(joined):
    return [line.strip() for line in joined.splitlines()
            if 'llvm-cov --no-report' in line]


class HostedCoverageContractTests(unittest.TestCase):
    def setUp(self):
        self.data = load_workflow()
        self.jobs = self.data['jobs']
        self.report_job = self.jobs['coverage']

    def test_sharded_topology_and_required_report_job_name(self):
        self.assertEqual(self.report_job['name'], 'coverage (hosted, line floor)')
        self.assertEqual(self.report_job['runs-on'], 'ubuntu-24.04')
        self.assertEqual(tuple(self.report_job['needs']), EXPECTED_SHARD_JOBS)
        self.assertEqual(self.report_job.get('if'), '${{ !cancelled() }}')
        self.assertNotIn('continue-on-error', self.report_job)
        self.assertEqual(set(self.jobs), set(EXPECTED_SHARD_JOBS) | {'coverage'})
        # Every shard must be unconditional and hosted.
        for shard_id in EXPECTED_SHARD_JOBS:
            shard = self.jobs[shard_id]
            with self.subTest(shard=shard_id):
                self.assertEqual(shard['runs-on'], 'ubuntu-24.04')
                self.assertNotIn('if', shard)
                self.assertNotIn('continue-on-error', shard)
                self.assertNotIn('needs', shard)

    def test_clean_precedes_every_instrumented_run(self):
        # `--no-report` keeps earlier build artifacts and the report reads
        # every instrumented binary under the target directory, so a stale
        # binary double-counts its changed files (#906). Every shard must run
        # setup -> clean -> instrumented lane(s) in order.
        for shard_id in EXPECTED_SHARD_JOBS:
            steps = self.jobs[shard_id]['steps']
            with self.subTest(shard=shard_id):
                setup_idx = [i for i, s in enumerate(steps)
                             if 'bash scripts/ci/setup-coverage-tools.sh rustup' in s.get('run', '')]
                clean_idx = [i for i, s in enumerate(steps)
                             if '"$IRLUME_COVERAGE_BIN" llvm-cov clean --workspace' in s.get('run', '')]
                run_idx = [i for i, s in enumerate(steps)
                           if 'llvm-cov --no-report' in s.get('run', '')]
                self.assertEqual(len(setup_idx), 1)
                self.assertEqual(len(clean_idx), 1)
                self.assertGreaterEqual(len(run_idx), 1)
                self.assertLess(setup_idx[0], clean_idx[0])
                self.assertLess(clean_idx[0], min(run_idx))

    def test_every_instrumented_run_is_guarded(self):
        # `cargo test` (and cargo llvm-cov) exit 0 when a filter matches
        # nothing, so an unguarded lane can silently become a no-op. Every
        # instrumented invocation must go through run-tests-guarded.sh with a
        # --min floor or a --require name set, with the guard ahead of the
        # invocation on the same command line.
        shard_lanes = []
        for shard_id in EXPECTED_SHARD_JOBS:
            for step in self.jobs[shard_id]['steps']:
                for line in step_lines(step):
                    if 'llvm-cov --no-report' in line:
                        shard_lanes.append(line)
        all_yaml_lanes = [
            line
            for job in self.jobs.values()
            for step in job.get('steps', ())
            for line in step_lines(step)
            if 'llvm-cov --no-report' in line
        ]
        # No stray instrumented lane outside the required shards.
        self.assertEqual(shard_lanes, all_yaml_lanes)
        self.assertEqual(len(instrumented_lanes(workflow_text())), EXPECTED_INSTRUMENTED_LANES)
        self.assertEqual(len(shard_lanes), EXPECTED_INSTRUMENTED_LANES)
        for lane in shard_lanes:
            with self.subTest(lane=lane[:70]):
                self.assertIn('./scripts/run-tests-guarded.sh', lane)
                self.assertLess(lane.index('./scripts/run-tests-guarded.sh'),
                                lane.index('"$IRLUME_COVERAGE_BIN" llvm-cov'))
                self.assertTrue('--min ' in lane or '--require ' in lane,
                                'lane has neither a --min floor nor --require names')

    def test_lane_steps_cannot_be_silently_disabled(self):
        # Lane steps and clean steps must carry neither `if:` nor
        # `continue-on-error:`.
        lane_steps = []
        for shard_id in EXPECTED_SHARD_JOBS:
            for step in self.jobs[shard_id]['steps']:
                run = step.get('run', '')
                if 'llvm-cov --no-report' in run or 'llvm-cov clean' in run:
                    lane_steps.append((shard_id, step))
        self.assertGreaterEqual(len(lane_steps), len(EXPECTED_SHARD_JOBS) * 2)
        for shard_id, step in lane_steps:
            with self.subTest(shard=shard_id, step=step.get('name')):
                self.assertNotIn('if', step)
                self.assertNotIn('continue-on-error', step)

    def test_report_exists_after_merge_and_enforces_a_floor(self):
        steps = self.report_job['steps']
        download_idx = [i for i, s in enumerate(steps)
                        if re.match(r'^actions/download-artifact@[0-9a-f]{40}$', s.get('uses', ''))]
        merge_idx = [i for i, s in enumerate(steps)
                     if 'scripts/ci/coverage-shards.py merge' in s.get('run', '')]
        lcov_idx = [i for i, s in enumerate(steps)
                    if 'llvm-cov report --lcov --output-path coverage/lcov.info' in s.get('run', '')]
        report_idx = [i for i, s in enumerate(steps)
                      if 'llvm-cov report --summary-only' in s.get('run', '')]
        self.assertEqual(len(download_idx), 1)
        self.assertEqual(len(merge_idx), 1)
        self.assertEqual(len(lcov_idx), 1)
        self.assertEqual(len(report_idx), 1)
        self.assertLess(download_idx[0], merge_idx[0])
        self.assertLess(merge_idx[0], lcov_idx[0])
        self.assertLess(lcov_idx[0], report_idx[0])
        for idx in (download_idx[0], merge_idx[0]):
            self.assertNotIn('if', steps[idx], steps[idx].get('name'))
            self.assertNotIn('continue-on-error', steps[idx], steps[idx].get('name'))
        self.assertIn('--require-shards workspace,camera,tpm-pam', steps[merge_idx[0]]['run'])
        report_lines = [line for line in step_lines(steps[report_idx[0]])
                        if 'llvm-cov report' in line and '--summary-only' in line]
        self.assertEqual(len(report_lines), 1)
        match = re.search(r'--fail-under-lines ([0-9]+)', report_lines[0])
        self.assertIsNotNone(match, report_lines[0])
        self.assertGreaterEqual(int(match.group(1)), 87)

    def test_export_and_artifact_upload_exist(self):
        steps = self.report_job['steps']
        upload = [s for s in steps if s.get('name') == 'Upload coverage artifacts']
        self.assertEqual(len(upload), 1)
        self.assertRegex(upload[0].get('uses', ''), r'^actions/upload-artifact@[0-9a-f]{40}$')
        self.assertIn('retention-days', upload[0].get('with', {}))
        for name_fragment in ('Report and enforce the line-coverage floor',
                              'Upload coverage artifacts',
                              'Verify all coverage shards succeeded'):
            matching = [s for s in steps if name_fragment in s.get('name', '')]
            self.assertEqual(len(matching), 1, name_fragment)
            self.assertEqual(matching[0].get('if'), '${{ !cancelled() }}', name_fragment)

    def test_floor_step_enforcement_reaches_the_job(self):
        steps = self.report_job['steps']
        matching = [s for s in steps if 'Report and enforce' in s.get('name', '')]
        self.assertEqual(len(matching), 1)
        self.assertIn('set -euo pipefail', step_lines(matching[0]))
        self.assertNotIn('continue-on-error', matching[0])

    def test_report_job_fails_if_any_shard_failed_cancelled_or_skipped(self):
        steps = self.report_job['steps']
        matching = [s for s in steps if s.get('name') == 'Verify all coverage shards succeeded']
        self.assertEqual(len(matching), 1)
        gate = matching[0]
        self.assertNotIn('continue-on-error', gate)
        env_map = gate.get('env', {})
        for shard_id in EXPECTED_SHARD_JOBS:
            self.assertIn(f'${{{{ needs.{shard_id}.result }}}}', env_map.values(), shard_id)
        script = gate['run']
        all_ok = {key: 'success' for key in env_map}
        res_ok = subprocess.run(
            ['bash', '-e', '-c', script],
            env=dict(os.environ, **all_ok),
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
        for key in env_map:
            for bad_status in ('failure', 'cancelled', 'skipped', ''):
                with self.subTest(key=key, status=bad_status):
                    env = dict(all_ok, **{key: bad_status})
                    res = subprocess.run(
                        ['bash', '-e', '-c', script],
                        env=dict(os.environ, **env),
                        capture_output=True, text=True, timeout=10,
                    )
                    self.assertNotEqual(res.returncode, 0, res.stdout)

    def test_setup_uses_the_rustup_toolchain_path_and_pinned_binary(self):
        joined = workflow_text()
        self.assertNotIn('-- cargo llvm-cov', joined)
        for job_id, job in self.jobs.items():
            steps = job['steps']
            with self.subTest(job=job_id):
                self.assertTrue(
                    any('bash scripts/ci/setup-coverage-tools.sh rustup' in s.get('run', '') for s in steps),
                    'missing setup-coverage-tools.sh rustup',
                )
                self.assertTrue(
                    any(s.get('with', {}).get('components') == 'llvm-tools-preview' for s in steps),
                    'missing llvm-tools-preview component',
                )
                self.assertTrue(
                    any(s.get('with', {}).get('persist-credentials') is False for s in steps),
                    'missing persist-credentials: false',
                )

    def test_pam_lane_requires_the_pam_tools(self):
        pam_steps = []
        for job in self.jobs.values():
            for step in job['steps']:
                run = step.get('run', '')
                if '-p irlume-pam ' in run and '--include-ignored' in run:
                    pam_steps.append(step)
        self.assertTrue(pam_steps, 'no step runs the irlume-pam lane')
        for step in pam_steps:
            self.assertEqual(step.get('env', {}).get('IRLUME_REQUIRE_PAM_TOOLS'), '1', step.get('name'))


class WorkspaceLaneGuardTests(unittest.TestCase):
    """Execute the workflow's real workspace lane against a fixture tool."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='hosted coverage contract ')
        self.addCleanup(self.tmp.cleanup)
        self.bin = Path(self.tmp.name) / 'coverage fixture'
        self.bin.write_text(r'''#!/usr/bin/env python3
import os,sys
args=sys.argv[1:]
assert args[0]=='llvm-cov' and '--no-report' in args
assert '--workspace' in args and '--locked' in args
print(f'test result: ok. {os.environ["FIXTURE_PASSED"]} passed; 0 failed; 0 ignored')
sys.exit(int(os.environ['FIXTURE_EXIT']))
''')
        self.bin.chmod(0o755)

    def lane(self):
        joined = workflow_text()
        lanes = [line.strip() for line in joined.splitlines()
                 if '--no-report --workspace' in line]
        assert len(lanes) == 1
        return lanes[0]

    def run_lane(self, passed, exit_code=0):
        return subprocess.run(['bash', '-e', '-c', self.lane()], cwd=ROOT,
                              env=dict(os.environ, IRLUME_COVERAGE_BIN=str(self.bin),
                                       FIXTURE_PASSED=str(passed),
                                       FIXTURE_EXIT=str(exit_code)),
                              capture_output=True, text=True, timeout=10)

    def test_lane_passes_at_its_floor(self):
        result = self.run_lane(2720)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_lane_below_its_floor_fails(self):
        self.assertNotEqual(self.run_lane(2719).returncode, 0)

    def test_lane_with_zero_tests_fails(self):
        # The zero-match filter the guard exists for.
        self.assertNotEqual(self.run_lane(0).returncode, 0)

    def test_failed_command_cannot_pass_from_success_output(self):
        self.assertEqual(self.run_lane(2720, exit_code=23).returncode, 23)


class DaemonSwtpmGuardTests(unittest.TestCase):
    def guard_args(self, workflow, command):
        lines = [line.strip() for line in workflow_text(workflow).splitlines()
                 if '-p irlume-daemon ' in line and '--ignored tpm_' in line]
        self.assertEqual(len(lines), 1, workflow.name)
        args = shlex.split(lines[0])
        self.assertEqual(args[0], './scripts/run-tests-guarded.sh')
        separator = args.index('--')
        self.assertEqual(
            args[separator + 1:],
            command + ['-p', 'irlume-daemon', '--locked', '--',
                       '--ignored', 'tpm_', '--test-threads=1'],
        )
        return args[1:separator]

    def test_both_daemon_lanes_guard_every_named_result(self):
        def run_guard(args, names):
            # These are libtest's normal result lines. This test runs only
            # the guard, never Cargo or any software or physical TPM.
            transcript = ''.join(f'test tests::{name} ... ok\n' for name in names)
            transcript += f'test result: ok. {len(names)} passed; 0 failed; 0 ignored;\n'
            return subprocess.run(
                ['bash', './scripts/run-tests-guarded.sh', *args, '--', 'printf', '%s',
                 transcript],
                cwd=ROOT, capture_output=True, text=True, timeout=10,
            )

        for workflow, command in (
            (WORKFLOW.with_name('ci.yml'), ['cargo', 'test']),
            (WORKFLOW, ['$IRLUME_COVERAGE_BIN', 'llvm-cov', '--no-report']),
        ):
            args = self.guard_args(workflow, command)
            result = run_guard(args, DAEMON_SWTPM_TESTS)
            self.assertEqual(result.returncode, 0, result.stderr)
            for missing in DAEMON_SWTPM_TESTS:
                with self.subTest(workflow=workflow.name, missing=missing):
                    # A different passing case keeps the count unchanged.
                    names = tuple('tpm_unrelated_passing_fixture' if name == missing else name
                                  for name in DAEMON_SWTPM_TESTS)
                    result = run_guard(args, names)
                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertIn(f'did not run and pass: {missing}', result.stderr)


if __name__ == '__main__':
    unittest.main()
