#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Offline checks for the code-to-docs gate."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("sync-docs.py")
ROOT = SCRIPT.resolve().parents[2]


def load():
    spec = importlib.util.spec_from_file_location("sync_docs", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Regeneration(unittest.TestCase):
    def test_checked_in_outputs_equal_clean_regeneration(self):
        result = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--check"],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)

    def test_parser_flag_edits_cannot_hide_behind_unchanged_help(self):
        parse = 'fn run(args: &[String]) { flag(args, "--old"); }\n'
        sysdoc = load()
        self.assertNotEqual(sysdoc.cli_signature({"main.rs": parse}),
                            sysdoc.cli_signature({"main.rs": parse.replace("--old", "--new")}))
        self.assertEqual(sysdoc.cli_signature({"main.rs": parse}),
                         sysdoc.cli_signature({"main.rs": "// comment\n" + parse}))

    def test_marker_changes_preserve_hand_written_text(self):
        sysdoc = load()
        start, end = sysdoc.CLI_MARKERS
        original = f"before\n{start}\nold\n{end}\nafter\n"
        self.assertEqual(sysdoc.replace_region(original, sysdoc.CLI_MARKERS, "new\n"),
                         f"before\n{start}\nnew\n{end}\nafter\n")
        with self.assertRaises(ValueError):
            sysdoc.replace_region(original + start, sysdoc.CLI_MARKERS, "new\n")

    def test_schema_edits_change_the_reference(self):
        sysdoc = load()
        api = {"title": "API", "properties": {}, "$defs": {
            "doctorData": {"properties": {"checks": {"type": "array"}}},
            "doctorCheck": {"properties": {"id": {"type": "string"}}},
        }}
        nightly = {"title": "Nightly", "properties": {}}
        old = sysdoc.schema_reference(api, nightly)
        api["$defs"]["doctorCheck"]["properties"]["state"] = {"enum": ["info", "unknown"]}
        new = sysdoc.schema_reference(api, nightly)
        self.assertIn('`"info"`, `"unknown"`', new)
        self.assertNotEqual(old, new)

    def test_authored_reference_must_name_new_parser_spellings(self):
        sysdoc = load()
        sources = {
            "commands.rs": 'pub fn update(args: &[String]) { args.iter().any(|a| a == "--new"); }',
            "trace.rs": 'pub fn run(args: &[String]) {\n    match args.get(1) {\n'
                        '        Some("inspect") => run_analyze(args),\n    }\n}\n',
        }
        self.assertEqual(sysdoc.cli_doc_problems(
            sources, "`irlume update --old`\n`irlume ir-setup --new`\n`irlume trace analyze`\n"),
            ["irlume trace inspect", "irlume update --new"])
        self.assertEqual(sysdoc.cli_doc_problems(sources, "`irlume update --new`\n`irlume trace inspect`\n"),
                         [])

    def test_updates_does_not_overwrite_retired_top_level_doc_stubs(self):
        targets = load().updates(ROOT)
        self.assertNotIn(ROOT / "docs/MACHINE-API.md", targets)
        self.assertNotIn(ROOT / "docs/INTEGRATION.md", targets)


class Environment(unittest.TestCase):
    def test_documented_environment_names_require_non_comment_code(self):
        sysdoc = load()
        code = ('std::env::var("IRLUME_CURRENT");\n// "IRLUME_GONE"\n'
                'eprintln!("IRLUME_GONE");\n'
                '#[cfg(test)]\nmod tests { fn setup() { std::env::var("IRLUME_GONE"); } }\n')
        self.assertEqual(sysdoc.environment_names("reader.rs", code), {"IRLUME_CURRENT"})
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            doc = root / "docs/user/setup.md"
            doc = doc.parent / "nested" / doc.name
            doc.parent.mkdir(parents=True)
            doc.write_text("Set `IRLUME_CURRENT` or `IRLUME_GONE`.\n", encoding="utf-8")
            archive = root / "docs/architecture/adr/0001.md"
            archive.parent.mkdir(parents=True)
            archive.write_text("Historical `IRLUME_RETIRED`.\n", encoding="utf-8")
            (root / "README.md").write_text("Set `IRLUME_GONE`.\n", encoding="utf-8")
            self.assertEqual(sysdoc.unknown_environment(root, {"IRLUME_CURRENT"}),
                             ["README.md:1: IRLUME_GONE", "docs/user/nested/setup.md:1: IRLUME_GONE"])

    def test_collector_requires_a_read_not_a_diagnostic_or_test_assignment(self):
        sysdoc = load()
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            subprocess.run(["git", "init", "-q", work], check=True)
            source = root / "crates/test/src/main.rs"
            source.parent.mkdir(parents=True)
            read = 'std::env::var_os(CURRENT);'
            source.write_text(
                'const CURRENT: &str = "IRLUME_CURRENT";\n'
                f'fn read() {{ {read} eprintln!("IRLUME_CURRENT"); }}\n'
                '#[cfg(test)]\nmod tests { fn setup() { std::env::set_var("IRLUME_CURRENT", "1"); } }\n',
                encoding="utf-8",
            )
            shell = root / "scripts/run.sh"
            shell.parent.mkdir()
            shell.write_text('true # ${IRLUME_CURRENT:-1}\n', encoding="utf-8")
            source.with_name("tests.rs").write_text(
                'fn fixture() { std::env::var("IRLUME_CURRENT"); }\n', encoding="utf-8")
            subprocess.run(["git", "-C", work, "add", "--", "crates", "scripts"], check=True)
            self.assertIn("IRLUME_CURRENT", sysdoc.known_environment(root))
            source.write_text(source.read_text(encoding="utf-8").replace(read, ""), encoding="utf-8")
            self.assertNotIn("IRLUME_CURRENT", sysdoc.known_environment(root))


class PullRequestPolicy(unittest.TestCase):
    def test_each_changed_surface_needs_matching_docs(self):
        rule = load().missing_pr_docs
        changes = [("M", "kcm/src/controller.cpp"), ("M", "crates/irlume-cli/src/main.rs"),
                   ("M", "docs/reference/COMMANDS.md")]
        self.assertEqual(rule(changes), ["KCM"])
        self.assertEqual(rule(changes + [("M", "docs/user/KCM.md-unrelated.md")]), ["KCM"])
        self.assertEqual(rule(changes + [("M", "docs/user/KCM.md")]), [])

    def test_deletions_and_dated_research_do_not_satisfy_the_gate(self):
        rule = load().missing_pr_docs
        changes = [("D", "packaging/debian/nfpm.yaml"), ("D", "docs/user/PLATFORMS.md"),
                   ("M", "docs/research/old.md")]
        self.assertEqual(rule(changes), ["packaging"])
        self.assertEqual(rule(changes + [("M", "CHANGELOG.md")]), [])
        self.assertEqual(rule(changes, labels={"docs-not-needed"}), [])

    def test_credits_are_not_cli_or_schema_docs_and_packaging_readme_counts(self):
        rule = load().missing_pr_docs
        changes = [("M", "crates/irlume-cli/src/main.rs"), ("M", "schemas/machine-api-v1.schema.json"),
                   ("M", "docs/reference/CREDITS.md")]
        self.assertEqual(rule(changes), ["CLI", "schemas"])
        self.assertEqual(rule([("M", "packaging/README.md")]), [])

    def test_split_user_and_reference_docs_satisfy_matching_scopes(self):
        rule = load().missing_pr_docs
        cli_split_docs = (
            "docs/user/KEYRING.md",
            "docs/user/SUDO.md",
            "docs/reference/CONFIGURATION.md",
            "docs/reference/PAM-WIRING.md",
            "docs/reference/RETRY-ACCOUNTING.md",
            "docs/reference/UNINSTALL-RECOVERY.md",
            "docs/reference/EXPERIMENTAL-MODES.md",
            "docs/reference/TRACING.md",
        )
        for doc in cli_split_docs:
            with self.subTest(scope="CLI", doc=doc):
                self.assertEqual(rule([("M", "crates/irlume-cli/src/main.rs"), ("M", doc)]), [])

        packaging_split_docs = (
            "docs/user/KEYRING.md",
            "docs/user/SUDO.md",
            "docs/reference/CONFIGURATION.md",
            "docs/reference/PACKAGING.md",
            "docs/reference/PAM-WIRING.md",
            "docs/reference/UNINSTALL-RECOVERY.md",
            "docs/reference/EXPERIMENTAL-MODES.md",
        )
        for doc in packaging_split_docs:
            with self.subTest(scope="packaging", doc=doc):
                self.assertEqual(rule([("M", "packaging/debian/nfpm.yaml"), ("M", doc)]), [])

    def test_git_diff_uses_the_pr_merge_parent_not_branch_history(self):
        sysdoc = load()
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)

            def git(*args):
                return subprocess.check_output(["git", "-C", work, *args], text=True).strip()

            git("init", "-q", "-b", "main")
            git("config", "user.name", "Test")
            git("config", "user.email", "test@example.invalid")
            git("config", "commit.gpgsign", "false")
            git("commit", "--allow-empty", "-m", "common")
            git("branch", "topic")
            path = root / "README.md"
            path.write_text("base-only\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "base only")
            base = git("rev-parse", "HEAD")
            git("checkout", "-q", "topic")
            path = root / "kcm/filename with spaces.cpp"
            path.parent.mkdir()
            path.write_text("topic-only\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "topic only")
            head = git("rev-parse", "HEAD")
            git("checkout", "-q", "main")
            git("merge", "--no-ff", "--no-edit", "topic")
            self.assertEqual(sysdoc.pr_changes(root, base, head),
                             [("A", "kcm/filename with spaces.cpp")])
            with self.assertRaises(ValueError):
                sysdoc.pr_changes(root, head, base)
            with tempfile.TemporaryDirectory() as checkout:
                subprocess.run(["git", "clone", "-q", "--depth", "2", root.as_uri(), checkout], check=True)
                event = root / "event.json"
                event.write_text(json.dumps({"pull_request": {
                    "base": {"sha": base}, "head": {"sha": head}, "labels": [{"name": "docs-not-needed"}],
                }}), encoding="utf-8")
                self.assertEqual(sysdoc.pr_policy(Path(checkout), event), 0)
                with self.assertRaises(ValueError):
                    sysdoc.pr_changes(Path(checkout), base, "0" * 40)
                subprocess.run(["git", "-C", checkout, "checkout", "-q", "--detach", head], check=True)
                with self.assertRaises(ValueError):
                    sysdoc.pr_policy(Path(checkout), event)


class DocsStyle(unittest.TestCase):
    def test_flags_em_dash_and_banned_terms_in_curated_prose_only(self):
        sysdoc = load()
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            user_doc = root / "docs/user/SETUP.md"
            user_doc.parent.mkdir(parents=True)
            user_doc.write_text(
                "Good line with `irlume camera-mode` and `support bundle` inside backticks.\n"
                "```sh\n# em dash \u2014 and log dump inside fence stay ignored\n```\n"
                "Bad em dash \u2014 here.\n"
                "Attach a Support Bundle or Camera Mode note.\n",
                encoding="utf-8",
            )
            contrib = root / ".github/CONTRIBUTING.md"
            contrib.parent.mkdir(parents=True)
            contrib.write_text("Avoid a log dump or dual mode phrase.\n", encoding="utf-8")
            adr = root / "docs/architecture/adr/0001.md"
            adr.parent.mkdir(parents=True)
            adr.write_text("Historical \u2014 support bundle.\n", encoding="utf-8")
            self.assertEqual(
                sysdoc.docs_style_problems(root),
                [
                    ".github/CONTRIBUTING.md:1: banned term 'dual mode'",
                    ".github/CONTRIBUTING.md:1: banned term 'log dump'",
                    "docs/user/SETUP.md:5: Unicode em dash U+2014",
                    "docs/user/SETUP.md:6: banned term 'camera mode'",
                    "docs/user/SETUP.md:6: banned term 'support bundle'",
                ],
            )

    def test_style_edge_cases_fences_multiline_spans_plurals_and_scope(self):
        sysdoc = load()
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            # Column-0 inline triple-backtick span, multi-backtick span, tilde & 4-backtick fences,
            # wrapped inline code (no false positive), wrapped banned term (flagged), plurals, escapes,
            # and paragraph-bounded unmatched backtick.
            ref_doc = root / "docs/reference/SAMPLE.md"
            ref_doc.parent.mkdir(parents=True)
            ref_doc.write_text(
                "```inline``` with em dash \u2014 and support bundle.\n"
                "Multi-backtick ``foo `bar` support bundle`` is safe.\n"
                "Wrapped `inline\nsupport bundle` span is safe.\n"
                "Wrapped support\nbundle across lines.\n"
                "Plurals: log dumps, camera modes, dual-mode.\n"
                "Escaped \\`support bundle\\` and literal \\\\`log dump`.\n"
                "~~~md\n```sh\nem dash \u2014 and support bundle inside tilde fence\n```\n~~~\n"
                "````md\n```\nem dash \u2014 and log dump inside 4-backtick fence\n```\n````\n"
                "Stray `backtick in paragraph one.\n\n"
                "Paragraph two still catches support bundles.\n",
                encoding="utf-8",
            )
            for rel, body in (
                ("README.md", "Root doc \u2014 check.\n"),
                ("docs/README.md", "Docs index camera modes.\n"),
                ("docs/security/THREAT.md", "Security dual mode.\n"),
            ):
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(body, encoding="utf-8")
            self.assertEqual(
                sysdoc.docs_style_problems(root),
                [
                    "README.md:1: Unicode em dash U+2014",
                    "docs/README.md:1: banned term 'camera mode'",
                    "docs/reference/SAMPLE.md:1: Unicode em dash U+2014",
                    "docs/reference/SAMPLE.md:1: banned term 'support bundle'",
                    "docs/reference/SAMPLE.md:5: banned term 'support bundle'",
                    "docs/reference/SAMPLE.md:7: banned term 'camera mode'",
                    "docs/reference/SAMPLE.md:7: banned term 'dual mode'",
                    "docs/reference/SAMPLE.md:7: banned term 'log dump'",
                    "docs/reference/SAMPLE.md:8: banned term 'support bundle'",
                    "docs/reference/SAMPLE.md:21: banned term 'support bundle'",
                    "docs/security/THREAT.md:1: banned term 'dual mode'",
                ],
            )

    def test_style_block_boundaries_containers_and_masked_barriers(self):
        sysdoc = load()
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            doc = root / "docs/reference/BOUNDARIES.md"
            doc.parent.mkdir(parents=True)
            doc.write_text(
                # Thread #7: ATX heading interrupts paragraph without blank line
                "Stray `tick\n"
                "# support bundle\n"
                "Later `tick\n\n"
                # Thread #8: list-contained fence (code ignored, prose after checked)
                "- ```sh\n"
                "  support bundle and \u2014\n"
                "  ```\n"
                "After log dump.\n\n"
                # Thread #8: blockquote-contained fence + blockquote exit auto-close
                "> ```sh\n"
                "> support bundle and \u2014\n"
                "> ```\n"
                "> After camera mode.\n\n"
                "> ```sh\n"
                "> unclosed support bundle\n"
                "Exited dual mode.\n\n"
                # Thread #9: boundaries prevent false matches across paragraphs, code, fences, bullets
                "Paragraph ending in support\n\n"
                "bundle in next paragraph.\n\n"
                "Inline support `other` bundle stays safe.\n\n"
                "Before fence support\n"
                "```sh\n"
                "ignored\n"
                "```\n"
                "bundle after fence.\n\n"
                "- Item ending in support\n"
                "- bundle in next item\n"
                "- Wrapped list support\n"
                "  bundle continuation.\n"
                "- Outer\n"
                "  - Inner:\n"
                "    ```sh\n"
                "    support bundle and \u2014\n"
                "    ```\n"
                "  After dual-mode.\n",
                encoding="utf-8",
            )
            self.assertEqual(
                sysdoc.docs_style_problems(root),
                [
                    "docs/reference/BOUNDARIES.md:2: banned term 'support bundle'",
                    "docs/reference/BOUNDARIES.md:8: banned term 'log dump'",
                    "docs/reference/BOUNDARIES.md:13: banned term 'camera mode'",
                    "docs/reference/BOUNDARIES.md:17: banned term 'dual mode'",
                    "docs/reference/BOUNDARIES.md:33: banned term 'support bundle'",
                    "docs/reference/BOUNDARIES.md:40: banned term 'dual mode'",
                ],
            )

    def test_checked_in_curated_docs_pass_style_check(self):
        self.assertEqual(load().docs_style_problems(ROOT), [])


if __name__ == "__main__":
    unittest.main()
