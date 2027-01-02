#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Check the issue chooser's config, discussion forms, and curated links.

.github/ISSUE_TEMPLATE/config.yml decides what the issue chooser offers,
and .github/DISCUSSION_TEMPLATE/*.yml defines the discussion category forms;
a YAML mistake there changes what reporters see while everything else stays
green. The curated documents tell people where to go, so one that links a
repository feature which is turned off (such as the wiki) leads them to a
page that accepts nothing. The check runs against the repository's real files
and tests itself with fixtures: no network, no repository changes.

The pinned tool and model downloads in CI also live here (#1470). curl's
--retry alone retries only a timeout and HTTP 408, 429, 500, 502, 503, 504,
522 and 524, so a transient 618 from the release host failed a required
check. Each pinned download must carry --fail, its --retry count,
--retry-all-errors and an output file, and real curl is run against a
loopback server to show a transient status is retried while a permanent 404
or 403 still fails with exit 22 and leaves no file.

Run: python3 scripts/ci/test-github-hygiene.py
"""
import http.server
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[2]
CHOOSER = ROOT / '.github/ISSUE_TEMPLATE/config.yml'

try:
    import yaml
except ImportError:
    # ci.yml installs PyYAML before this runs, so in CI the config cases
    # cannot drop out unnoticed; locally they skip.
    if os.environ.get('GITHUB_ACTIONS') == 'true':
        sys.exit('PyYAML is missing on the CI runner')
    yaml = None

# Links to repository features that are turned off. A curated document
# carrying one points people at a page GitHub shows as unavailable.
# Discussions returned on 2026-12-11; Wiki remains turned off. Add a URL
# when another feature goes, drop one when a feature returns. Both schemes
# are listed: an http link reaches the same unavailable page.
TURNED_OFF_URLS = (
    'https://github.com/archledger/irlume/wiki',
    'http://github.com/archledger/irlume/wiki',
)

# Discussion category forms whose filenames must match the live category slugs
# (`announcements` is maintainer-only and intentionally has no form).
DISCUSSION_FORMS = (
    'hardware-distros.yml',
    'ideas-feedback.yml',
    'q-a.yml',
)

# Dated records and individual ADRs are archives, not directions.
DOC_SECTIONS = ('user', 'reference', 'security', 'architecture')
COMMUNITY_DOCUMENTS = ('CODE_OF_CONDUCT.md', 'CONTRIBUTING.md', 'GOVERNANCE.md',
                       'SECURITY.md', 'SUPPORT.md')
CURATED_DOCUMENTS = ('README.md', 'docs/README.md', '.github/pull_request_template.md',
                     *(f'.github/{name}' for name in COMMUNITY_DOCUMENTS))


def curated_documents(root=ROOT):
    """Read current guides, community files, issue templates, and discussion forms."""
    paths = [root / name for name in CURATED_DOCUMENTS]
    for section in DOC_SECTIONS:
        paths += sorted((root / 'docs' / section).glob('*.md'))
    paths += sorted((root / '.github/ISSUE_TEMPLATE').glob('*.md'))
    paths += sorted((root / '.github/ISSUE_TEMPLATE').glob('*.yml'))
    paths += sorted((root / '.github/DISCUSSION_TEMPLATE').glob('*.yml'))
    return paths


def config_problems(text, where='config.yml'):
    """Shape problems of an issue-chooser config, [] when it is as GitHub
    documents it: a boolean blank_issues_enabled, and contact links that
    each carry a name, an http(s) URL and about text."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as error:
        return [f'{where}: not valid YAML: {str(error).splitlines()[0]}']
    if not isinstance(data, dict):
        return [f'{where}: expected a mapping at the top level']
    problems = []
    if 'blank_issues_enabled' not in data:
        problems.append(f'{where}: blank_issues_enabled is missing')
    elif not isinstance(data['blank_issues_enabled'], bool):
        problems.append(f'{where}: blank_issues_enabled must be a boolean, not '
                        f'{type(data["blank_issues_enabled"]).__name__}')
    links = data.get('contact_links')
    if links is None:
        links = []
    if not isinstance(links, list):
        problems.append(f'{where}: contact_links must be a list')
        links = []
    for n, link in enumerate(links, 1):
        where_link = f'{where}: contact link {n}'
        if not isinstance(link, dict):
            problems.append(f'{where_link}: expected a mapping')
            continue
        for key in ('name', 'url', 'about'):
            value = link.get(key)
            if not isinstance(value, str) or not value.strip():
                problems.append(f'{where_link}: {key} must be a non-empty string')
        url = link.get('url')
        if isinstance(url, str) and url.strip() and not url.startswith(('http://', 'https://')):
            problems.append(f'{where_link}: url must be an http or https URL')
    return problems


def discussion_form_problems(text, where='discussion.yml'):
    """Shape problems of a GitHub Discussion category form, [] when valid."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as error:
        return [f'{where}: not valid YAML: {str(error).splitlines()[0]}']
    if not isinstance(data, dict):
        return [f'{where}: expected a mapping at the top level']
    problems = []
    extra = set(data.keys()) - {'body', 'title', 'labels'}
    if extra:
        problems.append(f'{where}: unexpected top-level keys: {sorted(extra)}')
    body = data.get('body')
    if not isinstance(body, list) or not body:
        problems.append(f'{where}: body must be a non-empty list')
        return problems
    non_md = 0
    seen_ids = set()
    for idx, item in enumerate(body, 1):
        if not isinstance(item, dict):
            problems.append(f'{where}: item {idx} must be a mapping')
            continue
        kind = item.get('type')
        attrs = item.get('attributes')
        if kind == 'markdown':
            if not isinstance(attrs, dict) or not isinstance(attrs.get('value'), str) or not attrs['value'].strip():
                problems.append(f'{where}: markdown item {idx} needs non-empty attributes.value')
        elif kind in {'input', 'textarea', 'dropdown', 'checkboxes'}:
            non_md += 1
            if 'id' in item:
                field_id = item['id']
                if not isinstance(field_id, str) or not field_id.strip():
                    problems.append(f'{where}: item {idx} ({kind}) needs non-empty id')
                elif field_id in seen_ids:
                    problems.append(f'{where}: duplicate id {field_id!r}')
                else:
                    seen_ids.add(field_id)
            if not isinstance(attrs, dict) or not isinstance(attrs.get('label'), str) or not attrs['label'].strip():
                problems.append(f'{where}: item {idx} ({kind}) needs non-empty attributes.label')
            elif kind == 'dropdown':
                opts = attrs.get('options')
                if not isinstance(opts, list) or not opts or not all(isinstance(o, str) and o.strip() for o in opts):
                    problems.append(f'{where}: item {idx} (dropdown) needs non-empty string attributes.options')
                elif len(set(opts)) != len(opts):
                    problems.append(f'{where}: item {idx} (dropdown) options must be distinct')
            elif kind == 'checkboxes':
                opts = attrs.get('options')
                if not isinstance(opts, list) or not opts or not all(
                    isinstance(o, dict) and isinstance(o.get('label'), str) and o['label'].strip()
                    for o in opts
                ):
                    problems.append(f'{where}: item {idx} (checkboxes) needs non-empty attributes.options with labels')
        else:
            problems.append(f'{where}: item {idx} has unknown type {kind!r}')
    if non_md == 0:
        problems.append(f'{where}: body must contain at least one non-markdown field')
    return problems


def turned_off_links(text):
    """The turned-off feature URLs that appear in `text`, subpages included."""
    return [url for url in TURNED_OFF_URLS if url in text]


@unittest.skipIf(yaml is None, 'PyYAML not installed')
class ConfigShape(unittest.TestCase):
    def test_the_repositorys_config_has_the_documented_shape(self):
        self.assertEqual(config_problems(CHOOSER.read_text(),
                                         str(CHOOSER.relative_to(ROOT))), [])

    def test_discussion_forms_have_the_documented_shape(self):
        forms = sorted((ROOT / '.github/DISCUSSION_TEMPLATE').glob('*.yml'))
        self.assertEqual([form.name for form in forms], list(DISCUSSION_FORMS))
        for form in forms:
            with self.subTest(form.name):
                self.assertEqual(
                    discussion_form_problems(form.read_text(), str(form.relative_to(ROOT))),
                    [],
                )

    def test_a_minimal_discussion_form_without_ids_passes(self):
        form = ('body:\n'
                '  - type: input\n'
                '    attributes:\n'
                '      label: Question\n'
                '  - type: checkboxes\n'
                '    attributes:\n'
                '      label: Checks\n'
                '      options:\n'
                '        - label: Confirmed\n')
        self.assertEqual(discussion_form_problems(form, 'fixture.yml'), [])

    def test_a_broken_discussion_form_is_refused(self):
        cases = {
            'bad yaml': 'body:\n  - type: input\n   id: x\n',
            'unexpected top-level key': 'name: Q&A\nbody:\n  - type: input\n    id: q\n    attributes:\n      label: Q\n',
            'markdown only': 'body:\n  - type: markdown\n    attributes:\n      value: Hi\n',
            'empty id': ('body:\n'
                         '  - type: input\n    id: ""\n    attributes:\n      label: A\n'),
            'duplicate id': ('body:\n'
                             '  - type: input\n    id: a\n    attributes:\n      label: A\n'
                             '  - type: input\n    id: a\n    attributes:\n      label: B\n'),
            'empty dropdown': ('body:\n'
                               '  - type: dropdown\n    id: d\n    attributes:\n'
                               '      label: D\n      options: []\n'),
        }
        for what, text in cases.items():
            with self.subTest(what):
                self.assertNotEqual(discussion_form_problems(text, 'fixture.yml'), [])

    def test_a_minimal_config_passes(self):
        self.assertEqual(config_problems('blank_issues_enabled: true\n'), [])
        one_link = ('blank_issues_enabled: false\n'
                    'contact_links:\n'
                    '  - name: Security problem, or not sure whether it is one\n'
                    '    url: https://irlume.org/security/#disclosure\n'
                    '    about: Report it privately by email to security@irlume.org.\n')
        self.assertEqual(config_problems(one_link), [])

    def test_a_broken_config_is_refused(self):
        cases = {
            'indentation': ('blank_issues_enabled: true\n'
                            'contact_links:\n'
                            '  - name: Security problem\n'
                            '   url: https://example.com/report\n'),
            'not a mapping': '- blank_issues_enabled: true\n',
            'missing blank flag': 'contact_links: []\n',
            'blank flag not a boolean': 'blank_issues_enabled: maybe later\n',
            'contact_links not a list': 'blank_issues_enabled: true\ncontact_links: name\n',
            'link not a mapping': ('blank_issues_enabled: true\n'
                                   'contact_links:\n  - https://example.com/report\n'),
            'missing about': ('blank_issues_enabled: true\n'
                              'contact_links:\n'
                              '  - name: Security problem\n'
                              '    url: https://example.com/report\n'),
            'empty name': ('blank_issues_enabled: true\n'
                           'contact_links:\n'
                           '  - name: ""\n'
                           '    url: https://example.com/report\n'
                           '    about: Report it privately.\n'),
            'url without a scheme': ('blank_issues_enabled: true\n'
                                     'contact_links:\n'
                                     '  - name: Security problem\n'
                                     '    url: example.com/report\n'
                                     '    about: Report it privately.\n'),
        }
        for what, text in cases.items():
            with self.subTest(what):
                self.assertNotEqual(config_problems(text, 'fixture.yml'), [])


class CuratedLinks(unittest.TestCase):
    def test_community_files_live_only_in_dot_github(self):
        for name in COMMUNITY_DOCUMENTS:
            with self.subTest(name):
                self.assertTrue((ROOT / '.github' / name).is_file())
                self.assertFalse((ROOT / name).exists())

    def test_the_curated_documents_exist(self):
        # A renamed or moved file must fail here, not quietly leave the set.
        for name in CURATED_DOCUMENTS:
            self.assertTrue((ROOT / name).is_file(), f'{name} is missing')
        for section in DOC_SECTIONS:
            self.assertTrue(list((ROOT / 'docs' / section).glob('*.md')),
                            f'docs/{section}/*.md matched nothing')
        self.assertIn(CHOOSER, curated_documents())

    def test_no_curated_document_links_a_turned_off_feature(self):
        for path in curated_documents():
            with self.subTest(path.relative_to(ROOT)):
                self.assertEqual(turned_off_links(path.read_text()), [])

    def test_a_link_to_a_turned_off_feature_is_found(self):
        page = ('Setup guides live at\n'
                'https://github.com/archledger/irlume/wiki.')
        self.assertEqual(turned_off_links(page), [TURNED_OFF_URLS[0]])
        subpage = 'https://github.com/archledger/irlume/wiki/Setup'
        self.assertEqual(turned_off_links(subpage), [TURNED_OFF_URLS[0]])
        # The plain-http spelling reaches the same unavailable page.
        insecure = 'see http://github.com/archledger/irlume/wiki'
        self.assertEqual(turned_off_links(insecure), [TURNED_OFF_URLS[1]])
        self.assertEqual(turned_off_links('https://github.com/archledger/irlume/issues'), [])
        self.assertEqual(turned_off_links('https://github.com/archledger/irlume/discussions'), [])
        self.assertEqual(turned_off_links('https://github.com/another/project/wiki'), [])
        self.assertEqual(turned_off_links('http://github.com/another/project/wiki'), [])


# Every pinned download, by file, with the retry options it must keep. A new
# curl call in one of these files, or a removed one, changes the count and
# fails here until it is listed.
PINNED_DOWNLOADS = {
    '.github/workflows/ci.yml': [{'--retry': '3'}],
    '.github/workflows/hardware-checks.yml': [{'--retry': '3'}],
    '.github/workflows/workflow-audit.yml': [{'--retry': '3'}],
    'scripts/fetch-ort.sh': [{'--retry': '3', '--retry-delay': '2'}],
    'scripts/fetch-models.sh': [{'--retry': '3', '--retry-delay': '2'}],
}
CURL_VALUE_OPTIONS = {'-o', '--output', '--retry', '--retry-delay'}


def curl_commands(text):
    """The curl invocations in `text` as token lists, one per call,
    continuation lines joined, comments skipped, everything before each
    `curl` dropped."""
    joined = text.replace('\\\n', ' ')
    commands = []
    for line in joined.splitlines():
        stripped = line.strip()
        if 'curl' not in stripped or stripped.startswith('#'):
            continue
        tokens = shlex.split(stripped, comments=True)
        # `command -v curl` checks for the tool; it downloads nothing.
        calls = [i for i, token in enumerate(tokens)
                 if token == 'curl' and tokens[i - 1:i] != ['-v']]
        # One list per call: a second curl on the line is checked on its own.
        for start, end in zip(calls, calls[1:] + [len(tokens)]):
            commands.append(tokens[start + 1:end])
    return commands


def curl_options(tokens):
    """(flags, values): long flags, short letters expanded, and the values
    of the options that take one."""
    flags, values = set(), {}
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if token in CURL_VALUE_OPTIONS:
            values[token] = tokens[i + 1]
            flags.add(token)
            i += 2
            continue
        if token.startswith('--'):
            flags.add(token)
        elif token.startswith('-') and len(token) > 1:
            letters = token[1:]
            flags.update('-' + c for c in letters)
            if letters.endswith('o') and i + 1 < len(tokens):
                values['-o'] = tokens[i + 1]
                i += 1
        i += 1
    return flags, values


def download_problems(tokens, expected):
    flags, values = curl_options(tokens)
    problems = []
    if not flags & {'--fail', '-f'}:
        problems.append('no --fail: an HTTP error would pass as a download')
    if '--retry-all-errors' not in flags:
        problems.append('no --retry-all-errors: a transient status outside '
                        "curl's default retry set is not retried")
    if not flags & {'-o', '--output', '-O', '--remote-name'}:
        problems.append('no output file: curl cannot discard a failed '
                        "attempt's data before retrying")
    for option, value in expected.items():
        if values.get(option) != value:
            problems.append(f'{option} is {values.get(option)!r}, want {value!r}')
    return problems


class PinnedDownloads(unittest.TestCase):
    def test_every_pinned_download_retries_every_error(self):
        for name, expected in PINNED_DOWNLOADS.items():
            commands = curl_commands((ROOT / name).read_text())
            with self.subTest(name):
                self.assertEqual(len(commands), len(expected),
                                 f'{name}: curl calls changed, update PINNED_DOWNLOADS')
                for tokens, want in zip(commands, expected):
                    self.assertEqual(download_problems(tokens, want), [], ' '.join(tokens))

    def test_a_download_missing_a_retry_option_is_found(self):
        cases = {
            'no retry-all-errors': 'curl --fail --location --retry 3 -o out "$url"',
            'no fail': 'curl --location --retry 3 --retry-all-errors -o out "$url"',
            'stdout': 'curl -fsSL --retry 3 --retry-all-errors "$url" > out',
            'fewer retries': 'curl -fsSLO --retry 1 --retry-all-errors "$url"',
        }
        for what, line in cases.items():
            with self.subTest(what):
                [tokens] = curl_commands(line)
                self.assertNotEqual(download_problems(tokens, {'--retry': '3'}), [])
        [tokens] = curl_commands('curl -fsSLO --retry 3 --retry-all-errors \\\n  "$url"')
        self.assertEqual(download_problems(tokens, {'--retry': '3'}), [])

    def test_two_downloads_on_one_line_are_checked_apart(self):
        # The second call's missing option must not hide behind the first's.
        line = ('curl -fsSL --retry 3 --retry-all-errors -o a "$a" && '
                'curl -fsSL --retry 3 -o b "$b"')
        first, second = curl_commands(line)
        self.assertEqual(download_problems(first, {'--retry': '3'}), [])
        self.assertNotEqual(download_problems(second, {'--retry': '3'}), [])
        self.assertNotIn('curl', first)


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        hits = self.server.hits
        hits[self.path] = hits.get(self.path, 0) + 1
        if self.path == '/flaky' and hits[self.path] == 1:
            status = 618
        elif self.path == '/gone':
            status = 404
        elif self.path == '/forbidden':
            status = 403
        else:
            status = 200
        body = b'pinned asset\n' if status == 200 else b'error\n'
        self.send_response(status)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@unittest.skipIf(shutil.which('curl') is None, 'curl not installed')
class PinnedDownloadBehavior(unittest.TestCase):
    """Real curl with each pinned download's own options, URL and output
    swapped for a loopback server and a temporary file."""

    def setUp(self):
        self.server = Server(('127.0.0.1', 0), Handler)
        self.server.hits = {}
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)

    def fetch(self, tokens, path):
        # Keep the options, drop the URL and the output file.
        options = []
        tokens = iter(tokens)
        for token in tokens:
            if token in ('-o', '--output'):
                next(tokens)
            elif token in CURL_VALUE_OPTIONS:
                options += [token, next(tokens)]
            elif token.startswith('--'):
                options.append(token)
            elif token.startswith('-') and token.strip('-O'):
                options.append(token.replace('O', ''))
        out = self.dir / 'asset'
        url = f'http://127.0.0.1:{self.server.server_address[1]}{path}'
        env = {k: v for k, v in os.environ.items() if 'proxy' not in k.lower()}
        # -q first: no ~/.curlrc changes what is being tested.
        result = subprocess.run(['curl', '-q', *options, '-o', str(out), url],
                                env=env, capture_output=True, timeout=120)
        return result.returncode, out, self.server.hits.get(path, 0)

    def pinned(self):
        for name in PINNED_DOWNLOADS:
            yield name, curl_commands((ROOT / name).read_text())[0]

    def test_a_transient_status_outside_the_default_set_is_retried(self):
        for name, tokens in self.pinned():
            with self.subTest(name):
                self.server.hits.clear()
                rc, out, hits = self.fetch(tokens, '/flaky')
                self.assertEqual((rc, hits), (0, 2))
                self.assertEqual(out.read_bytes(), b'pinned asset\n')
                out.unlink()

    def test_a_permanent_failure_still_fails_and_leaves_no_file(self):
        # --retry-all-errors retries a 404 or 403 too (curl's
        # docs/cmdline-opts/retry-all-errors.md): the download still fails
        # with exit 22 and no file, after its retries.
        cases = (('scripts/fetch-ort.sh', '/gone'),
                 ('.github/workflows/hardware-checks.yml', '/forbidden'))
        for name, path in cases:
            with self.subTest(name, path=path):
                rc, out, hits = self.fetch(curl_commands((ROOT / name).read_text())[0], path)
                self.assertEqual(rc, 22)
                self.assertEqual(hits, 4)
                self.assertFalse(out.exists())


if __name__ == '__main__':
    unittest.main(verbosity=2)
