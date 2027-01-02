#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Execute package hooks with isolated command shims; never change host services.

Requires dpkg and vercmp so migration decisions use the native comparators.
The shell executes a copy with /var/lib/irlume and /run/systemd/system relocated
into the fixture to isolate the timer marker and manager-presence check;
service commands and branches are unchanged. Fedora's %post uses its one macro,
%systemd_post, replaced by the preset call it makes on a first install.
All external commands use a private PATH.
These tests cover hook decisions, not systemd's dependency/activation engine.
"""
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
DAEMON = "irlumed.service"
SOCKET = "irlumed.socket"
RECONCILE = ("irlume-reconcile.path", "irlume-reconcile.timer", "irlume-reconcile.service")
LIGHTDM_REFRESH = ("irlume-lightdm-refresh.path", "irlume-lightdm-refresh.timer",
                   "irlume-lightdm-refresh.service")
FEDORA_PRESET = [line.split()[1] for line in
                 (ROOT / "packaging/fedora/90-irlume.preset").read_text().splitlines()
                 if line.startswith("enable ")]
# Where to report a problem: what the Arch and Debian hooks print on a first
# install, the lines scripts/install.sh prints after a failure or for a daemon
# that is not active.
SECURITY_EMAIL = "security@irlume.org"
SECURITY_URL = "https://irlume.org/security/#disclosure"
CHOOSER_URL = "https://github.com/archledger/irlume/issues/new/choose"
WHERE_TO_REPORT = (
    "Security problem (a photo, video, mask or another person got in,",
    "face sign-in worked without your face, or face data was exposed),",
    "or not sure? Never post it publicly. Report it privately by email:",
    SECURITY_EMAIL,
    f"Details and PGP key: {SECURITY_URL}",
    f"Anything else: {CHOOSER_URL}",
)
ATTACH_A_REPORT = "Your own words are fine; attach the file `irlume support-report` writes."

# Model the systemctl command boundary, including enable vs. --now and masks.
# Unsupported commands are recorded as errors even when a hook ignores status.
SHIM = r'''
import json
import os
from pathlib import Path
import sys

path = Path(os.environ["HOOK_STATE"])
state = json.loads(path.read_text())
name = Path(sys.argv[0]).name
args = sys.argv[1:]
state["calls"].append([name, *args])
status = 0

def unexpected():
    state["errors"].append([name, *args])
    return 99

if name == "systemctl" and state.get("fail_systemctl", False):
    status = 1
elif name == "systemctl":
    root_arg = None
    rem = list(args)
    if rem and rem[0].startswith("--root="):
        root_arg = rem.pop(0).split("=", 1)[1]
    no_reload = False
    if rem and rem[0] == "--no-reload" and len(rem) > 1 and rem[1] == "disable":
        no_reload = True
        rem.pop(0)
    verb = rem[0] if rem else ""
    flags = [arg for arg in rem[1:] if arg.startswith("-")]
    units = [arg for arg in rem[1:] if not arg.startswith("-")]
    if root_arg is not None:
        if root_arg != os.environ.get("DPKG_ROOT") or verb != "enable" or flags or not units or no_reload:
            status = unexpected()
        else:
            for unit_name in units:
                unit = state["units"].get(unit_name)
                if unit is None:
                    status = unexpected()
                elif unit["enabled"] in {"masked", "masked-runtime"}:
                    status = 1
                else:
                    unit["enabled"] = "enabled"
    elif verb == "daemon-reload" and not flags and not units:
        pass
    elif verb in {"disable", "stop"} and units and flags in ([], ["--now"]) and (
        verb == "disable" or not flags
    ):
        for unit_name in units:
            unit = state["units"].get(unit_name)
            if unit is None:
                status = unexpected()
            else:
                if verb == "disable":
                    unit["enabled"] = "disabled"
                if verb == "stop" or "--now" in flags:
                    unit["active"] = False
    elif args[:2] == ["--no-reload", "preset"] and len(args) > 2:
        # What %systemd_post runs on a first install; a mask stays.
        for unit_name in args[2:]:
            unit = state["units"].get(unit_name)
            if unit is None:
                status = unexpected()
            elif unit["enabled"] in {"masked", "masked-runtime"}:
                status = 1
            else:
                unit["enabled"] = "enabled" if unit_name in state["preset"] else "disabled"
    elif verb in {"is-enabled", "is-active"} and flags == ["--quiet"] and len(units) == 1:
        unit = state["units"].get(units[0])
        if unit is None:
            status = unexpected()
        elif verb == "is-enabled":
            status = 0 if unit["enabled"] in {"enabled", "enabled-runtime"} else 1
        else:
            status = 0 if unit["active"] else 3
    elif verb in {"enable", "start", "try-restart"} and units and (
        not flags or (verb == "enable" and flags == ["--now"])
    ):
        for unit_name in units:
            unit = state["units"].get(unit_name)
            if unit is None:
                status = unexpected()
                continue
            if unit["enabled"] in {"masked", "masked-runtime"}:
                status = 1
                continue
            if verb == "enable":
                unit["enabled"] = "enabled"
            if verb == "start" or (verb == "enable" and "--now" in flags):
                if not unit["active"]:
                    unit["starts"] += 1
                unit["active"] = True
            if verb == "try-restart" and unit["active"]:
                unit["restarts"] += 1
    else:
        status = unexpected()
elif name == "systemd-tmpfiles" and args == ["--create", "irlume.conf"]:
    pass
elif name == "mkdir" and args == ["-p", "-m", "0700", os.environ["HOOK_STATE_DIR"]]:
    if state.get("read_only_state", False):
        status = 1
    else:
        Path(args[3]).mkdir(mode=0o700, parents=True, exist_ok=True)
elif name == "touch" and args == [os.environ["HOOK_STATE_DIR"] + "/.reconcile-timer-armed"]:
    if state.get("read_only_state", False):
        status = 1
    else:
        Path(args[0]).touch()
elif name == "rm" and args == ["-rf", os.environ["HOOK_CACHE_DIR"]]:
    import shutil
    shutil.rmtree(args[1], ignore_errors=True)
elif name == "apparmor_parser" and args == ["-r", "/etc/apparmor.d/usr.bin.irlumed"]:
    if state.get("parser_fails", False):
        print("synthetic AppArmor parser failure", file=sys.stderr)
        status = 1
else:
    status = unexpected()

path.write_text(json.dumps(state))
sys.exit(status)
'''

class PackageServiceHookTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.commands = {}
        for name in ("dpkg", "vercmp", "cat", "bash", "sh"):
            executable = shutil.which(name)
            if executable is None:
                raise RuntimeError(f"required test dependency missing: {name}")
            cls.commands[name] = executable

    @staticmethod
    def _expand_fedora_section(body):
        lines = []
        for line in body.splitlines():
            if line.startswith("%systemd_post "):
                units = line.split(None, 1)[1]
                line = f"if [ $1 -eq 1 ]; then systemctl --no-reload preset {units} || :; fi"
            elif line.startswith("%systemd_preun "):
                units = line.split(None, 1)[1]
                line = (
                    "if [ $1 -eq 0 ]; then "
                    f"if [ -d /run/systemd/system ]; then systemctl --no-reload disable --now {units} || :; "
                    f"else systemctl --no-reload disable {units} || :; fi; "
                    "fi"
                )
            elif "%" in line and not line.lstrip().startswith("#"):
                raise AssertionError(f"no model for the macro in this spec line: {line}")
            lines.append(line.replace("%%", "%"))
        return "\n".join(lines) + "\n"

    @classmethod
    def fedora_post(cls):
        # The main package's %post, with %systemd_post replaced by what it
        # expands to (systemd's macros.systemd: on a first install,
        # systemd-update-helper runs `systemctl --no-reload preset` on the
        # units) and %% by the % it stands for.
        spec = (ROOT / "packaging/fedora/irlume.spec").read_text()
        body = spec.split("\n%post\n", 1)[1].split("\n%preun\n", 1)[0]
        return cls._expand_fedora_section(body)

    @classmethod
    def fedora_preun(cls):
        spec = (ROOT / "packaging/fedora/irlume.spec").read_text()
        body = spec.split("\n%preun\n", 1)[1].split("\n%postun\n", 1)[0]
        return cls._expand_fedora_section(body)

    @classmethod
    def fedora_triggers(cls):
        # Parse `%triggerun` and `%triggerpostun` blocks from the Fedora spec.
        # Real RPM (lib/psm.cc handleOneTrigger) breaks after the FIRST matching
        # trigger per (sense, source, target) pair, so reject duplicate
        # (sense, target) triggers in irlume.spec as an explicit invariant.
        spec = (ROOT / "packaging/fedora/irlume.spec").read_text()
        sections = spec.splitlines()
        by_sense = {"triggerun": [], "triggerpostun": []}
        seen_pairs = set()
        idx = 0
        while idx < len(sections):
            line = sections[idx]
            matched_sense = None
            for sense in ("triggerun", "triggerpostun"):
                prefix = f"%{sense} -- "
                if line.startswith(prefix):
                    matched_sense = sense
                    clause = line[len(prefix):].strip()
                    break
            if matched_sense is None:
                idx += 1
                continue
            parts = clause.split()
            if len(parts) != 3 or parts[1] != "<":
                raise AssertionError(f"unsupported Fedora trigger header: {line}")
            target, _, bound = parts
            pair = (matched_sense, target)
            if pair in seen_pairs:
                raise AssertionError(
                    f"duplicate Fedora %{matched_sense} on {target}: RPM stops after the "
                    "first matching trigger per (sense, target) pair"
                )
            seen_pairs.add(pair)
            idx += 1
            body_lines = []
            while idx < len(sections):
                nxt = sections[idx]
                if nxt.startswith("%") and not nxt.startswith("%%"):
                    break
                body_lines.append(nxt)
                idx += 1
            by_sense[matched_sense].append((target, bound, "\n".join(body_lines)))
        return by_sense

    @classmethod
    def fedora_upgrade_triggers(cls, old):
        # Simulate RPM upgrade trigger firing order: `%triggerun` before old
        # package erasure, then `%triggerpostun` after it, stopping after the
        # first match per sense just like real RPM. Uses `vercmp` (rpmvercmp).
        if old is None:
            return ""
        by_sense = cls.fedora_triggers()
        out = []
        for sense in ("triggerun", "triggerpostun"):
            for target, bound, body in by_sense[sense]:
                if target != "irlume":
                    continue
                cmp = subprocess.run(
                    [cls.commands["vercmp"], old, bound],
                    capture_output=True, text=True, check=True,
                )
                if int(cmp.stdout.strip()) < 0:
                    out.append(cls._expand_fedora_section(body))
                    break
        return "\n".join(out)

    def run_hook(self, family, service, socket, old="0.11.3", reconcile=("enabled", False),
                 timer_armed=True, hook="postinstall", action="configure", systemd=True,
                 fail_systemctl=False, dpkg_root=False, parser_fails=False,
                 apparmor_enabled=True, cache_present=False, has_systemctl=True,
                 read_only_state=False, expect_stderr=False):
        # reconcile is one (enabled, active) pair for all three units, or a
        # dict giving each unit its own. timer_armed=False leaves out the
        # one-time timer marker, as on an install from before 0.7.0 or an
        # Arch install that has not been upgraded since. parser_fails=True
        # makes apparmor_parser fail, the one case a hook may write to stderr.
        if isinstance(reconcile, tuple):
            reconcile = dict.fromkeys(RECONCILE, reconcile)
        with tempfile.TemporaryDirectory(prefix="irlume-hook-test-") as temp:
            directory = Path(temp)
            # A real marker under a private path works with both dash and Bash.
            # Do not override shell builtins: dash rejects a function named [.
            fixture_state = (
                (directory / "offline-root" / "var/lib/irlume")
                if dpkg_root
                else (directory / "var/lib/irlume")
            )
            if (not dpkg_root and not read_only_state) or timer_armed:
                fixture_state.mkdir(parents=True, exist_ok=True)
            fixture_cache = (
                (directory / "offline-root" / "var/cache/irlume")
                if dpkg_root
                else (directory / "var/cache/irlume")
            )
            if cache_present:
                (fixture_cache / "onnx").mkdir(parents=True)
            runtime = directory / "run/systemd/system"
            if systemd:
                runtime.mkdir(parents=True)
            apparmor_param = directory / "sys/module/apparmor/parameters/enabled"
            if apparmor_enabled is not None:
                apparmor_param.parent.mkdir(parents=True, exist_ok=True)
                apparmor_param.write_text("Y\n" if apparmor_enabled else "N\n")
            marker = fixture_state / ".reconcile-timer-armed"
            if timer_armed:
                marker.touch()
            if family == "fedora":
                if hook == "preremove":
                    text = self.fedora_preun()
                else:
                    text = self.fedora_post() + self.fedora_upgrade_triggers(old)
            else:
                text = (ROOT / (f"packaging/debian/{hook}.sh" if family == "debian"
                                else "packaging/arch/irlume.install")).read_text()
            script = directory / "hook.sh"
            relocated = (
                text.replace("/run/systemd/system", str(runtime))
                .replace("/sys/module/apparmor/parameters/enabled", str(apparmor_param))
            )
            if not dpkg_root:
                relocated = (
                    relocated.replace("/var/lib/irlume", str(fixture_state))
                    .replace("/var/cache/irlume", str(fixture_cache))
                )
            script.write_text(relocated)
            state_path = directory / "state.json"
            state_path.write_text(json.dumps({
                "units": {
                    DAEMON: {"enabled": service[0], "active": service[1], "starts": 0, "restarts": 0},
                    SOCKET: {"enabled": socket[0], "active": socket[1], "starts": 0, "restarts": 0},
                    **{unit: {"enabled": reconcile[unit][0], "active": reconcile[unit][1],
                               "starts": 0, "restarts": 0} for unit in RECONCILE},
                    **{unit: {"enabled": "enabled", "active": True,
                               "starts": 0, "restarts": 0} for unit in (
                                   *LIGHTDM_REFRESH, "irlume-lightdm-prepare.service", "lightdm.service")},
                },
                "preset": FEDORA_PRESET, "calls": [], "errors": [],
                "fail_systemctl": fail_systemctl, "parser_fails": parser_fails,
                "read_only_state": read_only_state,
            }))
            for name in ("systemctl", "systemd-tmpfiles", "apparmor_parser", "mkdir", "touch", "rm"):
                if name == "systemctl" and not has_systemctl:
                    continue
                shim = directory / name
                shim.write_text(f"#!{sys.executable}\n{SHIM}")
                shim.chmod(0o700)
            for name in ("dpkg", "vercmp", "cat"):
                (directory / name).symlink_to(self.commands[name])
            env = {
                "PATH": str(directory), "HOOK_STATE": str(state_path),
                "HOOK_STATE_DIR": str(fixture_state),
                "HOOK_CACHE_DIR": str(fixture_cache),
                "LC_ALL": "C", "PYTHONDONTWRITEBYTECODE": "1",
                "DPKG_ROOT": str(directory / "offline-root") if dpkg_root else "",
            }
            if family == "debian":
                command = [self.commands["sh"], str(script), action]
                if old is not None:
                    command.append(old)
            elif family == "fedora":
                # rpm runs scriptlets with /bin/sh, which is Bash on Fedora.
                # For %post: $1 is 1 on first install, 2 on upgrade.
                # For %preun: $1 is 0 on final removal, 1 on upgrade.
                if hook == "preremove":
                    arg1 = "0" if action == "remove" else "1"
                else:
                    arg1 = "1" if old is None else "2"
                command = [self.commands["bash"], "--posix", "--noprofile", "--norc", str(script), arg1]
            else:
                env["HOOK_SCRIPT"] = str(script)
                if hook == "preremove":
                    function = "pre_remove"
                else:
                    function = "post_install" if old is None else "post_upgrade"
                # Bash can read .bashrc for noninteractive remote invocations,
                # even with a clean environment. Never run the user's startup.
                command = [self.commands["bash"], "--noprofile", "--norc", "-c",
                           f'. "$HOOK_SCRIPT"\n{function} "$@"\n',
                           "hook-test", "0.12.0-1"]
                if old is not None and hook != "preremove":
                    command.append(old)
            with subprocess.Popen(command, env=env, cwd=directory, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True, start_new_session=True) as process:
                try:
                    stdout, stderr = process.communicate(timeout=10)
                except BaseException:
                    # A timeout/interrupt must not leave a shell child behind.
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.communicate()
                    raise
            state = json.loads(state_path.read_text())
            state["timer_armed"] = marker.exists()
            state["cache_exists"] = fixture_cache.exists()
            self.assertEqual(process.returncode, 0, stderr)
            if not parser_fails and not expect_stderr:
                self.assertEqual(stderr, "", stdout)
            self.assertEqual(state["errors"], [], "unexpected or unsafe hook command")
            state["stdout"], state["stderr"] = stdout, stderr
            return state

    def assert_unit(self, state, unit, enabled, active, starts=0, restarts=0):
        self.assertEqual(state["units"][unit], {
            "enabled": enabled, "active": active, "starts": starts, "restarts": restarts,
        }, state["calls"])

    def test_removal_stops_refresh_before_worker_without_stopping_lightdm(self):
        for family in ("debian", "arch", "fedora"):
            with self.subTest(family=family):
                state = self.run_hook(family, ("enabled", True), ("enabled", True),
                                      hook="preremove", action="remove")
                for unit in (DAEMON, SOCKET, *RECONCILE, *LIGHTDM_REFRESH):
                    self.assertFalse(state["units"][unit]["active"], (family, unit))
                for unit in ("lightdm.service", "irlume-lightdm-prepare.service"):
                    self.assert_unit(state, unit, "enabled", True)
                triggers = state["calls"].index(["systemctl", "stop", *LIGHTDM_REFRESH[:2]])
                worker = state["calls"].index(["systemctl", "stop", LIGHTDM_REFRESH[2]])
                self.assertLess(triggers, worker, (family, state["calls"]))

    def test_removal_offline_leaves_lightdm_refresh_alone_and_upgrade_stops_nothing(self):
        for family in ("debian", "arch", "fedora"):
            with self.subTest(family=family, mode="offline"):
                state = self.run_hook(family, ("enabled", True), ("enabled", True),
                                      hook="preremove", action="remove", systemd=False)
                for unit in (*LIGHTDM_REFRESH, "lightdm.service", "irlume-lightdm-prepare.service"):
                    self.assert_unit(state, unit, "enabled", True)
        for family in ("debian", "fedora"):
            with self.subTest(family=family, mode="upgrade"):
                state = self.run_hook(family, ("enabled", True), ("enabled", True),
                                      hook="preremove", action="upgrade")
                self.assertEqual(state["calls"], [], (family, state["calls"]))
                for unit in (DAEMON, SOCKET, *LIGHTDM_REFRESH,
                             "lightdm.service", "irlume-lightdm-prepare.service"):
                    self.assert_unit(state, unit, "enabled", True)

    def test_debian_postremove_reloads_only_after_removal_or_purge(self):
        manifest = (ROOT / "packaging/debian/nfpm.yaml").read_text()
        self.assertIn("  postremove: ./postremove.sh", manifest)
        for action in ("remove", "purge", "upgrade", "failed-upgrade", "abort-install", "disappear"):
            with self.subTest(action=action):
                state = self.run_hook("debian", ("enabled", True), ("enabled", True),
                                      hook="postremove", action=action)
                self.assertEqual(state["calls"], [["systemctl", "daemon-reload"]]
                                 if action in ("remove", "purge") else [])

    def test_debian_postremove_cleans_model_cache_only_on_remove_or_purge(self):
        for action in ("remove", "purge", "upgrade"):
            with self.subTest(action=action):
                state = self.run_hook("debian", ("enabled", True), ("enabled", True),
                                      hook="postremove", action=action, cache_present=True)
                if action in ("remove", "purge"):
                    self.assertFalse(state["cache_exists"], action)
                else:
                    self.assertTrue(state["cache_exists"], action)

    def test_debian_removal_hooks_leave_offline_managers_alone(self):
        for hook in ("preremove", "postremove"):
            for options in ({"systemd": False}, {"dpkg_root": True}):
                with self.subTest(hook=hook, options=options):
                    state = self.run_hook("debian", ("enabled", True), ("enabled", True),
                                          hook=hook, action="remove", **options)
                    self.assertEqual(state["calls"], [])

    def test_debian_preremove_upgrade_preserves_every_unit(self):
        state = self.run_hook("debian", ("enabled", True), ("enabled", True),
                              hook="preremove", action="upgrade")
        self.assertEqual(state["calls"], [])

    def test_debian_removal_tolerates_an_unavailable_manager(self):
        for hook in ("preremove", "postremove"):
            with self.subTest(hook=hook):
                state = self.run_hook("debian", ("enabled", True), ("enabled", True),
                                      hook=hook, action="remove", fail_systemctl=True)
                self.assertTrue(state["calls"])

    def test_modern_upgrade_preserves_enabled_stopped_units(self):
        for family in ("debian", "arch"):
            with self.subTest(family=family):
                state = self.run_hook(family, ("enabled", False), ("enabled", False))
                self.assert_unit(state, DAEMON, "enabled", False)
                self.assert_unit(state, SOCKET, "enabled", False)

    def test_modern_upgrade_preserves_independently_disabled_socket(self):
        for family in ("debian", "arch"):
            with self.subTest(family=family):
                state = self.run_hook(family, ("enabled", False), ("disabled", False))
                self.assert_unit(state, DAEMON, "enabled", False)
                self.assert_unit(state, SOCKET, "disabled", False)

    def test_modern_upgrade_restarts_active_daemon_without_reenabling_units(self):
        for family in ("debian", "arch"):
            for enabled in ("enabled", "disabled", "enabled-runtime"):
                with self.subTest(family=family, enabled=enabled):
                    state = self.run_hook(family, (enabled, True), (enabled, True))
                    self.assert_unit(state, DAEMON, enabled, True, restarts=1)
                    self.assert_unit(state, SOCKET, enabled, True)

    def test_modern_upgrade_keeps_disabled_stopped_units_stopped(self):
        for family in ("debian", "arch"):
            with self.subTest(family=family):
                state = self.run_hook(family, ("disabled", False), ("disabled", False))
                self.assert_unit(state, DAEMON, "disabled", False)
                self.assert_unit(state, SOCKET, "disabled", False)

    def test_upgrade_respects_service_and_socket_masks(self):
        for family in ("debian", "arch"):
            for old in ("0.8.0", "0.11.3"):
                for mask in ("masked", "masked-runtime"):
                    for service in ("enabled", mask):
                        with self.subTest(family=family, old=old, mask=mask, service=service):
                            state = self.run_hook(family, (service, False), (mask, False), old)
                            self.assert_unit(state, DAEMON, service, False)
                            self.assert_unit(state, SOCKET, mask, False)

    def test_first_install_enables_and_starts_both_units(self):
        for family in ("debian", "arch"):
            with self.subTest(family=family):
                state = self.run_hook(family, ("disabled", False), ("disabled", False), None)
                self.assert_unit(state, DAEMON, "enabled", True, starts=1, restarts=0)
                self.assert_unit(state, SOCKET, "enabled", True, starts=1)

    def test_debian_first_install_avoids_redundant_restart_and_adopts_running_daemon(self):
        # Clean inactive install: enable --now starts the daemon once; no try-restart.
        clean = self.run_hook("debian", ("disabled", False), ("disabled", False), None)
        self.assert_unit(clean, DAEMON, "enabled", True, starts=1, restarts=0)
        self.assertNotIn(["systemctl", "try-restart", DAEMON], clean["calls"])

        # Adopting an already-running daemon before first configure restarts it
        # so the new binary and loaded AppArmor profile take effect.
        for enabled in ("disabled", "enabled"):
            with self.subTest(adopt_enabled=enabled):
                adopted = self.run_hook("debian", (enabled, True), ("disabled", False), None)
                self.assert_unit(adopted, DAEMON, "enabled", True, starts=0, restarts=1)
                self.assertIn(["systemctl", "try-restart", DAEMON], adopted["calls"])

        # Upgrades keep existing semantics: restart active, leave intentionally stopped off.
        for enabled in ("enabled", "disabled"):
            with self.subTest(upgrade_stopped=enabled):
                stopped = self.run_hook("debian", (enabled, False), (enabled, False), "0.21.0")
                self.assert_unit(stopped, DAEMON, enabled, False, starts=0, restarts=0)
        active = self.run_hook("debian", ("enabled", True), ("enabled", True), "0.21.0")
        self.assert_unit(active, DAEMON, "enabled", True, starts=0, restarts=1)

    def test_pre_socket_upgrade_enables_but_does_not_start_for_stopped_service(self):
        for family in ("debian", "arch"):
            for old in ("0.7.0", "0.8.0", "0.8.0-2"):
                with self.subTest(family=family, old=old):
                    state = self.run_hook(family, ("enabled", False), ("disabled", False), old)
                    self.assert_unit(state, DAEMON, "enabled", False)
                    self.assert_unit(state, SOCKET, "enabled", False)

    def test_pre_socket_upgrade_starts_socket_for_enabled_running_service(self):
        for family in ("debian", "arch"):
            with self.subTest(family=family):
                state = self.run_hook(family, ("enabled", True), ("disabled", False), "0.8.0-1")
                self.assert_unit(state, DAEMON, "enabled", True, restarts=1)
                self.assert_unit(state, SOCKET, "enabled", True, starts=1)

    def test_pre_socket_upgrade_keeps_disabled_service_and_socket_disabled(self):
        for family in ("debian", "arch"):
            for active in (False, True):
                with self.subTest(family=family, active=active):
                    state = self.run_hook(family, ("disabled", active), ("disabled", False), "0.8.0")
                    self.assert_unit(state, DAEMON, "disabled", active, restarts=int(active))
                    self.assert_unit(state, SOCKET, "disabled", False)

    def test_upgrade_leaves_disabled_or_masked_reconcile_units_alone(self):
        # `systemctl start` runs a disabled unit too, so an upgrade must not
        # start or enable a self-heal unit an administrator turned off.
        for family in ("debian", "arch", "fedora"):
            for old in ("0.8.0", "0.11.3"):
                for choice in ("disabled", "masked", "masked-runtime"):
                    with self.subTest(family=family, old=old, choice=choice):
                        state = self.run_hook(family, ("enabled", True), ("enabled", True), old,
                                              reconcile=(choice, False))
                        for unit in RECONCILE:
                            self.assert_unit(state, unit, choice, False)

    def test_upgrade_runs_one_reconcile_only_when_its_service_is_enabled(self):
        for family in ("debian", "arch"):
            for enabled in ("enabled", "enabled-runtime"):
                with self.subTest(family=family, enabled=enabled):
                    state = self.run_hook(family, ("enabled", True), ("enabled", True),
                                          reconcile=(enabled, False))
                    self.assert_unit(state, "irlume-reconcile.service", enabled, True, starts=1)
                    self.assert_unit(state, "irlume-reconcile.path", enabled, False)
                    self.assert_unit(state, "irlume-reconcile.timer", enabled, False)

    def test_fedora_upgrade_starts_each_reconcile_unit_only_while_it_is_enabled(self):
        # Fedora's %post also starts the path and timer units on an upgrade,
        # so each one is checked on its own.
        for enabled in RECONCILE:
            for others in ("disabled", "masked"):
                with self.subTest(enabled=enabled, others=others):
                    state = self.run_hook("fedora", ("enabled", True), ("enabled", True),
                                          reconcile={unit: ("enabled" if unit == enabled
                                                            else others, False)
                                                     for unit in RECONCILE})
                    for unit in RECONCILE:
                        if unit == enabled:
                            self.assert_unit(state, unit, "enabled", True, starts=1)
                        else:
                            self.assert_unit(state, unit, others, False)

    def test_arch_upgrade_from_before_self_heal_enables_it_once(self):
        # Releases before 0.7.0 had no timer, so no marker either.
        for old in ("0.5.0-1", "0.6.0-1"):
            with self.subTest(old=old):
                state = self.run_hook("arch", ("enabled", True), ("disabled", False), old,
                                      reconcile=("disabled", False), timer_armed=False)
                for unit in RECONCILE:
                    self.assert_unit(state, unit, "enabled", True, starts=1)
                self.assertTrue(state["timer_armed"])

    def test_upgrade_from_before_the_timer_arms_it_once(self):
        # The one exception DISABLE.md names: 0.7.0 added the timer, and a
        # path or service left disabled on an older install is not evidence of
        # an administrator's choice (Fedora presets before 0.9.0 left the
        # service disabled, and the Debian and Fedora hooks never enabled the
        # path for upgraders from before it existed), so the timer is armed
        # once regardless.
        for family, old in (("debian", "0.6.1"), ("arch", "0.6.1-1"), ("fedora", "0.6.1")):
            with self.subTest(family=family):
                state = self.run_hook(family, ("enabled", True), ("enabled", True), old,
                                      reconcile={"irlume-reconcile.path": ("disabled", False),
                                                 "irlume-reconcile.timer": ("disabled", False),
                                                 "irlume-reconcile.service": ("disabled", False)},
                                      timer_armed=False)
                self.assert_unit(state, "irlume-reconcile.path", "disabled", False)
                self.assert_unit(state, "irlume-reconcile.service", "disabled", False)
                self.assert_unit(state, "irlume-reconcile.timer", "enabled", True, starts=1)
                self.assertTrue(state["timer_armed"])

    def test_arch_upgrade_after_an_install_keeps_a_disabled_timer_off(self):
        # post_install enables the timer and writes no marker, so the first
        # upgrade of any Arch install made since 0.7.0 finds none. That upgrade
        # must not take the marker's absence for an install older than the
        # timer and enable a timer the administrator has since disabled.
        for old in ("0.7.0-1", "0.14.0-1"):
            for others in ("enabled", "disabled"):
                with self.subTest(old=old, others=others):
                    state = self.run_hook("arch", ("enabled", True), ("enabled", True), old,
                                          reconcile={"irlume-reconcile.path": (others, False),
                                                     "irlume-reconcile.timer": ("disabled", False),
                                                     "irlume-reconcile.service": (others, False)},
                                          timer_armed=False)
                    self.assert_unit(state, "irlume-reconcile.timer", "disabled", False)
                    self.assert_unit(state, "irlume-reconcile.path", others, False)

    def test_arch_timer_migration_handles_failures_masks_unwritable_state_and_modern_upgrades(self):
        # Arch release and arch-git hooks must stay identical.
        self.assertEqual(
            (ROOT / "packaging/arch/irlume.install").read_text(),
            (ROOT / "packaging/arch-git/irlume.install").read_text(),
        )

        # Pre-0.7.0 upgrade with manager failure does not create the marker and
        # reports the failed migration once.
        failed = self.run_hook(
            "arch", ("enabled", True), ("enabled", True), "0.6.1-1",
            reconcile=("disabled", False), timer_armed=False,
            fail_systemctl=True, expect_stderr=True,
        )
        self.assertFalse(failed["timer_armed"])
        self.assert_unit(failed, "irlume-reconcile.timer", "disabled", False, starts=0)
        self.assertEqual(failed["stderr"].count("WARNING:"), 1, failed["stderr"])
        self.assertIn("could not enable irlume-reconcile.timer", failed["stderr"])

        # Pre-0.7.0 upgrade with a masked timer preserves the mask, does not
        # create the marker, and reports the failed migration once.
        for mask in ("masked", "masked-runtime"):
            with self.subTest(mask=mask):
                masked = self.run_hook(
                    "arch", ("enabled", True), ("enabled", True), "0.6.1-1",
                    reconcile={
                        "irlume-reconcile.path": ("disabled", False),
                        "irlume-reconcile.timer": (mask, False),
                        "irlume-reconcile.service": ("disabled", False),
                    },
                    timer_armed=False, expect_stderr=True,
                )
                self.assertFalse(masked["timer_armed"])
                self.assert_unit(masked, "irlume-reconcile.timer", mask, False, starts=0)
                self.assertEqual(masked["stderr"].count("WARNING:"), 1, masked["stderr"])
                self.assertIn("could not enable irlume-reconcile.timer", masked["stderr"])

        # Pre-0.7.0 upgrade with an unwritable state dir still enables the timer
        # non-fatally, leaves no marker, and warns once.
        ro = self.run_hook(
            "arch", ("enabled", True), ("enabled", True), "0.6.1-1",
            reconcile=("disabled", False), timer_armed=False,
            read_only_state=True, expect_stderr=True,
        )
        self.assert_unit(ro, "irlume-reconcile.timer", "enabled", True, starts=1)
        self.assertFalse(ro["timer_armed"])
        self.assertEqual(ro["stderr"].count("WARNING:"), 1, ro["stderr"])
        self.assertIn("could not record timer migration marker", ro["stderr"])

        # Pre-0.7.0 upgrade with an existing marker respects a disabled timer quietly.
        already = self.run_hook(
            "arch", ("enabled", True), ("enabled", True), "0.6.1-1",
            reconcile=("disabled", False), timer_armed=True,
        )
        self.assert_unit(already, "irlume-reconcile.timer", "disabled", False, starts=0)
        self.assertTrue(already["timer_armed"])

        # Modern upgrades (>= 0.7.0) with no marker preserve disabled/masked timers quietly.
        for old in ("0.7.0-1", "0.21.0-1"):
            for choice in ("disabled", "masked", "masked-runtime"):
                with self.subTest(old=old, choice=choice):
                    modern = self.run_hook(
                        "arch", ("enabled", True), ("enabled", True), old,
                        reconcile={
                            "irlume-reconcile.path": ("disabled", False),
                            "irlume-reconcile.timer": (choice, False),
                            "irlume-reconcile.service": ("disabled", False),
                        },
                        timer_armed=False,
                    )
                    self.assert_unit(modern, "irlume-reconcile.timer", choice, False, starts=0)
                    self.assertFalse(modern["timer_armed"])

    def test_fedora_modern_upgrade_preserves_timer_without_marker_and_gates_pre_070_migration(self):
        # Modern upgrades (>= 0.7.0) must leave disabled/masked timers alone
        # whether or not .reconcile-timer-armed is present.
        for old in ("0.7.0", "0.21.0", "0.21.0-1.fc44"):
            for timer_armed in (False, True):
                for choice in ("disabled", "masked", "masked-runtime"):
                    with self.subTest(old=old, timer_armed=timer_armed, choice=choice):
                        state = self.run_hook(
                            "fedora", ("enabled", True), ("enabled", True), old,
                            reconcile=("disabled", False) if choice == "disabled" else {
                                "irlume-reconcile.path": ("disabled", False),
                                "irlume-reconcile.timer": (choice, False),
                                "irlume-reconcile.service": ("disabled", False),
                            },
                            timer_armed=timer_armed,
                        )
                        self.assert_unit(state, "irlume-reconcile.timer", choice, False)
                        self.assert_unit(state, "irlume-reconcile.path", "disabled", False)
                        self.assert_unit(state, "irlume-reconcile.service", "disabled", False)
                        self.assertEqual(state["timer_armed"], timer_armed)

        # Pre-0.7.0 upgrade respects an existing marker.
        already = self.run_hook(
            "fedora", ("enabled", True), ("enabled", True), "0.6.1",
            reconcile=("disabled", False), timer_armed=True,
        )
        self.assert_unit(already, "irlume-reconcile.timer", "disabled", False)
        self.assertTrue(already["timer_armed"])

        # Pre-0.7.0 upgrade with failed enablement or masked timer does NOT write the marker.
        for label, extra in (
            ("fail_systemctl", {"fail_systemctl": True, "reconcile": ("disabled", False)}),
            ("masked_timer", {"reconcile": {
                "irlume-reconcile.path": ("disabled", False),
                "irlume-reconcile.timer": ("masked", False),
                "irlume-reconcile.service": ("disabled", False),
            }}),
        ):
            with self.subTest(pre_070_failure=label):
                failed = self.run_hook(
                    "fedora", ("enabled", True), ("enabled", True), "0.6.1",
                    timer_armed=False, **extra,
                )
                self.assertFalse(failed["timer_armed"], label)
                self.assertFalse(failed["units"]["irlume-reconcile.timer"]["active"], label)

        # Pre-0.7.0 upgrade on a read-only image (rpm-ostree /var read-only) is non-fatal.
        ro = self.run_hook(
            "fedora", ("enabled", True), ("enabled", True), "0.6.1",
            reconcile=("disabled", False), timer_armed=False, read_only_state=True,
        )
        self.assert_unit(ro, "irlume-reconcile.timer", "enabled", True, starts=1)
        self.assertFalse(ro["timer_armed"])

        # Pre-0.2.0 upgrade must fire BOTH distinct-sense triggers:
        # %triggerun (< 0.7.0) arms the timer AND %triggerpostun (< 0.2.0) prints
        # the IR-adapter removal warning without either suppressing the other.
        triggers = self.fedora_triggers()
        self.assertEqual(
            [(t, b) for t, b, _ in triggers["triggerun"]],
            [("irlume", "0.7.0")],
        )
        self.assertEqual(
            [(t, b) for t, b, _ in triggers["triggerpostun"]],
            [("irlume", "0.2.0")],
        )
        ancient = self.run_hook(
            "fedora", ("enabled", True), ("enabled", True), "0.1.9",
            reconcile=("disabled", False), timer_armed=False, expect_stderr=True,
        )
        self.assert_unit(ancient, "irlume-reconcile.timer", "enabled", True, starts=1)
        self.assertTrue(ancient["timer_armed"])
        self.assertIn("0.2.0 removed the IR adapter", ancient["stderr"])
        self.assertIn("run 'irlume enroll'", ancient["stderr"])

    def test_debian_modern_upgrade_without_marker_preserves_timer_state(self):
        # Native packages have the timer but do not write the universal
        # package's migration marker. Its absence must not undo an admin choice.
        for old in ("0.7.0", "0.7.0-1", "0.15.0~nightly-1", "1:0.6.1-1"):
            for enabled, active in (("disabled", False), ("disabled", True),
                                    ("enabled", False), ("enabled", True),
                                    ("enabled-runtime", False), ("masked", False),
                                    ("masked-runtime", False)):
                with self.subTest(old=old, enabled=enabled, active=active):
                    state = self.run_hook("debian", ("enabled", True), ("enabled", True), old,
                                          reconcile={"irlume-reconcile.path": ("disabled", False),
                                                     "irlume-reconcile.timer": (enabled, active),
                                                     "irlume-reconcile.service": ("disabled", False)},
                                          timer_armed=False)
                    self.assert_unit(state, "irlume-reconcile.timer", enabled, active)
                    self.assert_unit(state, "irlume-reconcile.path", "disabled", False)
                    self.assert_unit(state, "irlume-reconcile.service", "disabled", False)

    def test_debian_pre_timer_upgrade_respects_existing_migration_marker(self):
        for old in ("0.6.1", "0.6.1-2", "0.7.0~rc1"):
            for timer_armed in (False, True):
                with self.subTest(old=old, timer_armed=timer_armed):
                    state = self.run_hook("debian", ("enabled", True), ("enabled", True), old,
                                          reconcile=("disabled", False), timer_armed=timer_armed)
                    self.assert_unit(state, "irlume-reconcile.timer",
                                     "disabled" if timer_armed else "enabled", not timer_armed,
                                     starts=int(not timer_armed))
                    self.assert_unit(state, "irlume-reconcile.path", "disabled", False)
                    self.assert_unit(state, "irlume-reconcile.service", "disabled", False)
                    self.assertTrue(state["timer_armed"])

    def test_debian_first_install_without_marker_arms_timer(self):
        state = self.run_hook("debian", ("disabled", False), ("disabled", False), None,
                              reconcile=("disabled", False), timer_armed=False)
        for unit in RECONCILE:
            self.assert_unit(state, unit, "enabled", True, starts=1)
        self.assertTrue(state["timer_armed"])

    def test_first_install_enables_and_starts_the_reconcile_units(self):
        for family in ("debian", "arch", "fedora"):
            with self.subTest(family=family):
                state = self.run_hook(family, ("disabled", False), ("disabled", False), None,
                                      reconcile=("disabled", False))
                for unit in RECONCILE:
                    self.assert_unit(state, unit, "enabled", True, starts=1)

    def test_socket_release_and_later_package_versions_do_not_migrate(self):
        # pkgrel is part of pacman's old-version argument; Debian versions can
        # carry revisions and prereleases. Native comparison avoids lexical
        # mistakes (0.11.3 sorts before 0.8.1 as text).
        for family, versions in (
            ("debian", ("0.8.1", "0.8.1-2", "0.8.1+git1", "0.12.0~rc1-1", "0.12.0-1")),
            ("arch", ("0.8.1-1", "0.8.1-2", "0.8.1.r1-1", "0.12.0rc1-1", "0.12.0-1")),
        ):
            for old in versions:
                with self.subTest(family=family, old=old):
                    state = self.run_hook(family, ("enabled", False), ("disabled", False), old)
                    self.assert_unit(state, SOCKET, "disabled", False)

    def test_first_install_says_where_to_report(self):
        block = "\n\n" + "\n".join((*WHERE_TO_REPORT, ATTACH_A_REPORT)) + "\n"
        for family in ("debian", "arch"):
            with self.subTest(family=family):
                state = self.run_hook(family, ("disabled", False), ("disabled", False), None)
                stdout = state["stdout"]
                self.assertEqual(stdout.count(block), 1, stdout)
                self.assertEqual(stdout.count(SECURITY_EMAIL), 1, stdout)
                self.assertEqual(stdout.count(SECURITY_URL), 1, stdout)
                self.assertEqual(stdout.count(CHOOSER_URL), 1, stdout)
                self.assertLess(stdout.index("irlume installed. Next steps:"), stdout.index(block))

    def test_upgrade_does_not_repeat_where_to_report(self):
        for family, old, says in (("debian", "0.11.3", "irlume installed. Next steps:"),
                                  ("arch", "0.11.3-1", None),
                                  ("arch", "0.1.9-1", "irlume 0.2.0: the IR adapter was removed.")):
            with self.subTest(family=family, old=old):
                state = self.run_hook(family, ("enabled", True), ("enabled", True), old)
                stdout = state["stdout"]
                if says is not None:
                    self.assertIn(says, stdout)
                for text in (SECURITY_EMAIL, SECURITY_URL, CHOOSER_URL, WHERE_TO_REPORT[0], ATTACH_A_REPORT):
                    self.assertNotIn(text, stdout)

    def test_debian_abort_recovery_never_enables_or_starts_units(self):
        # abort-remove arrives with empty $2 and must never be mistaken for a
        # fresh configure; stopped/disabled units stay off and no first-install
        # banner or timer-arm marker is written.
        for action in ("abort-remove", "abort-upgrade", "abort-deconfigure"):
            for old in (None, "0.11.3"):
                for enabled, active in (("disabled", False), ("enabled", False), ("enabled", True)):
                    with self.subTest(action=action, old=old, enabled=enabled, active=active):
                        state = self.run_hook(
                            "debian", (enabled, active), (enabled, active), old,
                            reconcile=("disabled", False), timer_armed=False,
                            hook="postinstall", action=action,
                        )
                        self.assert_unit(
                            state, DAEMON, enabled, active,
                            starts=0, restarts=int(active and old is not None),
                        )
                        self.assert_unit(state, SOCKET, enabled, active)
                        for unit in RECONCILE:
                            self.assert_unit(state, unit, "disabled", False)
                        self.assertFalse(state["timer_armed"])
                        self.assertEqual(state["stdout"], "")

    def test_debian_postinstall_respects_offline_dpkg_root(self):
        # Under DPKG_ROOT, postinstall enables units persistently via
        # `systemctl --root="$DPKG_ROOT" enable` (never --now, daemon-reload,
        # start, try-restart, tmpfiles, or apparmor_parser), and writes
        # .reconcile-timer-armed relative to DPKG_ROOT only when timer
        # enablement succeeded.
        for old in (None, "0.6.1", "0.11.3"):
            with self.subTest(mode="dpkg_root", old=old):
                state = self.run_hook(
                    "debian", ("disabled", False), ("disabled", False), old,
                    reconcile=("disabled", False), timer_armed=False,
                    hook="postinstall", action="configure", dpkg_root=True,
                )
                for call in state["calls"]:
                    if call[0] == "mkdir":
                        continue
                    self.assertEqual(call[0], "systemctl", call)
                    self.assertTrue(call[1].startswith("--root="), call)
                    self.assertEqual(call[2], "enable", call)
                    self.assertNotIn("--now", call)
                if old is None:
                    self.assert_unit(state, DAEMON, "enabled", False, starts=0)
                    self.assert_unit(state, SOCKET, "enabled", False, starts=0)
                    for unit in RECONCILE:
                        self.assert_unit(state, unit, "enabled", False, starts=0)
                    self.assertTrue(state["timer_armed"])
                elif old == "0.6.1":
                    self.assert_unit(state, DAEMON, "disabled", False, starts=0)
                    self.assert_unit(state, SOCKET, "disabled", False, starts=0)
                    self.assert_unit(state, "irlume-reconcile.timer", "enabled", False, starts=0)
                    self.assert_unit(state, "irlume-reconcile.path", "disabled", False, starts=0)
                    self.assert_unit(state, "irlume-reconcile.service", "disabled", False, starts=0)
                    self.assertTrue(state["timer_armed"])
                else:
                    self.assertEqual(state["calls"], [])
                    self.assertFalse(state["timer_armed"])
                    self.assert_unit(state, DAEMON, "disabled", False)
                    self.assert_unit(state, SOCKET, "disabled", False)
                    for unit in RECONCILE:
                        self.assert_unit(state, unit, "disabled", False)

        # Offline chroot (no /run/systemd/system, empty DPKG_ROOT): enables
        # persistently without --now or live daemon operations.
        chroot = self.run_hook(
            "debian", ("disabled", False), ("disabled", False), None,
            reconcile=("disabled", False), timer_armed=False,
            hook="postinstall", action="configure", systemd=False, dpkg_root=False,
        )
        systemctl_calls = [c for c in chroot["calls"] if c[0] == "systemctl"]
        self.assertTrue(systemctl_calls)
        for call in systemctl_calls:
            self.assertEqual(call[1], "enable", call)
            self.assertNotIn("--now", call)
        self.assert_unit(chroot, DAEMON, "enabled", False, starts=0)
        self.assert_unit(chroot, SOCKET, "enabled", False, starts=0)
        for unit in RECONCILE:
            self.assert_unit(chroot, unit, "enabled", False, starts=0)
        self.assertTrue(chroot["timer_armed"])

        # Never write .reconcile-timer-armed when systemctl is absent or fails.
        for label, extra in (
            ("missing_systemctl_dpkg_root", {"dpkg_root": True, "has_systemctl": False}),
            ("failing_systemctl_dpkg_root", {"dpkg_root": True, "fail_systemctl": True}),
            ("missing_systemctl_chroot", {"systemd": False, "has_systemctl": False}),
            ("failing_systemctl_chroot", {"systemd": False, "fail_systemctl": True}),
        ):
            with self.subTest(case=label):
                no_arm = self.run_hook(
                    "debian", ("disabled", False), ("disabled", False), None,
                    reconcile=("disabled", False), timer_armed=False,
                    hook="postinstall", action="configure", **extra,
                )
                self.assertFalse(no_arm["timer_armed"])

        # Offline abort-remove makes zero calls at all.
        aborted = self.run_hook(
            "debian", ("enabled", True), ("enabled", True), None,
            reconcile=("disabled", False), timer_armed=False,
            hook="postinstall", action="abort-remove", dpkg_root=True,
        )
        self.assertEqual(aborted["calls"], [])
        self.assertFalse(aborted["timer_armed"])

    def test_universal_deb_parser_failure_links_the_issue_chooser(self):
        for old in (None, "0.11.3"):
            with self.subTest(old=old):
                service = ("disabled", False) if old is None else ("enabled", True)
                state = self.run_hook("debian", service, service, old, parser_fails=True)
                stderr = state["stderr"]
                # The hook sends the parser's own output to stdout (2>&1).
                self.assertIn("synthetic AppArmor parser failure", state["stdout"])
                self.assertEqual(stderr.count("WARNING:"), 1, stderr)
                self.assertIn("the AppArmor profile did not load", stderr)
                self.assertIn("run unconfined", stderr)
                self.assertIn(f"Report the parser error above at\nirlume: {CHOOSER_URL}\n", stderr)
                self.assertNotIn(SECURITY_EMAIL, stderr)
                self.assertNotIn(SECURITY_URL, stderr)
                # Not fatal: the daemon still starts on a first install and
                # restarts on an upgrade.
                self.assert_unit(state, DAEMON, "enabled", True,
                                 starts=int(old is None), restarts=int(old is not None))

    def test_arch_apparmor_parser_failure_warns_only_when_apparmor_enabled(self):
        for old in (None, "0.11.3-1"):
            service = ("disabled", False) if old is None else ("enabled", True)
            with self.subTest(enabled=True, old=old):
                state = self.run_hook(
                    "arch", service, service, old, parser_fails=True, apparmor_enabled=True
                )
                stderr = state["stderr"]
                self.assertIn("synthetic AppArmor parser failure", stderr)
                self.assertEqual(stderr.count("WARNING:"), 1, stderr)
                self.assertIn("the AppArmor profile did not load", stderr)
                self.assertIn(f"Report the parser error above at\nirlume: {CHOOSER_URL}\n", stderr)
                self.assertNotIn(SECURITY_EMAIL, stderr)
                self.assertNotIn(SECURITY_URL, stderr)
            for disabled_mode in (False, None):
                with self.subTest(enabled=disabled_mode, old=old):
                    state = self.run_hook(
                        "arch", service, service, old, parser_fails=True, apparmor_enabled=disabled_mode
                    )
                    self.assertEqual(state["stderr"], "")


if __name__ == "__main__":
    unittest.main()
