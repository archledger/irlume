import copy
import hashlib
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import lab_cio2 as lc


LINUX = Path(os.environ.get("IRLUME_LAB_LINUX", "/tmp/opencode/irlume-r1-kernel"))
HAVE_LINUX = (LINUX / lc.DRIVER_DIR / "ipu3-cio2.c").is_file()

PORT = """\
diff --git a/ipu3-cio2.c b/ipu3-cio2.c
--- a/ipu3-cio2.c
+++ b/ipu3-cio2.c
@@ -2,3 +2,3 @@
 two
-three
+THREE
 four
diff --git a/ipu3-cio2.h b/ipu3-cio2.h
--- a/ipu3-cio2.h
+++ b/ipu3-cio2.h
@@ -1,2 +1,2 @@
-header
+HEADER
 end
"""

# Its context is the port's added line, so it applies only after the port.
INSTRUMENTATION = """\
diff --git a/ipu3-cio2.c b/ipu3-cio2.c
--- a/ipu3-cio2.c
+++ b/ipu3-cio2.c
@@ -3,3 +3,3 @@
 THREE
-four
+four lab
 five
"""

UNFIT = INSTRUMENTATION.replace(" THREE", " absent")


def fake_tree(root: Path) -> Path:
    driver = root / lc.DRIVER_DIR
    driver.mkdir(parents=True)
    (driver / "ipu3-cio2.c").write_text("one\ntwo\nthree\nfour\nfive\nsix\n")
    (driver / "ipu3-cio2.h").write_text("header\nend\n")
    return root


def snapshot(root: Path) -> dict:
    out = {}
    for path in sorted(root.rglob("*")):
        st = path.lstat()
        digest = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else ""
        out[str(path)] = (st.st_ino, st.st_mode, st.st_mtime_ns, st.st_nlink, digest)
    return out


def leftovers(directory: Path) -> list:
    return sorted(p.name for p in directory.iterdir() if p.suffix in (".orig", ".rej"))


class ToolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir="/tmp/opencode" if os.path.isdir("/tmp/opencode") else None)
        self.root = Path(self.tmp.name)
        self.port = self.root / "port.patch"
        self.instr = self.root / "instr.patch"
        self.port.write_text(PORT)
        self.instr.write_text(INSTRUMENTATION)

    def tearDown(self):
        for path in self.root.rglob("*"):
            if path.is_dir() and not path.is_symlink():
                path.chmod(0o700)
        self.tmp.cleanup()

    def test_materialize_copies_then_applies_in_order(self):
        pinned = fake_tree(self.root / "pinned")
        out = self.root / "out"
        out.mkdir()
        lc.apply(pinned, out, (self.port, self.instr))
        self.assertEqual((out / "ipu3-cio2.c").read_text(), "one\ntwo\nTHREE\nfour lab\nfive\nsix\n")
        self.assertEqual((out / "ipu3-cio2.h").read_text(), "HEADER\nend\n")
        self.assertEqual(leftovers(out), [])
        # In the other order the instrumentation finds no THREE to stand on.
        again = self.root / "again"
        again.mkdir()
        with self.assertRaises(lc.LabError):
            lc.apply(pinned, again, (self.instr, self.port))

    def test_materialize_refuses_a_failed_hunk_and_leaves_no_rejects(self):
        pinned = fake_tree(self.root / "pinned")
        out = self.root / "out"
        out.mkdir()
        (out / "Makefile").write_text("kept\n")
        self.instr.write_text(UNFIT)
        with self.assertRaises(lc.LabError):
            lc.apply(pinned, out, (self.port, self.instr))
        self.assertEqual(sorted(p.name for p in out.iterdir()), ["Makefile"])
        # A patch that applies only at an offset leaves a backup, which is a failure too.
        offset = self.root / "offset"
        offset.mkdir()
        shifted = fake_tree(self.root / "shifted")
        source = shifted / lc.DRIVER_DIR / "ipu3-cio2.c"
        source.write_text("zero\n" + source.read_text())
        with self.assertRaises(lc.LabError):
            lc.apply(shifted, offset, (self.port, self.instr))
        self.assertEqual(list(offset.iterdir()), [])

    def test_materialize_never_writes_under_pinned(self):
        pinned = fake_tree(self.root / "pinned")
        for path in sorted(pinned.rglob("*"), reverse=True):
            path.chmod(0o444 if path.is_file() else 0o555)
        pinned.chmod(0o555)
        before = snapshot(pinned)
        out = self.root / "out"
        out.mkdir()
        lc.apply(pinned, out, (self.port, self.instr))
        self.instr.write_text(UNFIT)
        failed = self.root / "failed"
        failed.mkdir()
        with self.assertRaises(lc.LabError):
            lc.apply(pinned, failed, (self.port, self.instr))
        # An output directory that already holds the files (the pinned one) is refused.
        with self.assertRaises(lc.LabError):
            lc.apply(pinned, pinned / lc.DRIVER_DIR, (self.port,))
        self.assertEqual(snapshot(pinned), before)
        for name in lc.FILES:
            self.assertNotEqual((out / name).stat().st_ino, (pinned / lc.DRIVER_DIR / name).stat().st_ino)

    def test_check_pristine_refuses_when_the_patch_does_not_fit(self):
        pinned = fake_tree(self.root / "pinned")
        work = self.root / "work"
        run = subprocess.run((sys.executable, "-B", str(lc.HERE / "lab_cio2.py"), "check-pristine", str(pinned),
                              str(work)), capture_output=True, text=True, timeout=60)
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
        self.assertEqual(leftovers(work) if work.exists() else [], [])
        # The work directory must be new and empty.
        busy = self.root / "busy"
        busy.mkdir()
        (busy / "x").write_text("")
        with self.assertRaises(lc.LabError):
            lc.check_pristine(pinned, busy)


def hunk_patch(path: str, header: str, lines: list) -> str:
    old = sum(1 for line in lines if not line.startswith("+"))
    new = sum(1 for line in lines if not line.startswith("-"))
    body = "".join(line + "\n" for line in lines)
    return f"--- a/{path}\n+++ b/{path}\n@@ -10,{old} +10,{new} @@ {header}\n{body}"


S_FMT = "static int cio2_v4l2_s_fmt(struct file *file, void *fh, struct v4l2_format *f)"


class PatchTests(unittest.TestCase):
    def test_port_changes_only_the_boundary(self):
        text = lc.read_patch(lc.PORT_PATCH)
        self.assertEqual(lc.check_port(text), [])
        changed = [line for f in lc.parse_patch(text) for h in f.hunks for tag, line in h.lines
                   if tag == "-" and ("&cio2->pci_dev->dev" in line or "cio2->pci_dev->irq" in line)]
        self.assertEqual(len(changed), 19)
        self.assertEqual({f.path for f in lc.parse_patch(text)}, set(lc.FILES))
        # Outside the listed functions only a device or interrupt line may change.
        bad = hunk_patch("ipu3-cio2.c", "static void cio2_hw_exit(struct cio2_device *cio2, struct cio2_queue *q)",
                         [" \tint ret;", "-\tstruct device *dev = &cio2->pci_dev->dev;",
                          "+\tstruct device *dev = cio2->dev; /* lab: platform device */", "-\tudelay(1);",
                          "+\tudelay(2); /* lab: */", " \tint r;"])
        self.assertTrue(lc.check_port(bad))
        renamed = hunk_patch("ipu3-cio2.c", "static void cio2_fbpt_exit(struct cio2_queue *q, struct device *dev)",
                             ["-\tstruct device *dev = &cio2->pci_dev->dev;",
                              "+\tstruct device *dev = cio2->parent; /* lab: */"])
        self.assertTrue(lc.check_port(renamed))
        # Inside the probe anything may change, named by the header or by a definition line in the hunk.
        free = hunk_patch("ipu3-cio2.c", "static void cio2_queues_exit(struct cio2_device *cio2)",
                          [" ", "-static int cio2_pci_probe(struct pci_dev *pci_dev,",
                           "-\t\t\t  const struct pci_device_id *id)",
                           "+static int cio2_probe(struct platform_device *pdev) /* lab: */", " {",
                           "-\tr = pcim_enable_device(pci_dev);", "+\tpm_runtime_enable(dev);"])
        self.assertEqual(lc.check_port(free), [])

    def test_port_check_refuses_disguised_changes(self):
        stop = "static void cio2_vb2_stop_streaming(struct vb2_queue *vq)"
        cases = {
            "a removal replaced by a comment": ["-\tsynchronize_irq(cio2->pci_dev->irq);", "+\t/* lab: gone */"],
            "a removal riding on a device line": ["-\tx = &cio2->pci_dev->dev; evil_removed();",
                                                  "+\tx = cio2->dev; /* lab: platform device */"],
            "code after a lab comment": [" \tint r;", "+\t/* lab: x */ udelay(2);"],
            "code between two lab comments": ["-\tstruct device *dev = &cio2->pci_dev->dev;",
                                              "+\tstruct device *dev = cio2->dev; /* lab: a */ udelay(2); /* lab: b */"],
            "an added definition of a free name": [" ", "+static int cio2_probe(struct platform_device *pdev) /* lab: */",
                                                   "+\tudelay(2);"],
            "a substitution without its removal": [" ", "+\tstruct device *dev = cio2->dev; /* lab: platform device */"],
        }
        for name, lines in cases.items():
            with self.subTest(name):
                self.assertTrue(lc.check_port(hunk_patch("ipu3-cio2.c", stop, lines)), name)

    def test_port_check_binds_lines_to_positions_and_regions(self):
        stop = "static void cio2_vb2_stop_streaming(struct vb2_queue *vq)"
        real = lc.parse_patch(lc.read_patch(lc.PORT_PATCH))[0].hunks[0]
        block = [tag + line for tag, line in real.lines if tag == "+"]
        include_hunk = "".join(f"{tag}{line}\n" for tag, line in real.lines)
        include_patch = f"--- a/ipu3-cio2.c\n+++ b/ipu3-cio2.c\n@@ -34,4 +34,14 @@\n{include_hunk}"
        cases = {
            "a substitution moved past a context line": hunk_patch("ipu3-cio2.c", stop, [
                "+\tsynchronize_irq(cio2->irq); /* lab: simulated line */", " \tcio2_hw_exit(cio2, q);",
                "-\tsynchronize_irq(cio2->pci_dev->irq);"]),
            "a removed line split across two added lines": hunk_patch("ipu3-cio2.c", stop, [
                "-\tstruct device *dev = &cio2->pci_dev->dev;", "+\tstruct device *dev = /* lab: a */",
                "+\t\tcio2->dev; /* lab: b */"]),
            "an unterminated comment opener before a pinned statement": hunk_patch("ipu3-cio2.c", stop, [
                " \tint r;", "+/* lab: instances are never freed, so no lock is ever destroyed and a",
                " \tcio2_hw_exit(cio2, q);"]),
            "int irq outside the device struct": hunk_patch("ipu3-cio2.c", stop, [
                " \tint r;", "+\tint irq;", " \tcio2_hw_exit(cio2, q);"]),
            "int irq with a lab comment outside the device struct": hunk_patch("ipu3-cio2.c", stop, [
                " \tint r;", "+\tint irq; /* lab: from book2_lab_cio2_irq() */", " \tcio2_hw_exit(cio2, q);"]),
            "the forward declaration removed from the source file": hunk_patch("ipu3-cio2.c", "", [
                "-struct pci_dev;", "+/* lab: the port names a platform device, not a PCI one */"]),
            "the include block after a statement": hunk_patch("ipu3-cio2.c", stop, [" \tint r;"] + block +
                                                              [" \tcio2_hw_exit(cio2, q);"]),
            "the include block with a line twice": include_patch.replace(
                "+#undef writel\n", "+#undef writel\n+#undef writel\n").replace(",14 @@", ",15 @@"),
            "the include block twice": include_patch + include_patch.split("\n", 2)[2],
        }
        for line in ("#define readl(addr) book2_lab_cio2_readl(addr)", "#undef readl",
                     "#define mutex_destroy(lock) do { } while (0)", '#include "book2_lab_hw.h"',
                     "/* lab: simulated MMIO; see book2_lab_hw.h */"):
            cases[f"{line} in a function"] = hunk_patch("ipu3-cio2.c", stop, [
                " \tint r;", "+" + line, " \tcio2_hw_exit(cio2, q);"])
        self.assertEqual(lc.check_port(include_patch), [])
        for name, patch in cases.items():
            with self.subTest(name):
                self.assertTrue(lc.check_port(patch), name)

    def test_port_check_requires_each_region_once(self):
        self.assertEqual(lc.check_port(lc.read_patch(lc.PORT_PATCH), complete=True), [])
        self.assertTrue(lc.check_port(hunk_patch("ipu3-cio2.c", "static int cio2_probe(void)", [" {"]),
                                      complete=True))

    def test_port_adds_the_19_substituted_lines(self):
        pairs = []
        for f in lc.parse_patch(lc.read_patch(lc.PORT_PATCH)):
            for h in f.hunks:
                removed = [line for tag, line in h.lines if tag == "-" and
                           any(old in line for old, _ in lc.PORT_SUBSTITUTIONS)]
                added = [lc.LAB_COMMENT.sub("", line) for tag, line in h.lines if tag == "+"]
                for line in removed:
                    for old, new in lc.PORT_SUBSTITUTIONS:
                        line = line.replace(old, new)
                    if line in added:
                        pairs.append(line)
        self.assertEqual(len(pairs), 19)

    def test_every_port_hunk_carries_a_lab_comment(self):
        self.assertEqual(lc.check_lab_comments(lc.read_patch(lc.PORT_PATCH)), [])
        bare = hunk_patch("ipu3-cio2.c", "static int cio2_probe(struct platform_device *pdev)",
                          ["-\tr = 1;", "+\tr = 2;"])
        self.assertTrue(lc.check_lab_comments(bare))

    def test_instrumentation_removes_no_statement(self):
        self.assertEqual(lc.check_removals(lc.read_patch(lc.INSTRUMENTATION_PATCH)), [])
        bad = hunk_patch("ipu3-cio2.c", S_FMT,
                         [" {", "-\tq->format = f->fmt.pix_mp;", "+\tbook2_lab_record(NULL, \"x\");", " }"])
        self.assertTrue(lc.check_removals(bad))

    def test_instrumentation_adds_only_lab_names(self):
        text = lc.read_patch(lc.INSTRUMENTATION_PATCH)
        self.assertEqual(lc.check_additions(text), [])
        defined = {name for f in lc.parse_patch(text) for h in f.hunks for tag, line in h.lines
                   if tag == "+" and (name := lc.defined_name(line))}
        self.assertTrue(set(lc.WRAPPERS) <= defined, defined)
        for line in ("\tcio2->streaming = false;", "\tbook2_lab_record(cio2->dev, \"x\");",
                     "\tbook2_lab_record(&cio2->pci_dev->dev, \"x\");"):
            bad = hunk_patch("ipu3-cio2.c", S_FMT,
                             [" {", "+" + line, " }"])
            self.assertTrue(lc.check_additions(bad), line)
        continued = hunk_patch("ipu3-cio2.c", S_FMT,
                               [" {", "+\tbook2_lab_record(q->vdev.dev.parent, \"%u\",",
                                "+\t\t\t q->format.width);", " }"])
        self.assertEqual(lc.check_additions(continued), [])
        helper = hunk_patch("ipu3-cio2.c", S_FMT,
                            [" }", "+static void lab_note(struct cio2_queue *q)", "+{", "+\tq->format.width = 1;", "+}"])
        self.assertEqual(lc.check_additions(helper), [])
        # A wrapper calls the pinned open or release and the log, nothing else.
        wrapper = hunk_patch("ipu3-cio2.c", "cio2_video_s_input(struct file *file, void *fh, unsigned int input)",
                             [" }", "+static int cio2_v4l2_open(struct file *file)", "+{",
                              "+\tstruct video_device *vdev = video_devdata(file);", "+\tint r = v4l2_fh_open(file);",
                              "+", "+\tif (!r)", "+\t\tbook2_lab_node_opened(vdev->dev.parent, vdev->name);",
                              "+\tvb2_queue_release(vdev->queue);", "+\treturn r;", "+}"])
        self.assertTrue(lc.check_additions(wrapper))

    def test_patch_context_is_two_lines(self):
        for patch in (lc.PORT_PATCH, lc.INSTRUMENTATION_PATCH):
            self.assertEqual(lc.check_context(lc.read_patch(patch)), [], patch.name)
        wide = hunk_patch("ipu3-cio2.c", "x", [" a", " b", " c", "-d", "+e", " f"])
        self.assertTrue(lc.check_context(wide))

    def test_hooks_sit_in_their_functions(self):
        def source(placement):
            return "".join(f"static int {func}(void)\n{{\n\t{frag});\n}}\n\n" for func, frag in placement)

        self.assertEqual(lc.check_hooks(source(lc.HOOKS)), [])
        moved = [("cio2_v4l2_g_fmt" if i == 0 else func, frag) for i, (func, frag) in enumerate(lc.HOOKS)]
        self.assertTrue(lc.check_hooks(source(moved)))
        self.assertTrue(lc.check_hooks(source(lc.HOOKS[1:])))
        self.assertTrue(lc.check_hooks(source(lc.HOOKS + (("cio2_irq", "book2_lab_record(dev, \"x\""),))))
        nested = "static int cio2_probe(void)\n{\n\tif (x) {\n\t\ty();\n\t}\n}\n" + source(lc.HOOKS[2:]) + \
                 "static int cio2_queue_exit(void)\n{\n\t" + lc.HOOKS[0][1] + ");\n\t" + lc.HOOKS[1][1] + ");\n}\n"
        self.assertTrue(lc.check_hooks(nested))

    @unittest.skipUnless(HAVE_LINUX, f"pinned Linux tree not at {LINUX} (set IRLUME_LAB_LINUX)")
    def test_hooks_sit_in_their_functions_in_the_materialized_file(self):
        with tempfile.TemporaryDirectory(dir="/tmp/opencode" if os.path.isdir("/tmp/opencode") else None) as tmp:
            lc.materialize(LINUX, Path(tmp))
            text = (Path(tmp) / "ipu3-cio2.c").read_text()
            self.assertEqual(lc.check_hooks(text), [])
            names = {name for name, _, _ in lc.functions(text)}
            self.assertTrue(set(lc.WRAPPERS) <= names)
            self.assertEqual(sorted(p.name for p in Path(tmp).iterdir()), sorted(lc.FILES))

    def test_port_keeps_locks_and_the_device_alive(self):
        hw = (lc.SIM / "book2_lab_cio2_hw.c").read_text()
        base = [body for name, body in lc.function_bodies(hw) if name == "book2_lab_cio2_base"]
        self.assertEqual(len(base), 1)
        self.assertIn("get_device(", base[0])
        self.assertNotIn("put_device", hw)
        added = [line for f in lc.parse_patch(lc.read_patch(lc.PORT_PATCH)) if f.path == "ipu3-cio2.c"
                 for h in f.hunks for tag, line in h.lines if tag == "+"]
        self.assertIn("#define mutex_destroy(lock) do { } while (0)", added)
        if not HAVE_LINUX:
            self.skipTest(f"pinned Linux tree not at {LINUX}: patch-level checks only")
        with tempfile.TemporaryDirectory(dir="/tmp/opencode" if os.path.isdir("/tmp/opencode") else None) as tmp:
            lc.materialize(LINUX, Path(tmp))
            text = (Path(tmp) / "ipu3-cio2.c").read_text()
        uses = [i for i, line in enumerate(text.splitlines()) if "mutex_destroy(" in line]
        self.assertTrue(text.splitlines()[uses[0]].startswith("#define mutex_destroy(lock)"), uses)
        self.assertGreater(len(uses), 1)
        probe = dict(lc.function_bodies(text))["cio2_probe"]
        self.assertIn("book2_lab_cio2_base(", probe)
        self.assertIn("kzalloc(", probe)
        self.assertNotIn("devm_kzalloc", probe)

    def test_link_pause_takes_the_platform_instance(self):
        # The ported driver installs the same media ops, and its driver data is a cio2_device.
        sim = (lc.SIM / "book2_lab_sim.c").read_text()
        body = dict(lc.function_bodies(sim))["book2_lab_sim_link_changed"]
        self.assertIn("book2_lab_instance(link->graph_obj.mdev->dev)", body)
        self.assertNotIn("drvdata", body)

    def test_every_sim_file_is_gpl_2_0_only(self):
        seen = 0
        for path in sorted(lc.SIM.iterdir()):
            first = path.read_text().splitlines()[0]
            if path.suffix in (".c", ".h"):
                self.assertEqual(first, "// SPDX-License-Identifier: GPL-2.0-only", path.name)
                seen += 1
            elif path.name in ("Kconfig", "Makefile"):
                self.assertEqual(first, "# SPDX-License-Identifier: GPL-2.0-only", path.name)
                seen += 1
            else:
                self.assertEqual(path.suffix, ".patch", path.name)
                self.assertNotIn("SPDX", path.read_text(), path.name)
        self.assertEqual(seen, 9)

    def test_no_materialized_driver_in_the_repository(self):
        for name in lc.FILES:
            self.assertFalse((lc.SIM / name).exists(), name)

    def test_function_finder_ignores_tables_and_strings(self):
        text = ("static const struct x y = {\n\t.a = f,\n};\n\nstatic int\ng(int a)\n{\n\tchar *s = \"}{\";\n"
                "\t/* } */\n\tif (a) {\n\t\treturn 1;\n\t}\n\treturn 0;\n}\n")
        self.assertEqual(list(lc.functions(text)), [("g", 6, 14)])


FOPS = "static const struct v4l2_file_operations cio2_v4l2_fops = {"


def wrapper_patch(body: list) -> str:
    """An added cio2_v4l2_release whose body is BODY, each line a C line without its + tag."""
    return hunk_patch("ipu3-cio2.c", "cio2_video_s_input(struct file *file, void *fh, unsigned int input)",
                      [" }", "+static int cio2_v4l2_release(struct file *file)", "+{"] +
                      ["+" + line for line in body] + ["+}"])


class TighterInstrumentationTests(unittest.TestCase):
    """The four added-line shapes the instrumentation check refused only after Task 3, and the hooks located on
    the pristine driver."""

    def test_a_lab_token_inside_a_comment_names_nothing(self):
        for line in ("\tq->format.width = 0; /* lab_ */", "\tq->format.width = 0; // lab_",
                     "\tq->format.width = 0; /* lab_", "\t/* lab_ */ q->format.width = 0;"):
            bad = hunk_patch("ipu3-cio2.c", S_FMT, [" {", "+" + line, " }"])
            self.assertTrue(lc.check_additions(bad), line)
        # A lab token in the code still counts, beside a comment or with comment marks inside a string.
        for line in ("\tbook2_lab_record(NULL, \"x\"); /* note */", "\tbook2_lab_record(NULL, \"/* x // y\");"):
            good = hunk_patch("ipu3-cio2.c", S_FMT, [" {", "+" + line, " }"])
            self.assertEqual(lc.check_additions(good), [], line)

    def test_a_lab_token_inside_a_two_line_comment_names_nothing(self):
        bad = hunk_patch("ipu3-cio2.c", S_FMT, [" {", "+\t/* lab_ note", "+\t lab_ */ q->format.width = 0;", " }"])
        self.assertTrue(lc.check_additions(bad))
        # A comment that spans two added lines and holds no statement stays a comment.
        good = hunk_patch("ipu3-cio2.c", S_FMT, [" {", "+\t/* lab_ note", "+\t * lab_ more */",
                                                 "+\tbook2_lab_record(NULL, \"x\");", " }"])
        self.assertEqual(lc.check_additions(good), [])

    def test_an_added_comment_opens_and_closes_inside_its_added_run(self):
        statement = " \tq->format.width = 0;"
        refused = {
            "opened before a pinned statement": [" {", "+\t/* lab_ note", statement, " \t/* pinned */", " }"],
            "a pinned statement between two added lines": [" {", "+\t/* lab_ off", statement, "+\t lab_ */", " }"],
            "a lab call that opens a comment": [" {", "+\tbook2_lab_record(NULL, \"x\"); /* note", statement,
                                                " }"],
            "closed from inside a pinned comment": [" * text", "+\t lab_ */ q->format.width = 0; /*", " * more"],
            "closed with no context before it": ["+\t lab_ */ q->format.width = 0;", " }"],
        }
        for name, lines in refused.items():
            with self.subTest(name):
                self.assertTrue(lc.check_additions(hunk_patch("ipu3-cio2.c", S_FMT, lines)), name)
        accepted = {
            "a two-line comment closed inside its run": [" {", "+\t/* lab_ note", "+\t * lab_ more */",
                                                         "+\tbook2_lab_record(NULL, \"x\");", statement, " }"],
            "a closer inside a string": [" {", "+\tbook2_lab_record(NULL, \"*/ x /*\");", " }"],
            "a line comment holding comment marks": [" {", "+\tbook2_lab_record(NULL, \"x\"); // a; b /* c",
                                                     " }"],
        }
        for name, lines in accepted.items():
            with self.subTest(name):
                self.assertEqual(lc.check_additions(hunk_patch("ipu3-cio2.c", S_FMT, lines)), [], name)

    def test_no_added_line_changes_how_a_pinned_line_is_read(self):
        statement = " \tq->format.width = 0;"
        header_probe = ["+/* lab_ note", "+static void lab_x(void)", "+*/", "+{", "+\tq->format.width = 0;", "+}"]
        lab_function = ["+static void lab_f(void)", "+{"]
        refused = {
            "a line comment continued onto a pinned line": [" {", "+\t// lab_ note \\", statement, " }"],
            "a lab call with a continued line comment": [" {", "+\tbook2_lab_record(NULL, \"x\"); // note \\",
                                                         statement, " }"],
            "a function header inside an added comment": [" {"] + header_probe + [" }"],
            "a function header inside a string literal": [" {", "+lab_s \"lab_x(void)\"", "+{",
                                                          "+\tq->format.width = 0;", "+}", " }"],
            "a function header inside a character constant": [" {", "+lab_s 'lab_x(' ", "+{",
                                                              "+\tq->format.width = 0;", "+}", " }"],
            "a continued define": [" {", "+#define lab_X \\", statement, " }"],
            "a define": [" {", "+#define lab_X 1", " }"],
            "a conditional around a pinned line": [" {", "+#ifdef lab_never", statement, "+#endif lab_never", " }"],
            "a pragma": [" {", "+#pragma lab_x", " }"],
            "a conditional spelled with the %: digraph": [" {", "+%:ifdef lab_never", statement,
                                                          "+%:endif lab_never", " }"],
            "a define spelled with the %: digraph": [" {", "+ %: define lab_X 1", " }"],
            "a preprocessor line inside an added lab function": [" }"] + lab_function +
                                                                ["+#undef lab_y", "+\tlab_v = 0;", "+}"],
            "a comment a lab function leaves open": [" }"] + lab_function + ["+\t/* lab_ open", "+}", statement],
            "a continued line comment inside a lab function": [" }"] + lab_function +
                                                              ["+\tlab_v = 0; // lab_ \\", "+}", statement],
            "a continued line inside a block comment": [" {", "+\t/* lab_ note \\", "+\t lab_ */", " }"],
            "a backslash followed by spaces and a tab": [" {", "+\t// lab_ note \\  \t", statement, " }"],
            "an include continued onto a pinned line": [" {", "+#include \"book2_lab_log.h\" \\", statement, " }"],
        }
        for name, lines in refused.items():
            with self.subTest(name):
                self.assertTrue(lc.check_additions(hunk_patch("ipu3-cio2.c", S_FMT, lines)), name)
        accepted = {
            "an include": [" #include <media/videobuf2-dma-sg.h>", "+#include \"book2_lab_log.h\"", " "],
            "a backslash inside a string": [" {", "+\tbook2_lab_record(NULL, \"a\\\\\");", " }"],
            "a backslash character constant": [" {", "+\tq->lab_c = '\\\\';", " }"],
            "a lab function with a closed comment": [" }"] + lab_function +
                                                    ["+\t/* lab_ a", "+\t * b */", "+\tlab_v = 0;", "+}"],
        }
        for name, lines in accepted.items():
            with self.subTest(name):
                self.assertEqual(lc.check_additions(hunk_patch("ipu3-cio2.c", S_FMT, lines)), [], name)

    def test_added_calls_pragmas_and_function_bodies_stay_in_their_run(self):
        statement = " \tq->format.width = 0;"
        lab_function = ["+static void lab_f(void)", "+{"]
        pragma = "instrumentation adds a pragma"
        open_call = "instrumentation leaves a call open after its added lines"
        continued = "instrumentation adds a line to a continued pinned line"
        no_lab = "instrumentation adds a line without a lab name"
        refused = {
            "a pragma operator before a lab statement": ([" {", "+\t_Pragma(\"pack(1)\") lab_x = 1;", " }"], pragma),
            "a pragma operator inside a lab function": ([" }"] + lab_function + ["+\t_Pragma(\"pack(1)\")", "+}"],
                                                        pragma),
            "a storage order pragma operator": ([" {", "+\t_Pragma(\"scalar_storage_order big-endian\") lab_x = 1;",
                                                 " }"], pragma),
            "a pragma operator after a comment": ([" {", "+\t/* lab_ */ _Pragma(\"pack(1)\")", " }"], pragma),
            "a macro argument open across a pinned line": ([" {", "+\tbook2_lab_record(NULL, __stringify(",
                                                            statement, "+\t));", " }"], open_call),
            "a call open before pinned lines only": ([" {", "+\tlab_s = __stringify(", statement, " }"], open_call),
            "a call open behind a character constant": ([" {", "+\tlab_s = __stringify('", statement, " }"],
                                                         open_call),
            "a call open at the end of the hunk": ([" {", "+\tlab_s = __stringify("], open_call),
            "a call closed by an added line after a context line": ([" {", "+\tbook2_lab_record(NULL, \"%u\",",
                                                                     statement, "+\t\t\t q->format.width);", " }"],
                                                                    open_call),
            "a line added to a continued pinned define": ([" #define CIO2_X(a) \\", "+lab_z", " \t(a + 1)"],
                                                          continued),
            "a line added after spaces behind the backslash": ([" #define CIO2_X(a) \\  ", "+lab_z", " \t(a + 1)"],
                                                               continued),
            "a removed line between": ([" #define CIO2_X(a) \\", "-\t(a)", "+lab_z", " \t(a + 1)"], continued),
            "an empty nested function": ([" {", "+void lab_x(void)", "+{", "+\t}", "+\tq->format.width = 0;", "+\t{",
                                          "+}", " }"], no_lab),
        }
        for name, (lines, message) in refused.items():
            with self.subTest(name):
                problems = lc.check_additions(hunk_patch("ipu3-cio2.c", S_FMT, lines))
                self.assertTrue(any(message in p for p in problems), (name, problems))
        accepted = {
            "a call closed on the last added line": [" {", "+\tbook2_lab_record(NULL, \"%u\",",
                                                     "+\t\t\t q->format.width);", statement, " }"],
            "a call over three added lines": [" {", "+\tbook2_lab_record(NULL, \"%u %u\",", "+\t\t\t q->format.width,",
                                              "+\t\t\t q->format.height);", " }"],
            "parentheses in literals of a continued call": [" {", "+\tbook2_lab_record(NULL, \"(%c\",",
                                                            "+\t\t\t ')');", statement, " }"],
            "a pragma operator in a comment": [" {", "+\tlab_v = 0; /* _Pragma(\"pack(1)\") */", " }"],
            "a pragma operator in a string": [" {", "+\tbook2_lab_record(NULL, \"_Pragma(x)\");", " }"],
            "a function body with nested braces": [" }"] + lab_function + [
                "+\tif (lab_v) {", "+\t\tlab_v = 0;", "+\t}", "+\tstruct lab_s s = { 1, 2 };",
                "+\t/* } { */", "+\tbook2_lab_record(NULL, \"}\");", "+}", "+", "+\tlab_after = 1;"],
        }
        for name, lines in accepted.items():
            with self.subTest(name):
                self.assertEqual(lc.check_additions(hunk_patch("ipu3-cio2.c", S_FMT, lines)), [], name)

    def test_added_runs_are_balanced_complete_and_bounded(self):
        st = " \tq->format.width = 0;"
        paren_open = "instrumentation leaves a call open after its added lines"
        brace_open = "instrumentation leaves a brace open after its added lines"
        closer = "instrumentation closes a brace no added line opened"
        unfinished = "instrumentation leaves its added lines in an unfinished statement"
        inside = "instrumentation adds lines inside a pinned statement"
        include = "instrumentation adds a preprocessor line other than its one #include"
        row = "instrumentation adds a line that starts with a brace"
        keyword = "instrumentation adds a line that starts with"
        no_lab = "instrumentation adds a line without a lab name"
        refused = {
            "a call open inside an added function": ([" }", "+void lab_f(void)", "+{", "+\tlab_s = __stringify(", "+}",
                                                      st, "+\t), lab_x;", "+}"], paren_open),
            "a brace on the header line": ([" {", "+void lab_x(void) {", "+\t}", "+\tq->format.width = 0;", "+\t{ {",
                                            "+\t}", "+\t}", " }"], no_lab),
            "digraph braces": ([" {", "+void lab_x(void)", "+<%", "+\t%>", "+\tq->format.width = 0;", "+\t<%", "+%>",
                                " }"], no_lab),
            "text between a header and its brace": ([" {", "+void lab_x(void)",
                                                     "+\t; q->format.width = 0; return 7;", "+{", "+\t}", " }"],
                                                    "instrumentation adds a line between the header of"),
            "do across a pinned line": ([" {", "+do { lab_x();", st, "+} while (lab_y);", " }"], brace_open),
            "a bare block across a pinned line": ([" {", "+{ lab_x();", st, "+} lab_y();", " }"], brace_open),
            "an if block across a pinned line": ([" {", "+if (lab_x) {", st, "+}", " }"], brace_open),
            "a while block across a pinned line": ([" {", "+while (lab_x) {", st, "+}", " }"], brace_open),
            "a do block in digraphs": ([" {", "+do <%", st, "+%> while (lab_y);", " }"], brace_open),
            "a member initializer around a pinned row": ([" static struct x y = {", "+.lab_m = {", " \t.a = 1,", "+},",
                                                          " };"], brace_open),
            "a struct initializer around pinned lines": ([" {", "+struct lab_s lab_v = {", " \t1,", "+};", " }"],
                                                         brace_open),
            "a compound literal around pinned lines": ([" {", "+lab_p = &(struct lab_s) {", " \t1,", "+};", " }"],
                                                       brace_open),
            "an array initializer around pinned lines": ([" }", "+static int lab_a[] = {", " \t1,", "+};"],
                                                         brace_open),
            "a closer that ends a pinned block": ([" if (c) {", " s1();", "+}", "+{", " s2();", " }"], closer),
            "an else joined to a pinned if": ([" {", "+} else { lab_x = 1;", st, " }"], closer),
            "an if finished by a pinned line": ([" {", "+if (lab_x)", st, " }"], unfinished),
            "a while finished by a pinned line": ([" {", "+while (lab_x)", st, " }"], unfinished),
            "a for finished by a pinned line": ([" {", "+for (lab_i = 0; lab_i < 3; lab_i++)", st, " }"], unfinished),
            "an else if finished by a pinned line": ([" {", "+else if (lab_x)", st, " }"], unfinished),
            "an or finished by a pinned line": ([" {", "+lab_x ||", st, " }"], unfinished),
            "an assignment finished by a pinned line": ([" {", "+lab_x =", st, " }"], unfinished),
            "a return finished by a pinned line": ([" {", "+return lab_x +", st, " }"], unfinished),
            "a guard macro finished by a pinned line": ([" {", "+scoped_guard(mutex, &lab_lock)", st, " }"],
                                                        unfinished),
            "a line inside a pinned condition": ([" if (a &&", "+    lab_x &&", "     b)"], inside),
            "a closing line inside a pinned condition": ([" if (a &&", "+    lab_x) while (", "     b)"], inside),
            "an argument inside a pinned call": ([" dev_dbg(dev, \"%d\",", "+lab_x,", " value);"], inside),
            "a row inside a pinned table": ([" \t{", " \t\t.mbus_code = 1,", " \t},", "+{ lab_a, lab_b },", " \t{"],
                                            row),
            "an include of another lab header": ([" #include <x.h>", "+#include \"lab_evil.h\"", " "], include),
            "an include of a system header": ([" #include <x.h>", "+#include <linux/evil.h>", " "], include),
            "an include spelled with a space": ([" #include <x.h>", "+# include \"lab_evil.h\"", " "], include),
            "an include spelled with a digraph": ([" #include <x.h>", "+%:include \"lab_evil.h\"", " "], include),
            "an include after a comment": ([" #include <x.h>", "+/* x */ #include <evil.h>", " "], include),
            "an include of a macro": ([" #include <x.h>", "+#include LAB_HDR", " "], include),
            "an include of the file itself": ([" #include <x.h>", "+#include __FILE__", " "], include),
            "the include inside an added function": ([" }", "+static void lab_f(void)", "+{",
                                                      "+#include \"book2_lab_log.h\"", "+}"], include),
            "the include twice": ([" #include <x.h>", "+#include \"book2_lab_log.h\"", "+#include \"book2_lab_log.h\"",
                                   " "], include),
            "a removed include": ([" #include <x.h>", "-#include <y.h>", " "], "instrumentation removes an #include"),
            "a hunk with no leading context": (["+lab_z", " \t(a + 1)"],
                                               "instrumentation hunk has no leading context line"),
            "a case label": ([" \tbreak;", "+case 7: lab_x = 1;", " \tdefault:"], keyword),
            "an else after a pinned inner if": ([" \tif (a)", " \t\tif (b)", " \t\t\tx();", "+else lab_x = 1;",
                                                 " \ty();"], keyword),
        }
        for name, (lines, message) in refused.items():
            with self.subTest(name):
                problems = lc.check_additions(hunk_patch("ipu3-cio2.c", S_FMT, lines))
                self.assertTrue(any(message in p for p in problems), (name, problems))
        accepted = {
            "a wrapped lab call in one run": [" {", "+\tbook2_lab_record(NULL, \"%u\",", "+\t\t\t q->format.width);",
                                              " }"],
            "a wrapped call in an added function": [" }", "+static void lab_f(void)", "+{",
                                                    "+\tbook2_lab_record(NULL, \"%u\",", "+\t\t\t lab_v);", "+}"],
            "a header with its brace on the next line": [" }", "+static void lab_f(void)", "+{", "+\tlab_v = 0;",
                                                         "+}"],
            "an if with its lab statement": [" {", "+if (lab_x) book2_lab_record(NULL, \"x\");", " }"],
            "a hook after a pinned label": [" fail_csi2_subdev:", "+\tbook2_lab_record(dev, \"x %d\", r);",
                                            " \tcio2_hw_exit(cio2, q);"],
            "initializers after a pinned initializer": [" \t.init_state = cio2_subdev_init_state,",
                                                        "+\t.open = cio2_subdev_open,", "+\t.close = cio2_subdev_close,",
                                                        " };"],
            "an if line completed by the next added line": [" {", "+\tif (q->lab_bitmap & BIT(4))",
                                                            "+\t\tbook2_lab_record(dev, \"ok\");", " }"],
        }
        for name, lines in accepted.items():
            with self.subTest(name):
                self.assertEqual(lc.check_additions(hunk_patch("ipu3-cio2.c", S_FMT, lines)), [], name)
        self.assertEqual(lc.check_additions(lc.read_patch(lc.INSTRUMENTATION_PATCH)), [])

    def test_labels_one_line_bodies_and_wrapper_headers_end_where_they_should(self):
        st = " \tq->format.width = 0;"
        label = "instrumentation ends its added lines with a label after an unfinished statement"
        header = "instrumentation adds a function header that does not end at its parenthesis or its brace"
        refused = {
            "a label after an added if": ([" {", "+\tif (q->lab_gen)", "+lab_l:", st, " }"], label),
            "a one-line body before a block": ([" }", "+void lab_f(void) { }", "+{ q->format.width = 0; }", " "],
                                               header),
            "a wrapper statement after the header brace": (
                [" }", "+static int cio2_v4l2_open(struct file *file) { if (!(file->private_data = NULL))",
                 "+\t\tbook2_lab_node_opened(NULL, NULL);", "+\treturn v4l2_fh_open(file);", "+}"], header),
        }
        for name, (lines, message) in refused.items():
            with self.subTest(name):
                problems = lc.check_additions(hunk_patch("ipu3-cio2.c", S_FMT, lines))
                self.assertTrue(any(message in p for p in problems), (name, problems))
        accepted = {
            "a label alone": [" \treturn 0;", "+lab_l:", st, " }"],
            "a label after a whole statement": [" {", "+\tlab_x = 1;", "+lab_l:", st, " }"],
            "a label after an added block": [" {", "+\tif (lab_x) {", "+\t\tlab_y = 1;", "+\t}", "+lab_l:", st, " }"],
            "a header with its brace on the header line": [" }", "+static void lab_f(void) {", "+\tlab_v = 0;",
                                                           "+}"],
            "a header with its brace on the next line": [" }", "+static void lab_f(void)", "+{", "+\tlab_v = 0;",
                                                         "+}"],
        }
        for name, lines in accepted.items():
            with self.subTest(name):
                self.assertEqual(lc.check_additions(hunk_patch("ipu3-cio2.c", S_FMT, lines)), [], name)

    def test_a_header_is_judged_by_the_text_before_its_brace(self):
        header = "instrumentation adds a function header that does not end at its parenthesis or its brace"
        refused = {
            "a wrapper return after the header brace": [
                " }", "+static int cio2_v4l2_open(struct file *lab_file) { return v4l2_fh_open(lab_file) + "
                "(lab_file->private_data = NULL, 0);", "+}"],
            "a wrapper assignment after the header brace": [
                " }", "+static int cio2_v4l2_open(struct file *lab_file) { lab_file->private_data = NULL;",
                "+\tbook2_lab_node_opened(NULL, NULL);", "+}"],
            "a function without a lab name, its statement after the brace": [
                " }", "+static void evil(struct cio2_queue *lab_q) { lab_q->format.width = 0;", "+}"],
        }
        for name, lines in refused.items():
            with self.subTest(name):
                problems = lc.check_additions(hunk_patch("ipu3-cio2.c", S_FMT, lines))
                self.assertTrue(any(header in p for p in problems), (name, problems))
        evil = lc.check_additions(hunk_patch("ipu3-cio2.c", S_FMT, refused[
            "a function without a lab name, its statement after the brace"]))
        self.assertTrue(any("defines a function without a lab name" in p for p in evil), evil)
        # The control: the same statement as the first line of a wrapper's body.
        control = lc.check_additions(wrapper_patch(["\tfile->private_data = NULL;",
                                                    "\treturn vb2_fop_release(file);"]))
        self.assertTrue(any("does more than call" in p for p in control), control)
        # A wrapper header whose brace is followed only by a comment stays accepted.
        good = hunk_patch("ipu3-cio2.c", S_FMT, [
            " }", "+static int cio2_v4l2_release(struct file *file) { /* lab: the node closes */",
            "+\tstruct video_device *vdev = video_devdata(file);", "+",
            "+\tbook2_lab_node_closed(vdev->dev.parent, vdev->name);", "+\treturn vb2_fop_release(file);", "+}"])
        self.assertEqual(lc.check_additions(good), [])

    def test_removed_lines_carry_no_comment_state(self):
        bad = hunk_patch("ipu3-cio2.c", S_FMT, [" {", "-#include <a.h> /* x", "+\tq->format.width = 0; /* lab_ */",
                                                " }"])
        self.assertTrue(lc.check_additions(bad))
        good = hunk_patch("ipu3-cio2.c", S_FMT, [" {", "+/* lab_ a", "-\t*/", "+\tq->format.width = 0; /* lab_ */",
                                                 " }"])
        self.assertEqual(lc.check_additions(good), [])

    def test_a_character_constant_is_neither_a_parenthesis_nor_a_semicolon(self):
        bad = hunk_patch("ipu3-cio2.c", S_FMT,
                         [" {", "+\tbook2_lab_record(NULL, \"%c\", '('); q->format.width = 0;", " }"])
        self.assertTrue(lc.check_additions(bad))
        # A parenthesis in a character constant does not open a call that the next added line continues.
        follows = hunk_patch("ipu3-cio2.c", S_FMT, [" {", "+\tbook2_lab_record(NULL, \"%c\", '(');",
                                                    "+\tq->format.width = 0;", " }"])
        self.assertTrue(lc.check_additions(follows))
        for line in ("\tq->lab_c = ';';", "\tq->lab_c = '\\'';"):
            good = hunk_patch("ipu3-cio2.c", S_FMT, [" {", "+" + line, " }"])
            self.assertEqual(lc.check_additions(good), [], line)

    def test_no_second_statement_follows_a_lab_call_on_its_line(self):
        bad = hunk_patch("ipu3-cio2.c", S_FMT,
                         [" {", "+\tbook2_lab_record(NULL, \"x\"); q->format.width = 0;", " }"])
        self.assertTrue(lc.check_additions(bad))
        # Semicolons inside parentheses or a string are not a second statement.
        for line in ("\tbook2_lab_record(NULL, \"a; b\");", "\tbook2_lab_record(NULL, \"x\"); /* a; b */"):
            good = hunk_patch("ipu3-cio2.c", S_FMT, [" {", "+" + line, " }"])
            self.assertEqual(lc.check_additions(good), [], line)

    def test_no_statement_follows_the_close_of_a_continued_call(self):
        for closing in ("\t\t\t q->format.width); q->format.width = 0;",
                        "\t\t\t q->format.width), q->format.width = 0;",
                        "\t\t\t q->format.width); /* lab_ */ q->format.width = 0;"):
            bad = hunk_patch("ipu3-cio2.c", S_FMT,
                             [" {", "+\tbook2_lab_record(q->vdev.dev.parent, \"%u\",", "+" + closing, " }"])
            self.assertTrue(lc.check_additions(bad), closing)
        condition = hunk_patch("ipu3-cio2.c", S_FMT,
                               [" {", "+\tif (lab_ready(q,", "+\t\t      1)) q->format.width = 0;", " }"])
        self.assertTrue(lc.check_additions(condition))
        # The close itself, with or without the semicolon of a call statement, is fine.
        for closing in ("\t\t\t q->format.width);", "\t\t\t q->format.width); /* note */"):
            good = hunk_patch("ipu3-cio2.c", S_FMT,
                              [" {", "+\tbook2_lab_record(q->vdev.dev.parent, \"%u\",", "+" + closing, " }"])
            self.assertEqual(lc.check_additions(good), [], closing)
        good = hunk_patch("ipu3-cio2.c", S_FMT, [" {", "+\tif (lab_ready(q,", "+\t\t      1))",
                                                 "+\t\tbook2_lab_record(NULL, \"x\");", " }"])
        self.assertEqual(lc.check_additions(good), [])

    def test_an_added_initializer_names_a_wrapper_or_a_lab_symbol(self):
        for value in ("NULL", "vb2_fop_poll", "&cio2_v4l2_ioctl_ops", "cio2_v4l2_poll"):
            bad = hunk_patch("ipu3-cio2.c", FOPS, [" \t.unlocked_ioctl = video_ioctl2,", "-\t.poll = vb2_fop_poll,",
                                                   f"+\t.poll = {value},", " \t.mmap = vb2_fop_mmap,"])
            self.assertTrue(lc.check_additions(bad), value)
        for line in ("\t.open = cio2_v4l2_open,", "\t.close = cio2_subdev_close,",
                     "\t.ops = &book2_lab_media_ops,"):
            good = hunk_patch("ipu3-cio2.c", FOPS, [" \t.owner = THIS_MODULE,", "+" + line,
                                                    " \t.unlocked_ioctl = video_ioctl2,"])
            self.assertEqual(lc.check_additions(good), [], line)

    def test_a_wrapper_does_nothing_but_its_two_calls(self):
        log = "\tbook2_lab_node_closed(vdev->dev.parent, vdev->name);"
        devdata = "\tstruct video_device *vdev = video_devdata(file);"
        for extra in ("\tfile->private_data = NULL;", "\tvdev->queue = NULL;", "\tint r = 0;",
                      "\tif (file->private_data)", "\treturn vb2_fop_release(file) ? 0 : 1;"):
            bad = wrapper_patch([devdata, "", extra, log, "\treturn vb2_fop_release(file);"])
            self.assertTrue(lc.check_additions(bad), extra)
        good = wrapper_patch([devdata, "", log, "\treturn vb2_fop_release(file);"])
        self.assertEqual(lc.check_additions(good), [])

    def test_check_hooks_reads_the_pristine_probe_as_the_port_names_it(self):
        hook = "cio2->media_dev.ops = &book2_lab_media_ops"
        hooks = (("cio2_probe", hook),)
        pristine = f"static int cio2_pci_probe(void)\n{{\n\t{hook};\n}}\n"
        self.assertEqual(lc.check_hooks(pristine, hooks, aliases=lc.PRISTINE_NAMES), [])
        self.assertTrue(lc.check_hooks(pristine, hooks))
        other = f"static int cio2_pci_remove(void)\n{{\n\t{hook};\n}}\n"
        self.assertTrue(lc.check_hooks(other, hooks, aliases=lc.PRISTINE_NAMES))

    def test_check_pristine_locates_the_hooks(self):
        with scratch() as tmp:
            root = Path(tmp)
            driver = root / "pinned" / lc.DRIVER_DIR
            driver.mkdir(parents=True)
            (driver / "ipu3-cio2.c").write_text("static int cio2_pci_probe(void)\n{\n\tone;\n}\n\n"
                                                "static int other(void)\n{\n\ttwo;\n}\n")
            (driver / "ipu3-cio2.h").write_text("header\n")
            hooks = (("cio2_probe", "book2_lab_record(dev, \"x\""),)

            def place(after: str, start: int) -> Path:
                patch = root / f"{after}.patch"
                patch.write_text("diff --git a/ipu3-cio2.c b/ipu3-cio2.c\n--- a/ipu3-cio2.c\n+++ b/ipu3-cio2.c\n"
                                 f"@@ -{start},2 +{start},3 @@\n \t{after};\n+\tbook2_lab_record(dev, \"x\");\n }}\n")
                return patch

            lc.check_pristine(root / "pinned", root / "fits", instrumentation=place("one", 3), hooks=hooks)
            self.assertEqual(sorted(os.listdir(root / "fits")), sorted(lc.FILES))
            # The same hook applied in another function fits as a patch and is refused, leaving nothing.
            with self.assertRaisesRegex(lc.LabError, "sits in other, not cio2_probe"):
                lc.check_pristine(root / "pinned", root / "moved", instrumentation=place("two", 8), hooks=hooks)
            self.assertEqual(os.listdir(root / "moved"), [])
            if HAVE_LINUX:
                lc.check_pristine(LINUX, root / "real")
                self.assertEqual(sorted(os.listdir(root / "real")), sorted(lc.FILES))
                self.assertEqual(lc.check_hooks((root / "real" / "ipu3-cio2.c").read_text(),
                                                aliases=lc.PRISTINE_NAMES), [])


# The record calls the instrumentation adds, as (function, record): the stage records of the plan's table,
# one site each for stages 0, 1, 4 and 5, two outcomes each for stages 2 and 3, two sites each for stage 6
# and the terminal record; the start's own record with its two outcomes; and the two fmt sites.
START, STOP, EXIT = "cio2_vb2_start_streaming", "cio2_vb2_stop_streaming", "cio2_hw_exit"
STAGE_SITES = sorted((
    (STOP, "sensor-stop returned"),
    (EXIT, "receiver-disable enter"),
    (EXIT, "receiver-readback ok"), (EXIT, "receiver-readback stuck"),
    (EXIT, "dma-halt ok"), (EXIT, "dma-halt timeout"),
    (EXIT, "all-port-abort"),
    ("cio2_vb2_return_all_buffers", "buffers-returned"),
    (START, "pipeline-stop"), (STOP, "pipeline-stop"),
    (START, "terminal"), (STOP, "terminal"),
    (START, "sensor-start ok"), (START, "sensor-start error"),
    ("cio2_subdev_set_fmt", "fmt"), ("cio2_v4l2_s_fmt", "fmt"),
))
RECORD_CALL = re.compile(r"\bbook2_lab_(?:dev_)?record\(")


def record_sites(files: list) -> list:
    """(function, record) of each record call the parsed patch FILES adds, the function read from its hunk's
    header and from the definition lines the hunk holds before the call."""
    sites = []
    for f in files:
        for h in f.hunks:
            current = lc.defined_name(h.header, tables=True)
            for tag, line in h.lines:
                current = lc.defined_name(line) or current
                if tag != "+" or not RECORD_CALL.search(line):
                    continue
                literal = re.search(r'"((?:\\.|[^"\\])*)"', line)
                text = literal[1] if literal else ""
                if text.startswith("stage cio2 %u %u "):
                    words = []
                    for word in text.split(" ")[4:]:
                        if not re.fullmatch(r"[a-z-]+", word):
                            break
                        words.append(word)
                    text = " ".join(words)
                sites.append((current, text))
    return sorted(sites)


class StageRecordTests(unittest.TestCase):
    def test_stage_hooks_sit_at_the_seams(self):
        files = lc.parse_patch(lc.read_patch(lc.INSTRUMENTATION_PATCH))
        self.assertEqual(record_sites(files), STAGE_SITES)

        def stop_hunk(patched):
            return next(h for f in patched for h in f.hunks
                        if any("sensor-stop returned" in line for tag, line in h.lines if tag == "+"))
        # A missing, an extra and a misplaced record call are each refused.
        missing = copy.deepcopy(files)
        hunk = stop_hunk(missing)
        hunk.lines = [(tag, line) for tag, line in hunk.lines if "sensor-stop returned" not in line]
        extra = copy.deepcopy(files)
        hunk = stop_hunk(extra)
        call = next(entry for entry in hunk.lines if "sensor-stop returned" in entry[1])
        hunk.lines.insert(hunk.lines.index(call), call)
        misplaced = copy.deepcopy(files)
        stop_hunk(misplaced).header = "static void cio2_hw_exit(struct cio2_device *cio2, struct cio2_queue *q)"
        for name, patched in (("missing", missing), ("extra", extra), ("misplaced", misplaced)):
            with self.subTest(name):
                self.assertNotEqual(record_sites(patched), STAGE_SITES)

    def test_every_stage_record_is_a_hook_of_the_table(self):
        stages = [site for site in STAGE_SITES if site[1] != "fmt"]
        hooked = [(function, fragment) for function, fragment in lc.HOOKS if "stage cio2" in fragment]
        self.assertEqual(len(hooked), len(stages))
        for function, record in stages:
            found = [fragment for f, fragment in hooked
                     if f == function and re.search(f'"stage cio2 %u %u {re.escape(record)}\\b', fragment)]
            self.assertEqual(len(found), 1, (function, record))

    def test_a_fragment_listed_twice_sits_once_in_each_function(self):
        fragment = 'book2_lab_record(dev, "y"'
        hooks = (("f", fragment), ("g", fragment))

        def source(*functions):
            return "".join(f"static int {name}(void)\n{{\n\t{fragment});\n}}\n\n" for name in functions)
        self.assertEqual(lc.check_hooks(source("f", "g"), hooks), [])
        self.assertEqual(lc.check_hooks(source("g", "f"), hooks), [])
        for placed in (("f", "f"), ("f",), ("f", "g", "g"), ("f", "h")):
            self.assertTrue(lc.check_hooks(source(*placed), hooks), placed)


STANDIN_C = """\
// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <linux/pci.h>

#include "ipu3-cio2.h"

struct ipu3_cio2_fmt {
	u32 mbus_code;
};

static void cio2_vb2_stop_streaming(struct vb2_queue *vq)
{
	struct device *dev = &cio2->pci_dev->dev;

	cio2_hw_exit(cio2, q);
	synchronize_irq(cio2->pci_dev->irq);
}

static int cio2_pci_probe(struct pci_dev *pci_dev,
			  const struct pci_device_id *id)
{
	int r;

	return r;
}

static void cio2_pci_remove(struct pci_dev *pci_dev)
{
	pm_runtime_forbid(&pci_dev->dev);
}

static int __maybe_unused cio2_runtime_suspend(struct device *dev)
{
	return 0;
}

static int __maybe_unused cio2_runtime_resume(struct device *dev)
{
	return 0;
}

static int __maybe_unused cio2_suspend(struct device *dev)
{
	return 0;
}

static int __maybe_unused cio2_resume(struct device *dev)
{
	return 0;
}

static const struct dev_pm_ops cio2_pm_ops = {
	SET_SYSTEM_SLEEP_PM_OPS(&cio2_suspend, &cio2_resume)
};

static const struct pci_device_id cio2_pci_id_table[] = {
	{ PCI_VDEVICE(INTEL, CIO2_PCI_ID) },
	{ }
};

module_pci_driver(cio2_pci_driver);

MODULE_LICENSE("GPL v2");
"""

STANDIN_H = """\
/* SPDX-License-Identifier: GPL-2.0 */
struct cio2_fbpt_entry;
struct pci_dev;

struct cio2_device {
	struct pci_dev *pci_dev;
	void __iomem *base;
};

#define CIO2_QUEUES 4
"""

STANDIN = {"ipu3-cio2.c": STANDIN_C, "ipu3-cio2.h": STANDIN_H}
PROBE_HEADER = "static int cio2_probe(struct platform_device *pdev)"


def at(path: str, line: str) -> int:
    """The 1-based line number of LINE, which the stand-in file holds once."""
    found = [i + 1 for i, text in enumerate(STANDIN[path].split("\n")) if text == line]
    assert len(found) == 1, (line, found)
    return found[0]


def hunk_at(path: str, start: int, lines: list, header: str = "") -> str:
    old = sum(1 for line in lines if not line.startswith("+"))
    new = sum(1 for line in lines if not line.startswith("-"))
    body = "".join(line + "\n" for line in lines)
    return f"--- a/{path}\n+++ b/{path}\n@@ -{start},{old} +{start},{new} @@ {header}\n{body}"


def insertion(path: str, after: str, added: list, header: str = "") -> str:
    """ADDED between the stand-in line AFTER and the line that follows it."""
    lines = STANDIN[path].split("\n")
    n = at(path, after)
    return hunk_at(path, n, [" " + after] + ["+" + a for a in added] + [" " + lines[n]], header)


def scratch() -> tempfile.TemporaryDirectory:
    return tempfile.TemporaryDirectory(dir="/tmp/opencode" if os.path.isdir("/tmp/opencode") else None)


def patched(files: dict, patch: str, root: Path) -> dict:
    """FILES ({name: text}) after the real patch applies PATCH in a new directory under ROOT, without the tool."""
    work = Path(tempfile.mkdtemp(dir=root))
    target = work / "files"
    target.mkdir()
    for name, text in files.items():
        (target / name).write_bytes(text.encode())
    (work / "p.patch").write_bytes(patch.encode())
    run = subprocess.run(("patch", "--batch", "--forward", "--fuzz=0", "-p1", "-d", str(target), "-i",
                          str(work / "p.patch")), capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stdout + run.stderr
    return {name: (target / name).read_bytes().decode() for name in files}


def standin_tree(root: Path) -> Path:
    pinned = root / "pinned"
    (pinned / lc.DRIVER_DIR).mkdir(parents=True)
    for name, text in STANDIN.items():
        (pinned / lc.DRIVER_DIR / name).write_bytes(text.encode())
    return pinned


def pinned_files() -> dict:
    return {name: lc.read_source(LINUX / lc.DRIVER_DIR / name) for name in lc.FILES}


def two_section_probe() -> tuple:
    """The port patch with 24 blank lines added in cio2_runtime_resume, then a second section for ipu3-cio2.c
    whose one hunk, read against the pinned file, sits in cio2_suspend. Returns (patch, the pinned line after
    which patch actually puts the added udelay)."""
    real = lc.read_patch(lc.PORT_PATCH)
    c_part, h_part = real.split("diff --git a/ipu3-cio2.h", 1)
    head = ("@@ -1801,6 +1807,5 @@ static int __maybe_unused cio2_runtime_suspend(struct device *dev)\n"
            " static int __maybe_unused cio2_runtime_resume(struct device *dev)\n {\n")
    assert c_part.count(head) == 1
    c_part = c_part.replace(head, head.replace("+1807,5", "+1807,29") + "+\n" * 24)

    def shift(m):
        old, new = int(m.group(1)), int(m.group(3))
        return f"@@ -{old},{m.group(2)} +{new + 24 if old > 1801 else new},"
    c_part = re.sub(r"^@@ -(\d+),(\d+) \+(\d+),", shift, c_part, flags=re.M)
    second = "--- a/ipu3-cio2.c\n+++ b/ipu3-cio2.c\n@@ -1909 +1909,2 @@\n-\t}\n+\t}\n+\tudelay(2); /* lab: EVIL */\n"
    probe = c_part + "diff --git a/ipu3-cio2.h" + h_part + second
    # Section 1 moves every pinned line after cio2_runtime_resume by the port's own net count there plus 24.
    port_delta = int(re.search(r"^@@ -1893,\d+ \+(\d+),", real, flags=re.M).group(1)) - 1893
    return probe, 1909 - port_delta - 24


class ProducedFileTests(unittest.TestCase):
    """The port boundary proved on the produced files: nothing is read from the patch."""

    def setUp(self):
        self.tmp = scratch()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def ported(self, patch: str) -> dict:
        return patched(STANDIN, patch, self.root)

    def refused(self, ported: dict, name: str):
        with self.subTest(name):
            self.assertTrue(lc.check_ported(STANDIN, ported), name)

    def test_the_stand_in_accepts_the_boundary(self):
        exit_line = "\tcio2_hw_exit(cio2, q);"
        good = hunk_at("ipu3-cio2.c", at("ipu3-cio2.c", exit_line), [
            " " + exit_line, "-\tsynchronize_irq(cio2->pci_dev->irq);",
            "+\tsynchronize_irq(cio2->irq); /* lab: simulated line */", " }"])
        self.assertEqual(lc.check_ported(STANDIN, self.ported(good)), [])
        inside = insertion("ipu3-cio2.c", "\tint r;", ["\tpm_runtime_enable(dev);"])
        self.assertEqual(lc.check_ported(STANDIN, self.ported(inside)), [])
        field = hunk_at("ipu3-cio2.h", at("ipu3-cio2.h", "struct cio2_device {"), [
            " struct cio2_device {", "-\tstruct pci_dev *pci_dev;", "+\tstruct device *dev;", "+\tint irq;",
            " \tvoid __iomem *base;"])
        self.assertEqual(lc.check_ported(STANDIN, self.ported(field)), [])
        self.assertEqual(lc.check_ported(STANDIN, dict(STANDIN)), [])
        regions = lc.free_regions(STANDIN)
        self.assertEqual(regions["ipu3-cio2.c"], [
            (at("ipu3-cio2.c", "static int cio2_pci_probe(struct pci_dev *pci_dev,"), at("ipu3-cio2.c", "\treturn r;") + 1),
            (at("ipu3-cio2.c", "static void cio2_pci_remove(struct pci_dev *pci_dev)"),
             at("ipu3-cio2.c", "\tpm_runtime_forbid(&pci_dev->dev);") + 1),
            *[(at("ipu3-cio2.c", f"static int __maybe_unused {name}(struct device *dev)"),
               at("ipu3-cio2.c", f"static int __maybe_unused {name}(struct device *dev)") + 3)
              for name in ("cio2_runtime_suspend", "cio2_runtime_resume", "cio2_suspend", "cio2_resume")],
            (at("ipu3-cio2.c", "static const struct pci_device_id cio2_pci_id_table[] = {"),
             at("ipu3-cio2.c", "module_pci_driver(cio2_pci_driver);"))])
        self.assertEqual(regions["ipu3-cio2.h"], [(at("ipu3-cio2.h", "struct cio2_device {"),
                                                   at("ipu3-cio2.h", "struct cio2_device {") + 3)])

    def test_the_round_1_and_2_refusals_hold_on_the_produced_file(self):
        stop = "\tcio2_hw_exit(cio2, q);"
        device = "\tstruct device *dev = &cio2->pci_dev->dev;"
        irq = "\tsynchronize_irq(cio2->pci_dev->irq);"
        cases = {
            "a removal replaced by a comment": (irq, ["\t/* lab: gone */"]),
            "a removal riding on a device line": (device, ["\tstruct device *dev = cio2->dev; evil(); /* lab: */"]),
            "code after a lab comment": (stop, [stop, "\t/* lab: x */ udelay(2);"]),
            "code between two lab comments": (device, ["\tstruct device *dev = cio2->dev; /* lab: a */ udelay(2); "
                                                       "/* lab: b */"]),
            "an added definition of a free name": (stop, [stop, "static int cio2_probe(struct platform_device *pdev) "
                                                          "/* lab: */", "\tudelay(2);"]),
            "a substitution without its removal": (stop, [stop, "\tstruct device *dev = cio2->dev; /* lab: */"]),
            "a substitution without its lab comment": (irq, ["\tsynchronize_irq(cio2->irq);"]),
            "a substitution renamed": (device, ["\tstruct device *dev = cio2->parent; /* lab: */"]),
            "a removed line split across two added lines": (device, ["\tstruct device *dev = /* lab: a */",
                                                                    "\t\tcio2->dev; /* lab: b */"]),
            "an unterminated comment opener": (stop, [stop, "/* lab: instances are never freed, so no lock is ever "
                                                      "destroyed and a"]),
            "int irq outside the device struct": (stop, [stop, "\tint irq;"]),
            "int irq with a lab comment outside the device struct": (stop, [stop, "\tint irq; /* lab: irq */"]),
            "a statement removed": (stop, []),
        }
        for line in ("#define readl(addr) book2_lab_cio2_readl(addr)", "#undef readl",
                     "#define mutex_destroy(lock) do { } while (0)", '#include "book2_lab_hw.h"',
                     "/* lab: simulated MMIO; see book2_lab_hw.h */"):
            cases[f"{line} in a function"] = (stop, [stop, line])
        for name, (old, new) in cases.items():
            ported = dict(STANDIN, **{"ipu3-cio2.c": STANDIN_C.replace(old + "\n", "".join(n + "\n" for n in new), 1)})
            self.assertNotEqual(ported, STANDIN, name)
            self.refused(ported, name)
        # A substitution moved past an unchanged line, built by the real patch.
        moved = hunk_at("ipu3-cio2.c", at("ipu3-cio2.c", stop), [
            "+\tsynchronize_irq(cio2->irq); /* lab: simulated line */", " " + stop, "-" + irq, " }"])
        self.refused(self.ported(moved), "a substitution moved past a context line")

    def test_the_header_and_declaration_regions(self):
        h = "ipu3-cio2.h"
        decl = STANDIN_H.replace("struct pci_dev;\n", "/* lab: no PCI device */\n")
        self.assertEqual(lc.check_ported(STANDIN, dict(STANDIN, **{h: decl})), [])
        for name, text in (("the declaration without a lab comment", STANDIN_H.replace("struct pci_dev;\n", "")),
                           ("the declaration replaced by code", STANDIN_H.replace("struct pci_dev;\n", "int x;\n")),
                           ("the declaration removed from the source file", None)):
            if text is None:
                c = STANDIN_C.replace("struct ipu3_cio2_fmt {\n", "struct pci_dev;\nstruct ipu3_cio2_fmt {\n")
                ported = {"ipu3-cio2.c": c.replace("struct pci_dev;\n", "/* lab: no PCI device */\n"),
                          h: STANDIN_H}
                pinned = dict(STANDIN, **{"ipu3-cio2.c": c})
                with self.subTest(name):
                    self.assertTrue(lc.check_ported(pinned, ported), name)
                continue
            self.refused(dict(STANDIN, **{h: text}), name)
        twice = decl.replace("#define CIO2_QUEUES 4\n", "#define CIO2_QUEUES 4\nstruct pci_dev;\n")
        pinned = dict(STANDIN, **{h: STANDIN_H.replace("#define CIO2_QUEUES 4\n", "#define CIO2_QUEUES 4\nstruct pci_dev;\n")})
        ported = dict(STANDIN, **{h: twice.replace("4\nstruct pci_dev;\n", "4\n/* lab: again */\n")})
        self.assertTrue(lc.check_ported(pinned, ported), "the declaration region twice")
        self.assertTrue(lc.check_ported(STANDIN, dict(STANDIN), complete=True), "no declaration with complete")

    def test_the_include_block_follows_the_last_pinned_include(self):
        block = "".join(line + "\n" for line in lc.PORT_INCLUDE_BLOCK)
        last = '#include "ipu3-cio2.h"\n'
        good = STANDIN_C.replace(last, last + block)
        self.assertEqual(lc.check_ported(STANDIN, dict(STANDIN, **{"ipu3-cio2.c": good})), [])
        cases = {
            "the include block after an earlier include": STANDIN_C.replace(
                "#include <linux/module.h>\n", "#include <linux/module.h>\n" + block),
            "the include block after a statement": STANDIN_C.replace(
                "\tcio2_hw_exit(cio2, q);\n", "\tcio2_hw_exit(cio2, q);\n" + block),
            "the include block with a line twice": STANDIN_C.replace(
                last, last + block.replace("#undef writel\n", "#undef writel\n#undef writel\n")),
            "the include block twice": STANDIN_C.replace(last, last + block + block),
            "the include block after the last include, then another include": STANDIN_C.replace(
                last, last + block + "#include <linux/x.h>\n"),
        }
        for name, text in cases.items():
            self.refused(dict(STANDIN, **{"ipu3-cio2.c": text}), name)
        # The last include is the pinned file's: a pinned file with a later one moves it.
        later = STANDIN_C.replace(last, last + "#include <linux/x.h>\n")
        self.assertTrue(lc.check_ported(dict(STANDIN, **{"ipu3-cio2.c": later}), {
            "ipu3-cio2.c": later.replace(last, last + block), "ipu3-cio2.h": STANDIN_H}))
        self.assertTrue(lc.check_ported(STANDIN, dict(STANDIN), complete=True), "no include block with complete")

    def test_a_header_naming_a_free_definition_frees_nothing(self):
        for name, line in (("udelay", "\tudelay(2);"), ("int irq", "\tint irq;"), ("a define", "#define CIO2_X 2"),
                           ("a comment opener", "/* lab: instances are never freed, so no lock is ever destroyed and a")):
            forged = insertion("ipu3-cio2.c", "\tcio2_hw_exit(cio2, q);", [line], PROBE_HEADER)
            self.refused(self.ported(forged), f"{name} under a forged header")

    def test_the_text_check_and_the_produced_file_check_are_independent(self):
        # The plan's header rule accepts what the produced files refuse: the two checks share no position.
        forged = insertion("ipu3-cio2.c", "\tcio2_hw_exit(cio2, q);", ["\tudelay(2);"], PROBE_HEADER)
        self.assertEqual(lc.check_port(forged), [])
        problems = lc.check_ported(STANDIN, self.ported(forged))
        self.assertTrue(any("udelay(2);" in p for p in problems), problems)
        # Blanking the header changes the text check's verdict and not the produced file's.
        blanked = forged.replace(PROBE_HEADER, "")
        self.assertTrue(lc.check_port(blanked))
        self.assertEqual(lc.check_ported(STANDIN, self.ported(blanked)), problems)

    def test_a_hand_built_misplaced_include_block_or_definition_is_refused(self):
        block = "".join(line + "\n" for line in lc.PORT_INCLUDE_BLOCK)
        self.refused(dict(STANDIN, **{"ipu3-cio2.c": STANDIN_C.replace(
            "#include <linux/pci.h>\n", "#include <linux/pci.h>\n" + block)}),
            "the include block after an include that is not the last")
        self.refused(dict(STANDIN, **{"ipu3-cio2.c": STANDIN_C.replace(
            "\tcio2_hw_exit(cio2, q);\n", "static int cio2_probe(struct platform_device *pdev)\n")}),
            "a probe definition placed in another function")

    def test_the_free_region_ends_with_its_definition(self):
        self.refused(self.ported(insertion("ipu3-cio2.h", "};", ["#define CIO2_MAX_LOPS 1"], "struct cio2_device {")),
                     "a define after the device struct")
        probe = "static int cio2_pci_probe(struct pci_dev *pci_dev,"
        closing = STANDIN_C.split("\n")[at("ipu3-cio2.c", "\treturn r;")]
        self.assertEqual(closing, "}")
        self.refused(self.ported(hunk_at("ipu3-cio2.c", at("ipu3-cio2.c", "\treturn r;"), [
            " \treturn r;", " }", "+\tudelay(2);", " ", " static void cio2_pci_remove(struct pci_dev *pci_dev)"],
            PROBE_HEADER)), "an insertion after the probe's closing brace")
        self.refused(self.ported(hunk_at("ipu3-cio2.c", at("ipu3-cio2.c", probe) - 1, [
            " ", "+\tudelay(2);", " " + probe], PROBE_HEADER)), "an insertion before the probe's definition line")
        self.refused(self.ported(hunk_at("ipu3-cio2.c", at("ipu3-cio2.c", "\treturn r;"), [
            " \treturn r;", "-}", "-", "+}", "+\tudelay(2);", " static void cio2_pci_remove(struct pci_dev *pci_dev)"],
            PROBE_HEADER)), "a run from inside the probe past its closing brace")
        # A run from one free region into the next is not inside one region.
        self.refused(dict(STANDIN, **{"ipu3-cio2.c": STANDIN_C.replace(
            "\treturn r;\n}\n\nstatic void cio2_pci_remove", "\treturn 0;\n}\n\tudelay(2);\nstatic void cio2_remove")}),
            "a run across two free regions")

    def test_hunk_counts_must_match_the_lines(self):
        good = insertion("ipu3-cio2.c", "\tint r;", ["\tpm_runtime_enable(dev);"])
        for name, patch in (("too many lines", good.replace(",3 @@", ",2 @@").replace(",2 +", ",1 +", 1)),
                            ("too few lines", good.replace(",2 +", ",3 +", 1).replace(",3 @@", ",4 @@")),
                            ("an old count of zero", "--- a/ipu3-cio2.c\n+++ b/ipu3-cio2.c\n@@ -0,0 +1,1 @@\n+x\n")):
            with self.subTest(name):
                with self.assertRaises(lc.LabError):
                    lc.parse_patch(patch)
                with self.assertRaises(lc.LabError):
                    lc.check_port(patch)
                port = self.root / "port.patch"
                port.write_bytes(patch.encode())
                out = self.root / "out"
                out.mkdir()
                with self.assertRaises(lc.LabError):
                    lc.materialize(standin_tree(Path(tempfile.mkdtemp(dir=self.root))), out, port=port)
                self.assertEqual(list(out.iterdir()), [])
                out.rmdir()

    def test_materialize_refuses_a_port_outside_the_boundary_and_leaves_nothing(self):
        pinned = standin_tree(self.root)
        port = self.root / "port.patch"
        port.write_bytes(insertion("ipu3-cio2.c", "\tcio2_hw_exit(cio2, q);", ["\tudelay(2);"],
                                   PROBE_HEADER).encode())
        out = self.root / "out"
        out.mkdir()
        with self.assertRaisesRegex(lc.LabError, "udelay"):
            lc.materialize(pinned, out, port=port)
        self.assertEqual(list(out.iterdir()), [])

    def test_materialize_leaves_the_output_directory_as_it_found_it(self):
        # A port that passes the produced-file check on the stand-in: the include block and the declaration.
        last = '#include "ipu3-cio2.h"'
        port_text = (hunk_at("ipu3-cio2.c", at("ipu3-cio2.c", last), [" " + last] +
                             ["+" + line for line in lc.PORT_INCLUDE_BLOCK] + [" "]) +
                     hunk_at("ipu3-cio2.h", at("ipu3-cio2.h", "struct cio2_fbpt_entry;"), [
                         " struct cio2_fbpt_entry;", "-struct pci_dev;", "+/* lab: no PCI device */", " "]))
        ported = patched(STANDIN, port_text, self.root)
        self.assertEqual(lc.check_ported(STANDIN, ported, complete=True), [])
        pinned = standin_tree(self.root)
        port = self.root / "port.patch"
        port.write_bytes(port_text.encode())
        unfit = self.root / "unfit.patch"
        unfit.write_bytes(hunk_at("ipu3-cio2.c", 2, [" absent", "+/* lab: x */", " #include <linux/pci.h>"]).encode())
        hookless = self.root / "hookless.patch"
        hookless.write_bytes(hunk_at("ipu3-cio2.c", 1, [" // SPDX-License-Identifier: GPL-2.0", "+/* lab: x */",
                                                  " #include <linux/module.h>"]).encode())
        outside = self.root / "outside.patch"
        outside.write_bytes(insertion("ipu3-cio2.c", "\tcio2_hw_exit(cio2, q);", ["\tudelay(2);"]).encode())
        cases = {
            "the port outside the boundary": (outside, hookless),
            "the instrumentation does not apply": (port, unfit),
            "the hooks are missing": (port, hookless),
        }
        for name, (p, i) in cases.items():
            with self.subTest(name):
                out = self.root / name.replace(" ", "-")
                out.mkdir()
                (out / "Makefile").write_text("kept\n")
                (out / "ipu3-cio2.c.keep").write_text("kept\n")
                before = snapshot(out)
                listing = sorted(os.listdir(out))
                with self.assertRaises(lc.LabError):
                    lc.materialize(pinned, out, port=p, instrumentation=i)
                self.assertEqual(sorted(os.listdir(out)), listing, name)
                self.assertEqual(snapshot(out), before, name)


class TwoSectionTests(unittest.TestCase):
    """A second section for a file applies to the file the first one changed, not to the pinned file."""

    def setUp(self):
        self.tmp = scratch()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    @unittest.skipUnless(HAVE_LINUX, f"pinned Linux tree not at {LINUX} (set IRLUME_LAB_LINUX)")
    def test_materialize_refuses_the_two_section_probe(self):
        probe, _ = two_section_probe()
        port = self.root / "probe.patch"
        port.write_bytes(probe.encode())
        out = self.root / "out"
        out.mkdir()
        with self.assertRaises(lc.LabError):
            lc.materialize(LINUX, out, port=port)
        self.assertEqual(list(out.iterdir()), [])

    @unittest.skipUnless(HAVE_LINUX, f"pinned Linux tree not at {LINUX} (set IRLUME_LAB_LINUX)")
    def test_the_produced_file_check_refuses_the_two_section_probe_without_the_parser(self):
        probe, landed = two_section_probe()
        pinned = pinned_files()
        pinned_c = lc.lines_of(pinned["ipu3-cio2.c"])
        spans = {name: (first, last) for name, first, last in lc.functions(pinned["ipu3-cio2.c"])}
        # Read against the pinned file the hunk sits in cio2_suspend, a free region.
        self.assertEqual(pinned_c[1909 - 1], "\t}")
        self.assertTrue(spans["cio2_suspend"][0] <= 1909 <= spans["cio2_suspend"][1])
        # patch puts it after a line of cio2_fbpt_rearrange, which is not free.
        self.assertEqual(pinned_c[landed - 1], "\t}")
        self.assertTrue(spans["cio2_fbpt_rearrange"][0] <= landed <= spans["cio2_fbpt_rearrange"][1])
        ported = patched(pinned, probe, self.root)
        produced = ported["ipu3-cio2.c"]
        at_line = [i + 1 for i, line in enumerate(lc.lines_of(produced)) if "EVIL" in line]
        self.assertEqual(len(at_line), 1)
        inside = [name for name, first, last in lc.functions(produced) if first <= at_line[0] <= last]
        self.assertEqual(inside, ["cio2_fbpt_rearrange"])
        problems = lc.check_ported(pinned, ported, complete=True)
        self.assertTrue(any(f"after pinned line {landed}" in p and "udelay(2);" in p for p in problems), problems)


GOOD_SECTION = "--- a/ipu3-cio2.c\n+++ b/ipu3-cio2.c\n@@ -2,3 +2,3 @@\n two\n-three\n+THREE\n four\n"
H_SECTION = "--- a/ipu3-cio2.h\n+++ b/ipu3-cio2.h\n@@ -1,2 +1,2 @@\n-header\n+HEADER\n end\n"
MALFORMED = {
    "one file in two sections": (GOOD_SECTION + GOOD_SECTION.replace("2,3", "4,3"), "second section"),
    "one file in two sections around another": (GOOD_SECTION + H_SECTION + GOOD_SECTION.replace("2,3", "4,3"),
                                                "second section"),
    "--- and +++ naming different files": (GOOD_SECTION.replace("+++ b/ipu3-cio2.c", "+++ b/ipu3-cio2.h"),
                                           "different files"),
    "a --- without a +++": (H_SECTION + "--- a/ipu3-cio2.c\n" + "@@ -1,2 +1,2 @@\n-x\n+y\n z\n", "without a \\+\\+\\+"),
    "a --- at the end": (H_SECTION + "--- a/ipu3-cio2.c\n", "without a \\+\\+\\+"),
    "a +++ without a ---": (GOOD_SECTION.replace("--- a/ipu3-cio2.c\n", ""), "without a ---"),
    "a section naming Makefile": (GOOD_SECTION.replace("ipu3-cio2.c", "Makefile"), "not one of"),
    "a section naming /dev/null": (GOOD_SECTION.replace("a/ipu3-cio2.c", "/dev/null").replace(
        "b/ipu3-cio2.c", "/dev/null"), "not one of"),
    "a section naming another directory": (GOOD_SECTION.replace("/ipu3-cio2.c", "/x/ipu3-cio2.c"), "not one of"),
    "a section naming a file without a directory": (GOOD_SECTION.replace("a/ipu3-cio2.c", "ipu3-cio2.c").replace(
        "b/ipu3-cio2.c", "ipu3-cio2.c"), "not one of"),
    "a \\ line in the middle of a hunk": (GOOD_SECTION.replace(" two\n", " two\n\\ No newline at end of file\n"),
                                          "inside a hunk"),
    "a \\ line that ends no hunk": (H_SECTION + "\\ No newline at end of file\n\\ No newline at end of file\n",
                                    "ends no hunk"),
    "a diff --git line naming two different files": (
        "diff --git a/ipu3-cio2.c b/ipu3-cio2.h\n" + GOOD_SECTION, "diff --git line"),
    "a diff --git line naming a file outside the two": (
        "diff --git a/Makefile b/Makefile\n" + GOOD_SECTION.replace("ipu3-cio2.c", "Makefile"), "diff --git line"),
    "a bare diff --git section for another file": (
        H_SECTION + "diff --git a/Makefile b/Makefile\n@@ -1,3 +1,4 @@\n a\n+b\n c\n d\n", "diff --git line"),
    "a diff --git line followed by a pair naming another file": (
        "diff --git a/ipu3-cio2.h b/ipu3-cio2.h\n" + GOOD_SECTION, "after diff --git"),
    "a bare diff --git line before a hunk": (
        H_SECTION + "diff --git a/ipu3-cio2.c b/ipu3-cio2.c\n" + GOOD_SECTION.split("\n", 2)[2], "before its section"),
    "an index line followed by a hunk header": (
        "diff --git a/ipu3-cio2.c b/ipu3-cio2.c\nindex eb1824e..5dc8a57 100644\n" + GOOD_SECTION.split("\n", 2)[2],
        "before its section"),
    "a hunk header at the start of a patch": (GOOD_SECTION.split("\n", 2)[2], "before its section"),
    "a diff --git line at the end": (H_SECTION + "diff --git a/ipu3-cio2.c b/ipu3-cio2.c\n", "ends inside"),
    "a section without a hunk": ("--- a/ipu3-cio2.c\n+++ b/ipu3-cio2.c\n" + H_SECTION, "without a hunk"),
    "an index line after the pair": ("--- a/ipu3-cio2.c\n+++ b/ipu3-cio2.c\nindex 1..2\n" +
                                     GOOD_SECTION.split("\n", 2)[2], "without a hunk"),
    "a malformed index line": ("diff --git a/ipu3-cio2.c b/ipu3-cio2.c\nindex x\n" + GOOD_SECTION, "index line"),
    "a git extended header": ("diff --git a/ipu3-cio2.c b/ipu3-cio2.c\nnew file mode 100644\n" + GOOD_SECTION,
                              "outside any hunk"),
}


class ParserTests(unittest.TestCase):
    def test_the_good_sections_parse(self):
        git = ("diff --git a/ipu3-cio2.c b/ipu3-cio2.c\nindex eb1824e..5dc8a57 100644\n" + GOOD_SECTION +
               "diff --git a/ipu3-cio2.h b/ipu3-cio2.h\n" + H_SECTION)
        self.assertEqual([f.path for f in lc.parse_patch(git)], list(lc.FILES))
        self.assertEqual(len(lc.parse_patch(GOOD_SECTION + GOOD_SECTION.split("\n", 2)[2].replace("2,3", "6,3"))[0]
                             .hunks), 2)
        files = lc.parse_patch(GOOD_SECTION + H_SECTION)
        self.assertEqual([f.path for f in files], list(lc.FILES))
        ended = lc.parse_patch(GOOD_SECTION + "\\ No newline at end of file\n" + H_SECTION)
        self.assertEqual(ended[0].hunks[0].lines[-1], (" ", "four"))
        self.assertEqual(lc.parse_patch("--- a/ipu3-cio2.c\t2026-01-01\n+++ b/ipu3-cio2.c\t2026-01-01\n" +
                                        GOOD_SECTION.split("\n", 2)[2])[0].path, "ipu3-cio2.c")

    def test_each_malformed_patch_is_refused(self):
        for name, (patch, message) in MALFORMED.items():
            with self.subTest(name):
                with self.assertRaisesRegex(lc.LabError, message):
                    lc.parse_patch(patch)
                with self.assertRaisesRegex(lc.LabError, message):
                    lc.check_port(patch)

    def test_check_refuses_each_malformed_patch(self):
        with scratch() as tmp:
            for name, (patch, message) in MALFORMED.items():
                bad = Path(tmp) / "bad.patch"
                bad.write_bytes(patch.encode())
                for which in ("port", "instrumentation"):
                    with self.subTest(f"{name} as the {which} patch"):
                        with self.assertRaisesRegex(lc.LabError, message):
                            lc.check_patches(**{which: bad})

    def test_apply_refuses_each_malformed_patch_before_running_patch(self):
        with scratch() as tmp:
            root = Path(tmp)
            pinned = fake_tree(root / "pinned")
            for name, (patch, message) in MALFORMED.items():
                with self.subTest(name):
                    bad = root / "bad.patch"
                    bad.write_bytes(patch.encode())
                    out = root / "out"
                    out.mkdir()
                    with mock.patch.object(lc.subprocess, "run", side_effect=AssertionError("patch ran")):
                        with self.assertRaisesRegex(lc.LabError, message):
                            lc.apply(pinned, out, (bad,))
                        with self.assertRaisesRegex(lc.LabError, message):
                            lc.materialize(pinned, out, instrumentation=bad)
                    self.assertEqual(list(out.iterdir()), [])
                    out.rmdir()
            # One case through check-pristine: the work directory is left without the two files.
            bad = root / "bad.patch"
            bad.write_bytes(MALFORMED["one file in two sections"][0].encode())
            work = root / "work"
            with mock.patch.object(lc.subprocess, "run", side_effect=AssertionError("patch ran")):
                with self.assertRaisesRegex(lc.LabError, "second section"):
                    lc.check_pristine(pinned, work, instrumentation=bad)
            self.assertEqual([p.name for p in work.iterdir()] if work.exists() else [], [])

    def test_a_patch_that_is_not_utf8_is_refused_with_the_tools_message(self):
        with scratch() as tmp:
            bad = Path(tmp) / "bad.patch"
            bad.write_bytes(GOOD_SECTION.encode().replace(b"THREE", b"TH\xffREE"))
            with self.assertRaisesRegex(lc.LabError, "not valid UTF-8"):
                lc.read_patch(bad)
            for command in ("PORT_PATCH", "INSTRUMENTATION_PATCH"):
                with self.subTest(command):
                    code = ("import sys; from pathlib import Path; sys.path.insert(0, sys.argv[1]); import lab_cio2 as lc; "
                            f"lc.{command} = Path(sys.argv[2]); sys.exit(lc.main(['check']))")
                    run = subprocess.run((sys.executable, "-B", "-c", code, str(lc.HERE), str(bad)),
                                         capture_output=True, text=True, timeout=60)
                    self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
                    self.assertTrue(run.stderr.startswith("lab_cio2: "), run.stderr)
                    self.assertIn("not valid UTF-8", run.stderr)
                    self.assertNotIn("Traceback", run.stderr)


@unittest.skipUnless(HAVE_LINUX, f"pinned Linux tree not at {LINUX} (set IRLUME_LAB_LINUX)")
class RealTreeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = scratch()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_the_real_port_passes_the_produced_file_check(self):
        out = self.root / "ported"
        out.mkdir()
        lc.apply(LINUX, out, (lc.PORT_PATCH,))
        ported = {name: lc.read_source(out / name) for name in lc.FILES}
        self.assertEqual(lc.check_ported(pinned_files(), ported, complete=True), [])
        self.assertEqual(ported, patched(pinned_files(), lc.read_patch(lc.PORT_PATCH), self.root))

    def test_the_real_patch_passes_with_its_headers_blanked(self):
        text = lc.read_patch(lc.PORT_PATCH)
        blanked = re.sub(r"^(@@ [^@]* @@).*$", r"\1", text, flags=re.M)
        self.assertNotEqual(blanked, text)
        ported = patched(pinned_files(), blanked, self.root)
        self.assertEqual(ported, patched(pinned_files(), text, self.root))
        self.assertEqual(lc.check_ported(pinned_files(), ported, complete=True), [])

    def test_the_include_block_follows_the_last_pinned_include(self):
        last = '#include "ipu3-cio2.h"\n'
        pinned = pinned_files()
        ported = patched(pinned, lc.read_patch(lc.PORT_PATCH), self.root)
        later = dict(pinned, **{"ipu3-cio2.c": pinned["ipu3-cio2.c"].replace(last, last + "#include <linux/x.h>\n")})
        moved = dict(ported, **{"ipu3-cio2.c": ported["ipu3-cio2.c"].replace(
            "#define mutex_destroy(lock) do { } while (0)\n",
            "#define mutex_destroy(lock) do { } while (0)\n#include <linux/x.h>\n")})
        self.assertNotEqual(moved, ported)
        self.assertTrue(lc.check_ported(later, moved, complete=True))

    def test_materialize_refuses_the_reviewers_forged_header(self):
        text = lc.read_patch(lc.PORT_PATCH)
        head = re.search(r"^@@ -1045,5 \+1055,5 @@ .*$", text, flags=re.M).group(0)
        forged = text.replace(head, "@@ -1045,5 +1055,6 @@ static int cio2_probe(struct platform_device *pdev)\n+\tudelay(2);")
        port = self.root / "forged.patch"
        port.write_bytes(forged.encode())
        self.assertEqual(lc.check_port(lc.read_patch(port), complete=True), [])
        out = self.root / "out"
        out.mkdir()
        with self.assertRaisesRegex(lc.LabError, "udelay"):
            lc.materialize(LINUX, out, port=port)
        self.assertEqual(list(out.iterdir()), [])


def makefile_probe(base: str) -> str:
    return base + "diff --git a/Makefile b/Makefile\n@@ -1,3 +1,4 @@\n a\n+evil\n b\n c\n"


def hidden_second_section() -> str:
    probe, _ = two_section_probe()
    pair = "--- a/ipu3-cio2.c\n+++ b/ipu3-cio2.c\n@@ -1909 +1909,2 @@"
    assert probe.count(pair) == 1
    return probe.replace(pair, "diff --git a/ipu3-cio2.c b/ipu3-cio2.c\n@@ -1909 +1909,2 @@")


@unittest.skipUnless(HAVE_LINUX, f"pinned Linux tree not at {LINUX} (set IRLUME_LAB_LINUX)")
class BareDiffLineTests(unittest.TestCase):
    """patch starts a section at a bare diff --git line; the parser refuses one that no --- and +++ follow."""

    def setUp(self):
        self.tmp = scratch()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def out_with_makefile(self, name: str) -> Path:
        out = self.root / name
        out.mkdir()
        (out / "Makefile").write_bytes(b"a\nb\nc\n")
        return out

    def test_a_bare_diff_section_for_another_file_is_refused(self):
        for which, base in (("port", lc.PORT_PATCH), ("instrumentation", lc.INSTRUMENTATION_PATCH)):
            with self.subTest(which):
                bad = self.root / f"{which}.patch"
                bad.write_bytes(makefile_probe(lc.read_patch(base)).encode())
                with self.assertRaisesRegex(lc.LabError, "diff --git line"):
                    lc.check_patches(**{which: bad})
                out = self.out_with_makefile(f"apply-{which}")
                before = snapshot(out)
                with mock.patch.object(lc.subprocess, "run", side_effect=AssertionError("patch ran")):
                    with self.assertRaisesRegex(lc.LabError, "diff --git line"):
                        lc.apply(LINUX, out, (bad,))
                self.assertEqual(snapshot(out), before)
                out = self.out_with_makefile(f"materialize-{which}")
                before = snapshot(out)
                with self.assertRaisesRegex(lc.LabError, "diff --git line"):
                    lc.materialize(LINUX, out, **{which: bad})
                self.assertEqual(snapshot(out), before)
                work = self.root / f"work-{which}"
                with self.assertRaisesRegex(lc.LabError, "diff --git line"):
                    lc.check_pristine(LINUX, work, instrumentation=bad)
                self.assertEqual(list(work.iterdir()) if work.exists() else [], [])

    def test_a_hidden_second_section_is_refused(self):
        bad = self.root / "hidden.patch"
        bad.write_bytes(hidden_second_section().encode())
        with self.assertRaisesRegex(lc.LabError, "before its section"):
            lc.check_patches(port=bad)
        out = self.out_with_makefile("out")
        before = snapshot(out)
        with self.assertRaisesRegex(lc.LabError, "before its section"):
            lc.materialize(LINUX, out, port=bad)
        self.assertEqual(snapshot(out), before)


class IsolationTests(unittest.TestCase):
    """patch runs in a private directory holding only the two files; tested with the parser bypassed."""

    def setUp(self):
        self.tmp = scratch()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def unparsed(self):
        return mock.patch.object(lc, "parse_patch", lambda text: [])

    def test_patch_cannot_touch_another_file_of_the_output_directory(self):
        pinned = fake_tree(self.root / "pinned")
        cases = {
            "a change to the Makefile": makefile_probe(PORT),
            "a new file": PORT + ("diff --git a/new.c b/new.c\nnew file mode 100644\n--- /dev/null\n+++ b/new.c\n"
                                  "@@ -0,0 +1 @@\n+x\n"),
            "a new file beside the two": PORT + "--- /dev/null\n+++ b/Kbuild\n@@ -0,0 +1 @@\n+obj-y += x.o\n",
        }
        for name, text in cases.items():
            with self.subTest(name):
                bad = self.root / "bad.patch"
                bad.write_bytes(text.encode())
                out = self.root / name.replace(" ", "-")
                out.mkdir()
                (out / "Makefile").write_bytes(b"a\nb\nc\n")
                with self.unparsed():
                    with self.assertRaises(lc.LabError):
                        lc.apply(pinned, out, (bad,))
                self.assertEqual((out / "Makefile").read_bytes(), b"a\nb\nc\n")
                self.assertEqual(sorted(os.listdir(out)), ["Makefile"])

    def test_the_private_directory_is_removed_on_success(self):
        pinned = fake_tree(self.root / "pinned")
        out = self.root / "out"
        out.mkdir()
        (out / "Makefile").write_bytes(b"kept\n")
        lc.apply(pinned, out, (self.write("port.patch", PORT), self.write("instr.patch", INSTRUMENTATION)))
        self.assertEqual(sorted(os.listdir(out)), sorted(lc.FILES + ("Makefile",)))
        self.assertEqual((out / "Makefile").read_bytes(), b"kept\n")

    def test_check_pristine_leaves_exactly_the_two_files(self):
        pinned = fake_tree(self.root / "pinned")
        fit = "diff --git a/ipu3-cio2.c b/ipu3-cio2.c\n--- a/ipu3-cio2.c\n+++ b/ipu3-cio2.c\n" \
              "@@ -3,3 +3,3 @@\n three\n-four\n+four lab\n five\n"
        # Offset by one line on the pristine file, as the real instrumentation is: patch keeps a backup.
        offset = fit.replace("@@ -3,3 +3,3 @@", "@@ -2,3 +2,3 @@")
        for name, text in (("exact", fit), ("at an offset", offset)):
            with self.subTest(name):
                work = self.root / name.replace(" ", "-")
                # The fake file holds no hook; the real tree below is checked with the whole table.
                lc.check_pristine(pinned, work, instrumentation=self.write("i.patch", text), hooks=())
                self.assertEqual(sorted(os.listdir(work)), sorted(lc.FILES))
        if HAVE_LINUX:
            work = self.root / "real"
            lc.check_pristine(LINUX, work)
            self.assertEqual(sorted(os.listdir(work)), sorted(lc.FILES))

    def write(self, name: str, text: str) -> Path:
        path = self.root / name
        path.write_bytes(text.encode())
        return path


@unittest.skipUnless(HAVE_LINUX, f"pinned Linux tree not at {LINUX} (set IRLUME_LAB_LINUX)")
class FinalNewlineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = scratch()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_a_lost_final_newline_is_refused(self):
        pinned = pinned_files()
        lines = lc.lines_of(pinned["ipu3-cio2.c"])
        self.assertEqual(len(lines), 1989)
        last = (f"@@ -1988,2 +1988,2 @@\n {lines[1987]}\n-{lines[1988]}\n+{lines[1988]}\n"
                "\\ No newline at end of file\n")
        c_part, h_part = lc.read_patch(lc.PORT_PATCH).split("diff --git a/ipu3-cio2.h", 1)
        probe = c_part + last + "diff --git a/ipu3-cio2.h" + h_part
        lc.parse_patch(probe)
        ported = patched(pinned, probe, self.root)
        self.assertFalse(ported["ipu3-cio2.c"].endswith("\n"))
        problems = lc.check_ported(pinned, ported, complete=True)
        self.assertTrue(any("final newline" in p for p in problems), problems)
        port = self.root / "probe.patch"
        port.write_bytes(probe.encode())
        out = self.root / "out"
        out.mkdir()
        with self.assertRaisesRegex(lc.LabError, "final newline"):
            lc.materialize(LINUX, out, port=port)
        self.assertEqual(list(out.iterdir()), [])
        # The other way: a final newline added where the pinned file has none.
        bare = dict(pinned, **{"ipu3-cio2.h": pinned["ipu3-cio2.h"].rstrip("\n")})
        self.assertTrue(lc.check_ported(bare, pinned))
        self.assertEqual(lc.check_ported(bare, bare), [])


class LineSeparatorTests(unittest.TestCase):
    PROBE = ("--- a/ipu3-cio2.c\n+++ b/ipu3-cio2.c\n@@ -16,2 +16,2 @@\n \tcio2_hw_exit(cio2, q);\n"
             "-\tsynchronize_irq(cio2->pci_dev->irq);\n+\tsynchronize_irq(cio2->irq); /* lab: simulated line */"
             "{sep} udelay(2);\n")

    def test_the_refused_separators_are_those_splitlines_splits(self):
        splits = {c for c in map(chr, range(0x110000)) if len(f"a{c}b".splitlines()) == 2}
        self.assertEqual(splits - {"\n"}, set(lc.LINE_BREAKS))
        self.assertEqual(set(lc.LINE_BREAKS), set("\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029"))

    def test_a_patch_with_another_line_separator_is_refused(self):
        with tempfile.TemporaryDirectory(dir="/tmp/opencode" if os.path.isdir("/tmp/opencode") else None) as tmp:
            root = Path(tmp)
            pinned = root / "pinned"
            (pinned / lc.DRIVER_DIR).mkdir(parents=True)
            for name, text in STANDIN.items():
                (pinned / lc.DRIVER_DIR / name).write_bytes(text.encode())
            for sep in sorted(lc.LINE_BREAKS):
                with self.subTest(hex(ord(sep))):
                    bad = root / "bad.patch"
                    bad.write_bytes(self.PROBE.replace("{sep}", sep).encode())
                    with self.assertRaises(lc.LabError):
                        lc.read_patch(bad)
                    with self.assertRaises(lc.LabError):
                        lc.check_patches(port=bad)
                    with self.assertRaises(lc.LabError):
                        lc.check_patches(instrumentation=bad)
                    out = root / "out"
                    out.mkdir()
                    with self.assertRaises(lc.LabError):
                        lc.materialize(pinned, out, port=bad)
                    with self.assertRaises(lc.LabError):
                        lc.apply(pinned, out, (bad,))
                    self.assertEqual(list(out.iterdir()), [])
                    out.rmdir()
            clean = root / "clean.patch"
            clean.write_bytes(self.PROBE.replace("{sep} udelay(2);", "").encode())
            self.assertIn("synchronize_irq(cio2->irq)", lc.read_patch(clean))

    def test_sources_are_read_as_utf8_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "f.c"
            path.write_bytes("Jörg\rx\n".encode())
            self.assertEqual(lc.read_source(path), "Jörg\rx\n")


class StageCFaultTests(unittest.TestCase):
    """Host checks for the three Stage C simulator faults (strobe-disarm-fail, observer-drop, link-restore-fail)."""

    def test_strobe_disarm_fail_propagates_eio_while_streaming(self):
        hw_h = (lc.SIM / "book2_lab_hw.h").read_text()
        sensor = (lc.SIM / "book2_lab_sensor.c").read_text()
        sim = (lc.SIM / "book2_lab_sim.c").read_text()
        self.assertIn("int book2_lab_sensor_strobe(struct lab_sensor *s, bool on);", hw_h)
        strobe_body = dict(lc.function_bodies(sensor))["book2_lab_sensor_strobe"]
        self.assertIn("!on && READ_ONCE(s->power) == LAB_SENSOR_STREAMING", strobe_body)
        self.assertIn("book2_lab_optics.strobe_disarm_fail", strobe_body)
        self.assertIn('fault strobe-disarm-fail fired', strobe_body)
        self.assertIn('strobe disarm failed', strobe_body)
        self.assertIn("return -EIO;", strobe_body)
        self.assertLess(strobe_body.index("return -EIO;"), strobe_body.index("s->strobe_cached = on;"))
        arm_body = dict(lc.function_bodies(sensor))["book2_lab_optics_arm"]
        self.assertIn('"strobe-disarm-fail"', arm_body)
        s_ctrl_body = dict(lc.function_bodies(sim))["sim_s_ctrl"]
        self.assertIn("return book2_lab_sensor_strobe(", s_ctrl_body)

    def test_observer_drop_and_link_restore_fail_hooks(self):
        log_h = (lc.SIM / "book2_lab_log.h").read_text()
        log_c = (lc.SIM / "book2_lab_log.c").read_text()
        sim = (lc.SIM / "book2_lab_sim.c").read_text()
        self.assertIn("void book2_lab_log_inject_drop(u32 instance);", log_h)
        self.assertIn("void book2_lab_log_arm_link_restore_fail(void);", log_h)
        drop_body = dict(lc.function_bodies(log_c))["book2_lab_log_inject_drop"]
        self.assertIn('fault observer-drop fired', drop_body)
        self.assertIn("book2_lab_drop();", drop_body)
        notify_body = dict(lc.function_bodies(log_c))["book2_lab_link_notify"]
        self.assertIn("MEDIA_DEV_NOTIFY_PRE_LINK_CH", notify_body)
        self.assertIn("atomic_cmpxchg(&book2_lab_link_restore_fail, 1, 0) == 1", notify_body)
        self.assertIn('fault link-restore-fail fired', notify_body)
        self.assertIn("return -EIO;", notify_body)
        fault_body = dict(lc.function_bodies(sim))["sim_fault"]
        for name in ('"strobe-disarm-fail"', '"observer-drop"', '"link-restore-fail"'):
            self.assertIn(name, fault_body)
        self.assertIn("book2_lab_log_inject_drop(inst->id);", fault_body)
        self.assertIn("book2_lab_log_arm_link_restore_fail();", fault_body)


if __name__ == "__main__":
    unittest.main()
