import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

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
        text = lc.PORT_PATCH.read_text()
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
            "an added definition of a free name": ["+static int cio2_probe(struct platform_device *pdev) /* lab: */",
                                                   "+\tudelay(2);"],
            "a substitution without its removal": ["+\tstruct device *dev = cio2->dev; /* lab: platform device */"],
        }
        for name, lines in cases.items():
            with self.subTest(name):
                self.assertTrue(lc.check_port(hunk_patch("ipu3-cio2.c", stop, lines)), name)

    def test_port_check_binds_lines_to_positions_and_regions(self):
        stop = "static void cio2_vb2_stop_streaming(struct vb2_queue *vq)"
        real = lc.parse_patch(lc.PORT_PATCH.read_text())[0].hunks[0]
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
                "+#undef writel\n", "+#undef writel\n+#undef writel\n").replace("+14 @@", "+15 @@"),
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
        self.assertEqual(lc.check_port(lc.PORT_PATCH.read_text(), complete=True), [])
        self.assertTrue(lc.check_port(hunk_patch("ipu3-cio2.c", "static int cio2_probe(void)", [" {"]),
                                      complete=True))

    @unittest.skipUnless(HAVE_LINUX, f"pinned Linux tree not at {LINUX} (set IRLUME_LAB_LINUX)")
    def test_port_include_block_follows_the_last_pinned_include(self):
        pristine = {name: (LINUX / lc.DRIVER_DIR / name).read_text() for name in lc.FILES}
        text = lc.PORT_PATCH.read_text()
        self.assertEqual(lc.check_port(text, complete=True, pristine=pristine), [])
        early = dict(pristine)
        early["ipu3-cio2.c"] = pristine["ipu3-cio2.c"].replace('#include "ipu3-cio2.h"\n',
                                                               '#include "ipu3-cio2.h"\n#include <linux/x.h>\n')
        self.assertTrue(lc.check_port(text, complete=True, pristine=early))

    def test_port_adds_the_19_substituted_lines(self):
        pairs = []
        for f in lc.parse_patch(lc.PORT_PATCH.read_text()):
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
        self.assertEqual(lc.check_lab_comments(lc.PORT_PATCH.read_text()), [])
        bare = hunk_patch("ipu3-cio2.c", "static int cio2_probe(struct platform_device *pdev)",
                          ["-\tr = 1;", "+\tr = 2;"])
        self.assertTrue(lc.check_lab_comments(bare))

    def test_instrumentation_removes_no_statement(self):
        self.assertEqual(lc.check_removals(lc.INSTRUMENTATION_PATCH.read_text()), [])
        bad = hunk_patch("ipu3-cio2.c", S_FMT,
                         [" {", "-\tq->format = f->fmt.pix_mp;", "+\tbook2_lab_record(NULL, \"x\");", " }"])
        self.assertTrue(lc.check_removals(bad))

    def test_instrumentation_adds_only_lab_names(self):
        text = lc.INSTRUMENTATION_PATCH.read_text()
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
                            ["+static void lab_note(struct cio2_queue *q)", "+{", "+\tq->format.width = 1;", "+}"])
        self.assertEqual(lc.check_additions(helper), [])
        # A wrapper calls the pinned open or release and the log, nothing else.
        wrapper = hunk_patch("ipu3-cio2.c", "cio2_video_s_input(struct file *file, void *fh, unsigned int input)",
                             ["+static int cio2_v4l2_open(struct file *file)", "+{",
                              "+\tstruct video_device *vdev = video_devdata(file);", "+\tint r = v4l2_fh_open(file);",
                              "+", "+\tif (!r)", "+\t\tbook2_lab_node_opened(vdev->dev.parent, vdev->name);",
                              "+\tvb2_queue_release(vdev->queue);", "+\treturn r;", "+}"])
        self.assertTrue(lc.check_additions(wrapper))

    def test_patch_context_is_two_lines(self):
        for patch in (lc.PORT_PATCH, lc.INSTRUMENTATION_PATCH):
            self.assertEqual(lc.check_context(patch.read_text()), [], patch.name)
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
        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as tmp:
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
        added = [line for f in lc.parse_patch(lc.PORT_PATCH.read_text()) if f.path == "ipu3-cio2.c"
                 for h in f.hunks for tag, line in h.lines if tag == "+"]
        self.assertIn("#define mutex_destroy(lock) do { } while (0)", added)
        if not HAVE_LINUX:
            self.skipTest(f"pinned Linux tree not at {LINUX}: patch-level checks only")
        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as tmp:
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
        self.assertEqual(seen, 7)

    def test_no_materialized_driver_in_the_repository(self):
        for name in lc.FILES:
            self.assertFalse((lc.SIM / name).exists(), name)

    def test_function_finder_ignores_tables_and_strings(self):
        text = ("static const struct x y = {\n\t.a = f,\n};\n\nstatic int\ng(int a)\n{\n\tchar *s = \"}{\";\n"
                "\t/* } */\n\tif (a) {\n\t\treturn 1;\n\t}\n\treturn 0;\n}\n")
        self.assertEqual(list(lc.functions(text)), [("g", 6, 14)])


if __name__ == "__main__":
    unittest.main()
