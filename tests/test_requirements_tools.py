import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "skills/requirements-check/scripts/ensure_tools.py"
spec = importlib.util.spec_from_file_location("ensure_tools", SCRIPT)
tools = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tools)


class RequirementsToolsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name, value in (("ROOT", self.root / "private"), ("ELAN_HOME", self.root / "elan"),
                            ("DATA", self.root / "data")):
            setting = patch.object(tools, name, value)
            setting.start()
            self.addCleanup(setting.stop)

    def test_read_only_missing_tools_no_writes_or_downloads(self):
        with patch.object(tools.shutil, "which", return_value=None), \
                patch.object(tools, "probe_z3", side_effect=RuntimeError("missing Z3")), \
                patch.object(tools.urllib.request, "urlopen") as download, patch.object(tools, "run") as execute:
            result = tools.ensure()
        self.assertEqual(set(result["errors"]), {"lean", "mathlib", "z3"})
        self.assertEqual(result["installed"], [])
        download.assert_not_called()
        execute.assert_not_called()
        self.assertFalse(list(self.root.iterdir()))

    def test_relative_and_empty_environment_never_target_working_directory(self):
        for value in ("", "./skill"):
            with patch.dict(tools.os.environ, {"ELAN_HOME": value}):
                self.assertEqual(tools.user_path("ELAN_HOME", self.root), self.root)

    def test_interrupted_z3_environment_is_kept_when_retry_fails(self):
        old = tools.ROOT / "z3-5.5.0-old"
        old.mkdir(parents=True)
        marker = old / ".incomplete"
        marker.write_text("keep")
        with patch.object(tools, "probe_z3", side_effect=RuntimeError("unavailable")), \
                patch.object(tools, "run", side_effect=RuntimeError("venv failed")) as execute:
            with self.assertRaisesRegex(RuntimeError, "venv failed"):
                tools.z3_tools(True, [])
        self.assertNotEqual(execute.call_args.args[-1], old)
        self.assertEqual(marker.read_text(), "keep")
        self.assertEqual(list(tools.ROOT.iterdir()), [old])

    def test_installed_tools_are_reused_without_writes(self):
        with patch.object(tools, "z3_tools", return_value={"version": "5.5.0"}) as z3, \
                patch.object(tools, "lean_tools", return_value={"lean": "lean"}) as lean, \
                patch.object(tools, "mathlib_tools", return_value={"project": "existing", "proofs_checked": False}) as math, \
                patch.object(tools, "check_proofs") as proofs:
            result = tools.ensure(install=True, verify=True)
        self.assertEqual(result["errors"], {})
        z3.assert_called_once_with(False, [])
        lean.assert_called_once_with(False, [])
        math.assert_called_once_with(result["lean"], False, [])
        proofs.assert_called_once_with(result["lean"], Path("existing"))
        self.assertTrue(result["mathlib"]["proofs_checked"])
        self.assertFalse(tools.ROOT.exists())

    def test_proof_timeout_does_not_trigger_install(self):
        report = {"installed": [], "errors": {}, "lean": {},
                  "mathlib": {"project": "existing", "proofs_checked": False}}
        with patch.object(tools, "inspect_tools", return_value=report) as inspect, \
                patch.object(tools, "check_proofs", side_effect=tools.subprocess.TimeoutExpired("lean", 600)):
            result = tools.ensure(install=True, verify=True)
        inspect.assert_called_once_with()
        self.assertIn("proofs", result["errors"])
        self.assertFalse(result["mathlib"]["proofs_checked"])

    def test_hash_mismatch_stops_before_execution(self):
        with patch.object(tools.urllib.request, "urlopen", return_value=io.BytesIO(b"broken")), \
                patch.object(tools, "run") as execute, patch.object(tools.platform, "system", return_value="Darwin"), \
                patch.object(tools.platform, "machine", return_value="arm64"):
            with self.assertRaisesRegex(RuntimeError, "SHA-256"):
                tools.install_elan(tools.ELAN_HOME)
            execute.assert_not_called()

    def test_installer_preserves_unrelated_project_after_failure(self):
        original = tools.DATA / "Lean/Requirements"
        original.mkdir(parents=True)
        marker = original / "lean-toolchain"
        marker.write_text("other", encoding="utf-8")
        with patch.object(tools.shutil, "which", return_value="git"), \
                patch.object(tools, "z3_tools", return_value={"version": "5.5.0"}), \
                patch.object(tools, "lean_tools", return_value={"lean": "lean"}), \
                patch.object(tools, "provision_mathlib", side_effect=RuntimeError("offline")) as setup:
            report = tools.ensure(install=True)
        self.assertEqual(report["errors"], {"mathlib": "offline"})
        self.assertIn("z3", report)
        self.assertIn("lean", report)
        setup.assert_called_once()
        self.assertEqual(marker.read_text(), "other")
        self.assertFalse(list(self.root.rglob("rc-436-*")))

    def test_project_must_match_transitive_lock_and_have_cache(self):
        project = self.root / "sample"
        project.mkdir()
        (project / "lean-toolchain").write_text(tools.TOOLCHAIN)
        source = project / ".lake/packages/mathlib"
        cache = source / ".lake/build/lib/lean/Mathlib.olean"
        cache.parent.mkdir(parents=True)
        dependency = {"name": "test", "rev": "abc"}
        (source / "lake-manifest.json").write_text(json.dumps({"packages": [dependency]}))
        (project / "lake-manifest.json").write_text(json.dumps(
            {"packages": [{"name": "mathlib", "rev": tools.MATHLIB}, dependency]}))
        with patch.object(tools, "run", side_effect=[tools.MATHLIB, "xyz"]):
            with self.assertRaisesRegex(ValueError, "dependency"):
                tools.inspect_mathlib(project)
        with patch.object(tools, "run", side_effect=[tools.MATHLIB, "abc"]):
            with self.assertRaisesRegex(ValueError, "cache"):
                tools.inspect_mathlib(project)
        cache.touch()
        with patch.object(tools, "run", side_effect=[tools.MATHLIB, "abc"]):
            tools.inspect_mathlib(project)

    def test_incomplete_proof_is_not_a_pass(self):
        with patch.object(tools, "run", return_value="'conflict' and 'revised' depend on axioms: [sorryAx]"):
            with self.assertRaisesRegex(RuntimeError, "Incomplete"):
                tools.check_proofs({"lean": "lean"}, self.root)

    def test_lock_blocks_concurrent_install_and_releases_after_exit(self):
        with tools.install_lock():
            with self.assertRaises(OSError), tools.install_lock():
                self.fail("simultaneous write permitted")
        with tools.install_lock():
            self.assertTrue((tools.ROOT / "setup.lock").is_file())

    def test_z3_cli_mismatch_or_wrong_result_is_not_a_pass(self):
        binary = self.root / "z3"
        binary.touch()
        for answers in (["5.5.0", "Z3 version 5.4.0 - 64 bit"],
                        ["5.5.0", "Z3 version 5.5.0 - 64 bit", "sat"]):
            with patch.object(tools, "run", side_effect=answers):
                with self.assertRaisesRegex(RuntimeError, "No working"):
                    tools.probe_z3("python", [binary])
