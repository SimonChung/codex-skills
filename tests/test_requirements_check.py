import importlib.util
from itertools import combinations
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SKILL = Path(__file__).resolve().parents[1] / "skills" / "requirements-check"
SCRIPT = SKILL / "scripts" / "check_cases.py"
spec = importlib.util.spec_from_file_location("check_cases", SCRIPT)
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


class RequirementsCheckTests(unittest.TestCase):
    def setUp(self):
        self.model = json.loads((SKILL / "references/approval.json").read_text(encoding="utf-8"))

    def test_new_case_exposes_joint_conflict_even_though_all_pairs_work(self):
        manager = self.model["cases"].pop("R004")
        self.assertEqual(checker.check(self.model)["result"], "feasible")
        self.model["cases"]["R004"] = manager
        rules = self.model["forbid"]
        for pair in combinations(rules, 2):
            model = dict(self.model, forbid={key: rules[key] for key in pair})
            self.assertEqual(checker.check(model)["result"], "feasible")
        self.model["decisions"]["留存紀錄"] = ["否", "是"]
        rules["R005"] = [{"留存紀錄": "否"}]
        employee, boss = checker.check(self.model)["cases"]
        self.assertEqual(employee["feasible_count"], 1)
        self.assertEqual(boss["feasible_count"], 0)
        self.assertEqual(boss["conflict_core"], ["R001", "R002", "R003"])

    def test_exception_protects_existing_behavior_and_requires_upper_manager(self):
        rules = self.model["forbid"]
        del rules["R001"]
        rules["R001-v2"] = [{"員工可簽": "是"}, {"申請人": "員工", "上級可簽": "是"},
                            {"申請人": "主管", "主管可簽": "是"}]
        employee, boss = checker.check(self.model)["cases"]
        self.assertEqual(employee["examples"], [{"員工可簽": "否", "主管可簽": "是", "上級可簽": "否"}])
        self.assertEqual(boss["examples"], [{"員工可簽": "否", "主管可簽": "否", "上級可簽": "是"}])
        rules["無上級"] = [{"上級可簽": "是"}]
        employee, boss = checker.check(self.model)["cases"]
        self.assertEqual(employee["feasible_count"], 1)
        self.assertIn("無上級", boss["conflict_core"])

    def test_uncovered_threshold_and_untried_branch_are_visible(self):
        model = {"cases": {"T": {"金額": "等於"}, "S": {"金額": "小於"}},
                 "decisions": {"覆核": ["否", "是"]},
                 "forbid": {"A": [{"金額": "小於", "覆核": "是"}, {"金額": "大於", "覆核": "否"}]}}
        result = checker.check(model)
        self.assertEqual(result["result"], "feasible")
        self.assertEqual(result["cases"][0]["active_rules"], [])
        self.assertEqual(result["cases"][0]["feasible_count"], 2)
        self.assertEqual(result["cases"][1]["examples"], [{"覆核": "否"}])
        self.assertEqual(result["unexercised_patterns"], [{"rule": "A", "position": 2}])

    def test_redundant_and_independent_conflicts(self):
        model = {"cases": {"case": {}}, "decisions": {"x": ["0", "1"], "y": ["0", "1"]},
                 "forbid": {"a": [{"x": "0"}], "b": [{"x": "1"}], "c": [{"x": "0"}],
                            "d": [{"y": "1"}], "e": [{"y": "0"}]}}
        core = checker.check(model)["cases"][0]["conflict_core"]
        rules = {key: model["forbid"][key] for key in core}
        self.assertEqual(checker.check(dict(model, forbid=rules))["result"], "conflict")
        for key in core:
            reduced = {k: v for k, v in rules.items() if k != key}
            self.assertEqual(checker.check(dict(model, forbid=reduced))["result"], "feasible")

    def test_invalid_inputs_and_oversized_model_never_return_feasible(self):
        for patch in ({"cases": {}}, {"cases": {"x": {}, "y": {"data": "0"}}},
                      {"decisions": {"申請人": ["A"]}}, {"decisions": {"x": ["1", "1"]}},
                      {"forbid": {"rule": [{}]}}, {"forbid": {"rule": [{"unknown": "1"}]}},
                      {"forbid": {"rule": [{"員工可簽": "也許"}]}},
                      {"decisions": {str(i): ["0", "1"] for i in range(30)},
                       "forbid": {"rule": [{"0": "1"}]}}):
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                checker.check(dict(self.model, **patch))

    def test_cli_distinguishes_conflicts_from_bad_input(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "model.json"

            def run():
                return subprocess.run([sys.executable, "-X", "utf8", str(SCRIPT), str(path)],
                                      text=True, capture_output=True, encoding="utf-8")

            path.write_text(json.dumps(self.model, ensure_ascii=False), encoding="utf-8-sig")
            proc = run()
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(json.loads(proc.stdout)["result"], "conflict")
            del self.model["cases"]["R004"]
            path.write_text(json.dumps(self.model), encoding="utf-8")
            self.assertEqual(run().returncode, 0)
            path.write_text('{"cases": {}, "cases": {}}', encoding="utf-8")
            proc = run()
            self.assertEqual(proc.returncode, 2)
            self.assertIn("duplicate JSON key", proc.stderr)
            self.assertEqual(proc.stdout, "")
