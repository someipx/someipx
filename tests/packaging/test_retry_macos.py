"""Exercise GitHub runner allocation failures without sending any rerun requests."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import call, patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("retry_macos", ROOT / "scripts/retry-macos.py")
mac = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mac)

RUN = dict(path=".github/workflows/release-macos.yml", status="completed", conclusion="failure", run_attempt=1)
MAC = dict(id=11, labels=["macos-26"], runner_id=0, runner_name="", steps=[], conclusion="cancelled")
ANNOTATIONS = [
    dict(annotation_level="failure", message="The job was not acquired by Runner of type hosted even after multiple attempts"),
    dict(annotation_level="notice", message="Due to capacity constraints, jobs targeting macOS arm64 runners may experience longer queue times."),
]


def jobs(mac_job):
    return dict(total_count=3, jobs=[mac_job, dict(conclusion="success"), dict(conclusion="skipped")])


class MacCapacity(unittest.TestCase):
    def test_only_a_single_unassigned_mac_qualifies(self):
        with patch.object(mac, "api") as api:
            for change in [dict(labels=["ubuntu-latest"]), dict(runner_id=17), dict(runner_name="Mac"),
                           dict(steps=[{"conclusion": "failure"}]), dict(conclusion="success")]:
                with self.subTest(change=change):
                    self.assertIsNone(mac.unassigned_mac([dict(MAC, **change)]))
            self.assertIsNone(mac.unassigned_mac([MAC, dict(conclusion="failure")]))
            api.assert_not_called()

    def test_require_both_allocation_error_and_capacity_notice(self):
        for messages in [[], ANNOTATIONS[:1], ANNOTATIONS[1:],
                         ANNOTATIONS + [dict(annotation_level="failure", message="Compile failed")]]:
            with self.subTest(messages=messages), patch.object(mac, "api", return_value=messages):
                self.assertIsNone(mac.unassigned_mac([MAC]))

    def test_skips_cancelled_successful_unrelated_or_already_retried_runs(self):
        for change in [dict(conclusion="cancelled"), dict(conclusion="success"),
                       dict(path=".github/workflows/other.yml"), dict(run_attempt=2)]:
            with self.subTest(change=change), patch.object(mac, "api", return_value=dict(RUN, **change)) as api:
                mac.retry(42)
                api.assert_called_once_with("actions/runs/42")

    @patch.object(mac.time, "sleep")
    @patch.object(mac, "api")
    def test_retry_only_current_mac_job_twice_even_if_run_status_lags(self, api, sleep):
        api.side_effect = [RUN, jobs(MAC), ANNOTATIONS, None, RUN,
                           dict(RUN, run_attempt=2, status="queued", conclusion=None),
                           dict(RUN, run_attempt=2), jobs(dict(MAC, id=22)), ANNOTATIONS, None]
        mac.retry(42)
        self.assertEqual(sleep.call_count, 3)
        self.assertEqual([c for c in api.call_args_list if c.kwargs.get("method") == "POST"],
                         [call("actions/jobs/11/rerun", method="POST"), call("actions/jobs/22/rerun", method="POST")])
        api.assert_any_call("check-runs/22/annotations")

    @patch.object(mac.time, "sleep")
    def test_stop_on_assignment_or_manual_rerun(self, sleep):
        for status in [[dict(RUN, run_attempt=2, conclusion="success")],
                       [dict(RUN, run_attempt=3)],
                       [dict(RUN, run_attempt=2, status="in_progress", conclusion=None),
                        dict(jobs=[dict(MAC, steps=[{"name": "Set up job"}])])]]:
            responses = [dict(RUN, path=".github/workflows/ci-macos.yml"), jobs(MAC), ANNOTATIONS, None, *status]
            with self.subTest(status=status), patch.object(mac, "api", side_effect=responses) as api:
                mac.retry(42)
                self.assertEqual(api.call_count, len(responses))
