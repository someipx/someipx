"""Retry a GitHub-hosted Mac allocation failure without re-running other platforms."""
import json
import os
import subprocess
import time


def api(path, method="GET"):
    repo = os.environ["GITHUB_REPOSITORY"]
    data = subprocess.check_output(["gh", "api", "--method", method, f"repos/{repo}/{path}"])
    return json.loads(data) if data else None


def unassigned_mac(jobs):
    unsuccessful = [job for job in jobs if job["conclusion"] not in ("success", "skipped")]
    if len(unsuccessful) != 1:
        return None
    job = unsuccessful[0]
    if (job["labels"] != ["macos-26"] or job["conclusion"] not in ("cancelled", "failure")
            or job["runner_id"] or job["runner_name"] or job["steps"]):
        return None
    annotations = api(f"check-runs/{job['id']}/annotations")
    failures = [item["message"] for item in annotations if item["annotation_level"] == "failure"]
    capacity = any("capacity constraints" in item["message"].lower() for item in annotations)
    if capacity and failures == ["The job was not acquired by Runner of type hosted even after multiple attempts"]:
        return job["id"]
    return None


def retry(run_id):
    path = f"actions/runs/{run_id}"
    # Do not depend on a rerun requested with GITHUB_TOKEN triggering another workflow.
    run = api(path)
    for attempt in (1, 2):
        if (run["run_attempt"] != attempt or run["conclusion"] != "failure"
                or run["path"] not in (".github/workflows/ci-macos.yml", ".github/workflows/release-macos.yml")):
            return
        result = api(f"{path}/attempts/{attempt}/jobs?per_page=100")
        if len(result["jobs"]) != result["total_count"]:
            raise RuntimeError("Incomplete job list, refusing to retry")
        job_id = unassigned_mac(result["jobs"])
        if job_id is None:
            print(f"No isolated macOS capacity failure in run {run_id}, attempt {attempt}")
            return
        print(f"Retrying unassigned macOS job {job_id} in run {run_id} (retry {attempt}/2)", flush=True)
        api(f"actions/jobs/{job_id}/rerun", method="POST")
        if attempt == 2:
            return
        # The API can briefly return the previous completed attempt after a rerun.
        while True:
            time.sleep(30)
            run = api(path)
            if run["run_attempt"] > 2:
                return
            if run["run_attempt"] == 2 and run["status"] == "completed":
                break
            if run["run_attempt"] == 2 and run["status"] == "in_progress":
                # Once a Mac starts executing, no subsequent error is an allocation failure.
                jobs = api(f"{path}/attempts/2/jobs?per_page=100")["jobs"]
                if any(job["labels"] == ["macos-26"] and job["steps"] for job in jobs):
                    return


if __name__ == "__main__":
    retry(int(os.environ["SOURCE_RUN_ID"]))
