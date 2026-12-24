#!/usr/bin/env python3
"""Fail closed unless the latest exact-source full CI qualification passed."""
import argparse
import json
import os
import re
import sys
import urllib.parse
import urllib.request


class QualificationError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise QualificationError(message)


REQUIRED = {
    "Static checks": {"Mark full release requested", "Release admission and qualification modes"},
    "Disposable schema baseline round-trip": {"Verify disposable baseline reconstruction"},
    "Real LDAPS fixture preflight": {"Verify real LDAPS fixture without building opp"},
    "Build and test": {
        "Read-only deployment readiness probe regression",
        "Native PostgreSQL coroutine integration",
        "Native Gateway coroutine and real TCP regression",
        "Focused native account coroutine C++ regressions",
        "Native canonical connections isolated PostgreSQL regressions",
        "Verify executable has no blocking PostgreSQL symbols",
        "Native account profile read disposable PostgreSQL E2E",
        "Repeated native connections disposable PostgreSQL HTTP E2E",
        "Native LDAP TLS and PostgreSQL HTTP E2E",
        "Isolated OpenProof PostgreSQL E2E and mixed-read benchmark",
        "Build",
        "Destructive PostgreSQL integration in private socket fixture",
        "Test",
        "Consolidated fresh schema and legacy-ledger integration",
        "Preserve non-sensitive E2E benchmark metrics",
        "Paired baseline E2E benchmark",
        "Preserve pinned baseline benchmark metrics",
        "Matched Gateway TCP delayed-upstream benchmark",
        "Preserve actual Gateway TCP measurements",
        "Build release packages",
        "Build and verify opt-in schema baseline packages",
        "Record verified development bundle provenance",
        "Preserve verified development bundle",
        "Compare prepared operations against historical blocking with precision CPU accounting",
        "Qualify single-handler delayed TCP proxy",
        "Preserve single-handler delayed TCP measurements",
        "Qualify combined mode-aware pool under authenticated mutations",
        "Enforce combined mixed mutation non-regression",
        "Preserve combined mixed mutation measurements",
        "Enforce historical efficiency objectives",
        "Preserve historical prepared operation efficiency matrix",
        "Attest completed full release performance",
    },
    "Development hardening (gcc-debug)": {
        "Build all targets", "Execute CTest suite",
        "Native SQL domain against an exclusive disposable database",
        "Native canonical SQL and destructive integration",
        "Fresh schema and historical ledger upgrade",
        "Execute real HTTP E2E under hardening profile",
    },
    "Development hardening (gcc-asan)": {
        "Build all targets", "Verify actual sanitizer instrumentation", "Execute CTest suite",
        "Native SQL domain against an exclusive disposable database",
        "Native canonical SQL and destructive integration",
        "Fresh schema and historical ledger upgrade",
        "Execute real HTTP E2E under hardening profile",
    },
    "Full release qualification": {"Verify exact full release qualification"},
}
OPTIONAL = {"Verify CI 704 continuation provenance"}


def positive_integer(value):
    return type(value) is int and value > 0


def step_passed(job, name):
    steps = job.get("steps")
    if not isinstance(steps, list):
        return False
    matches = [step for step in steps if isinstance(step, dict) and step.get("name") == name]
    return (len(matches) == 1 and matches[0].get("status") == "completed"
            and matches[0].get("conclusion") == "success")


def latest_jobs(fetch, prefix, run):
    records = []
    total = None
    for page in range(1, 9):
        data = fetch(f"{prefix}/actions/runs/{run['id']}/jobs?filter=all&per_page=100&page={page}")
        require(isinstance(data.get("jobs"), list), "Malformed CI job listing")
        count = data.get("total_count")
        require(type(count) is int and 0 <= count <= 800, "Invalid or excessive CI job count")
        require(total is None or total == count, "CI job listing changed during verification")
        total = count
        records.extend(data["jobs"])
        require(len(records) <= total, "Unexpected CI job count")
        if len(records) == total:
            break
        require(len(data["jobs"]) == 100, "Incomplete CI job listing")
    require(total is not None and len(records) == total, "Incomplete CI job history")
    seen = set()
    seen_attempts = set()
    latest = {}
    for job in records:
        name, attempt = job.get("name"), job.get("run_attempt")
        require(name in REQUIRED or name in OPTIONAL, "Unexpected CI job name")
        require(positive_integer(job.get("id")) and job["id"] not in seen, "Duplicate or invalid CI job ID")
        seen.add(job["id"])
        require(job.get("run_id") == run["id"] and job.get("head_sha") == run["head_sha"],
                "CI job source or run identity differs")
        require(positive_integer(attempt) and attempt <= run["run_attempt"],
                "Invalid CI job attempt")
        require((name, attempt) not in seen_attempts, "Duplicate CI job name within an attempt")
        seen_attempts.add((name, attempt))
        previous = latest.get(name)
        if previous is None or attempt > previous["run_attempt"]:
            latest[name] = job
    return latest


def verify_release_qualification(fetch, repo, source_sha):
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*", repo) is not None,
            "Invalid GitHub repository identity")
    require(re.fullmatch(r"[a-f0-9]{40}", source_sha) is not None, "Invalid release commit SHA")
    prefix = f"/repos/{repo}"
    workflow = fetch(f"{prefix}/actions/workflows/ci.yml")
    workflow_id = workflow.get("id")
    require(positive_integer(workflow_id) and workflow.get("path") == ".github/workflows/ci.yml",
            "Release CI workflow identity differs")
    query = urllib.parse.urlencode({"event": "workflow_dispatch", "branch": "main",
                                   "head_sha": source_sha, "per_page": 100})
    listing = fetch(f"{prefix}/actions/workflows/{workflow_id}/runs?{query}")
    runs = listing.get("workflow_runs")
    require(isinstance(runs, list) and 0 < len(runs) <= 100, "No exact-source CI workflow runs")
    require(all(positive_integer(run.get("run_number")) for run in runs)
            and len({run["run_number"] for run in runs}) == len(runs), "Invalid or duplicate CI run number")
    for run in sorted(runs, key=lambda value: value["run_number"], reverse=True):
        require(positive_integer(run.get("id")) and positive_integer(run.get("run_attempt"))
                and run.get("workflow_id") == workflow_id and run.get("head_sha") == source_sha
                and run.get("head_branch") == "main" and run.get("event") == "workflow_dispatch"
                and run.get("repository", {}).get("full_name", "").lower() == repo.lower()
                and run.get("head_repository", {}).get("full_name", "").lower() == repo.lower(),
                "CI run repository, workflow or commit identity differs")
        jobs = latest_jobs(fetch, prefix, run)
        static = jobs.get("Static checks", {})
        full = step_passed(static, "Mark full release requested")
        development = step_passed(static, "Mark development requested")
        # Ignore only a positively identified development run. An unknown
        # or incomplete newest run fails closed instead of selecting an
        # older green run while a full qualification may be failing.
        if development and not full:
            continue
        require(full and not development, "Latest full CI mode is not verified")
        require(run.get("status") == "completed" and run.get("conclusion") == "success",
                "Latest full release CI is not successful")
        require(set(REQUIRED) <= set(jobs), "Required full release CI jobs are missing")
        for name, required_steps in REQUIRED.items():
            job = jobs[name]
            require(job.get("status") == "completed" and job.get("conclusion") == "success",
                    "A required full release CI job is not successful")
            require(all(step_passed(job, step) for step in required_steps),
                    "A required full release CI step is not successful")
        require(all(jobs[name].get("conclusion") == "skipped" for name in OPTIONAL if name in jobs),
                "Historical continuation is not admissible for release qualification")
        proof = jobs["Full release qualification"]
        require(proof["run_attempt"] >= max(jobs[name]["run_attempt"] for name in REQUIRED),
                "Full release qualification predates a required job attempt")
        return run["id"]
    raise QualificationError("No exact-source full release CI qualification")


def github_fetch(path):
    token = os.environ.get("GH_TOKEN")
    require(bool(token), "Missing GitHub Actions read token")
    request = urllib.request.Request(
        "https://api.github.com" + path,
        headers={"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "OpenProof-release-qualification"},
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            raw = response.read(8 * 1024 * 1024 + 1)
        require(len(raw) <= 8 * 1024 * 1024, "Excessive GitHub Actions response")
        data = json.loads(raw)
        require(isinstance(data, dict), "Malformed GitHub Actions response")
        return data
    except (OSError, ValueError) as exc:
        raise QualificationError("Unable to verify GitHub Actions provenance") from exc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--sha", required=True)
    arguments = parser.parse_args()
    try:
        print(verify_release_qualification(github_fetch, arguments.repo, arguments.sha))
    except QualificationError as exc:
        print(f"Release qualification denied: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
