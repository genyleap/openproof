#!/usr/bin/env python3
"""Fixture tests for exact-source release provenance; never access GitHub."""
import copy
import importlib.util
import pathlib
import re
import unittest
import urllib.parse


HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SPEC = importlib.util.spec_from_file_location("release_qualification", HERE / "verify-release-qualification.py")
GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GATE)
SHA = "a" * 40
REPO = "genyleap/openproof"
WORKFLOW_ID = 42


def fixture_run(run_id=101, number=1, attempt=1, conclusion="success", mode="full"):
    run = {
        "id": run_id, "run_number": number, "run_attempt": attempt,
        "workflow_id": WORKFLOW_ID, "head_sha": SHA, "head_branch": "main",
        "event": "workflow_dispatch", "status": "completed", "conclusion": conclusion,
        "repository": {"full_name": REPO}, "head_repository": {"full_name": REPO},
    }
    jobs = []
    for index, (name, required_steps) in enumerate(GATE.REQUIRED.items(), start=1):
        steps = [{"name": step, "status": "completed", "conclusion": "success"}
                 for step in sorted(required_steps)]
        if name == "Static checks":
            steps.append({"name": "Mark development requested", "status": "completed",
                          "conclusion": "success" if mode == "development" else "skipped"})
            for step in steps:
                if step["name"] == "Mark full release requested" and mode == "development":
                    step["conclusion"] = "skipped"
        job_conclusion = "skipped" if mode == "development" and name == "Full release qualification" else "success"
        jobs.append({"id": run_id * 100 + index, "name": name, "run_id": run_id,
                     "head_sha": SHA, "run_attempt": attempt, "status": "completed",
                     "conclusion": job_conclusion, "steps": steps})
    jobs.append({"id": run_id * 100 + 99, "name": "Verify CI 704 continuation provenance",
                 "run_id": run_id, "head_sha": SHA, "run_attempt": attempt,
                 "status": "completed", "conclusion": "skipped", "steps": []})
    return run, jobs


def fake_fetch(fixtures, workflow_path=".github/workflows/ci.yml"):
    def fetch(path):
        if path == f"/repos/{REPO}/actions/workflows/ci.yml":
            return {"id": WORKFLOW_ID, "path": workflow_path}
        parsed = urllib.parse.urlparse(path)
        query = urllib.parse.parse_qs(parsed.query)
        if parsed.path == f"/repos/{REPO}/actions/workflows/{WORKFLOW_ID}/runs":
            assert query == {"event": ["workflow_dispatch"], "branch": ["main"],
                             "head_sha": [SHA], "per_page": ["100"]}
            return {"workflow_runs": [run for run, _ in fixtures]}
        match = re.fullmatch(rf"/repos/{re.escape(REPO)}/actions/runs/(\d+)/jobs", parsed.path)
        assert match and query["filter"] == ["all"] and query["per_page"] == ["100"]
        jobs = next(jobs for run, jobs in fixtures if run["id"] == int(match.group(1)))
        page = int(query["page"][0])
        return {"total_count": len(jobs), "jobs": jobs[(page - 1) * 100:page * 100]}
    return fetch


def job(jobs, name):
    return next(item for item in jobs if item["name"] == name)


def step(jobs, job_name, step_name):
    return next(item for item in job(jobs, job_name)["steps"] if item["name"] == step_name)


class ReleaseAdmissionTests(unittest.TestCase):
    def deny(self, fixtures):
        with self.assertRaises(GATE.QualificationError):
            GATE.verify_release_qualification(fake_fetch(fixtures), REPO, SHA)

    def test_exact_successful_full_run_is_admitted(self):
        self.assertEqual(GATE.verify_release_qualification(fake_fetch([fixture_run()]), REPO, SHA), 101)

    def test_explicit_development_cannot_qualify_release(self):
        self.deny([fixture_run(mode="development")])
        fixtures = [fixture_run(102, 2, mode="development"), fixture_run()]
        self.assertEqual(GATE.verify_release_qualification(fake_fetch(fixtures), REPO, SHA), 101)

    def test_later_failed_or_unknown_full_run_blocks_older_success(self):
        failed = fixture_run(102, 2, conclusion="failure")
        self.deny([fixture_run(), failed])
        unknown = fixture_run(103, 3)
        step(unknown[1], "Static checks", "Mark full release requested")["conclusion"] = "skipped"
        self.deny([fixture_run(), unknown])

    def test_wrong_repository_workflow_commit_branch_or_event_is_denied(self):
        for key, value in [
            ("head_sha", "b" * 40), ("workflow_id", 99), ("event", "push"),
            ("head_branch", "dev"), ("repository", {"full_name": "other/openproof"}),
            ("head_repository", {"full_name": "other/openproof"}),
        ]:
            with self.subTest(key=key):
                run, jobs = fixture_run()
                run[key] = value
                self.deny([(run, jobs)])
        with self.assertRaises(GATE.QualificationError):
            GATE.verify_release_qualification(fake_fetch([fixture_run()], "other.yml"), REPO, SHA)

    def test_missing_failed_skipped_or_wrong_source_job_is_denied(self):
        run, jobs = fixture_run()
        self.deny([(run, [item for item in jobs if item["name"] != "Development hardening (gcc-asan)"])])
        for key, value in [("conclusion", "failure"), ("conclusion", "skipped"),
                           ("head_sha", "b" * 40), ("run_id", 999), ("run_attempt", 2)]:
            with self.subTest(key=key, value=value):
                run, jobs = fixture_run()
                job(jobs, "Build and test")[key] = value
                self.deny([(run, jobs)])

    def test_all_performance_evaluators_and_uploads_must_really_pass(self):
        for name in [
            "Compare prepared operations against historical blocking with precision CPU accounting",
            "Qualify single-handler delayed TCP proxy",
            "Qualify combined mode-aware pool under authenticated mutations",
            "Enforce combined mixed mutation non-regression",
            "Enforce historical efficiency objectives",
            "Preserve historical prepared operation efficiency matrix",
            "Attest completed full release performance",
        ]:
            with self.subTest(name=name):
                run, jobs = fixture_run()
                step(jobs, "Build and test", name)["conclusion"] = "skipped"
                self.deny([(run, jobs)])

    def test_historical_continuation_or_stale_proof_never_qualifies(self):
        run, jobs = fixture_run()
        job(jobs, "Verify CI 704 continuation provenance")["conclusion"] = "success"
        self.deny([(run, jobs)])
        run, jobs = fixture_run(attempt=2)
        job(jobs, "Full release qualification")["run_attempt"] = 1
        self.deny([(run, jobs)])

    def test_same_run_retry_retains_successful_exact_source_previous_jobs(self):
        run, jobs = fixture_run(attempt=1)
        run["run_attempt"] = 2
        prior = copy.deepcopy(job(jobs, "Build and test"))
        prior["id"] += 1000
        prior["conclusion"] = "failure"
        jobs.append(prior)
        job(jobs, "Build and test")["run_attempt"] = 2
        job(jobs, "Full release qualification")["run_attempt"] = 2
        self.assertEqual(GATE.verify_release_qualification(fake_fetch([(run, jobs)]), REPO, SHA), 101)
        prior["head_sha"] = "b" * 40
        self.deny([(run, jobs)])

    def test_duplicate_job_attempt_or_unknown_job_is_denied(self):
        run, jobs = fixture_run()
        duplicate = copy.deepcopy(jobs[0])
        duplicate["id"] += 1000
        self.deny([(run, jobs + [duplicate])])
        duplicate["name"] = "unverified extra job"
        self.deny([(run, jobs + [duplicate])])

    def test_workflow_mode_and_publication_guards_are_wired(self):
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        release = (ROOT / ".github/workflows/release.yml").read_text()
        self.assertIn("options: [full-release, development]", ci)
        self.assertIn("default: full-release", ci)
        self.assertIn("needs: [static, schema-baseline, ldap-fixture, build, dev-hardening]", ci)
        performance_branch = "github.ref == 'refs/heads/fix/v1.2.1-performance-qualification'"
        self.assertGreaterEqual(ci.count(performance_branch), 4)
        release_job = ci.split("  release-qualification:", 1)[1].split("\n  dev-hardening:", 1)[0]
        self.assertIn("github.ref == 'refs/heads/main'", release_job)
        self.assertNotIn("fix/v1.2.1-performance-qualification", release_job)
        self.assertIn("test \"$FULL_PERFORMANCE\" = true", ci)
        self.assertIn("full_performance: ${{ steps.full_performance.outputs.passed }}", ci)
        for name in ["Paired baseline E2E benchmark", "Matched Gateway TCP delayed-upstream benchmark",
                     "Compare prepared operations against historical blocking with precision CPU accounting",
                     "Qualify single-handler delayed TCP proxy",
                     "Qualify combined mode-aware pool under authenticated mutations"]:
            block = ci.split("- name: " + name, 1)[1].split("- name:", 1)[0]
            self.assertIn("inputs.qualification == 'full-release'", block, name)
        for name in ["Build", "Test", "Native Gateway coroutine and real TCP regression",
                     "Destructive PostgreSQL integration in private socket fixture", "Build release packages"]:
            block = ci.split("- name: " + name + "\n", 1)[1].split("- name:", 1)[0]
            self.assertNotIn("inputs.qualification", block, name)
        self.assertIn("actions: read", release)
        self.assertIn('test "$source_sha" = "$(git rev-parse "$GITHUB_REF^{commit}")"', release)
        self.assertIn('scripts/ci/verify-release-qualification.py --repo "$GITHUB_REPOSITORY" --sha "$source_sha"', release)
        self.assertIn("needs.validate.outputs.qualification_run != ''", release)


if __name__ == "__main__":
    unittest.main()
