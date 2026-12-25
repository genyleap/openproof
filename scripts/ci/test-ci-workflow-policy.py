#!/usr/bin/env python3
"""Contract tests keeping CI correctness-only and release publication independent of benchmarks."""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
CI_PATH = ROOT / ".github/workflows/ci.yml"
RELEASE_PATH = ROOT / ".github/workflows/release.yml"

class WorkflowPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ci = CI_PATH.read_text()
        cls.release = RELEASE_PATH.read_text()

    def test_ci_is_manual_only_and_has_no_qualification_modes(self):
        trigger = self.ci.split("permissions:", 1)[0]
        self.assertIn("workflow_dispatch:", trigger)
        for event in ("pull_request:", "push:", "schedule:"):
            self.assertNotIn(event, trigger)
        for obsolete in ("inputs.qualification", "inputs.resume_release_704", "full_performance", "continuation-proof", "release-qualification:"):
            self.assertNotIn(obsolete, self.ci)

    def test_ci_does_not_execute_benchmarks_or_performance_gates(self):
        forbidden = (
            "run-paired-e2e-baseline.sh",
            "run-repeated-mixed-read.sh",
            "run-integrated-native-matrix.sh",
            "benchmark-gateway-upstream.mjs",
            "qualify-single-handler-gateway.mjs",
            "evaluate-historical-efficiency.mjs",
            "evaluate-consolidated-mutation.mjs",
            "probe-asio-inline.py",
            "qualify-gateway-inline.py",
            "run-handler-pool-probe.sh",
            "OPENPROOF_E2E_METRICS_FILE",
            "openproof-gateway-tcp-benchmark",
            "openproof-e2e-baseline-metrics",
        )
        for item in forbidden:
            with self.subTest(item=item):
                self.assertNotIn(item, self.ci)
        self.assertIn('OPENPROOF_E2E_LOAD_REQUESTS: "6"', self.ci)
        self.assertIn('OPENPROOF_E2E_LOAD_CONCURRENCY: "1"', self.ci)

    def test_pqc_workflow_keeps_security_checks_but_not_latency_benchmarks(self):
        pqc = (ROOT / ".github/workflows/pqc-qualification.yml").read_text()
        for obsolete in (
            "Require native signing benchmark",
            "Preserve non-secret signing benchmark",
            "OPP signing benchmark RS256",
            "OPP signing benchmark ML-DSA-65",
        ):
            with self.subTest(item=obsolete):
                self.assertNotIn(obsolete, pqc)
        for required in (
            "Strict hybrid TLS handshake and rejection tests",
            "Require native PQC security test and reject skipped result",
            "Full native regression suite",
            "Real OPP post-quantum identity E2E",
        ):
            with self.subTest(item=required):
                self.assertIn(required, pqc)

    def test_all_http_e2e_scenarios_are_smoke_sized(self):
        workflows = sorted((ROOT / ".github/workflows").glob("*.yml"))
        blocks = []
        for workflow_path in workflows:
            workflow = workflow_path.read_text()
            for block in re.findall(r"(?ms)^[ \\t]*OPENPROOF_E2E_POSTGRES:.*?(?=^[ \\t]*run:)", workflow):
                blocks.append((workflow_path.name, block))
        self.assertTrue(blocks)
        for index, (workflow_name, block) in enumerate(blocks):
            with self.subTest(workflow=workflow_name, e2e=index):
                self.assertIn('OPENPROOF_E2E_LOAD_REQUESTS: "6"', block)
                self.assertIn('OPENPROOF_E2E_LOAD_CONCURRENCY: "1"', block)

    def test_core_correctness_and_hardening_gates_remain(self):
        for item in (
            "Static checks",
            "Disposable schema baseline round-trip",
            "Real LDAPS fixture preflight",
            "Build and test",
            "Native PostgreSQL coroutine integration",
            "Native Gateway coroutine and real TCP regression",
            "Destructive PostgreSQL integration in private socket fixture",
            "Development hardening",
            "Build release packages",
            "CI and release workflow policy",
        ):
            with self.subTest(item=item):
                self.assertIn(item, self.ci)
        self.assertIn("needs: [static, ldap-fixture]", self.ci)
        self.assertNotIn("actions: read", self.ci)

    def test_release_is_automatic_after_version_change_reaches_main(self):
        trigger = self.release.split("permissions:", 1)[0]
        self.assertIn("push:", trigger)
        self.assertIn("branches:", trigger)
        self.assertIn("- main", trigger)
        self.assertIn("paths:", trigger)
        for required_path in ("- VERSION", "- CHANGELOG.md", "- .github/workflows/release.yml"):
            self.assertIn(required_path, trigger)
        self.assertNotIn("workflow_dispatch:", trigger)
        self.assertNotIn("tags:", trigger)

        jobs = re.findall(r"(?m)^  ([a-z][a-z0-9-]*):$", self.release.split("jobs:", 1)[1])
        self.assertEqual(jobs, ["validate", "build", "publish"])
        self.assertIn("needs: [validate, build]", self.release)
        self.assertIn("should_release: ${{ steps.version.outputs.should_release }}", self.release)
        self.assertIn("if: needs.validate.outputs.should_release == 'true'", self.release)
        self.assertIn("CHANGELOG.md has no section for $version.", self.release)
        self.assertIn("gh release view", self.release)
        self.assertIn("tag_name: v${{ needs.validate.outputs.version }}", self.release)
        self.assertIn("target_commitish: ${{ github.sha }}", self.release)
        self.assertIn("uses: softprops/action-gh-release@4b16ca36ffa01f3b44351ceb81325d21f48602d5 # v3.1.1", self.release)
        self.assertNotIn("softprops/action-gh-release@v2", self.release)
        release_docs = (ROOT / "docs/RELEASING.md").read_text()
        self.assertIn("No manual workflow dispatch, tag creation, package build or release publication is required.", release_docs)
        self.assertNotIn("git tag -a", release_docs)
        self.assertNotIn("git push origin v", release_docs)
        self.assertIn("Do not create or push release tags manually.", release_docs)
        self.assertIn("arch: amd64", self.release)
        self.assertIn("arch: arm64", self.release)
        for obsolete in ("qualification_run", "verify-release-qualification.py", "FULL_PERFORMANCE", "full_performance", "actions: read"):
            self.assertNotIn(obsolete, self.release)

if __name__ == "__main__":
    unittest.main()
