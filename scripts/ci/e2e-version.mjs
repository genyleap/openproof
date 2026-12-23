import assert from "node:assert/strict";

// A paired benchmark may launch a pinned historical executable. Bind its
// metrics to the version reported by that exact executable, not today's VERSION.
export function parseOppReleaseVersion(output) {
  const match = /^opp ((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?(?:\+[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?)$/.exec(output.trim());
  assert.ok(match, "opp --version must report a single valid release version");
  return match[1];
}

export function assertProcessStartMetric(metrics, version) {
  const lines = metrics.split("\n").filter(
    (line) => /^openproof_process_starts_total(?:\{| )/.test(line),
  );
  assert.deepEqual(lines, [`openproof_process_starts_total{version="${version}"} 1`],
    "process-start metric must identify the exact executable version and count one start");
}
