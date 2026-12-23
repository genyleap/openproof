import assert from "node:assert/strict";
import { test } from "node:test";
import { parseOppReleaseVersion, assertProcessStartMetric } from "./ci/e2e-version.mjs";

test("the selected executable identifies stable and historical release candidates", () => {
  for (const version of ["1.2.0", "1.2.1", "1.1.0-rc7", "2.0.0-beta.1"]) {
    assert.equal(parseOppReleaseVersion(`opp ${version}\n`), version);
    assertProcessStartMetric(`# TYPE openproof_process_starts_total counter\nopenproof_process_starts_total{version="${version}"} 1\n`, version);
  }
});

test("malformed or multi-line version output fails closed", () => {
  for (const output of ["", "1.2.0", "opp 1.2", "opp 01.2.0", 'opp 1.2.0" }', "opp 1.2.0\nopp 1.1.0"]) {
    assert.throws(() => parseOppReleaseVersion(output));
  }
});

test("metrics reject a stale label, absent, duplicate or incorrect counter", () => {
  const expected = "1.2.1";
  const correct = 'openproof_process_starts_total{version="1.2.1"} 1';
  for (const metrics of ["", 'openproof_process_starts_total{version="1.1.0"} 1', correct.replace(/ 1$/, " 2"), `${correct}\n${correct}`, "openproof_process_starts_total 1"]) {
    assert.throws(() => assertProcessStartMetric(metrics, expected));
  }
});
