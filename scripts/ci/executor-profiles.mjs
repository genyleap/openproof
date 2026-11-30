// Only an explicit disposable diagnostic opts in. These are requested
// settings, not proof of active runtime scheduling; process counters and
// the TCP dispatch regressions provide independent evidence.
export const profiles = Object.freeze({
  auto: Object.freeze({}),
  two: Object.freeze({ OPENPROOF_EXPERIMENTAL_HANDLER_THREADS: "2" }),
  reactor: Object.freeze({ OPENPROOF_EXPERIMENTAL_REACTOR_PUBLIC_READS: "1" }),
  budget: Object.freeze({ OPENPROOF_EXPERIMENTAL_CPU_BUDGET: "1" }),
  compact: Object.freeze({ OPENPROOF_EXPERIMENTAL_CPU_BUDGET: "1",
    OPENPROOF_EXPERIMENTAL_HANDLER_THREADS: "2", OPENPROOF_EXPERIMENTAL_REACTOR_PUBLIC_READS: "1" }),
  minimal: Object.freeze({ OPENPROOF_EXPERIMENTAL_REACTOR_THREADS: "1",
    OPENPROOF_EXPERIMENTAL_HANDLER_THREADS: "2", OPENPROOF_EXPERIMENTAL_REACTOR_PUBLIC_READS: "1" }),
  "single-handler": Object.freeze({ OPENPROOF_EXPERIMENTAL_REACTOR_THREADS: "1",
    OPENPROOF_EXPERIMENTAL_HANDLER_THREADS: "1", OPENPROOF_EXPERIMENTAL_REACTOR_PUBLIC_READS: "1" }),
});
export const admissionProfile = Object.freeze({
  ...profiles["single-handler"], OPENPROOF_EXPERIMENTAL_PENDING_HANDLERS: "128",
});
const keys = [
  "OPENPROOF_EXPERIMENTAL_HANDLER_THREADS",
  "OPENPROOF_EXPERIMENTAL_REACTOR_PUBLIC_READS",
  "OPENPROOF_EXPERIMENTAL_CPU_BUDGET",
  "OPENPROOF_EXPERIMENTAL_REACTOR_THREADS",
  "OPENPROOF_EXPERIMENTAL_PENDING_HANDLERS",
];
export function requestedExecutionProfile(environment) {
  const name = environment.OPENPROOF_E2E_EXECUTION_PROFILE;
  if (name === undefined) return undefined;
  const selected = name === "single-handler-admission-128" ? admissionProfile
    : Object.hasOwn(profiles, name) ? profiles[name] : undefined;
  if (!selected) throw new Error("Invalid executor qualification profile");
  for (const key of keys) {
    if (environment[key] !== selected[key])
      throw new Error("Executor qualification profile does not match overrides");
  }
  return { name, requestedOverrides: { ...selected } };
}
