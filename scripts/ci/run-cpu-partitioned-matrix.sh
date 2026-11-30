#!/usr/bin/env bash
# This changes only the disposable GitHub-hosted PostgreSQL fixture's runtime CPU mask.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted &&
   "${GITHUB_RUN_ID:-}" =~ ^[0-9]+$ && "${GITHUB_RUN_ATTEMPT:-}" =~ ^[0-9]+$ &&
   "${GITHUB_SHA:-}" =~ ^[a-f0-9]{40}$ ]] || exit 2
cd "$(git rev-parse --show-toplevel)"
unit=postgresql@16-main.service
[[ "$(systemctl show -p MainPID --value "$unit")" =~ ^[1-9][0-9]+$ ]] || exit 2
[[ "$(sudo -u postgres psql -XAt -v ON_ERROR_STOP=1 -p 5432 -d postgres -c 'show data_directory')" == /var/lib/postgresql/16/main ]] || exit 2
# Never overwrite an existing CPU restriction.
[[ -z "$(systemctl show -p AllowedCPUs --value "$unit")" ]] || exit 2
export OPENPROOF_E2E_CPU_PARTITION="$(node --input-type=module -e 'import fs from "node:fs"; import {planPartition} from "./scripts/ci/benchmark-cpu-partition.mjs"; const raw=fs.readFileSync("/proc/self/status","utf8"); console.log(JSON.stringify(planPartition(raw.match(/^Cpus_allowed_list:\s*(\S+)$/m)?.[1])));')"
export OPENPROOF_E2E_FIXTURE_CPU_MASK="$(node -p 'const p=JSON.parse(process.env.OPENPROOF_E2E_CPU_PARTITION); [...p.client,...p.edge].join(",")')"
pgMask="$(node -p 'JSON.parse(process.env.OPENPROOF_E2E_CPU_PARTITION).pg.join(",")')"
# Restore the originally unrestricted runtime property, even on a failed matrix.
trap 'sudo systemctl set-property --runtime "$unit" AllowedCPUs=' EXIT
sudo systemctl set-property --runtime "$unit" "AllowedCPUs=$pgMask"
group="$(systemctl show -p ControlGroup --value "$unit")"
[[ "$group" =~ ^/system\.slice/(system-postgresql\.slice/)?postgresql@16-main\.service$ ]] || exit 2
[[ "$(cat "/sys/fs/cgroup$group/cpuset.cpus.effective")" == "$pgMask" ]] || exit 2
case "${1:-closed-loop}" in
  closed-loop) bash scripts/ci/run-integrated-native-matrix.sh historical-cpu-partition ;;
  open-loop)
    failed=0
    rates=(300 600 900)
    if [[ "${OPENPROOF_E2E_DIRECT_SATURATION:-}" == 1 ]]; then
      [[ "${OPENPROOF_E2E_DIRECT_ENGINE:-}" == 1 && "${OPENPROOF_E2E_ADMISSION_128:-}" == 1 ]] || exit 2
      rates=(1200 1800 2400)
    fi
    for rate in "${rates[@]}"; do
      if OPENPROOF_E2E_OPEN_LOOP_RATE="$rate" bash scripts/ci/run-integrated-native-matrix.sh historical-open-loop; then
        echo "Open-loop rate $rate completed"
      else
        echo "Open-loop rate $rate failed; preserving evidence"
        failed=1
      fi
    done
    exit "$failed" ;;
  *) exit 2 ;;
esac
