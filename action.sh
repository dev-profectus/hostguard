#!/usr/bin/env bash
# The only step of action.yml: builds hostguard from the source next to this file and runs it.
set -euo pipefail

if [[ $RUNNER_OS != Linux ]]; then
  echo "::error::hostguard only works on Linux"
  exit 2
fi
# What the baseline does not have would be in it the next time, and already in the SARIF file.
for file in "$HG_REPORT_FILE" "$HG_SARIF_FILE"; do
  if [[ -n $HG_BASELINE && $file -ef $HG_BASELINE ]]; then
    echo "::error::report-file and sarif-file cannot be the file of the baseline"
    echo "exit-code=2" >> "$GITHUB_OUTPUT"
    exit 2
  fi
done
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Without the environment of the job, where CC or MAKEFLAGS would change the build.
env -i PATH="$PATH" make -s -j "$(nproc)" -C "$GITHUB_ACTION_PATH" BUILD="$work/build" >&2

# With `=`, a value is never taken for another option.
arguments=("--format=$HG_FORMAT" "--fail-on=$HG_FAIL_ON" "--profile=$HG_PROFILE")
if [[ -n $HG_ROOT ]]; then
  arguments+=("--root=$HG_ROOT")
fi
if [[ -n $HG_BASELINE ]]; then
  arguments+=("--baseline=$HG_BASELINE")
fi
add_each() {
  local words word
  read -r -d '' -a words <<< "${2//,/ }" || true # it ends at the end of the text, not at a NUL
  for word in "${words[@]}"; do
    arguments+=("$1=$word")
  done
}
add_each --ignore "$HG_IGNORE"
add_each --allow-listen "$HG_ALLOW_LISTEN"

run=("$work/build/hostguard")
if [[ $HG_SUDO != false && $EUID != 0 ]] && sudo -n true 2> /dev/null; then
  run=(sudo -n "${run[@]}")
fi

code=0
"${run[@]}" "${arguments[@]}" > "$work/report" 2> "$work/errors" || code=$?
# The name of a file in the report could be a command for the runner, as `##[add-mask]a`. None of
# them works until this token, that nobody can know before.
token=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
echo "::stop-commands::$token"
cat "$work/report" "$work/errors"
echo "::$token::"
echo "exit-code=$code" >> "$GITHUB_OUTPUT"
if [[ $code != [013] ]]; then
  exit "$code"
fi

if [[ -n $HG_REPORT_FILE ]]; then
  cp -- "$work/report" "$HG_REPORT_FILE"
fi
if [[ $HG_FORMAT == markdown ]]; then
  cat "$work/report" >> "$GITHUB_STEP_SUMMARY"
fi
if [[ -n $HG_SARIF_FILE ]]; then
  sarif=0
  "${run[@]}" "${arguments[@]}" --format=sarif --fail-on=none > "$work/sarif" || sarif=$?
  if [[ $sarif != [03] ]]; then
    exit "$sarif"
  fi
  cp -- "$work/sarif" "$HG_SARIF_FILE"
fi
exit "$code"
