#!/bin/bash
# Which interpreter runs the python stages of tools/run_tests.sh.
#
# The bug guarded here: run_tests.sh hard-coded `python3`. The daemon's runtime deps
# (cryptography, fido2) only exist in the plugin venv, so on the machine the plugin is installed
# on the suite died at import — while CI stayed green because its workflow pip-installs them.
#
# The stub `python3` below refuses to run. Every case that must pass would therefore fail
# against the old script, and the case that must fail proves the fallback is not a silent skip.
set -uo pipefail

ROOT="$(cd "$(dirname "$(readlink -f "$0")")/../.." && pwd)"
RUN="$ROOT/tools/run_tests.sh"

pass=0
fail=0
ok() { printf '  PASS %s\n' "$1"; pass=$((pass + 1)); }
bad() { printf '  FAIL %s\n' "$1"; fail=$((fail + 1)); }

# An interpreter that really carries the runtime deps — the same lookup the script under test
# makes, resolved before PATH is redirected.
source "$ROOT/tools/venv_path.sh"
REAL_PYTHON=""
for candidate in "$(broker_venv_dir)/bin/python" /usr/bin/python3 "$(command -v python3 || true)"; do
  if [[ -n $candidate && -x $candidate ]] && "$candidate" -c 'import cryptography, fido2' >/dev/null 2>&1; then
    REAL_PYTHON="$candidate"
    break
  fi
done
if [[ -z $REAL_PYTHON ]]; then
  echo "shell test_run_tests_interpreter: no interpreter with cryptography+fido2 — skipping"
  exit 0
fi

STUBS="$(mktemp -d)"
BARE="$(mktemp -d)"
FAKE_VENV="$(mktemp -d)"
trap 'rm -rf "$STUBS" "$BARE" "$FAKE_VENV"' EXIT

# A python3 on PATH that must never be used: the script has to find the deps elsewhere.
printf '#!/bin/bash\necho "REFUSED: the stub python3 was used ($*)" >&2\nexit 9\n' >"$STUBS/python3"
chmod +x "$STUBS/python3"
# A python3 that behaves like the real system interpreter: no cryptography.
printf '#!/bin/bash\necho "ModuleNotFoundError: No module named '"'"'cryptography'"'"'" >&2\nexit 1\n' >"$BARE/python3"
chmod +x "$BARE/python3"

# A stand-in venv: bin/python is a wrapper around the real interpreter, so the can_serve probe
# passes and the unit tests really run.
mkdir -p "$FAKE_VENV/bin"
printf '#!/bin/bash\nexec %q "$@"\n' "$REAL_PYTHON" >"$FAKE_VENV/bin/python"
chmod +x "$FAKE_VENV/bin/python"

run_stage() {  # run_stage <logfile> <stub dir> [env assignments...]
  local log="$1" path_prefix="$2"; shift 2
  env -u PYTHON -u PASSKEY_BROKER_VENV "$@" PATH="$path_prefix:/usr/bin:/bin" \
    ONLY=unit bash "$RUN" >"$log" 2>&1
}

# 1. $PYTHON wins over the PATH's python3.
log="$(mktemp)"
if run_stage "$log" "$STUBS" PYTHON="$REAL_PYTHON"; then ok "the suite runs with an explicit PYTHON"; else
  bad "the suite failed with an explicit PYTHON (see below)"; sed 's/^/      /' "$log"
fi
grep -q "unit tests (python): ok" "$log" && ok "the unit stage reports ok" || bad "the unit stage did not pass"
grep -q "REFUSED" "$log" && bad "the PATH python3 was used although PYTHON was set" || ok "the PATH python3 was never reached"
grep -q "^python: $REAL_PYTHON$" "$log" && ok "the chosen interpreter is named in the output" || bad "the output does not name the interpreter"
rm -f "$log"

# 2. Without $PYTHON the installed venv is used (PASSKEY_BROKER_VENV pins its location).
log="$(mktemp)"
if run_stage "$log" "$STUBS" PASSKEY_BROKER_VENV="$FAKE_VENV"; then ok "the suite runs under the plugin venv"; else
  bad "the suite failed without a PYTHON override (see below)"; sed 's/^/      /' "$log"
fi
grep -q "REFUSED" "$log" && bad "the PATH python3 was used although the venv serves" || ok "the venv was preferred over the PATH python3"
rm -f "$log"

# 3. With nothing that serves the script must fail, not skip: an absent dependency has to be an
#    error, because a silently-skipped suite reads as a green run over nothing.
log="$(mktemp)"
if run_stage "$log" "$BARE" PASSKEY_BROKER_VENV="$FAKE_VENV/does-not-exist"; then
  bad "a suite with no usable interpreter reported success"
else
  ok "a suite with no usable interpreter fails"
fi
grep -q "No module named" "$log" && ok "the failure names the missing module" || bad "the failure does not name the missing module"
rm -f "$log"

printf '\n'
if (( fail == 0 )); then
  echo "run_tests interpreter: all checks passed ($pass)"
else
  echo "run_tests interpreter: $fail FAILURE(S)"
fi
exit "$fail"
