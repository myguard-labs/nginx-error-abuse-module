#!/usr/bin/env bash
# ci/linter/lint-c.sh -- C static analysis for src/*.[ch].
#
# security-scanners.yml runs this same script, so CI and the hook agree:
#   flawfinder  gate at >=4   (below 4 is risky-API grep noise; gating on it
#                              trains everyone to --no-verify)
#   cppcheck    warning, performance, portability
#   semgrep     gate at >=WARNING with p/c + p/security-audit
#   the HUP source pin (ci/tools/test_redis_hup_controls.py)
#
# clang-tidy is not here: it needs a configured nginx tree, which a hook cannot
# assume, and a check that skips itself checks nothing. CI runs it with
# ci/tools/clang-tidy.sh.
#
# Usage: ci/linter/lint-c.sh [files...]     (no args => LINT_MODE, default all)
# Env:   LINT_MODE=staged|all
#        LINT_SKIP_SEMGREP=1   explicit, loud opt-out for slow machines
#
# Extend: add a scanner as one more block below.

# shellcheck source=ci/linter/lib.sh
. "$(git rev-parse --show-toplevel)/ci/linter/lib.sh"

FILES=()
lint_files_into FILES '^src/.*\.[ch]$' "$@"
[ "${#FILES[@]}" -gt 0 ] || { echo "lint-c: no C files to check"; exit 0; }

echo "lint-c: ${#FILES[@]} file(s)"
rc=0

for file in "${FILES[@]}"; do
    if [ "$file" = "src/ngx_http_error_abuse_module.c" ]; then
        need python3 "install Python 3"
        say "HUP source admission pin"
        PYTHONPATH=ci/tools python3 -m unittest -q \
            test_redis_hup_controls.BuildBinding.test_source_pin_matches_module \
            || rc=1
        break
    fi
done

need flawfinder "apt-get install flawfinder"
say "flawfinder (gate >=4)"
flawfinder --minlevel=4 --error-level=4 --quiet "${FILES[@]}" || rc=1

need cppcheck "apt-get install cppcheck"
say "cppcheck (error,warning)"
# --error-exitcode=1 makes any reported id fail. missingIncludeSystem and
# unusedFunction are suppressed: nginx's headers and the callers of the
# ngx_http_* callbacks are not in this tree. unknownMacro is not: it means that
# cppcheck gave up on the file.
cppcheck --quiet --error-exitcode=1 \
    --enable=warning,performance,portability \
    --inline-suppr \
    --suppress=missingIncludeSystem --suppress=unusedFunction \
    --suppress=normalCheckLevelMaxBranches \
    "${FILES[@]}" || rc=1

if [ -n "${LINT_SKIP_SEMGREP:-}" ]; then
    warn "semgrep SKIPPED via LINT_SKIP_SEMGREP -- CI still gates on it"
else
    need semgrep "pipx install semgrep==1.169.0"
    say "semgrep (gate >=WARNING)"
    # --quiet is deliberately absent: it hides semgrep-core's own crash text
    # (io_uring/RLIMIT_MEMLOCK) and turns a diagnosable failure into a bare
    # exit 2 that reads like a real finding.
    #
    # --jobs=1 is a correctness flag, not a speed flag. semgrep-core defaults to
    # one OCaml domain per core (32 here), each of which opens its own io_uring
    # ring against the 8 MB RLIMIT_MEMLOCK this host shares with the self-hosted
    # CI runners. Under runner load it exhausts and semgrep-core dies with
    # `Unix_error: Cannot allocate memory io_uring_queue_init` -> exit 2, which
    # this script reports as a finding. Observed 3/3 crashed on a 3-file scan
    # while runners were busy, 0/3 on an idle box: a load-dependent false RED.
    # src/ is three files, so the parallelism was buying nothing to begin with.
    #
    # --metrics=off: no scan-summary POST to semgrep.dev. Measured 2.76s -> 1.27s
    # on this tree, i.e. more than half the wall clock was that upload.
    semgrep scan --config p/c --config p/security-audit \
        --severity=WARNING --severity=ERROR --error \
        --jobs=1 --metrics=off "${FILES[@]}" || rc=1
fi

exit "$rc"
