#!/usr/bin/env bash
# ci/linter/lib.sh -- shared helpers for the ci/linter/lint-*.sh scripts.
#
# Sourced, never executed. Provides:
#   repo_root            absolute path of the checkout
#   lint_files_into <array> <regex> [files...]
#                        what every wrapper calls: fill <array> with the files to
#                        lint, or exit 2 if they could not be listed
#   lint_files <regex>   the lister behind it, one path per line. Honours
#                        LINT_MODE:
#                          staged (default in the git hook) -- staged files only
#                          all                              -- every tracked file
#                        and an explicit file list passed in "$@" by run-all.sh.
#   need <tool> <hint>   hard-fail with an install hint when a linter is absent
#   say / warn / die     consistent output
#
# Missing tools are a HARD FAILURE, never a silent skip: a gate that quietly
# disappears when its tool is uninstalled reports green while checking nothing.
# Run ci/linter/install-linters.sh to get them all.

set -euo pipefail

repo_root() { git rev-parse --show-toplevel; }

say()  { printf '  %s\n' "$*"; }
warn() { printf '  WARN: %s\n' "$*" >&2; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 2; }

need() {
    command -v "$1" >/dev/null 2>&1 && return 0
    die "$1 not found. Install it: $2   (or run ci/linter/install-linters.sh)"
}

# Paths never linted: byte-exact fuzz inputs, vendored trees, build output.
LINT_EXCLUDE_RE='^ci/fuzz/corpus_|^ci/fuzz/regressions/|^ci/vendor/|(^|/)objs/|(^|/)\.build/|(^|/)node_modules/|(^|/)\.venv/'

# lint_files <match-regex> [explicit files...]
lint_files() {
    local match_re="$1"; shift
    local list
    if [ "$#" -gt 0 ]; then
        list=$(printf '%s\n' "$@")
    elif [ "${LINT_MODE:-all}" = "staged" ]; then
        list=$(git diff --cached --name-only --diff-filter=ACMR) || die "git diff --cached failed"
    else
        list=$(git ls-files) || die "git ls-files failed"
    fi
    printf '%s\n' "$list" \
        | grep -Ev "$LINT_EXCLUDE_RE" \
        | grep -E "$match_re" \
        | while read -r f; do [ -f "$f" ] && printf '%s\n' "$f"; done \
        || true
}

# lint_files_into <array-name> <match-regex> [explicit files...]
#
# Wrappers must use this and not `mapfile -t FILES < <(lint_files ...)`. A
# process substitution discards its producer's exit status, so a git that could
# not list anything left FILES empty, and an empty FILES is the "nothing to
# check" path: exit 0, reported as clean. The die in lint_files was reached and
# only ended the subshell.
lint_files_into() {
    # shellcheck disable=SC2178  # a nameref to the caller's array, not a string
    local -n _lint_out="$1"; shift
    local list
    list="$(lint_files "$@")" || die "file discovery failed"
    _lint_out=()
    [ -z "$list" ] || mapfile -t _lint_out <<<"$list"
}
