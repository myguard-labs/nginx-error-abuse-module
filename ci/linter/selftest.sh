#!/usr/bin/env bash
# ci/linter/selftest.sh -- negative controls for the lint gate itself.
#
# The gate is the thing that decides whether everything else is allowed to
# land, so "the gate ran and said clean" has to be distinguishable from "the
# gate ran nothing and said clean". That distinction is not observable from a
# green lint job: a selector typo used to make run-all.sh print
# "== all linters clean ==" and exit 0 having executed zero checkers.
#
# Every case here asserts the FAILING direction -- a check that only ever
# asserts the passing direction cannot detect its own disarming.
#
# Usage:  ci/linter/selftest.sh
# Exit:   0 all controls held, 1 one or more did not.
#
# Runs in about a second: no case invokes a real checker (LINT_ONLY values are
# either bogus or rejected before dispatch), so no linter needs to be installed.
#
# Extend: add a case() line. Keep each case asserting a specific exit status,
# and prefer a case where the OLD, broken behaviour would have passed.

set -uo pipefail

ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT" || exit 2

rc=0

# case <expected-exit> <description> [--expect <pattern>] -- command...
case_() {
    local want="$1" desc="$2" expected=""; shift 2
    if [ "${1:-}" = --expect ]; then
        expected="$2"; shift 2
    fi
    [ "${1:-}" = -- ] && shift
    local out got
    out="$("$@" 2>&1)"; got=$?
    if [ "$got" -eq "$want" ] && { [ -z "$expected" ] || [[ "$out" =~ $expected ]]; }; then
        echo "ok   $desc (exit $got)"
    else
        echo "FAIL $desc: expected exit $want" >&2
        [ -z "$expected" ] || echo "     and output matching: $expected" >&2
        echo "     got exit $got" >&2
        echo "$out" | sed 's/^/       | /' >&2
        rc=1
    fi
}

# The regression itself: an unmatched selector must be "could not run" (2),
# not "clean" (0).
case_ 2 "unknown LINT_ONLY exits 2" \
    env LINT_ONLY=nosuchchecker ci/linter/run-all.sh

# ...including when only SOME of the listed names are bogus in a way that
# leaves nothing selected.
case_ 2 "LINT_ONLY of only-bogus names exits 2" \
    env LINT_ONLY="c-lang shellscript" ci/linter/run-all.sh

# The error names the offending value and the known checkers, or nobody can
# act on it.
# Captured first, not piped into grep: `set -o pipefail` would otherwise hand
# the pipeline run-all.sh's exit 2 and the assertion would read as failed no
# matter what the message said.
msg="$(env LINT_ONLY=nosuchchecker ci/linter/run-all.sh 2>&1)"
if printf '%s\n' "$msg" | grep -q 'matched no checker; known: .*sh'; then
    echo "ok   unmatched-selector message names value and known checkers"
else
    echo "FAIL unmatched-selector message is not actionable" >&2
    rc=1
fi

# Positive control: the selector still selects. --list is used rather than a
# real run so this stays independent of which linters are installed.
case_ 0 "--list works" ci/linter/run-all.sh --list

# The actionlint archive must fail closed for a valid-but-wrong archive. This
# is hermetic: it exercises the trusted verifier without downloading anything.
wrong_archive="$(mktemp "${TMPDIR:-/tmp}/actionlint-wrong.XXXXXX")"
printf 'not the pinned actionlint archive\n' >"$wrong_archive"
case_ 1 "actionlint wrong archive is rejected" \
    ci/linter/actionlint-archive.sh verify "$wrong_archive"
rm -f "$wrong_archive"

# ----------------------------------------------------------------------------
# workflow_policy.py -- the red path of each policy check.
#
# Every fixture below encodes a bypass that VALID YAML used to walk straight
# through while the checks parsed workflows by regex. Each was verified in both
# directions when it was written: red on the current parser, green on the
# regex one. They are committed rather than planted in .github/workflows/ at
# runtime so no cleanup failure can leave a probe workflow in the live tree.
#
# Extend: add a fixture directory with its own .github/workflows/ and a README
# stating which bypass it encodes, then a policy_ line here.

policy_() {  # policy_ <expected-exit> <fixture> <subcommand>
    local want="$1" fixture="$2" cmd="$3"
    case_ "$want" "policy $cmd: $fixture" \
        env "WORKFLOW_POLICY_ROOT=ci/linter/fixtures/policy/$fixture" \
        python3 ci/linter/workflow_policy.py "$cmd"
}

# policy_msg_ <fixture> <subcommand> <regex>: a finding, not a crash.
policy_msg_() {
    case_ 1 "policy $2: $1 (finding, not a crash)" --expect "$3" -- \
        env "WORKFLOW_POLICY_ROOT=ci/linter/fixtures/policy/$1" \
        python3 ci/linter/workflow_policy.py "$2"
}

# THE control that makes the rest mean anything: a fixture tree that is simply
# a valid workflow must be GREEN on all three. Without it, a red on any bypass
# fixture could be the fixture shape rather than the bypass.
policy_ 0 clean runners
policy_ 0 clean ports
policy_ 0 clean docs

# The table with the workflows is in .github/CI.md, and a README below the root
# links to them as well. Each check must be able to go red on a copy of this tree.
docs_top="$(mktemp -d "${TMPDIR:-/tmp}/lint-docs.XXXXXX")"
docs_tmp="$docs_top/harness" # a directory above the tree must not exclude a page
mkdir -p "$docs_tmp/ci"
cp -r .github README.md "$docs_tmp/"
cp -r ci/fuzz "$docs_tmp/ci/"
docs_case() {
    case_ "$1" "policy docs: $2" --expect "$3" -- \
        env "WORKFLOW_POLICY_ROOT=$docs_tmp" python3 ci/linter/workflow_policy.py docs
}
docs_case 0 "a copy of this tree is green" 'all documented'
sed -i 's/valgrind\.yml/other/g' "$docs_tmp/.github/CI.md"
docs_case 1 "a workflow without a row" 'valgrind.yml exists .* not mentioned'
cp .github/CI.md "$docs_tmp/.github/CI.md"
echo '.github/workflows/gone.yml' >> "$docs_tmp/README.md"
docs_case 1 "a row without a workflow" 'references .github/workflows/gone.yml'
cp README.md "$docs_tmp/README.md"
sed -i 's#../../\.github/workflows/fuzzing\.yml#../.github/workflows/fuzzing.yml#' \
    "$docs_tmp/ci/fuzz/README.md"
docs_case 1 "a dead link in a nested README" 'ci/fuzz/README.md links to'
rm -rf "$docs_top"

# A key that is there twice: PyYAML takes the last one, so the check would judge
# another job than the reader sees.
dup_tmp="$(mktemp -d "${TMPDIR:-/tmp}/lint-dup.XXXXXX")"
mkdir -p "$dup_tmp/.github/workflows"
printf 'on: push\njobs:\n  a: {runs-on: x}\n  a: {runs-on: ubuntu-latest}\n' \
    >"$dup_tmp/.github/workflows/dup.yml"
case_ 2 "policy runners: a duplicate job is exit 2, not clean" \
    env "WORKFLOW_POLICY_ROOT=$dup_tmp" python3 ci/linter/workflow_policy.py runners
rm -rf "$dup_tmp"

# A `.yaml` workflow was invisible to every check: unchecked runner, unchecked
# ports, undocumented gate.
policy_ 1 bypass-yaml-extension runners
policy_ 1 bypass-yaml-extension docs

# `on: [pull_request]` / `on: pull_request` are the same trigger as the mapping
# form; both used to skip the runner-trust check, as did an inline
# pull_request_target.
policy_ 1 bypass-inline-events runners

# `runtime:  # comment` used to yield zero jobs, so a runtime-bearing job with
# no port band reported "no runtime-bearing jobs" and exit 0.
policy_ 1 bypass-commented-job-key ports

# A band verifier placed BELOW the first binder. Declaration, pass-through and
# uniqueness all hold, so the presence checks stay green -- this repo's own
# build-test.yml sat in exactly this shape until 2026-08-02.
policy_ 1 verify-after-bind ports

# A job whose only binder is `prove` (not ci/tools/test_runtime.py) used to be
# exempt from the "declare TEST_BASE_PORT" requirement, even though `prove` is
# already a BINDERS member and the ordering check already treats it as one.
# Live here as a failed negative control: build-test.yml's test-nginx job had no
# band at all and `ports` still reported "3 runtime job(s), all with distinct
# port bands".
policy_ 1 prove-only-binder-exempt ports

# ...and the other half of the same rule: a prove job that DOES declare a band
# but never passes it to Test::Nginx as TEST_NGINX_PORT. Every earlier check
# passes -- declared, distinct, width fits -- and it still binds 1984. Raised by
# CodeRabbit on PR #48 against the commit that made prove a first-class binder:
# widening what must declare a band did not widen what must pass it through.
policy_ 1 prove-band-not-passed-through ports

# A cleanup step that sweeps a literal port range covering a sibling's band.
# Every band declaration in that fixture is correct, so the declaration,
# uniqueness, width and overlap checks are all green -- the kill is the defect.
# CodeRabbit flagged this on PR #19 and the bands added at cp7b did not close
# it: disjoint bands stop two jobs binding the same port, not one job TERMing
# across all of them.
policy_ 1 wide-port-sweep ports

# Two distinct bases 32 apart with no declared width. Uniqueness compares only
# the first port of each band and passes, while max-port.sh assumes 64 and has
# the first job verifying 32 ports into the second. This repo's three live
# bands sat in exactly this shape until 2026-08-04. Pairs with the `clean`
# fixture above, whose bands are 100 apart and therefore legal WITHOUT a
# declared width -- without that pair, the red here is equally consistent with
# "TEST_PORT_WIDTH is now mandatory everywhere".
policy_ 1 overlapping-port-bands ports

# A mistyped pool label in a schedule-only workflow. The trust half of the
# runners check does not apply to a workflow no fork can reach, and skipping it
# used to skip the LABEL membership test with it -- while actionlint, the only
# other thing that reads runner labels, stays silent on the `fromJSON(...)`
# selectors this repo uses everywhere. Six selectors in bump.yml and ci-deep.yml
# had no label checking at all. These two run as a PAIR: the -ok fixture is the
# same file spelled correctly, and without it the red below is equally
# consistent with "every non-PR-reachable workflow is now flagged".
policy_ 1 schedule-only-runner-labels runners

# The positive control is checked through a temporary copy whose selector is
# derived from workflow_policy.py. This keeps the fixture correct for both
# pool-owning and hosted-only adopters without dirtying the tracked fixture.
ok_src="ci/linter/fixtures/policy/schedule-only-runner-labels-ok"
if approved="$(python3 ci/linter/fixture-selector.py 2>/dev/null)" \
   && [ -n "$approved" ] && [ -d "$ok_src" ]; then
    ok_tmp="$(mktemp -d "${TMPDIR:-/tmp}/lint-okfix.XXXXXX")"
    cp -r "$ok_src/." "$ok_tmp/"
    python3 ci/linter/fixture-selector.py --write \
        "$ok_tmp/.github/workflows/nightly.yml"
    case_ 0 "policy runners: schedule-only-runner-labels-ok (selector from workflow_policy)" \
        env "WORKFLOW_POLICY_ROOT=$ok_tmp" \
        python3 ci/linter/workflow_policy.py runners
    rm -rf "$ok_tmp"
else
    echo "skip policy runners: schedule-only-runner-labels-ok (SELF_HOSTED_ALLOWED off: hosted-only)"
fi

# A workflow_call member carrying its own `push:` runs twice per change and BOTH
# runs are green, so nothing else in the toolchain notices. Measured here on the
# merge of PR #47: six standalone push runs fired on the merge commit after the
# PR's CI had already passed the identical tree. These run as a PAIR: the -ok
# fixture is the same file with `schedule:` (the intended shape, which codeql.yml
# and ci-deep.yml both use), and without it the red above is equally consistent
# with "any member carrying a second trigger is flagged", which is not the rule.
policy_ 1 member-with-push cadence
policy_ 0 member-with-push-ok cadence

# repository_dispatch (and pull_request_target, same class) is per-change like
# push/pull_request, not human/timer-invoked like schedule/workflow_dispatch.
policy_ 1 member-with-repository-dispatch cadence
policy_ 0 member-with-repository-dispatch-ok cadence

# A manual run passes numbers as text, and the called workflow then never starts.
policy_msg_ inputs-number-as-text inputs '2 finding'
policy_ 0 inputs-number-ok inputs

# The three ways a secret goes missing between a caller and a member, none of
# which fails anything on the day it is introduced: `inherit` gives the member
# everything, an untyped or optional one arrives empty, an undeclared one is
# dropped. The green fixture has a secret, so red is not "any secret is wrong".
policy_ 1 secrets-inherit secrets
# The same call to another repository, where `inherit` is worst.
policy_ 1 secrets-inherit-external secrets
# `secrets: false`: GitHub refuses the call, so the check did not run: exit 2.
policy_ 2 secrets-malformed-external secrets
# The message matters: a crash on an empty declaration is exit 1 as well.
policy_msg_ secrets-untyped secrets 'declares secret .* untyped'
policy_ 1 secrets-optional secrets
policy_ 1 secrets-no-required-key secrets
policy_ 1 secrets-undeclared secrets
policy_ 1 secrets-required-not-wired secrets
policy_ 0 secrets-typed-ok secrets

# Every glob-discovered checker is named in lint.yml's LINT_ONLY.
#
# run-all.sh picks checkers up by glob, but CI narrows the run to an explicit
# allowlist, and nothing connected the two: a checker added to ci/linter/ ran
# locally and in the pre-commit hook while being silently absent from every PR.
# A gate that runs everywhere except the merge path is missing from the one
# place it is load-bearing -- which is exactly what would have happened to
# ci-cadence here had it been added without this control.
missing=""
only="$(sed -n 's/^ *LINT_ONLY: *//p' .github/workflows/lint.yml)"
for s in ci/linter/lint-*.sh; do
    n="${s#ci/linter/lint-}"; n="${n%.sh}"
    # "c" is deliberately excluded in CI (see lint.yml's header): the src/
    # scanners run in security-scanners.yml instead.
    [ "$n" = "c" ] && continue
    printf '%s\n' "$only" | tr ' ' '\n' | grep -qx "$n" || missing="$missing $n"
done
if [ -z "$missing" ]; then
    echo "ok   every checker is named in lint.yml LINT_ONLY"
else
    echo "FAIL checkers absent from lint.yml LINT_ONLY:$missing" >&2
    echo "       | they run locally and in the hook, but never on a PR" >&2
    rc=1
fi

# DISCOVERY CONTROLS. A git that cannot list files must be "could not run" (2) in
# every wrapper. `mapfile -t FILES < <(lint_files ...)` threw that status away:
# FILES came back empty, and empty means "nothing to check", exit 0. The stub
# still answers rev-parse, which the wrappers need to find lib.sh.
nogit="$(mktemp -d "${TMPDIR:-/tmp}/lint-nogit.XXXXXX")" || exit 2
cat > "$nogit/git" <<'STUB'
#!/usr/bin/env bash
[ "$1" = rev-parse ] && { echo "$LINT_SELFTEST_ROOT"; exit 0; }
exit 128
STUB
chmod +x "$nogit/git"
for s in ci/linter/lint-*.sh; do
    case_ 2 "$(basename "$s"): failed file discovery is exit 2, not clean" \
        env "PATH=$nogit:$PATH" "LINT_SELFTEST_ROOT=$ROOT" LINT_MODE=all "$s"
done
rm -rf "${nogit:?}"

# WIRING CONTROLS. These assert that a checker is reachable at all, which is a
# weaker claim than "it goes red on a defect" -- the red-direction probes need
# real tools and live in each checker's header instead, so this file keeps its
# no-linter-required property. They exist because both failures below were
# silent: a checker nobody dispatches and a hook nobody runs look exactly like a
# clean tree.
#
# core.hooksPath REPLACES .git/hooks/, so `pre-commit install` writes a file git
# never reads. Measured 2026-08-02: trailing whitespace and a missing final
# newline committed clean past the hooks whose only job is those two things.
# .githooks/pre-commit therefore has to invoke pre-commit itself.
case_ 0 "the commit hook invokes the pre-commit-config hooks" \
    grep -q '^ *pre-commit run' .githooks/pre-commit

# run-all.sh dispatches by glob, so a checker that is not executable, or is
# named outside the lint-*.sh pattern, is silently not run.
case_ 0 "lint-spelling is dispatched by run-all.sh" \
    bash -c 'ci/linter/run-all.sh --list | grep -q lint-spelling.sh'

# Curated snapshot seeds stay addable while hash-named files produced by
# libFuzzer remain ignored.
gitignore_backup="$(mktemp "${TMPDIR:-/tmp}/gitignore.XXXXXX")"
cp .gitignore "$gitignore_backup"
trap 'cp "$gitignore_backup" .gitignore; rm -f "$gitignore_backup"' EXIT
case_ 1 "curated snapshot seed is addable" \
    git check-ignore -q -- ci/fuzz/corpus_snapshot/representative.bin
case_ 0 "generated snapshot hash remains ignored" \
    git check-ignore -q -- ci/fuzz/corpus_snapshot/0123456789abcdef0123456789abcdef01234567

sed -i '/^!ci\/fuzz\/corpus_statuses\/\*\[!0-9a-f\]\*$/d' .gitignore
case_ 0 "curated statuses seed is ignored without exception" \
    git check-ignore -q -- ci/fuzz/corpus_statuses/representative_status
cp "$gitignore_backup" .gitignore
case_ 1 "curated statuses seed is addable" \
    git check-ignore -q -- ci/fuzz/corpus_statuses/representative_status
case_ 0 "generated statuses hash remains ignored" \
    git check-ignore -q -- ci/fuzz/corpus_statuses/0123456789abcdef0123456789abcdef01234567

# Unit test executables are generated by ci/tests/unit/run.sh and must never
# become addable build output. Remove each rule temporarily to prove the
# control detects the regression, then restore the live file before green.
for unit_bin in ci/tests/unit/test_scan ci/tests/unit/test_time; do
    unit_rule="^${unit_bin//\//\\/}$"
    sed -i "/$unit_rule/d" .gitignore
    case_ 1 "generated $unit_bin is addable without its ignore rule" \
        git check-ignore -q -- "$unit_bin"
    cp "$gitignore_backup" .gitignore
    case_ 0 "generated $unit_bin remains ignored" \
        git check-ignore -q -- "$unit_bin"
done

# Unparsable YAML is "could not run" (2), never "clean" -- GitHub may still
# read a file this parser rejects, so a verdict over the rest of the tree would
# be unsupported. Fixture is generated: a committed broken-YAML file would trip
# yamllint on the real tree.
badroot="$(mktemp -d)"
trap 'rm -rf "$badroot"' EXIT
mkdir -p "$badroot/.github/workflows"
printf 'on: [pull_request\njobs: {\n' > "$badroot/.github/workflows/broken.yml"
case_ 2 "policy runners: unparsable YAML is exit 2, not clean" \
    env "WORKFLOW_POLICY_ROOT=$badroot" python3 ci/linter/workflow_policy.py runners

# ----------------------------------------------------------------------------
# sync-stamp.sh -- the stamp must land on line 1 (or line 2 after a shebang),
# not wherever awk's END block happens to fire.
#
# Regression: the awk program gated the "no existing stamp yet" branch on
# `NR == 1`, but the PREVIOUS rule (`/^# sync-sha: /{next}`) already consumed
# line 1 when that line WAS the stamp -- so on a file that already carried a
# line-1 stamp, `done` was never set on the way through and only the END block
# fired, re-emitting the stamp at EOF instead of restamping it in place. A file
# with no stamp at all is written correctly on the first pass (there is nothing
# on line 1 for the `next` rule to eat), which is why this only shows up on a
# RESTAMP of an already-stamped file -- exactly PR #49's ci.yml/lint.yml churn.
stampline() {  # stampline <file> -> 1-based line number of the sync-sha line, or 0
    grep -n '^# sync-sha: ' -- "$1" | head -1 | cut -d: -f1
}
sync_stamp_dir="$(mktemp -d)"
trap 'rm -rf "$badroot" "$sync_stamp_dir"' EXIT
mkdir -p "$sync_stamp_dir/.github/workflows" "$sync_stamp_dir/.github/scripts" "$sync_stamp_dir/.github/actions"

# Fixture 1: no shebang, existing stamp already on line 1 (a workflow YAML).
printf '# sync-sha: 0000000000000000000000000000000000000000000000000000000000000000\nname: fixture\njobs: {}\n' \
    > "$sync_stamp_dir/.github/workflows/noshebang.yml"
# Fixture 2: shebang present, existing stamp already on line 2 (a script).
printf '#!/usr/bin/env bash\n# sync-sha: 0000000000000000000000000000000000000000000000000000000000000000\necho hi\n' \
    > "$sync_stamp_dir/.github/scripts/shebang.sh"
chmod +x "$sync_stamp_dir/.github/scripts/shebang.sh"

# sync-stamp.sh does `cd "$(git rev-parse --show-toplevel)"`, so the fixture
# needs its own tiny repo rather than living under $ROOT.
git -C "$sync_stamp_dir" init -q
git -C "$sync_stamp_dir" -c user.email=x@x -c user.name=x add -A
git -C "$sync_stamp_dir" -c user.email=x@x -c user.name=x commit -q -m fixture
( cd "$sync_stamp_dir" && "$ROOT/ci/tools/sync-stamp.sh" ) >/dev/null

got_line="$(stampline "$sync_stamp_dir/.github/workflows/noshebang.yml")"
if [ "$got_line" = "1" ]; then
    echo "ok   sync-stamp keeps a line-1 stamp on line 1 (no shebang)"
else
    echo "FAIL sync-stamp moved the no-shebang stamp to line $got_line, expected 1" >&2
    rc=1
fi

got_line="$(stampline "$sync_stamp_dir/.github/scripts/shebang.sh")"
if [ "$got_line" = "2" ]; then
    echo "ok   sync-stamp keeps a line-2 stamp on line 2 (after shebang)"
else
    echo "FAIL sync-stamp moved the shebang-file stamp to line $got_line, expected 2" >&2
    rc=1
fi

if [ "$rc" -eq 0 ]; then
    echo "== lint gate selftest: all controls held =="
else
    echo "== lint gate selftest: FAILED ==" >&2
fi
exit "$rc"
