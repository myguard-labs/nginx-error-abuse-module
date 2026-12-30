#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/linter/lint-ci-cadence.sh -- a workflow_call member has no trigger of its own
# that runs it a second time for the same change.
#
# The rule lives in ci/linter/workflow_policy.py (subcommand `cadence`); this wrapper
# exists so run-all.sh picks the check up by glob and LINT_ONLY=ci-cadence selects it.
#
# With `push:` a member runs once on the pull request and once more on the merge
# commit, over the same tree. Both are green, so only the runner bill shows it.
#
# Usage: ci/linter/lint-ci-cadence.sh [files...]   Env: LINT_MODE=staged|all
# Extend: the single-orchestrator topology this assumes is ci.yml; a module that
# deliberately keeps a member on push: for its own branch wants the rule relaxed
# in workflow_policy.py, not a bypass here.

# shellcheck source=ci/linter/lib.sh
. "$(git rev-parse --show-toplevel)/ci/linter/lib.sh"

FILES=()
lint_files_into FILES '^\.github/workflows/.*\.ya?ml$' "$@"
[ "${#FILES[@]}" -gt 0 ] || { echo "lint-ci-cadence: no workflow files to check"; exit 0; }

need python3 "apt-get install python3"
# Whole-tree by nature: the question is which workflows are members of the
# ci.yml tree, so the file list only decides whether this checker is relevant.
exec python3 "$(git rev-parse --show-toplevel)/ci/linter/workflow_policy.py" cadence
