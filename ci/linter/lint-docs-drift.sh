#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/linter/lint-docs-drift.sh -- .github/CI.md, README.md and the README.md files
# under ci/ describe the workflows that exist, and all of them.
#
# The rule lives in ci/linter/workflow_policy.py (subcommand `docs`); this wrapper
# exists so run-all.sh picks the check up by glob and LINT_ONLY=docs-drift selects
# it. Both kinds of drift are silent: a workflow without a row is a gate that nobody
# misses when it goes, and a row without a workflow is a promise that nothing keeps.
#
# Structural facts only -- no job counts, no durations.
#
# Usage: ci/linter/lint-docs-drift.sh [files...]   Env: LINT_MODE=staged|all
# Extend: add a structural fact to check_docs(); resist adding a count.

# shellcheck source=ci/linter/lib.sh
. "$(git rev-parse --show-toplevel)/ci/linter/lib.sh"

FILES=()
lint_files_into FILES '^(\.github/workflows/.*\.ya?ml|\.github/CI\.md|README\.md|ci/.*README\.md)$' "$@"
[ "${#FILES[@]}" -gt 0 ] || { echo "lint-docs-drift: no workflow or README changes"; exit 0; }

need python3 "apt-get install python3"
# Whole-tree by nature: the check compares two SETS, so a narrowed file list
# would let a workflow deletion pass whenever README.md was the only file staged.
exec python3 "$(git rev-parse --show-toplevel)/ci/linter/workflow_policy.py" docs
