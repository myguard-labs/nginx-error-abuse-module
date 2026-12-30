# CI

Two workflows start on their own. Everything else is a `workflow_call` file that
both of them use, so no job exists twice.

- **`ci.yml`, on a pull request:** quick checks of what the change touches, on nginx
  mainline. A documentation change runs only the linters.
- **`ci-deep.yml`, monthly and by hand:** everything slow, on every supported server.
  Run it on a branch before a release or a risky merge:
  `gh workflow run ci-deep.yml --ref BRANCH`, with `-f part=windows` for one part.

| Workflow | Pull request | CI Deep |
|---|---|---|
| `ci.yml` | starts the checks below | |
| `ci-deep.yml` | | starts the checks below; also a coverage report (never a gate) |
| `lint.yml` | always: the `ci/linter/` checks except the C one, whitespace errors, and the tests of the CI tooling and the Grafana dashboard | |
| `build-test.yml` | nginx mainline: build, the module loads, bad config is refused, strict `-Werror` compile, unit tests, Test::Nginx, runtime suite (workers, Redis, reload, snapshots), the same with injected faults, prober | also nginx stable and Angie, and 32-bit unit tests; the fault and reload controls stay on mainline |
| `security-scanners.yml` | cppcheck, flawfinder (4 and up), clang-tidy (`cert-*`, `clang-analyzer-security.*`), semgrep (WARNING and up); all block | the same, with newer rules |
| `asan.yml` | source changes: the runtime suite as one process and with several workers, and the prober, under ASan and UBSan | |
| `fuzzing.yml` | source changes: replay past crashes and the corpus on every target, seconds | and an hour of fuzzing per target |
| `valgrind.yml` | | 600s request storms under Memcheck and Helgrind |
| `codeql.yml` | | CodeQL, the module's own sources only |
| `windows.yml` | | MSVC build with a live server (directives, persistence, restart, two workers) and a MinGW-w64 build |

`ci/tools/ci-changes.sh` decides what a change touches; a path it does not know runs
everything. Require only the check `gate` in branch protection: it is red when a
selected job did not pass or did not run, and its name stays when jobs change.

A failure is a red run, with an artifact where that helps. A failed monthly run is
also reported on Discord.

## Traps

**Windows is off pull requests on purpose.** It takes too long there. Run
`-f part=windows` before a merge that touches `config` or the Windows adapter.

**The ASan server is a static build.** A sanitizer runtime has to be in the
executable: a `.so` in a plain nginx passes every test and checks nothing.
`asan.yml` checks with `nm` that both runtimes are linked in.

**The verdict of a soak comes from the Valgrind report of every process.** The exit
status is the master's alone, so an error in a worker shows only in its report.

**Helgrind does not know nginx's thread-pool spinlock as a lock.** The snapshot
writer runs in that pool. `build-soak.sh` annotates the lock in the soak build; a race
in the module itself is still reported.

**Never suppress a Valgrind stack through the module.** `ci/tools/valgrind.supp` is
for nginx's own allocations and thread pool.

**Memcheck sees a pool allocation only with `NGX_DEBUG_PALLOC`,** which the soak build
sets. ASan does not see a small overrun inside a pool or a slab either.

**CodeQL builds in `module` mode without ccache.** It analyses what the build compiles,
so a full build reports on nginx itself, and a ccache hit compiles nothing.

**The runtime suite wants an unprivileged user.** As root, the workers become `nobody`
and cannot enter its private directories: a 404 case then answers 403.

**Every job that binds ports has its own 64 ports** (`TEST_BASE_PORT`): runners may
share a host. `ci/linter/lint-ci-ports.sh` checks that a job declares it.

## Caching

Every build except the soak build goes through `ci/tools/ci-build.sh`, so no
workflow has cache logic of its own. Layers, cheapest first: package presence checks, compiler objects through ccache
(`CCACHE_COMPILERCHECK=content`), mold (skipped under `asan`), eatmydata
(wraps `./configure` only), and digest-verified source tarballs. Tarballs are
verified against `.github/versions.env` after every restore or download.

Executable trees are reused only after a fresh exact Actions cache restore on
`main` for a push, schedule or manual run. The action removes old disk state
before restoring and uses a full build identity with no fallback key. The
identity includes source and patches, build scripts/configuration, compiler,
flags, platform and installed Debian packages. PRs rebuild from pinned source
and neither restore nor save compiler objects; other refs cannot reuse executable
trees.

Set compiler/header/library search overrides, including `LD_LIBRARY_PATH`,
`PKG_CONFIG_PATH`, `CFLAGS`, `CPPFLAGS` and `LDFLAGS`, disable executable-tree
reuse even when empty: paths in these variables can name mutable contents.
These overrides remain usable for fresh builds. `NO_CACHE=1` also forces a
fresh build; source verification remains required.

nginx's `configure` ignores a bare `CC=`, so ccache is wired through
`--with-cc="ccache $BASE_CC"`. Local builds default to
`CCACHE_DIR=$HOME/.cache/ccache`; Actions uses an empty ref/variant-specific
directory under `.build` before restoring eligible compiler objects. Export the
actual `CCACHE_DIR` when inspecting statistics. The cache action documents each
layer's key and trust boundary.

## Default versions

`.github/versions.env` is the single source of truth. `NGINX_VERSION` is the
default for every job and currently tracks mainline (`NGINX_MAINLINE`);
`NGINX_STABLE` and `ANGIE_VERSION` are the other two servers in CI Deep. Each
version has an adjacent SHA-256 pin, and `load-versions.sh` validates and exports
the file into `$GITHUB_ENV`.
There is no automatic bump workflow: update the file with
`compute-versions.sh`, review the versions and authenticated digests, and run
changed-file lint. The resolver requires `gpg`, `curl`, `jq`, and `sha256sum`.
Before deriving each SHA-256 it verifies the exact nginx.org or
download.angie.software archive against its adjacent `.asc` signature. All
resolver metadata, archives and signatures require HTTPS, including redirects.
Any download, key or verification failure leaves `versions.env` unchanged.
Pinned-hash downloads and warm caches still verify their existing SHA-256 pins.

The reload controls (`ci/tools/test_redis_hup_controls.py` and its siblings) are
admitted for nginx 1.31.3 and the recorded module and nginx core source digests. A change to `NGINX_VERSION` or those
sources must update the fixture's admission constants and rerun its live and
negative controls in the same change; the fixture deliberately fails before
running when its build no longer matches that admission. `runtime-controls.sh`
runs them on nginx mainline only for this reason.

Release trust anchors are checked in under `.github/scripts/release-keys/`:

| Upstream | Reviewed full primary fingerprint | Official key source |
| --- | --- | --- |
| nginx (Roman Arutyunyan) | `43387825DDB1BB97EC36BA5D007C8D7C15D87369` | <https://nginx.org/keys/arut.key> (listed at <https://nginx.org/en/pgp_keys.html>) |
| Angie signing key | `EB8EAF3D4EF1B1ECF34865A2617AB978CB849A76` | <https://angie.software/keys/angie-signing.gpg.asc> |

The full public keys are stored as binary OpenPGP packets (`.gpg`), decoded
from the official ASCII armor without changing key material. They were reviewed
against the official sources on 2026-11-26;
nginx 1.31.3 and 1.30.4 signatures identify the nginx primary key, and Angie
1.12.1 identifies signing subkey `D4DF5DF7DDB989180D9C7210D6CEC4C8B65E8484`.
Verification uses a fresh private keyring, requires a cryptographically valid
signature bound to the allowed full primary fingerprint, and performs no key
retrieval. Expired signatures and expired or revoked keys in the pinned material
are rejected even when GPG reports a valid signature. Review upstream key and
revocation updates deliberately; an offline pinned key cannot discover a newly
published revocation. A new signer fails closed until a reviewed change updates
both the pinned key and fingerprint. Do not substitute a package-repository
signing key or fetch a key during resolution. The other nginx release authors
are not implicitly trusted.

Run `python3 ci/tests/tools/test_release_provenance.py` for isolated signature,
transport, hash/cache integrity and unchanged-pin controls. It generates
throwaway fixture keys and certificates; it never uses real release secrets.

## Local commands

Local `ci/tools/ci-build.sh` runs require Debian dpkg tooling with `dpkg-query`
on `PATH` and a readable package database. The installed package fingerprint is
required for every local build, including `CI_BUILD_IDENTITY_ONLY=1` and
`NO_CACHE=1`; these modes fail before fetching or building if the probe is
unavailable or fails.

```bash
# Build nginx mainline and the dynamic module.
source .github/versions.env
bash ci/tools/ci-build.sh nginx "$NGINX_VERSION"
build=".build/nginx-${NGINX_VERSION}-debug/objs"

# Native multi-worker runtime suite.
python3 ci/tools/test_runtime.py \
  --nginx-binary "$build/nginx" \
  --module "$build/ngx_http_error_abuse_module.so" \
  --redis-server /usr/bin/redis-server

# Generate HTML, text and JSON coverage reports under .build/coverage/.
# This runs the bounded runtime suite against the static coverage build.
ci/tools/coverage.sh "$NGINX_VERSION"

# ASan and UBSan.
bash ci/tools/ci-build.sh nginx "$NGINX_VERSION" asan
ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 \
UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
python3 ci/tools/test_runtime.py --single-process \
  --redis-server /usr/bin/redis-server \
  --nginx-binary ".build/nginx-${NGINX_VERSION}-asan/objs/nginx"

# Valgrind: the runtime suite under Memcheck, and the soaks of CI Deep.
python3 ci/tools/test_runtime.py --single-process \
  --runner "valgrind --tool=memcheck --track-origins=yes --error-exitcode=99" \
  --redis-server /usr/bin/redis-server \
  --nginx-binary "$build/nginx" \
  --module "$build/ngx_http_error_abuse_module.so"
bash ci/tools/build-soak.sh "$NGINX_VERSION"
USE_HELGRIND=1 bash ci/tools/soak.sh ".build/nginx-${NGINX_VERSION}-soak/objs/nginx" 60 4

# The injected faults, the reload controls and the prober (needs sudo, and the
# submodule ci/t/harness).
ci/tools/runtime-controls.sh "$NGINX_VERSION" 18880

# Replay the fuzz corpus; a number fuzzes each target for that many seconds.
bash ci/tools/ci-build.sh nginx "$NGINX_VERSION" module
CC=clang bash ci/fuzz/build.sh && ci/fuzz/run.sh 60
```
