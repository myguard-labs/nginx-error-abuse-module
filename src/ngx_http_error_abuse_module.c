/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <hiredis/async.h>
#include <hiredis/hiredis_ssl.h>
#include <openssl/sha.h>
#include <openssl/hmac.h>
#include <openssl/crypto.h>
#if !(NGX_WIN32)
#include <fcntl.h>
#include <poll.h>
#if (NGX_HTTP_ERROR_ABUSE_HAVE_FLOCK)
#include <sys/file.h>
#endif
#endif
#if (NGX_THREADS)
#include <ngx_thread_pool.h>
#endif

#include "ngx_http_error_abuse_scan.h"
#include "ngx_http_error_abuse_win32.h"
#include "ngx_http_error_abuse_time.h"
#include "ngx_http_error_abuse_probe_hooks.h"
#include "ngx_http_error_abuse_stats.h"
#include "ngx_http_error_abuse_tls.h"

#ifdef NGX_TEST_HARNESS
#include "ngx_test_probe.h"
#endif

/* SEC-3: the identity stored in shared memory, Redis and snapshots is a fixed
 * 32-byte SHA-256 digest of the configured key, regardless of how large the raw
 * key variable is. This bounds per-identity memory and Redis traffic so an
 * attacker cannot amplify them with a large $request_uri/$http_* key. Logs use
 * the lowercase hexadecimal digest, never the raw identity bytes.
 *
 * NGX_HTTP_ERROR_ABUSE_DIGEST_LEN itself lives in the scan header, spelled as a
 * literal so that TU needs no OpenSSL headers. Check the two agree here, where
 * both are visible: a mismatch would let the snapshot validator accept records
 * the loader then reads with a different key stride.
 *
 * Guarded on SHA256_DIGEST_LENGTH being defined at all. Static analysers parse
 * this file without the OpenSSL include path, and an undefined macro
 * preprocesses to 0 -- so an unguarded comparison fails the analyser on every
 * run while telling you nothing about the real build. */
#ifdef SHA256_DIGEST_LENGTH
#if (NGX_HTTP_ERROR_ABUSE_DIGEST_LEN != SHA256_DIGEST_LENGTH)
#error "scan header DIGEST_LEN disagrees with OpenSSL SHA256_DIGEST_LENGTH"
#endif
#endif
#define NGX_HTTP_ERROR_ABUSE_LOG_KEY_LEN  (NGX_HTTP_ERROR_ABUSE_DIGEST_LEN * 2)

/* RFC-3: portable LE format. v3 (RA02-EA-11) binds the HMAC to the zone name
 * and key expression; the on-disk layout is the same as v2. */
#define NGX_HTTP_ERROR_ABUSE_VERSION       3
#define NGX_HTTP_ERROR_ABUSE_VERSION_V2    2  /* same layout, unbound HMAC */
#define NGX_HTTP_ERROR_ABUSE_FILE_HDR_LEN  24 /* magic8+ver4+thr4+rec4+crc4 */
#define NGX_HTTP_ERROR_ABUSE_MAX_THRESHOLD 1024
/* F-5: min HMAC-SHA256 key size (bytes) */
#define NGX_HTTP_ERROR_ABUSE_MIN_PERSIST_SECRET_BYTES 16
/* STAB-1: cap configured durations (seconds). Redis millisecond conversions
 * must widen to int64_t before multiplication, including on 32-bit. */
#define NGX_HTTP_ERROR_ABUSE_MAX_SECONDS   315360000  /* 10 years */
#define NGX_HTTP_ERROR_ABUSE_DEFAULT_KEY       "$binary_remote_addr"
#define NGX_HTTP_ERROR_ABUSE_DEFAULT_STATUSES  "403,404,500-599"
#define NGX_HTTP_ERROR_ABUSE_DEFAULT_INTERVAL  300
#define NGX_HTTP_ERROR_ABUSE_DEFAULT_THRESHOLD 100
#define NGX_HTTP_ERROR_ABUSE_DEFAULT_BLOCK     3600
#define NGX_HTTP_ERROR_ABUSE_FILE_MAGIC    "NGEAB01"
#define NGX_HTTP_ERROR_ABUSE_FILE_MAGIC_LEN 8
/* Test builds may shorten this sequence; production keeps the documented
 * one-second base and 30-second cap.  Keeping the cap arithmetic identical
 * lets the runtime control prove it without a half-minute outage. */
#ifndef NGX_HTTP_ERROR_ABUSE_REDIS_RECONNECT
#define NGX_HTTP_ERROR_ABUSE_REDIS_RECONNECT 1000
#endif
#ifndef NGX_HTTP_ERROR_ABUSE_REDIS_RECONNECT_MAX
#define NGX_HTTP_ERROR_ABUSE_REDIS_RECONNECT_MAX 30000
#endif
#ifndef NGX_HTTP_ERROR_ABUSE_REDIS_CIRCUIT_BREAKER_THRESHOLD
#define NGX_HTTP_ERROR_ABUSE_REDIS_CIRCUIT_BREAKER_THRESHOLD 5
#endif
#ifndef NGX_HTTP_ERROR_ABUSE_REDIS_CIRCUIT_BREAKER_DURATION
#define NGX_HTTP_ERROR_ABUSE_REDIS_CIRCUIT_BREAKER_DURATION 30
#endif
#ifndef NGX_HTTP_ERROR_ABUSE_EVICT_SCAN_LIMIT
#define NGX_HTTP_ERROR_ABUSE_EVICT_SCAN_LIMIT 64
#endif

typedef struct {
    ngx_str_t   host;       /* numeric address (resolved at config time) */
    ngx_str_t   sni;        /* original host text, for TLS SNI + cert verify */
    ngx_str_t   prefix;
    ngx_str_t   user;
    ngx_str_t   password;
    in_port_t   port;
    ngx_int_t   db;
    ngx_msec_t  timeout;
    ngx_flag_t  tls;
    ngx_flag_t  configured;
} ngx_http_error_abuse_redis_conf_t;

typedef struct {
    ngx_rbtree_t       rbtree;
    ngx_rbtree_node_t  sentinel;
    ngx_queue_t        queue;
    /* error_abuse_stats counters; updated only with the slab mutex held. */
    ngx_http_error_abuse_stats_t  stats;
#if (NGX_TEST_HARNESS)
    /*
     * Slab fault injection, CI only -- absent from a packaged build, so the
     * production zone layout is unchanged.
     *
     * These live in SHARED memory rather than in a process global because the
     * worker that arms the fault need not be the worker that trips it; a
     * global would make the result depend on which worker answered the probe
     * request. Tests pin worker_processes 1 (the harness requires it for the
     * pid oracle), which would hide exactly that bug, so the storage decision
     * cannot be left to the test configuration.
     *
     * nth < 0 means disarmed. `seen` counts create_node allocation attempts
     * since arming; every attempt from the nth onwards is forced to fail --
     * a threshold rather than a single shot, because create_node retries and
     * a one-shot fault is absorbed by those retries. See the wrapper in
     * ngx_http_error_abuse_slab_alloc_locked().
     */
    ngx_int_t          fault_slab_nth;
    ngx_uint_t         fault_slab_seen;
#endif
} ngx_http_error_abuse_shctx_t;

typedef struct {
    ngx_rbtree_node_t  node;
    ngx_queue_t        queue;
    time_t             blocked_until;
    time_t             last_seen;
    ngx_uint_t         event_head;
    ngx_uint_t         event_count;
    u_short            key_len;
    u_char             data[1];
} ngx_http_error_abuse_node_t;

typedef struct ngx_http_error_abuse_zone_s
    ngx_http_error_abuse_zone_t;

struct ngx_http_error_abuse_zone_s {
    ngx_str_t                         name;
    ngx_shm_zone_t                   *shm_zone;
    ngx_http_error_abuse_shctx_t     *sh;
    ngx_slab_pool_t                  *shpool;
    ngx_http_complex_value_t          key;
    u_char                            statuses[NGX_HTTP_ERROR_ABUSE_STATUS_BYTES]; /* NOLINT-nginx: aligned struct field block, reflowing breaks the column alignment */
    time_t                            interval;
    time_t                            block;
    time_t                            inactive;
    ngx_uint_t                        threshold;
    ngx_str_t                         persist;
    ngx_str_t                         persist_secret;  /* SEC-5: HMAC key */
    ngx_msec_t                        persist_interval;
    ngx_event_t                       persist_event;
    u_char                           *persist_buf;     /* reused serialize buf */ /* NOLINT-nginx: aligned struct field block */
    size_t                            persist_buf_cap;
    ngx_flag_t                        redis;
    ngx_flag_t                        on_full_reject;  /* F-3: on_full= */ /* NOLINT-nginx: aligned struct field block */
#if (NGX_THREADS)
    ngx_thread_task_t                *persist_task;   /* PERF-1 */
    unsigned                          persist_busy:1;
#endif
#if (NGX_WIN32)
    ngx_http_error_abuse_win32_owner_t persist_owner;
#endif
};

#define NGX_HTTP_ERROR_ABUSE_MAC_LEN  32  /* SEC-5: HMAC-SHA256 */

#if (NGX_THREADS)
/* PERF-1: snapshot is serialized in the event loop (brief mutex hold), then the
 * open/write/fsync/rename runs on a thread-pool task so disk latency never
 * stalls worker 0's event loop. */
typedef struct {
    ngx_http_error_abuse_zone_t  *zone;
    u_char                       *buffer;
    size_t                        len;
    ngx_int_t                     rc;
} ngx_http_error_abuse_save_ctx_t;

static void ngx_http_error_abuse_persist_thread(void *data, ngx_log_t *log);
static void ngx_http_error_abuse_persist_complete(ngx_event_t *ev);
#endif

typedef struct {
    ngx_array_t                         zones;
    ngx_http_error_abuse_redis_conf_t   redis;
    ngx_slab_pool_t                    *persist_epoch_pool;
#if !(NGX_WIN32)
    ngx_atomic_uint_t                   persist_generation;
#endif
} ngx_http_error_abuse_main_conf_t;

typedef struct {
    ngx_http_error_abuse_zone_t  *zone;
    ngx_uint_t                    reject_status;
    ngx_uint_t                    log_level;
    ngx_flag_t                    dry_run;
    ngx_flag_t                    enabled;
    ngx_shm_zone_t               *stats_zone;     /* error_abuse_stats */
    ngx_uint_t                    stats_format;
#ifdef NGX_TEST_HARNESS
    /* zone the error_abuse_probe endpoint reports on */
    ngx_shm_zone_t               *probe_zone;
#endif
} ngx_http_error_abuse_loc_conf_t;

typedef enum {
    NGX_HTTP_ERROR_ABUSE_BYPASSED = 0,
    NGX_HTTP_ERROR_ABUSE_PASSED,
    NGX_HTTP_ERROR_ABUSE_COUNTED,
    NGX_HTTP_ERROR_ABUSE_BLOCKED,
    NGX_HTTP_ERROR_ABUSE_DRY_RUN
} ngx_http_error_abuse_state_e;

typedef struct {
    ngx_http_error_abuse_zone_t  *zone;
    ngx_str_t                     key;            /* 32-byte SHA-256 identity */
    ngx_str_t                     log_key;        /* lowercase hex of key */
    ngx_str_t                     redis_events;   /* PERF-3: built once */
    ngx_str_t                     redis_block;
    ngx_uint_t                    count;
    time_t                        blocked_until;
    ngx_http_error_abuse_state_e  state;
    unsigned                      response_seen:1;
    unsigned                      own_rejection:1;
    unsigned                      dry_run:1;
    unsigned                      redis_pending:1;
    unsigned                      redis_checked:1;
    unsigned                      redis_blocked:1;
    /* error_abuse_stats: the request, and separately its block decision,
     * were counted once already. A preaccess re-run after an error_page
     * redirect must not count the request again, but a block first found on
     * that re-run (a ban armed meanwhile by another request) still counts. */
    unsigned                      stats_counted:1;
    unsigned                      stats_block_counted:1;
    /* F-2: set once, when prepare_ctx() restores this ctx from the
     * r->cleanup anchor after an error_page internal redirect zeroed
     * r->ctx. Never cleared -- every subsequent hop for this request must
     * keep treating it as origin-owned. Every zone dereference on a path
     * that can run after restore MUST use ctx->zone, never conf->zone: the
     * destination location's conf is not the authority once this bit is
     * set. conf still supplies location policy (reject_status, log_level)
     * and dry_run, but only dry_run when this bit is clear -- see the
     * origin-wins comment in the header filter. */
    unsigned                      from_anchor:1;
    /* A failed preparation can leave this pool-owned ctx in r->ctx and its
     * cleanup anchor. Reuse must retain the error instead of bypassing. */
    unsigned                      prepare_failed:1;
} ngx_http_error_abuse_req_ctx_t;

/* F-2: an error_page internal redirect (both ngx_http_internal_redirect() and
 * the named-location path) zeroes r->ctx wholesale but never touches
 * r->cleanup, and the request pool survives the hop. A durable cleanup
 * record, registered the first time the ctx is prepared, is the only anchor
 * that outlives the redirect: preaccess and the header filter call
 * prepare_ctx(), which walks r->main->cleanup for this magic tag and restores
 * the ORIGIN ctx instead of preparing a fresh one from the destination
 * location's conf. The handler itself is a no-op -- the record exists only to
 * carry the back-pointer, the pool owns the ctx. */
#define NGX_HTTP_ERROR_ABUSE_ANCHOR_MAGIC  0x45414e43u  /* "EANC" */

typedef struct {
    ngx_uint_t                       magic;
    ngx_http_error_abuse_req_ctx_t  *ctx;
} ngx_http_error_abuse_ctx_anchor_t;

static void ngx_http_error_abuse_ctx_anchor_noop(void *data);
static ngx_http_error_abuse_req_ctx_t *ngx_http_error_abuse_find_anchor_ctx(
    ngx_http_request_t *r);
static ngx_int_t ngx_http_error_abuse_register_anchor(ngx_http_request_t *r,
    ngx_http_error_abuse_req_ctx_t *ctx);
static ngx_flag_t ngx_http_error_abuse_effective_dry_run(
    ngx_http_error_abuse_req_ctx_t *ctx, ngx_http_error_abuse_loc_conf_t *conf);

/* Binds the hiredis async context's socket into nginx's own epoll, so I/O is
 * fully event-driven instead of polled on a recurring timer. */
typedef struct {
    redisAsyncContext  *context;
    ngx_connection_t   *conn;
    ngx_event_t         timeout;
    ngx_queue_t         commands;
    ngx_uint_t          command_sequence;
} ngx_http_error_abuse_redis_event_t;

typedef struct {
    ngx_queue_t         queue;
    redisCallbackFn    *callback;
    void               *data;
    ngx_msec_t          queued;
    ngx_msec_t          due;
    ngx_uint_t          id;
} ngx_http_error_abuse_redis_command_t;

typedef struct {
    redisAsyncContext                   *context;
    SSL_CTX                             *ssl;
    ngx_http_error_abuse_redis_conf_t   *conf;
    ngx_http_error_abuse_redis_event_t   adapter;
    ngx_event_t                          reconnect;
    ngx_log_t                           *log;
    ngx_uint_t                           sequence;
    uint64_t                             nonce;
    ngx_uint_t                           consecutive_failures;
    time_t                               circuit_breaker_until;
    ngx_msec_t                           reconnect_backoff;
    unsigned                             ready:1;
    unsigned                             exiting:1;
} ngx_http_error_abuse_redis_worker_t;

/* On-disk snapshot is a portable little-endian byte stream (see RFC-3 codecs);
 * header = magic(8) + version(u32) + threshold(u32) + records(u32) + crc32(u32)
 * = NGX_HTTP_ERROR_ABUSE_FILE_HDR_LEN; each record = key_len(u16) +
 * event_count(u16) + blocked_until(i64) + last_seen(i64) =
 * NGX_HTTP_ERROR_ABUSE_FILE_REC_LEN, followed by the key bytes and the event
 * timestamps (i64 each). */

static ngx_int_t ngx_http_error_abuse_preaccess(ngx_http_request_t *r);
static ngx_int_t ngx_http_error_abuse_header_filter(ngx_http_request_t *r);
static ngx_http_error_abuse_req_ctx_t *ngx_http_error_abuse_prepare_ctx(
    ngx_http_request_t *r, ngx_http_error_abuse_loc_conf_t *conf);
static ngx_int_t ngx_http_error_abuse_init(ngx_conf_t *cf);
#ifdef NGX_TEST_HARNESS
static char *ngx_http_error_abuse_probe(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static ngx_int_t ngx_http_error_abuse_probe_handler(ngx_http_request_t *r);
#endif
static ngx_int_t ngx_http_error_abuse_init_process(ngx_cycle_t *cycle);
#if !(NGX_WIN32)
static ngx_int_t ngx_http_error_abuse_init_module(ngx_cycle_t *cycle);
static void ngx_http_error_abuse_retire_old_epoch(ngx_cycle_t *cycle);
static void ngx_http_error_abuse_adopt_persist_epoch(
    ngx_http_error_abuse_main_conf_t *mcf);
#endif
static void ngx_http_error_abuse_exit_process(ngx_cycle_t *cycle);
static void *ngx_http_error_abuse_create_main_conf(ngx_conf_t *cf);
static void *ngx_http_error_abuse_create_loc_conf(ngx_conf_t *cf);
static char *ngx_http_error_abuse_merge_loc_conf(ngx_conf_t *cf, void *parent,
    void *child);
static char *ngx_http_error_abuse_zone(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_error_abuse_redis(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_error_abuse_enable(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static ngx_int_t ngx_http_error_abuse_init_zone(ngx_shm_zone_t *shm_zone,
    void *data);
#if !(NGX_WIN32)
static ngx_int_t ngx_http_error_abuse_init_persist_epoch(
    ngx_shm_zone_t *shm_zone, void *data);
static ngx_int_t ngx_http_error_abuse_register_persist_epoch(
    ngx_conf_t *cf, ngx_http_error_abuse_main_conf_t *mcf);
#endif
static void ngx_http_error_abuse_rbtree_insert(ngx_rbtree_node_t *temp,
    ngx_rbtree_node_t *node, ngx_rbtree_node_t *sentinel);
static void ngx_http_error_abuse_persist_handler(ngx_event_t *ev);
static ngx_int_t ngx_http_error_abuse_save(
    ngx_http_error_abuse_zone_t *zone, ngx_log_t *log);
static size_t ngx_http_error_abuse_mac_bind_len(
    ngx_http_error_abuse_zone_t *zone);
static ngx_int_t ngx_http_error_abuse_snapshot_mac(
    ngx_http_error_abuse_zone_t *zone, u_char *in, size_t len, u_char *mac);
static u_char *ngx_http_error_abuse_serialize(
    ngx_http_error_abuse_zone_t *zone, ngx_log_t *log, size_t *outlen);
static ngx_int_t ngx_http_error_abuse_write_file(u_char *buffer, size_t len,
    ngx_str_t *persist, ngx_log_t *log);
static ngx_int_t ngx_http_error_abuse_load(
    ngx_http_error_abuse_zone_t *zone, ngx_log_t *log);
static ngx_int_t ngx_http_error_abuse_variable_status(
    ngx_http_request_t *r, ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_error_abuse_variable_count(
    ngx_http_request_t *r, ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_error_abuse_variable_blocked_until(
    ngx_http_request_t *r, ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_error_abuse_variable_matched(
    ngx_http_request_t *r, ngx_http_variable_value_t *v, uintptr_t data);
static char *ngx_http_error_abuse_stats(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static ngx_int_t ngx_http_error_abuse_stats_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_error_abuse_redis_check(
    ngx_http_request_t *r, ngx_http_error_abuse_req_ctx_t *ctx);
static void ngx_http_error_abuse_redis_record(
    ngx_http_request_t *r, ngx_http_error_abuse_req_ctx_t *ctx,
    ngx_flag_t local_armed);
static ngx_int_t ngx_http_error_abuse_redis_connect(void);
static void ngx_http_error_abuse_redis_arm_reconnect(void);
static ngx_int_t ngx_http_error_abuse_redis_attach(redisAsyncContext *ac,
    ngx_log_t *log);
static void ngx_http_error_abuse_redis_read_handler(ngx_event_t *rev);
static void ngx_http_error_abuse_redis_write_handler(ngx_event_t *wev);
static void ngx_http_error_abuse_redis_reconnect(ngx_event_t *ev);
static void ngx_http_error_abuse_redis_connect_callback(
    const redisAsyncContext *ac, int status);
static void ngx_http_error_abuse_redis_disconnect_callback(
    const redisAsyncContext *ac, int status);
static void ngx_http_error_abuse_redis_check_callback(
    redisAsyncContext *ac, void *reply, void *privdata);
static void ngx_http_error_abuse_redis_handshake_callback(
    redisAsyncContext *ac, void *reply, void *privdata);

static void ngx_http_error_abuse_redis_schedule_timer(void *privdata,
    struct timeval tv);
static int ngx_http_error_abuse_redis_command(redisAsyncContext *ac,
    redisCallbackFn *callback, void *data, const char *format, ...);
static int ngx_http_error_abuse_redis_command_argv(redisAsyncContext *ac,
    redisCallbackFn *callback, void *data, int argc, const char **argv,
    const size_t *argvlen);

static ngx_http_output_header_filter_pt ngx_http_error_abuse_next_header_filter;
static ngx_http_error_abuse_redis_worker_t ngx_http_error_abuse_redis_worker;
#if !(NGX_WIN32)
/* Worker-local generation; the counter and publish lock live in a stable
 * shared zone across size-changing reloads. */
static char               ngx_http_error_abuse_persist_epoch_tag;
static ngx_slab_pool_t  *ngx_http_error_abuse_persist_epoch_pool;
static ngx_atomic_uint_t ngx_http_error_abuse_persist_generation;
#endif

#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
/* CI-only, single event-loop observer; no request pointers are retained.
 * Queued -> parked -> callback -> release -> resume is the live path.
 * The reader snapshot is emitted AFTER hiredis returns: a nonempty reader
 * with an outstanding callback proves receipt without decoder completion.
 * Idle snapshots distinguish hiredis's empty callback queue from the adapter
 * timer, which may remain armed until its scheduled idle wakeup. */
static ngx_uint_t ngx_http_error_abuse_test_get_tokens;
static ngx_uint_t ngx_http_error_abuse_test_get_parked;
static ngx_uint_t ngx_http_error_abuse_test_drain;

static void
ngx_http_error_abuse_test_drain_snapshot(const char *where, ngx_socket_t fd)
{
    ngx_http_error_abuse_redis_worker_t  *worker;

    worker = &ngx_http_error_abuse_redis_worker;
    ngx_log_error(NGX_LOG_NOTICE, worker->log, 0,
                  "EA_DRAIN %s id=%ui fd=%i command=%p timer=%d due=%M "
                  "reconnect=%p retry=%d now=%M", where,
                  ngx_http_error_abuse_test_drain, (ngx_int_t) fd,
                  &worker->adapter.timeout, worker->adapter.timeout.timer_set,
                  worker->adapter.timeout.timer.key, &worker->reconnect,
                  worker->reconnect.timer_set, ngx_current_msec);
}

/* Two initial SCRIPT callbacks only. Static tokens carry no request/context
 * pointer and remain valid through disconnect's NULL callback drain. A new
 * connection exposes any unsettled old generation before resetting counters. */
typedef struct {
    ngx_uint_t generation;
    ngx_uint_t slot;
} ngx_http_error_abuse_test_script_t;

static ngx_uint_t ngx_http_error_abuse_test_script_generation;
static ngx_uint_t ngx_http_error_abuse_test_script_queued;
static ngx_uint_t ngx_http_error_abuse_test_script_called;
static ngx_uint_t ngx_http_error_abuse_test_script_cleanup;
static ngx_http_error_abuse_test_script_t ngx_http_error_abuse_test_scripts[2];

/* Record callbacks retain only the production zone pointer.  The single
 * worker event loop and hiredis FIFO therefore provide a bounded observer
 * without adding request ownership or changing callback data. */
static ngx_uint_t ngx_http_error_abuse_test_record_generation;
static ngx_uint_t ngx_http_error_abuse_test_record_queued;
static ngx_uint_t ngx_http_error_abuse_test_record_called;
static ngx_uint_t ngx_http_error_abuse_test_record_nulls;

static void
ngx_http_error_abuse_test_script_snapshot(const char *where, ngx_uint_t slot,
    redisReply *reply)
{
    ngx_http_error_abuse_redis_worker_t *worker;
    size_t                              n;
    u_char                              bytes[81], *last;

    worker = &ngx_http_error_abuse_redis_worker;
    n = (reply != NULL && reply->str != NULL) ? ngx_min(reply->len, 40) : 0;
    last = bytes;
    if (n != 0) {
        last = ngx_hex_dump(bytes, (u_char *) reply->str, n);
    }
    *last = '\0';
    ngx_log_error(NGX_LOG_NOTICE, worker->log, 0,
                  "EA_SCRIPT state=%s gen=%ui slot=%ui queued=%ui called=%ui "
                  "outstanding=%ui ready=%ui connected=%d timer=%d "
                  "disconnecting=%d reconnect=%d cleanup=%ui kind=%d "
                  "length=%uz bytes=%s", where,
                  ngx_http_error_abuse_test_script_generation, slot,
                  ngx_http_error_abuse_test_script_queued,
                  ngx_http_error_abuse_test_script_called,
                  ngx_http_error_abuse_test_script_queued
                      - ngx_http_error_abuse_test_script_called,
                  (ngx_uint_t) worker->ready, worker->adapter.conn != NULL,
                  worker->adapter.timeout.timer_set,
                  worker->adapter.context != NULL
                      && (worker->adapter.context->c.flags
                          & REDIS_DISCONNECTING) != 0,
                  worker->reconnect.timer_set,
                  ngx_http_error_abuse_test_script_cleanup,
                  reply != NULL ? reply->type : 0,
                  reply != NULL ? reply->len : 0, bytes);
}

static void
ngx_http_error_abuse_test_script_queue(int rc, ngx_uint_t slot)
{
    if (rc == REDIS_OK) {
        ngx_http_error_abuse_test_scripts[slot - 1].generation =
            ngx_http_error_abuse_test_script_generation;
        ngx_http_error_abuse_test_scripts[slot - 1].slot = slot;
        ngx_http_error_abuse_test_script_queued++;
        ngx_http_error_abuse_test_script_snapshot("queue", slot, NULL);
    }
}

static uint64_t
ngx_http_error_abuse_test_record_bans(ngx_http_error_abuse_zone_t *zone)
{
    uint64_t  bans;

    ngx_shmtx_lock(&zone->shpool->mutex);
    bans = zone->sh->stats.bans;
    ngx_shmtx_unlock(&zone->shpool->mutex);

    return bans;
}

static void
ngx_http_error_abuse_test_record_snapshot(const char *where,
    ngx_flag_t local_armed, redisReply *reply, uint64_t bans_before,
    uint64_t bans_after)
{
    ngx_int_t                             armed;
    ngx_uint_t                            id;
    ngx_http_error_abuse_redis_worker_t  *worker;

    worker = &ngx_http_error_abuse_redis_worker;
    armed = -1;
    if (reply != NULL && reply->type == REDIS_REPLY_ARRAY
        && reply->elements == 4 && reply->element != NULL
        && reply->element[3] != NULL
        && reply->element[3]->type == REDIS_REPLY_INTEGER)
    {
        armed = (ngx_int_t) reply->element[3]->integer;
    }
    id = ngx_strcmp(where, "queue") == 0
         ? ngx_http_error_abuse_test_record_queued
         : ngx_http_error_abuse_test_record_called;
    ngx_log_error(NGX_LOG_NOTICE, worker->log, 0,
                  "EA_RECORD state=%s gen=%ui id=%ui queued=%ui called=%ui "
                  "outstanding=%ui nulls=%ui local=%i type=%d elements=%uz "
                  "armed=%i bans=%uL delta=%uL ready=%ui connected=%d "
                  "timer=%d", where,
                  ngx_http_error_abuse_test_record_generation, id,
                  ngx_http_error_abuse_test_record_queued,
                  ngx_http_error_abuse_test_record_called,
                  ngx_http_error_abuse_test_record_queued
                      - ngx_http_error_abuse_test_record_called,
                  ngx_http_error_abuse_test_record_nulls, local_armed,
                  reply != NULL ? reply->type : 0,
                  reply != NULL && reply->type == REDIS_REPLY_ARRAY
                      ? reply->elements : 0,
                  armed, bans_after, bans_after - bans_before,
                  (ngx_uint_t) worker->ready, worker->adapter.conn != NULL,
                  worker->adapter.timeout.timer_set);
}

static void
ngx_http_error_abuse_test_get_snapshot(
    ngx_http_error_abuse_redis_event_t *ev, const char *where)
{
    size_t   n;
    u_char   bytes[65], *last;

    if (ev->context == NULL) {
        return;
    }
    n = ngx_min(ev->context->c.reader->len, 32);
    last = bytes;
    if (n != 0) {
        last = ngx_hex_dump(bytes, (u_char *) ev->context->c.reader->buf
                            + ev->context->c.reader->len - n, n);
    }
    *last = '\0';
    ngx_log_error(NGX_LOG_NOTICE, ngx_http_error_abuse_redis_worker.log, 0,
                  "EA_GET state=%s len=%uz pos=%uz task=%d pending=%d "
                  "tokens=%ui parked=%ui timer=%d bytes=%s now=%M", where,
                  ev->context->c.reader->len, ev->context->c.reader->pos,
                  ev->context->c.reader->ridx,
                  ev->context->replies.head != NULL,
                  ngx_http_error_abuse_test_get_tokens,
                  ngx_http_error_abuse_test_get_parked,
                  ev->timeout.timer_set, bytes, ngx_current_msec);
    ngx_http_error_abuse_test_script_snapshot(where, 0, NULL);
}
#endif

static ngx_inline ngx_int_t
ngx_http_error_abuse_platform_socket_readable(ngx_socket_t fd, ngx_log_t *log)
{
#if (NGX_WIN32)
    return ngx_http_error_abuse_win32_socket_readable(fd, log);
#else
    struct pollfd  pfd;

    (void) log;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    return (poll(&pfd, 1, 0) > 0 && (pfd.revents & POLLIN))
           ? NGX_OK : NGX_AGAIN;
#endif
}

static ngx_inline ngx_int_t
ngx_http_error_abuse_platform_owner_try(ngx_http_error_abuse_zone_t *zone,
    ngx_log_t *log)
{
#if (NGX_WIN32)
    return ngx_http_error_abuse_win32_owner_try(&zone->persist_owner,
                                                 &zone->persist, log);
#else
    (void) zone;
    (void) log;
    return NGX_OK;
#endif
}

static ngx_inline void
ngx_http_error_abuse_platform_owner_release(
    ngx_http_error_abuse_zone_t *zone, ngx_log_t *log)
{
#if (NGX_WIN32)
    ngx_http_error_abuse_win32_owner_release(&zone->persist_owner, log);
#else
    (void) zone;
    (void) log;
#endif
}

static const char ngx_http_error_abuse_redis_check_script[] =
    "local active=redis.pcall('GET',KEYS[1]) "
    "if type(active)~='string' then return active end "
    "local canonical=string.match(active,'^[1-9][0-9]*$') "
    "if canonical and (#active<16 or (#active==16 "
    "and active<='9007199254740991')) "
    "and redis.call('PTTL',KEYS[1])>0 then return active end "
    "redis.call('DEL',KEYS[1]) return false";

static const char ngx_http_error_abuse_redis_record_script[] =
    "local t=redis.call('TIME') "
    "local now=t[1]*1000+math.floor(t[2]/1000) "
    "local active=redis.pcall('GET',KEYS[2]) "
    "if type(active)=='string' then "
    "local canonical=string.match(active,'^[1-9][0-9]*$') "
    "if canonical and (#active<16 or (#active==16 "
    "and active<='9007199254740991')) then "
    "local deadline=tonumber(active) local ttl=redis.call('PTTL',KEYS[2]) "
    "if deadline and ttl>0 then return {1,0,0,0} end end "
    "redis.call('DEL',KEYS[2]) end "
    "redis.call('ZREMRANGEBYSCORE',KEYS[1],'-inf',now-ARGV[1]) "
    "redis.call('ZADD',KEYS[1],now,now..':'..ARGV[5]) "
    "local n=redis.call('ZCARD',KEYS[1]) "
    "redis.call('PEXPIRE',KEYS[1],ARGV[4]) "
    "if n>=tonumber(ARGV[2]) then "
    "local deadline=math.ceil((now+ARGV[3])/1000) "
    "redis.call('SET',KEYS[2],deadline,'PX',ARGV[3]) "
    "redis.call('DEL',KEYS[1]) return {1,n,deadline,1} end "
    "return {0,n,0,0}";

/* SHA1 hex of the check and record scripts. They never change, so these are
 * computed once at init_process; request paths then use EVALSHA instead of
 * shipping the full scripts. Both are primed into the Redis script cache via
 * SCRIPT LOAD on each (re)connect. A NOSCRIPT reply re-primes its script. */
static u_char ngx_http_error_abuse_check_script_sha[40];
static u_char ngx_http_error_abuse_script_sha[40];

static ngx_conf_enum_t ngx_http_error_abuse_log_levels[] = {
    { ngx_string("info"), NGX_LOG_INFO },
    { ngx_string("notice"), NGX_LOG_NOTICE },
    { ngx_string("warn"), NGX_LOG_WARN },
    { ngx_string("error"), NGX_LOG_ERR },
    { ngx_null_string, 0 }
};

static ngx_conf_enum_t ngx_http_error_abuse_stats_formats[] = {
    { ngx_string("json"), NGX_HTTP_ERROR_ABUSE_STATS_JSON },
    { ngx_string("prometheus"), NGX_HTTP_ERROR_ABUSE_STATS_PROMETHEUS },
    { ngx_null_string, 0 }
};

static ngx_command_t ngx_http_error_abuse_commands[] = {
    {
        ngx_string("error_abuse_zone"),
        NGX_HTTP_MAIN_CONF|NGX_CONF_1MORE,
        ngx_http_error_abuse_zone,
        NGX_HTTP_MAIN_CONF_OFFSET,
        0,
        NULL
    },
    {
        ngx_string("error_abuse"),
        NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_1MORE,
        ngx_http_error_abuse_enable,
        NGX_HTTP_LOC_CONF_OFFSET,
        0,
        NULL
    },
    {
        ngx_string("error_abuse_redis"),
        NGX_HTTP_MAIN_CONF|NGX_CONF_1MORE,
        ngx_http_error_abuse_redis,
        NGX_HTTP_MAIN_CONF_OFFSET,
        0,
        NULL
    },
    {
        ngx_string("error_abuse_stats"),
        NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
        ngx_http_error_abuse_stats,
        NGX_HTTP_LOC_CONF_OFFSET,
        0,
        NULL
    },
    {
        ngx_string("error_abuse_stats_format"),
        NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
        ngx_conf_set_enum_slot,
        NGX_HTTP_LOC_CONF_OFFSET,
        offsetof(ngx_http_error_abuse_loc_conf_t, stats_format),
        &ngx_http_error_abuse_stats_formats
    },
#ifdef NGX_TEST_HARNESS

    /* CI-only introspection endpoint; absent from any build that does not
     * define NGX_TEST_HARNESS, so a config using it fails to load there
     * rather than silently exposing zone internals. */
    { ngx_string("error_abuse_probe"),
      NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_error_abuse_probe,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

#endif

    ngx_null_command
};

static ngx_http_module_t ngx_http_error_abuse_module_ctx = {
    NULL,
    ngx_http_error_abuse_init,
    ngx_http_error_abuse_create_main_conf,
    NULL,
    NULL,
    NULL,
    ngx_http_error_abuse_create_loc_conf,
    ngx_http_error_abuse_merge_loc_conf
};

ngx_module_t ngx_http_error_abuse_module = {
    NGX_MODULE_V1,
    &ngx_http_error_abuse_module_ctx,
    ngx_http_error_abuse_commands,
    NGX_HTTP_MODULE,
    NULL,
#if !(NGX_WIN32)
    ngx_http_error_abuse_init_module,
#else
    NULL,
#endif
    ngx_http_error_abuse_init_process,
    NULL,
    NULL,
    ngx_http_error_abuse_exit_process,
    NULL,
    NGX_MODULE_V1_PADDING
};

static ngx_http_variable_t ngx_http_error_abuse_variables[] = {
    {
        ngx_string("error_abuse_status"),
        NULL,
        ngx_http_error_abuse_variable_status,
        0,
        NGX_HTTP_VAR_NOCACHEABLE,
        0
    },
    {
        ngx_string("error_abuse_count"),
        NULL,
        ngx_http_error_abuse_variable_count,
        0,
        NGX_HTTP_VAR_NOCACHEABLE,
        0
    },
    {
        ngx_string("error_abuse_blocked_until"),
        NULL,
        ngx_http_error_abuse_variable_blocked_until,
        0,
        NGX_HTTP_VAR_NOCACHEABLE,
        0
    },
    {
        ngx_string("error_abuse_matched"),
        NULL,
        ngx_http_error_abuse_variable_matched,
        0,
        NGX_HTTP_VAR_NOCACHEABLE,
        0
    },
    ngx_http_null_variable
};

/* RFC-3 little-endian field codecs live in the scan TU
 * (ngx_http_error_abuse_scan.c) so the validator, the loader here and the fuzz
 * harness all decode the on-disk format through one implementation. */

static ngx_inline time_t *
ngx_http_error_abuse_events(ngx_http_error_abuse_node_t *ean)
{
    return (time_t *) ngx_align_ptr(ean->data + ean->key_len,
                                    sizeof(time_t));
}

static ngx_inline size_t
ngx_http_error_abuse_node_size(size_t key_len, ngx_uint_t threshold)
{
    return offsetof(ngx_http_error_abuse_node_t, data)
           + key_len + sizeof(time_t) - 1
           + threshold * sizeof(time_t);
}

static ngx_inline ngx_flag_t
ngx_http_error_abuse_status_matches(ngx_http_error_abuse_zone_t *zone,
    ngx_uint_t status)
{
    if (status > NGX_HTTP_ERROR_ABUSE_MAX_STATUS) {
        return 0;
    }

    return (zone->statuses[status >> 3] & (1U << (status & 7))) != 0;
}

static ngx_http_error_abuse_node_t *
ngx_http_error_abuse_lookup(ngx_http_error_abuse_zone_t *zone, uint32_t hash,
    ngx_str_t *key)
{
    ngx_int_t                      rc;
    ngx_rbtree_node_t             *node, *sentinel;
    ngx_http_error_abuse_node_t   *ean;

    node = zone->sh->rbtree.root;
    sentinel = zone->sh->rbtree.sentinel;

    while (node != sentinel) {
        if (hash < node->key) {
            node = node->left;
            continue;
        }

        if (hash > node->key) {
            node = node->right;
            continue;
        }

        ean = (ngx_http_error_abuse_node_t *) node;

        rc = ngx_memn2cmp(key->data, ean->data, key->len, ean->key_len);
        if (rc == 0) {
            return ean;
        }

        node = (rc < 0) ? node->left : node->right;
    }

    return NULL;
}

static void
ngx_http_error_abuse_touch(ngx_http_error_abuse_zone_t *zone,
    ngx_http_error_abuse_node_t *ean)
{
    ngx_queue_remove(&ean->queue);
    ngx_queue_insert_head(&zone->sh->queue, &ean->queue);
}

static void
ngx_http_error_abuse_delete(ngx_http_error_abuse_zone_t *zone,
    ngx_http_error_abuse_node_t *ean)
{
    ngx_queue_remove(&ean->queue);
    ngx_rbtree_delete(&zone->sh->rbtree, &ean->node);
    ngx_slab_free_locked(zone->shpool, ean);
}

static void
ngx_http_error_abuse_expire(ngx_http_error_abuse_zone_t *zone, time_t now,
    ngx_uint_t limit)
{
    ngx_queue_t                    *q;
    ngx_http_error_abuse_node_t    *ean;

    while (limit-- && !ngx_queue_empty(&zone->sh->queue)) {
        q = ngx_queue_last(&zone->sh->queue);
        ean = ngx_queue_data(q, ngx_http_error_abuse_node_t, queue);

        if (ean->blocked_until > now
            || ngx_http_error_abuse_time_add_saturate(ean->last_seen,
                                                      zone->inactive) > now)
        {
            return;
        }

        ngx_http_error_abuse_delete(zone, ean);
    }
}

/* SEC-1/SP-2: evict an old non-blocked node to make room for a new identity,
 * preserving active bans. Work is capped per allocation miss: active bans are
 * rotated to the LRU head so repeated pressure resumes after the blocked tail
 * segment instead of walking the whole zone under the shared slab mutex. */
static ngx_flag_t
ngx_http_error_abuse_evict_one_unblocked(ngx_http_error_abuse_zone_t *zone,
    time_t now)
{
    ngx_queue_t                  *next, *q, *sentinel, *stop;
    ngx_uint_t                    limit;
    ngx_http_error_abuse_node_t  *ean;

    sentinel = ngx_queue_sentinel(&zone->sh->queue);
    q = ngx_queue_last(&zone->sh->queue);
    stop = ngx_queue_head(&zone->sh->queue);
    limit = NGX_HTTP_ERROR_ABUSE_EVICT_SCAN_LIMIT;

    while (limit-- && q != sentinel) {
        next = ngx_queue_prev(q);
        ean = ngx_queue_data(q, ngx_http_error_abuse_node_t, queue);
        if (ean->blocked_until <= now) {
            ngx_http_error_abuse_delete(zone, ean);
            zone->sh->stats.evictions++;
            return 1;
        }

        ngx_http_error_abuse_touch(zone, ean);
        if (q == stop) {
            return 0;
        }
        q = next;
    }

    return 0;
}

/*
 * Node allocation, with a CI-only failure injector in front of it.
 *
 * Every node allocation in create_node() -- the first attempt and both retries
 * -- goes through here, so a fault armed at the Nth attempt can single out the
 * bounded-expire retry (PERF-2) or the force-evict loop (SEC-1) rather than
 * only the first call. Filling a real zone honestly would take thousands of
 * distinct identities, which a loopback harness cannot produce.
 *
 * Without NGX_TEST_HARNESS this is a straight call to ngx_slab_alloc_locked()
 * and compiles away to nothing. Caller holds the zone mutex.
 */
static void *
ngx_http_error_abuse_slab_alloc_locked(ngx_http_error_abuse_zone_t *zone,
    size_t size)
{
#if (NGX_TEST_HARNESS)
    /*
     * nth is a THRESHOLD, not a single shot: every attempt from the nth
     * onwards fails while the fault stays armed.
     *
     * Failing exactly one attempt cannot reach the branch this injector exists
     * for. create_node() retries after a bounded expire() and again after each
     * force-evict, and those retries succeed against a slab that is not really
     * full -- so a one-shot fault is absorbed by the ladder and the terminal
     * NGX_ERROR never happens. Measured: fault_slab=0 produced slab_seen=2 and
     * a successfully created node.
     *
     * Arming at 0 therefore drives the whole ladder to exhaustion (the
     * zone-full path); arming at 1 or 2 lets the first attempts succeed and
     * singles out a specific retry rung.
     */
    if (zone->sh->fault_slab_nth >= 0
        && zone->sh->fault_slab_seen++ >= (ngx_uint_t) zone->sh->fault_slab_nth)
    {
        return NULL;
    }
#endif

    return ngx_slab_alloc_locked(zone->shpool, size);
}


static ngx_http_error_abuse_node_t *
ngx_http_error_abuse_create_node(ngx_http_error_abuse_zone_t *zone,
    uint32_t hash, ngx_str_t *key, time_t now)
{
    size_t                          size;
    size_t                          key_len;
    ngx_http_error_abuse_node_t    *ean;

    /* SEC: the key is always a fixed-size SHA-256 digest, produced internally
     * (request handler) or validated against NGX_HTTP_ERROR_ABUSE_DIGEST_LEN on
     * the persistence-load path. Reject anything larger so the allocation size
     * can never be driven by a forged/corrupt key length (CWE-789), and so the
     * (u_short) key_len cast below cannot truncate. The result is copied into a
     * local whose value is provably in [0, NGX_HTTP_ERROR_ABUSE_DIGEST_LEN] and
     * which is the only length used for sizing, allocation and the key copy —
     * giving the allocation size a fixed, non-tainted upper bound. */
    if (key->len > NGX_HTTP_ERROR_ABUSE_DIGEST_LEN) {
        return NULL;
    }
    key_len = key->len;

    size = ngx_http_error_abuse_node_size(key_len, zone->threshold);
    ean = ngx_http_error_abuse_slab_alloc_locked(zone, size);

    if (ean == NULL) {
        /* PERF-2: bound housekeeping eviction so a single request cannot scan
         * and delete the entire inactive tail while holding the zone mutex. */
        ngx_http_error_abuse_expire(zone, now, 64);
        ean = ngx_http_error_abuse_slab_alloc_locked(zone, size);
    }

    /* SEC-1: under sustained pressure expire frees nothing (every node is
     * recent), which previously left new identities untracked — fail-open.
     * Force-evict the oldest unblocked node instead so tracking continues. */
    while (ean == NULL
           && ngx_http_error_abuse_evict_one_unblocked(zone, now))
    {
        ean = ngx_http_error_abuse_slab_alloc_locked(zone, size);
    }

    if (ean == NULL) {
        return NULL;
    }

    ngx_memzero(ean, size);
    ean->node.key = hash;
    ean->key_len = (u_short) key_len;
    ean->last_seen = now;
    ngx_memcpy(ean->data, key->data, key_len);

    ngx_rbtree_insert(&zone->sh->rbtree, &ean->node);
    ngx_queue_insert_head(&zone->sh->queue, &ean->queue);

    return ean;
}

#if (NGX_TEST_HARNESS)

/*
 * Probe accessors, CI only.
 *
 * ngx_http_error_abuse_probe_hooks.c renders the probe JSON and arms the
 * injector, but it must not carry a copy of the zone or node layout. These two
 * functions are the whole surface it needs, so the structs above stay private
 * to this translation unit.
 */

/*
 * Count tracked identities, and how many are currently blocked, under the zone
 * mutex. Both figures come from ONE walk of the LRU queue so the probe cannot
 * report a node as present in one number and missing from the other.
 */
ngx_uint_t
ngx_http_error_abuse_probe_count_nodes(ngx_shm_zone_t *shm_zone,
    ngx_uint_t *blocked)
{
    time_t                          now;
    ngx_queue_t                    *q;
    ngx_uint_t                      nodes;
    ngx_http_error_abuse_zone_t    *zone;
    ngx_http_error_abuse_node_t    *ean;

    nodes = 0;
    *blocked = 0;

    zone = shm_zone->data;

    if (zone == NULL || zone->sh == NULL || zone->shpool == NULL) {
        return 0;
    }

    now = ngx_time();

    ngx_shmtx_lock(&zone->shpool->mutex);

    for (q = ngx_queue_head(&zone->sh->queue);
         q != ngx_queue_sentinel(&zone->sh->queue);
         q = ngx_queue_next(q))
    {
        ean = ngx_queue_data(q, ngx_http_error_abuse_node_t, queue);
        nodes++;

        /* An expired ban is not a ban: record() clears blocked_until the next
         * time it sees the identity, so comparing against now here keeps the
         * probe consistent with what the module would decide. */
        if (ean->blocked_until > now) {
            (*blocked)++;
        }
    }

    ngx_shmtx_unlock(&zone->shpool->mutex);

    return nodes;
}


/*
 * Report the injector state so a rule can assert that arming took effect and
 * that a case which should have tripped the fault actually reached an
 * allocation. Read under the mutex: both values are written together by
 * arm_slab, and an unsynchronised pair could report an nth from after a
 * re-arm alongside a seen from before it.
 */
void
ngx_http_error_abuse_probe_fault_state(ngx_shm_zone_t *shm_zone,
    ngx_int_t *nth, ngx_uint_t *seen)
{
    ngx_http_error_abuse_zone_t  *zone;

    *nth = -1;
    *seen = 0;

    zone = shm_zone->data;

    if (zone == NULL || zone->sh == NULL || zone->shpool == NULL) {
        return;
    }

    ngx_shmtx_lock(&zone->shpool->mutex);
    *nth = zone->sh->fault_slab_nth;
    *seen = zone->sh->fault_slab_seen;
    ngx_shmtx_unlock(&zone->shpool->mutex);
}


/*
 * Arm (nth >= 0) or disarm (nth < 0) the slab failure injector.
 *
 * Arming resets `seen`, so an armed nth counts from this request rather than
 * from whatever traffic the zone saw before it.
 */
ngx_int_t
ngx_http_error_abuse_probe_arm_slab(ngx_shm_zone_t *shm_zone, ngx_int_t nth)
{
    ngx_http_error_abuse_zone_t  *zone;

    zone = shm_zone->data;

    if (zone == NULL || zone->sh == NULL || zone->shpool == NULL) {
        return NGX_DECLINED;
    }

    ngx_shmtx_lock(&zone->shpool->mutex);
    zone->sh->fault_slab_nth = nth;
    zone->sh->fault_slab_seen = 0;
    ngx_shmtx_unlock(&zone->shpool->mutex);

    return NGX_OK;
}

#endif /* NGX_TEST_HARNESS */


static void
ngx_http_error_abuse_prune_events(ngx_http_error_abuse_zone_t *zone,
    ngx_http_error_abuse_node_t *ean, time_t now)
{
    time_t     *events;
    time_t      cutoff;

    events = ngx_http_error_abuse_events(ean);
    cutoff = now - zone->interval;

    while (ean->event_count
           && events[ean->event_head] <= cutoff)
    {
        ean->event_head = (ean->event_head + 1) % zone->threshold;
        ean->event_count--;
    }
}

/* CQ-2: shared locked prologue used by record() and is_blocked() — runs the
 * bounded expiry, looks the node up, and (if found) refreshes recency + LRU
 * position. Returns NULL on miss. Caller holds the zone mutex. */
static ngx_http_error_abuse_node_t *
ngx_http_error_abuse_find_touch_locked(ngx_http_error_abuse_zone_t *zone,
    uint32_t hash, ngx_str_t *key, time_t now)
{
    ngx_http_error_abuse_node_t  *ean;

    ngx_http_error_abuse_expire(zone, now, 2);
    ean = ngx_http_error_abuse_lookup(zone, hash, key);
    if (ean == NULL) {
        return NULL;
    }
    ean->last_seen = now;
    ngx_http_error_abuse_touch(zone, ean);
    return ean;
}

static ngx_int_t
ngx_http_error_abuse_record(ngx_http_error_abuse_zone_t *zone, ngx_str_t *key,
    time_t now, ngx_uint_t *count, time_t *blocked_until,
    ngx_flag_t *armed_now, ngx_flag_t count_request)
{
    uint32_t                        hash;
    ngx_uint_t                      index;
    time_t                         *events;
    ngx_http_error_abuse_node_t    *ean;

    hash = ngx_crc32_short(key->data, key->len);
    *armed_now = 0;

    ngx_shmtx_lock(&zone->shpool->mutex);

    zone->sh->stats.requests += count_request;

    ean = ngx_http_error_abuse_find_touch_locked(zone, hash, key, now);
    if (ean == NULL) {
        /* create_node sets last_seen and inserts at the LRU head itself. */
        ean = ngx_http_error_abuse_create_node(zone, hash, key, now);
        if (ean == NULL) {
            /* F-3: on_full=reject turns this into a rejection; the caller
             * acts on it, the counters are settled here under the lock. */
            zone->sh->stats.matched++;
            zone->sh->stats.alloc_failures++;
            if (zone->on_full_reject) {
                zone->sh->stats.blocked++;
            }
            ngx_shmtx_unlock(&zone->shpool->mutex);
            return NGX_ERROR;
        }
    }

    if (ean->blocked_until > now) {
        /* COR-4: a blocked client matched the threshold in this window.
         * Not counted as matched: an existing ban is not a threshold check
         * (a location finalized before preaccess, or a ban armed while this
         * response was in flight). */
        *count = zone->threshold;
        *blocked_until = ean->blocked_until;
        ngx_shmtx_unlock(&zone->shpool->mutex);
        return NGX_BUSY;
    }

    zone->sh->stats.matched++;

    if (ean->blocked_until != 0) {
        ean->blocked_until = 0;
        ean->event_head = 0;
        ean->event_count = 0;
    }

    ngx_http_error_abuse_prune_events(zone, ean, now);
    events = ngx_http_error_abuse_events(ean);
    index = (ean->event_head + ean->event_count) % zone->threshold;
    events[index] = now;
    ean->event_count++;

    if (ean->event_count >= zone->threshold) {
        ean->blocked_until = ngx_http_error_abuse_time_add_saturate(
            now, zone->block);
        ean->event_head = 0;
        ean->event_count = 0;
        *armed_now = 1;
        if (!zone->redis) {
            zone->sh->stats.bans++;
        }
    }

    *count = (ean->blocked_until > now) ? zone->threshold
                                        : ean->event_count;
    *blocked_until = ean->blocked_until;

    ngx_shmtx_unlock(&zone->shpool->mutex);
    return (*blocked_until > now) ? NGX_BUSY : NGX_OK;
}

/* stats flags, applied inside the zone lock the caller already takes:
 * COUNT counts the request; BLOCK counts a block decision (under
 * would_block instead of blocked when DRY_RUN is also set). A repeat check
 * for the same request passes neither. */
#define NGX_HTTP_ERROR_ABUSE_STATS_COUNT    0x01
#define NGX_HTTP_ERROR_ABUSE_STATS_DRY_RUN  0x02
#define NGX_HTTP_ERROR_ABUSE_STATS_BLOCK    0x04

static ngx_int_t
ngx_http_error_abuse_is_blocked(ngx_http_error_abuse_zone_t *zone,
    ngx_str_t *key, time_t now, ngx_uint_t *count, time_t *blocked_until,
    ngx_uint_t stats)
{
    uint32_t                        hash;
    ngx_http_error_abuse_node_t    *ean;

    hash = ngx_crc32_short(key->data, key->len);

    ngx_shmtx_lock(&zone->shpool->mutex);

    if (stats & NGX_HTTP_ERROR_ABUSE_STATS_COUNT) {
        zone->sh->stats.requests++;
    }

    ean = ngx_http_error_abuse_find_touch_locked(zone, hash, key, now);
    if (ean == NULL) {
        *count = 0;
        *blocked_until = 0;
        ngx_shmtx_unlock(&zone->shpool->mutex);
        return NGX_DECLINED;
    }

    if (ean->blocked_until > now) {
        /* COR-4: report a stable count for blocked clients. */
        *count = zone->threshold;
        *blocked_until = ean->blocked_until;
        if (stats & NGX_HTTP_ERROR_ABUSE_STATS_BLOCK) {
            if (stats & NGX_HTTP_ERROR_ABUSE_STATS_DRY_RUN) {
                zone->sh->stats.would_block++;
            } else {
                zone->sh->stats.blocked++;
            }
        }
        ngx_shmtx_unlock(&zone->shpool->mutex);
        return NGX_OK;
    }

    if (ean->blocked_until != 0) {
        ean->blocked_until = 0;
        ean->event_head = 0;
        ean->event_count = 0;
    } else {
        ngx_http_error_abuse_prune_events(zone, ean, now);
    }

    *count = ean->event_count;
    *blocked_until = 0;
    ngx_shmtx_unlock(&zone->shpool->mutex);
    return NGX_DECLINED;
}

/* COR-2: read-only observation for dry-run. Computes what a tracked response
 * WOULD do without mutating tracking state: it never inserts an event, never
 * sets blocked_until and never touches Redis. The current response is counted
 * hypothetically (existing in-window events + 1). Only the error_abuse_stats
 * counters (matched, would_block) are bumped; they never feed a decision. */
static void
ngx_http_error_abuse_peek(ngx_http_error_abuse_zone_t *zone, ngx_str_t *key,
    time_t now, ngx_uint_t *count, time_t *blocked_until,
    ngx_uint_t *would_block, ngx_flag_t count_request)
{
    uint32_t                        hash;
    ngx_uint_t                      i, valid;
    time_t                          cutoff, *events;
    ngx_http_error_abuse_node_t    *ean;

    hash = ngx_crc32_short(key->data, key->len);

    ngx_shmtx_lock(&zone->shpool->mutex);

    zone->sh->stats.requests += count_request;

    ean = ngx_http_error_abuse_lookup(zone, hash, key);
    if (ean == NULL) {
        zone->sh->stats.matched++;
        *count = (zone->threshold <= 1) ? zone->threshold : 1;
        *blocked_until = (zone->threshold <= 1)
                         ? ngx_http_error_abuse_time_add_saturate(
                               now, zone->block)
                         : 0;
        *would_block = (zone->threshold <= 1);
        zone->sh->stats.would_block += *would_block;
        ngx_shmtx_unlock(&zone->shpool->mutex);
        return;
    }

    if (ean->blocked_until > now) {
        *count = zone->threshold;
        *blocked_until = ean->blocked_until;
        *would_block = 1;
        zone->sh->stats.would_block++;
        ngx_shmtx_unlock(&zone->shpool->mutex);
        return;
    }

    zone->sh->stats.matched++;

    cutoff = now - zone->interval;
    events = ngx_http_error_abuse_events(ean);
    valid = 0;
    for (i = 0; i < ean->event_count; i++) {
        if (events[(ean->event_head + i) % zone->threshold] > cutoff) {
            valid++;
        }
    }

    *count = valid + 1;
    *would_block = (*count >= zone->threshold);
    *blocked_until = *would_block
                     ? ngx_http_error_abuse_time_add_saturate(now,
                                                              zone->block)
                     : 0;
    zone->sh->stats.would_block += *would_block;

    ngx_shmtx_unlock(&zone->shpool->mutex);
}

/* COR-7: single place that emits an operator-visible decision line at the
 * configured log_level, so local, Redis and dry-run enforcement are all
 * surfaced in normal logs (not only debug). */
static void
ngx_http_error_abuse_log_decision(ngx_http_request_t *r,
    ngx_http_error_abuse_loc_conf_t *conf,
    ngx_http_error_abuse_req_ctx_t *ctx, const char *source,
    const char *action)
{
    ngx_log_error(conf->log_level, r->connection->log, 0,
                  "error_abuse %s: client_sha256=\"%V\" in zone \"%V\" %s "
                  "(count=%ui, until=%T)",
                  source, &ctx->log_key, &ctx->zone->name, action,
                  ctx->count, ctx->blocked_until);
}

/* Test-only compile seams force the two rejection-header allocation sites
 * independently.  Production builds call nginx's allocators directly. */
static ngx_table_elt_t *
ngx_http_error_abuse_reject_header_push(ngx_http_request_t *r)
{
#if defined(NGX_HTTP_ERROR_ABUSE_TEST_FAIL_REJECT_HEADER_PUSH)
    ngx_log_error(NGX_LOG_NOTICE, r->connection->log, 0,
                  "error_abuse test fault: rejection header list push");
    return NULL;
#else
    return ngx_list_push(&r->headers_out.headers);
#endif
}

static u_char *
ngx_http_error_abuse_retry_after_alloc(ngx_http_request_t *r)
{
#if defined(NGX_HTTP_ERROR_ABUSE_TEST_FAIL_RETRY_AFTER_ALLOC)
    ngx_log_error(NGX_LOG_NOTICE, r->connection->log, 0,
                  "error_abuse test fault: Retry-After buffer allocation");
    return NULL;
#else
    return ngx_pnalloc(r->pool, NGX_TIME_T_LEN);
#endif
}

static ngx_int_t
ngx_http_error_abuse_add_header(ngx_http_request_t *r, const char *key,
    size_t key_len, u_char *value, size_t value_len)
{
    ngx_table_elt_t  *h;

    h = ngx_http_error_abuse_reject_header_push(r);
    if (h == NULL) {
        return NGX_ERROR;
    }

    h->hash = 1;
    h->key.len = key_len;
    h->key.data = (u_char *) key;
    h->value.len = value_len;
    h->value.data = value;
#if (nginx_version >= 1023000)
    h->next = NULL;
#endif
    return NGX_OK;
}

/* SEC-2/RFC-1/RFC-2: every module-generated rejection is per-client
 * authorization state. Mark it private and non-storable so a downstream shared
 * cache can never replay one client's ban to another, and advertise a
 * Retry-After deadline for 429/503 so clients know when to come back. */
static ngx_int_t
ngx_http_error_abuse_add_reject_headers(ngx_http_request_t *r,
    ngx_http_error_abuse_req_ctx_t *ctx)
{
    time_t   retry;
    u_char  *p;

    /* Drop any inherited cache directives from a custom error page first. */
    r->headers_out.last_modified_time = -1;
    if (r->headers_out.last_modified) {
        r->headers_out.last_modified->hash = 0;
        r->headers_out.last_modified = NULL;
    }

    if (ngx_http_error_abuse_add_header(r, "Cache-Control",
                                        sizeof("Cache-Control") - 1,
                                        (u_char *) "private, no-store",
                                        sizeof("private, no-store") - 1)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    if ((r->headers_out.status == NGX_HTTP_TOO_MANY_REQUESTS
         || r->headers_out.status == NGX_HTTP_SERVICE_UNAVAILABLE)
        && ctx->blocked_until > ngx_time())
    {
        retry = ctx->blocked_until - ngx_time();
        if (retry < 1) {
            retry = 1;
        }
        p = ngx_http_error_abuse_retry_after_alloc(r);
        if (p == NULL) {
            /* nginx header filters abort on allocation failure rather than
             * emit a partially constructed response, even for an advisory
             * header such as Retry-After. */
            return NGX_ERROR;
        }
        if (ngx_http_error_abuse_add_header(r, "Retry-After",
                                            sizeof("Retry-After") - 1, p,
                                            ngx_sprintf(p, "%T", retry) - p)
            != NGX_OK)
        {
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}

/* error_abuse_stats: a request that finalized before preaccess (return 200;)
 * and whose status the zone does not track still counts once as a request.
 * Rare path: only locations that skip preaccess reach it. */
static void
ngx_http_error_abuse_stats_count_request(ngx_http_error_abuse_zone_t *zone)
{
    ngx_shmtx_lock(&zone->shpool->mutex);
    zone->sh->stats.requests++;
    ngx_shmtx_unlock(&zone->shpool->mutex);
}

/* Redis-enabled zones settle bans after the atomic record reply. Keep the
 * 64-bit update inside the zone lock, including on 32-bit and Windows. */
static void
ngx_http_error_abuse_stats_count_ban(ngx_http_error_abuse_zone_t *zone)
{
    ngx_shmtx_lock(&zone->shpool->mutex);
    zone->sh->stats.bans++;
    ngx_shmtx_unlock(&zone->shpool->mutex);
}

/* error_abuse_stats: a Redis-sourced block decision never reaches
 * is_blocked(), so it is counted here under its own short lock. Rare path:
 * only a client Redis already reports as blocked gets here. */
static void
ngx_http_error_abuse_stats_count_redis_block(ngx_http_error_abuse_zone_t *zone,
    ngx_flag_t count_request, ngx_flag_t dry_run)
{
    ngx_shmtx_lock(&zone->shpool->mutex);
    zone->sh->stats.requests += count_request;
    if (dry_run) {
        zone->sh->stats.would_block++;
    } else {
        zone->sh->stats.blocked++;
    }
    ngx_shmtx_unlock(&zone->shpool->mutex);
}

static ngx_int_t
ngx_http_error_abuse_preaccess(ngx_http_request_t *r)
{
    ngx_int_t                         rc;
    ngx_uint_t                        stats;
    ngx_flag_t                        dry_run;
    time_t                            now;
    ngx_http_error_abuse_req_ctx_t   *ctx;
    ngx_http_error_abuse_loc_conf_t  *conf;

    if (r != r->main) {
        return NGX_DECLINED;
    }

    conf = ngx_http_get_module_loc_conf(r, ngx_http_error_abuse_module);

    /* F-2: nginx re-runs preaccess for the destination location after an
     * internal redirect zeroes r->ctx (URI error_page target and
     * named-location target both do this). prepare_ctx() itself restores the
     * ORIGIN ctx from the durable r->cleanup anchor when r->ctx is empty,
     * regardless of the destination's enabled/zone gate -- an "error_abuse
     * off" or differently-zoned destination must not skip enforcement the
     * origin already earned. Call it unconditionally here (it is a no-op
     * returning the existing ctx when one is already set) so the anchor gets
     * a chance to fire even when THIS location is disabled or unzoned. */
    ctx = ngx_http_error_abuse_prepare_ctx(r, conf);
    if (ctx == NULL) {
        /* A-1: NULL from prepare_ctx() is ambiguous -- it means EITHER "no
         * anchor and this location is genuinely disabled/unzoned" (normal,
         * NGX_DECLINED) OR "this location IS enabled/zoned but allocating a
         * fresh ctx failed" (complex-value evaluation, ctx/anchor/digest/
         * raw-key pool allocation -- a real error). Only THIS location's own
         * conf tells them apart; ctx itself is gone in both cases. Getting
         * this backwards fails the module open under memory pressure on
         * every enabled location, the opposite of F-3's fail-closed
         * on_full=reject intent. */
        if (conf->enabled && conf->zone != NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }
        return NGX_DECLINED;
    }

    if (ctx->zone == NULL) {
        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "error_abuse: empty key, bypassing");
        return NGX_DECLINED;
    }

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "error_abuse: preaccess check for client_sha256=\"%V\" "
                   "in zone \"%V\"",
                   &ctx->log_key, &ctx->zone->name);

    if (ctx->zone->redis && !ctx->redis_checked) {
        rc = ngx_http_error_abuse_redis_check(r, ctx);
        if (rc == NGX_AGAIN) {
            ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "error_abuse: waiting for Redis response");
            return NGX_AGAIN;
        }
    }
    dry_run = ngx_http_error_abuse_effective_dry_run(ctx, conf);

    if (ctx->redis_blocked) {
        /* COR-4: ctx->blocked_until was populated from the Redis deadline in
         * the check callback; count reflects a threshold match. */
        ctx->count = ctx->zone->threshold;
        if (!ctx->stats_block_counted) {
            ngx_http_error_abuse_stats_count_redis_block(ctx->zone,
                                                         !ctx->stats_counted,
                                                         dry_run);
            ctx->stats_counted = 1;
            ctx->stats_block_counted = 1;
        }
        if (dry_run) {
            ctx->state = NGX_HTTP_ERROR_ABUSE_DRY_RUN;
            ngx_http_error_abuse_log_decision(r, conf, ctx, "dry-run",
                                              "would block (Redis)");
            return NGX_DECLINED;
        }
        ctx->state = NGX_HTTP_ERROR_ABUSE_BLOCKED;
        ctx->own_rejection = 1;
        ngx_http_error_abuse_log_decision(r, conf, ctx, "blocked",
                                          "rejected (Redis)");
        return conf->reject_status;
    }

    stats = dry_run ? NGX_HTTP_ERROR_ABUSE_STATS_DRY_RUN : 0;
    if (!ctx->stats_counted) {
        stats |= NGX_HTTP_ERROR_ABUSE_STATS_COUNT;
    }
    if (!ctx->stats_block_counted) {
        stats |= NGX_HTTP_ERROR_ABUSE_STATS_BLOCK;
    }

    now = ngx_time();
    rc = ngx_http_error_abuse_is_blocked(ctx->zone, &ctx->key, now,
                                         &ctx->count,
                                         &ctx->blocked_until, stats);
    ctx->stats_counted = 1;
    if (rc == NGX_OK) {
        ctx->stats_block_counted = 1;
        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "error_abuse: client_sha256=\"%V\" in zone \"%V\" "
                       "currently blocked",
                       &ctx->log_key, &ctx->zone->name);
        if (dry_run) {
            ctx->state = NGX_HTTP_ERROR_ABUSE_DRY_RUN;
            ngx_http_error_abuse_log_decision(r, conf, ctx, "dry-run",
                                              "would block (local)");
            return NGX_DECLINED;
        }

        ctx->state = NGX_HTTP_ERROR_ABUSE_BLOCKED;
        ctx->own_rejection = 1;

        ngx_http_error_abuse_log_decision(r, conf, ctx, "blocked",
                                          "rejected (local)");

        return conf->reject_status;
    }

    ngx_log_debug3(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "error_abuse: client_sha256=\"%V\" in zone \"%V\" passed, "
                   "count=%ui",
                   &ctx->log_key, &ctx->zone->name, ctx->count);
    return NGX_DECLINED;
}

static ngx_int_t
ngx_http_error_abuse_header_filter(ngx_http_request_t *r)
{
    ngx_int_t                        rc;
    ngx_flag_t                       local_armed;
    time_t                           now;
    ngx_http_error_abuse_req_ctx_t  *ctx;
    ngx_http_error_abuse_loc_conf_t *conf;

    if (r != r->main) {
        return ngx_http_error_abuse_next_header_filter(r);
    }

    conf = ngx_http_get_module_loc_conf(r, ngx_http_error_abuse_module);

    /* F-2: ngx_http_internal_redirect() and the named-location redirect path
     * both zero r->ctx wholesale, so a ctx prepared at the origin location is
     * gone by the time the response is produced at the destination (e.g. an
     * error_page target). prepare_ctx() itself restores the ORIGIN ctx from
     * the durable r->cleanup anchor when r->ctx is empty, regardless of the
     * destination's enabled/zone gate -- an "error_abuse off" or
     * differently-zoned destination must not skip enforcement the origin
     * already earned. Call it unconditionally here (it is a no-op returning
     * the existing ctx when one is already set) so the anchor gets a chance
     * to fire even when THIS location is disabled or unzoned. */
    ctx = ngx_http_error_abuse_prepare_ctx(r, conf);

    if (ctx == NULL || ctx->zone == NULL || ctx->response_seen) {
        return ngx_http_error_abuse_next_header_filter(r);
    }

    ctx->response_seen = 1;

    /* COR-2: an error_page internal redirect can land the response in a
     * location whose dry_run= differs from where the ctx was first prepared
     * (preaccess). Re-derive it from the location actually producing this
     * response so enforcement and observation follow the final location
     * deterministically, matching conf->log_level used below.
     *
     * F-2: that re-derivation only applies when the ctx was (re)built from
     * THIS location's conf. A ctx restored from the anchor after an
     * error_page redirect keeps the ORIGIN's dry_run -- the destination's
     * dry_run=/off/zone= must not retroactively change how the origin's
     * error is enforced or observed. */
    if (!ctx->from_anchor) {
        ctx->dry_run = conf->dry_run;
    }

    /* SEC-2/RFC-1/RFC-2: this is our own synthetic rejection; tag it private,
     * no-store and (for 429/503) Retry-After so it is never shared-cached. */
    if (ctx->own_rejection) {
        if (ngx_http_error_abuse_add_reject_headers(r, ctx) != NGX_OK) {
            return NGX_ERROR;
        }
        return ngx_http_error_abuse_next_header_filter(r);
    }

    if (ctx->state == NGX_HTTP_ERROR_ABUSE_DRY_RUN) {
        return ngx_http_error_abuse_next_header_filter(r);
    }

    /* Early return for non-error responses (common case optimization) */
    if (!ngx_http_error_abuse_status_matches(ctx->zone,
                                             r->headers_out.status))
    {
        if (!ctx->stats_counted) {
            ctx->stats_counted = 1;
            ngx_http_error_abuse_stats_count_request(ctx->zone);
        }
        ngx_log_debug3(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "error_abuse: status %ui not tracked in zone \"%V\" "
                       "for client_sha256=\"%V\"",
                       r->headers_out.status, &ctx->zone->name, &ctx->log_key);
        return ngx_http_error_abuse_next_header_filter(r);
    }

    now = ngx_time();

    /* COR-2: dry-run observes only. It must never insert events, set a block
     * deadline or write the Redis block key — otherwise an enforcing sibling
     * location (or a reload with dry_run off) would activate accumulated
     * bans. */
    if (ctx->dry_run) {
        ngx_uint_t  would_block;

        /* A location that finalizes before preaccess (return 404;) reaches
         * here uncounted; count the request with the response instead. */
        ngx_http_error_abuse_peek(ctx->zone, &ctx->key, now, &ctx->count,
                                  &ctx->blocked_until, &would_block,
                                  !ctx->stats_counted);
        ctx->stats_counted = 1;
        ctx->state = NGX_HTTP_ERROR_ABUSE_DRY_RUN;
        if (would_block) {
            ngx_http_error_abuse_log_decision(r, conf, ctx, "dry-run",
                                              "would block "
                                              "(threshold reached)");
        } else {
            ngx_log_debug4(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "error_abuse: dry-run status %ui for "
                           "client_sha256=\"%V\" "
                           "in zone \"%V\", count=%ui",
                           r->headers_out.status, &ctx->log_key,
                           &ctx->zone->name, ctx->count);
        }
        return ngx_http_error_abuse_next_header_filter(r);
    }

    rc = ngx_http_error_abuse_record(ctx->zone, &ctx->key, now,
                                     &ctx->count, &ctx->blocked_until,
                                     &local_armed, !ctx->stats_counted);
    ctx->stats_counted = 1;
    if (ctx->zone->redis) {
        ngx_http_error_abuse_redis_record(r, ctx, local_armed);
    }
    if (rc == NGX_ERROR) {
        /* F-3: the zone had no room to allocate a node for this new identity
         * (an active ban is never evicted to make room — see
         * ngx_http_error_abuse_evict_one_unblocked). The zone's on_full=
         * parameter decides what happens to this untracked response:
         * "allow" (default) passes it through untracked, matching prior
         * behavior; "reject" applies the location's configured rejection
         * status so a full zone fails closed instead of silently losing
         * enforcement. */
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "error_abuse zone \"%V\" has insufficient shared memory",
                      &ctx->zone->name);
        if (ctx->zone->on_full_reject) {
            ctx->state = NGX_HTTP_ERROR_ABUSE_BLOCKED;
            ctx->own_rejection = 1;
            /* ngx_http_filter_finalize_request() clears headers before
             * rendering the synthetic response. Let the header filter run
             * once more so the own-rejection headers are attached to it. */
            ctx->response_seen = 0;
            ngx_http_error_abuse_log_decision(r, conf, ctx, "blocked",
                                              "rejected (zone full)");
            return ngx_http_filter_finalize_request(r,
                &ngx_http_error_abuse_module, conf->reject_status);
        }
    } else if (rc == NGX_BUSY) {
        ctx->state = NGX_HTTP_ERROR_ABUSE_BLOCKED;
        ngx_http_error_abuse_log_decision(r, conf, ctx, "blocked",
                                          "threshold reached");
    } else {
        ngx_log_debug4(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "error_abuse: status %ui counted for "
                       "client_sha256=\"%V\" "
                       "in zone \"%V\", count=%ui",
                       r->headers_out.status, &ctx->log_key,
                       &ctx->zone->name, ctx->count);
        ctx->state = NGX_HTTP_ERROR_ABUSE_COUNTED;
    }

    return ngx_http_error_abuse_next_header_filter(r);
}

/* F-2: no-op handler -- the record exists only to carry ctx->cleanup's
 * back-pointer through r->cleanup, which the pool already owns and frees. */
static void
ngx_http_error_abuse_ctx_anchor_noop(void *data)
{
    (void) data;
}

static ngx_int_t
ngx_http_error_abuse_register_anchor(ngx_http_request_t *r,
    ngx_http_error_abuse_req_ctx_t *ctx)
{
    ngx_http_cleanup_t                *cln;
    ngx_http_error_abuse_ctx_anchor_t *anchor;

    cln = ngx_http_cleanup_add(r, sizeof(ngx_http_error_abuse_ctx_anchor_t));
    if (cln == NULL) {
        return NGX_ERROR;
    }

    anchor = cln->data;
    anchor->magic = NGX_HTTP_ERROR_ABUSE_ANCHOR_MAGIC;
    anchor->ctx = ctx;

    cln->handler = ngx_http_error_abuse_ctx_anchor_noop;

    return NGX_OK;
}

/* F-2: r->ctx is zeroed by both internal-redirect paths, but r->cleanup is
 * always r->main->cleanup and survives every hop along with the pool. Walk
 * it for our tagged anchor and hand back the ORIGIN ctx it points at. */
static ngx_http_error_abuse_req_ctx_t *
ngx_http_error_abuse_find_anchor_ctx(ngx_http_request_t *r)
{
    ngx_http_cleanup_t                *cln;
    ngx_http_error_abuse_ctx_anchor_t *anchor;

    for (cln = r->main->cleanup; cln != NULL; cln = cln->next) {
        if (cln->handler != ngx_http_error_abuse_ctx_anchor_noop) {
            continue;
        }

        anchor = cln->data;
        if (anchor->magic != NGX_HTTP_ERROR_ABUSE_ANCHOR_MAGIC) {
            continue;
        }

        return anchor->ctx;
    }

    return NULL;
}

/* F-2: origin-wins. A ctx restored from the anchor keeps the ORIGIN
 * location's dry_run for the rest of the request; a ctx prepared fresh (the
 * common, non-redirected case) tracks the current location's conf, matching
 * pre-F-2 behaviour. Every dry_run read on a path reachable after restore
 * (preaccess AND the header filter) must go through this, not conf->dry_run
 * directly. */
static ngx_flag_t
ngx_http_error_abuse_effective_dry_run(ngx_http_error_abuse_req_ctx_t *ctx,
    ngx_http_error_abuse_loc_conf_t *conf)
{
    return ctx->from_anchor ? ctx->dry_run : conf->dry_run;
}

static ngx_http_error_abuse_req_ctx_t *
ngx_http_error_abuse_prepare_ctx(ngx_http_request_t *r,
    ngx_http_error_abuse_loc_conf_t *conf)
{
    ngx_str_t                        key;
    ngx_http_error_abuse_req_ctx_t  *ctx;

    ctx = ngx_http_get_module_ctx(r, ngx_http_error_abuse_module);
    if (ctx != NULL) {
        return ctx->prepare_failed ? NULL : ctx;
    }

    /* F-2: r->ctx is zeroed by both internal-redirect paths (URI error_page
     * target and named-location target), but never r->cleanup, and the
     * request pool survives every hop. Before allocating a fresh ctx from
     * THIS (possibly disabled, possibly differently-zoned) location's conf,
     * check whether an origin ctx was already anchored earlier in this
     * request -- restoring it is the whole fix: a destination location must
     * not silently discard enforcement the origin already earned. */
    ctx = ngx_http_error_abuse_find_anchor_ctx(r);
    if (ctx != NULL) {
        ctx->from_anchor = 1;
        ngx_http_set_ctx(r, ctx, ngx_http_error_abuse_module);
        return ctx->prepare_failed ? NULL : ctx;
    }

    /* No origin ctx exists: this is either the first location to see this
     * request, or the module is disabled/unzoned everywhere it has run so
     * far. Only now does conf->zone become load-bearing. */
    if (conf == NULL || !conf->enabled || conf->zone == NULL) {
        return NULL;
    }

    if (ngx_http_complex_value(r, &conf->zone->key, &key) != NGX_OK) {
        return NULL;
    }

    ctx = ngx_pcalloc(r->pool, sizeof(ngx_http_error_abuse_req_ctx_t));
    if (ctx == NULL) {
        return NULL;
    }

    ctx->state = NGX_HTTP_ERROR_ABUSE_BYPASSED;
    ctx->dry_run = conf->dry_run;
    ngx_http_set_ctx(r, ctx, ngx_http_error_abuse_module);

    /* F-2: anchor this ctx in a durable r->cleanup record now, while it is
     * still reachable, so a later error_page internal redirect (which
     * zeroes r->ctx but never r->cleanup) can be recognized and restored by
     * the header filter instead of silently losing it. */
    if (ngx_http_error_abuse_register_anchor(r, ctx) != NGX_OK) {
        ctx->prepare_failed = 1;
        return NULL;
    }

    if (key.len == 0) {
        return ctx;
    }

    /* SEC-3: hash the (arbitrary-length) raw key to a fixed 32-byte identity.
     * No length limit is needed — memory, Redis traffic and the printable log
     * representation are all bounded by the digest, not the raw key. */
    ctx->key.data = ngx_pnalloc(r->pool, NGX_HTTP_ERROR_ABUSE_DIGEST_LEN);
    if (ctx->key.data == NULL) {
        ctx->prepare_failed = 1;
        return NULL;
    }
    if (SHA256(key.data, key.len, ctx->key.data) == NULL) {
        ngx_explicit_memzero(ctx->key.data, NGX_HTTP_ERROR_ABUSE_DIGEST_LEN);
        ctx->key.data = NULL;
        ctx->prepare_failed = 1;
        return NULL;
    }
    ctx->key.len = NGX_HTTP_ERROR_ABUSE_DIGEST_LEN;

    ctx->log_key.len = NGX_HTTP_ERROR_ABUSE_LOG_KEY_LEN;
    ctx->log_key.data = ngx_pnalloc(r->pool, ctx->log_key.len);
    if (ctx->log_key.data == NULL) {
        ngx_explicit_memzero(ctx->key.data, NGX_HTTP_ERROR_ABUSE_DIGEST_LEN);
        ctx->key.data = NULL;
        ctx->key.len = 0;
        ctx->log_key.len = 0;
        ctx->prepare_failed = 1;
        return NULL;
    }
    ngx_hex_dump(ctx->log_key.data, ctx->key.data, ctx->key.len);

    ctx->zone = conf->zone;
    ctx->state = NGX_HTTP_ERROR_ABUSE_PASSED;

    return ctx;
}

static void
ngx_http_error_abuse_rbtree_insert(ngx_rbtree_node_t *temp,
    ngx_rbtree_node_t *node, ngx_rbtree_node_t *sentinel)
{
    ngx_int_t                       rc;
    ngx_rbtree_node_t            **p;
    ngx_http_error_abuse_node_t   *ean, *eant;

    for ( ;; ) {
        if (node->key < temp->key) {
            p = &temp->left;
        } else if (node->key > temp->key) {
            p = &temp->right;
        } else {
            ean = (ngx_http_error_abuse_node_t *) node;
            eant = (ngx_http_error_abuse_node_t *) temp;
            rc = ngx_memn2cmp(ean->data, eant->data,
                              ean->key_len, eant->key_len);
            p = (rc < 0) ? &temp->left : &temp->right;
        }

        if (*p == sentinel) {
            break;
        }

        temp = *p;
    }

    *p = node;
    node->parent = temp;
    node->left = sentinel;
    node->right = sentinel;
    ngx_rbt_red(node);
}

#if !(NGX_WIN32)
static ngx_int_t
ngx_http_error_abuse_init_persist_epoch(ngx_shm_zone_t *shm_zone, void *data)
{
    ngx_slab_pool_t                  *pool;
    ngx_atomic_t                     *epoch;
    ngx_http_error_abuse_main_conf_t *mcf;

    mcf = shm_zone->data;
    if (data != NULL) {
        mcf->persist_epoch_pool =
            ((ngx_http_error_abuse_main_conf_t *) data)->persist_epoch_pool;
        return NGX_OK;
    }

    pool = (ngx_slab_pool_t *) shm_zone->shm.addr;
    if (!shm_zone->shm.exists) {
        epoch = ngx_slab_alloc(pool, sizeof(ngx_atomic_t));
        if (epoch == NULL) {
            return NGX_ERROR;
        }
        *epoch = 0;
        pool->data = (void *) epoch;
    }
    mcf->persist_epoch_pool = pool;
    return NGX_OK;
}

static ngx_int_t
ngx_http_error_abuse_register_persist_epoch(ngx_conf_t *cf,
    ngx_http_error_abuse_main_conf_t *mcf)
{
    ngx_shm_zone_t *epoch_zone;
    /* Braces are rejected for user error_abuse zone names. */
    ngx_str_t       epoch_name =
        ngx_string("{__error_abuse_persist_epoch}");

    epoch_zone = ngx_shared_memory_add(cf, &epoch_name,
        2 * ngx_pagesize, &ngx_http_error_abuse_persist_epoch_tag);
    if (epoch_zone == NULL || epoch_zone->data != NULL) {
        return NGX_ERROR;
    }
    epoch_zone->init = ngx_http_error_abuse_init_persist_epoch;
    epoch_zone->data = mcf;
    return NGX_OK;
}

static void
ngx_http_error_abuse_retire_old_epoch(ngx_cycle_t *cycle)
{
    ngx_uint_t                         i;
    ngx_http_error_abuse_main_conf_t *mcf;
    ngx_slab_pool_t                  *pool;

    /* A module-loaded cycle without an http block has no epoch zone.  The
     * old mapping is still live during init_module; retire its writers here. */
    if (cycle->old_cycle == NULL || cycle->old_cycle->conf_ctx == NULL
        || cycle->old_cycle->modules == NULL)
    {
        return;
    }
    for (i = 0; cycle->old_cycle->modules[i] != NULL; i++) {
        if (cycle->old_cycle->modules[i] == &ngx_http_error_abuse_module) {
            break;
        }
    }
    if (cycle->old_cycle->modules[i] == NULL) {
        return;
    }
    mcf = ngx_http_cycle_get_module_main_conf(cycle->old_cycle,
                                              ngx_http_error_abuse_module);
    if (mcf != NULL && mcf->persist_epoch_pool != NULL) {
        pool = mcf->persist_epoch_pool;
        (void) ngx_atomic_fetch_add((ngx_atomic_t *) pool->data, 1);
    }
}

/* ngx_init_modules() runs after ngx_init_cycle() has passed its recoverable
 * failure points, before the master forks workers.  Assign the cycle's
 * generation here so a delayed worker start or respawn cannot advance it. */
static ngx_int_t
ngx_http_error_abuse_init_module(ngx_cycle_t *cycle)
{
    ngx_http_error_abuse_main_conf_t *mcf;
    ngx_slab_pool_t                  *pool;

    /* A single process has no draining worker from an older cycle.  Its
     * init_process callback runs only once, so keep that process's epoch. */
    if (ngx_process == NGX_PROCESS_SINGLE) {
        return NGX_OK;
    }

    mcf = ngx_http_cycle_get_module_main_conf(cycle,
                                              ngx_http_error_abuse_module);
    if (mcf == NULL) {
        ngx_http_error_abuse_retire_old_epoch(cycle);
        return NGX_OK;
    }
    pool = mcf->persist_epoch_pool;
    if (pool == NULL) {
        return NGX_ERROR;
    }

    /* The master must not wait on a worker-owned mutex during reload: a
     * dead worker is reaped only after the master leaves this callback.
     * This advance precedes new worker startup.  Writers sharing this zone
     * serialize their final check and rename with each other. */
    mcf->persist_generation =
        ngx_atomic_fetch_add((ngx_atomic_t *) pool->data, 1) + 1;

    return NGX_OK;
}

static void
ngx_http_error_abuse_adopt_persist_epoch(
    ngx_http_error_abuse_main_conf_t *mcf)
{
    ngx_http_error_abuse_persist_epoch_pool = mcf->persist_epoch_pool;
    ngx_http_error_abuse_persist_generation = mcf->persist_generation;
}
#endif

static ngx_int_t
ngx_http_error_abuse_init_zone(ngx_shm_zone_t *shm_zone, void *data)
{
    size_t                         len;
    ngx_http_error_abuse_zone_t   *old;
    ngx_http_error_abuse_zone_t   *zone;

    zone = shm_zone->data;
    old = data;

    if (old != NULL) {
        if (old->key.value.len != zone->key.value.len
            || ngx_strncmp(old->key.value.data, zone->key.value.data,
                           zone->key.value.len)
               != 0)
        {
            ngx_log_error(NGX_LOG_EMERG, shm_zone->shm.log, 0,
                          "error_abuse zone \"%V\" key cannot change "
                          "during reload", &zone->name);
            return NGX_ERROR;
        }

        if (old->threshold != zone->threshold) {
            ngx_log_error(NGX_LOG_EMERG, shm_zone->shm.log, 0,
                          "error_abuse zone \"%V\" threshold cannot change "
                          "during reload", &zone->name);
            return NGX_ERROR;
        }

        zone->sh = old->sh;
        zone->shpool = old->shpool;
        return NGX_OK;
    }

    zone->shpool = (ngx_slab_pool_t *) shm_zone->shm.addr;

    if (shm_zone->shm.exists) {
        zone->sh = zone->shpool->data;
        return NGX_OK;
    }

    zone->sh = ngx_slab_alloc(zone->shpool,
                              sizeof(ngx_http_error_abuse_shctx_t));
    if (zone->sh == NULL) {
        return NGX_ERROR;
    }

    zone->shpool->data = zone->sh;
    /* ngx_slab_alloc() does not zero. */
    ngx_memzero(&zone->sh->stats, sizeof(ngx_http_error_abuse_stats_t));
    ngx_rbtree_init(&zone->sh->rbtree, &zone->sh->sentinel,
                    ngx_http_error_abuse_rbtree_insert);
    ngx_queue_init(&zone->sh->queue);

#if (NGX_TEST_HARNESS)
    /* -1 = no fault armed. ngx_slab_alloc() does not zero, so this must be set
     * explicitly; a zero here would arm the fault on the first allocation of
     * every zone. */
    zone->sh->fault_slab_nth = -1;
    zone->sh->fault_slab_seen = 0;
#endif

    len = sizeof(" in error_abuse zone \"\"") + zone->name.len;
    zone->shpool->log_ctx = ngx_slab_alloc(zone->shpool, len);
    if (zone->shpool->log_ctx == NULL) {
        return NGX_ERROR;
    }

    ngx_sprintf(zone->shpool->log_ctx, " in error_abuse zone \"%V\"%Z",
                &zone->name);

    if (zone->persist.len != 0) {
        return ngx_http_error_abuse_load(zone, shm_zone->shm.log);
    }

    return NGX_OK;
}

/*
 * RA02-EA-12b/12c: the text after "statuses=" or "zone=" is echoed into the
 * error log when it is rejected. A valid status list never contains "=" and
 * a zone name normally does not, so a rejected value that does is most likely
 * a second option joined without a space ("statuses=404,password=...",
 * "zone=testpassword=..."), which may carry a secret. Such a value prints as
 * "<redacted>" as a whole, since the joined option's boundary is unknown;
 * any other rejected value prints unchanged, and nginx's "in file:line"
 * suffix still locates it.
 */
static ngx_str_t *
ngx_http_error_abuse_log_safe_value(ngx_str_t *value)
{
    static ngx_str_t  redacted = ngx_string("<redacted>");

    if (ngx_strlchr(value->data, value->data + value->len, '=') != NULL) {
        return &redacted;
    }

    return value;
}

/*
 * Render the scan core's status-list rejection as a config error. The parse
 * itself lives in ngx_http_error_abuse_scan.c, which cannot log; this keeps the
 * operator-facing text identical to what it emitted before the split, except
 * that a list containing "=" is redacted (RA02-EA-12b).
 */
static ngx_int_t
ngx_http_error_abuse_parse_statuses_conf(ngx_conf_t *cf,
    ngx_http_error_abuse_zone_t *zone, ngx_str_t *value)
{
    ngx_str_t  *safe;

    switch (ngx_http_error_abuse_parse_statuses(value->data, value->len,
                                                zone->statuses))
    {
    case NGX_HTTP_ERROR_ABUSE_STATUSES_OK:
        return NGX_OK;

    case NGX_HTTP_ERROR_ABUSE_STATUSES_EMPTY_ELEMENT:
        safe = ngx_http_error_abuse_log_safe_value(value);
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid error_abuse status list \"%V\" "
                           "(empty element)", safe);
        return NGX_ERROR;

    case NGX_HTTP_ERROR_ABUSE_STATUSES_TRAILING_COMMA:
        safe = ngx_http_error_abuse_log_safe_value(value);
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid error_abuse status list \"%V\" "
                           "(trailing comma)", safe);
        return NGX_ERROR;

    default:
        safe = ngx_http_error_abuse_log_safe_value(value);
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid error_abuse status list \"%V\"", safe);
        return NGX_ERROR;
    }
}

static ngx_http_error_abuse_zone_t *
ngx_http_error_abuse_find_zone(ngx_http_error_abuse_main_conf_t *mcf,
    ngx_str_t *name)
{
    ngx_uint_t                      i;
    ngx_http_error_abuse_zone_t   **zones;

    zones = mcf->zones.elts;
    for (i = 0; i < mcf->zones.nelts; i++) {
        if (zones[i]->name.len == name->len
            && ngx_strncmp(zones[i]->name.data, name->data, name->len) == 0)
        {
            return zones[i];
        }
    }

    return NULL;
}

/* CQ-3: parse a positive duration (seconds) with the overflow cap, shared by
 * the interval/block/inactive options. */
static ngx_int_t
ngx_http_error_abuse_parse_seconds(u_char *data, size_t len, time_t *out)
{
    ngx_str_t   s;
    ngx_msec_t  t;

    s.len = len;
    s.data = data;
    t = ngx_parse_time(&s, 1);
    if (t == (ngx_msec_t) NGX_ERROR || t == 0
        || t > NGX_HTTP_ERROR_ABUSE_MAX_SECONDS)
    {
        return NGX_ERROR;
    }
    *out = (time_t) t;
    return NGX_OK;
}

/* These buffers belong to one configuration pool, including on parse failure.
 * Register immutable allocation bounds before storing any secret bytes; the
 * public ngx_str_t length may still be zero after a partial hex decode. Pool
 * cleanups run before pool storage is freed, after exit_process persistence.
 * Old workers retain their own copies across a master reload until they exit.
 * nginx parser/config-dump and hiredis/OpenSSL copies are outside this owner.
 */
static void
ngx_http_error_abuse_secret_cleanup(void *data)
{
    ngx_str_t  *secret = data;

    ngx_explicit_memzero(secret->data, secret->len);
}

/* Returns pool-owned bytes; callers must not free or wipe them while in use. */
static u_char *
ngx_http_error_abuse_secret_alloc(ngx_pool_t *pool, size_t len)
{
    ngx_pool_cleanup_t  *cln;
    ngx_str_t           *secret;

    cln = ngx_pool_cleanup_add(pool, sizeof(ngx_str_t));
    if (cln == NULL) {
        return NULL;
    }

    secret = cln->data;
    secret->data = ngx_pnalloc(pool, len);
    if (secret->data == NULL) {
        return NULL;
    }
    secret->len = len;
    cln->handler = ngx_http_error_abuse_secret_cleanup;

    return secret->data;
}

/*
 * Known non-secret options of each directive. Only a token whose name exactly
 * matches one of these (the spelling the parser itself accepted) may have its
 * value echoed by ngx_http_error_abuse_log_safe_param(). persist_secret=,
 * password= and user= are deliberately absent, and so are zone redis= (only
 * "on"/"off" is valid, so a rejected value may be a pasted Redis URL with
 * credentials) and redis host= (reported without its value by the parser).
 */
static ngx_str_t  ngx_http_error_abuse_zone_public_params[] = {
    ngx_string("zone"),
    ngx_string("key"),
    ngx_string("statuses"),
    ngx_string("interval"),
    ngx_string("threshold"),
    ngx_string("block"),
    ngx_string("inactive"),
    ngx_string("persist"),
    ngx_string("persist_interval"),
    ngx_string("on_full"),
    ngx_null_string
};

static ngx_str_t  ngx_http_error_abuse_enable_public_params[] = {
    ngx_string("zone"),
    ngx_string("status"),
    ngx_string("dry_run"),
    ngx_string("log_level"),
    ngx_null_string
};

static ngx_str_t  ngx_http_error_abuse_redis_public_params[] = {
    ngx_string("port"),
    ngx_string("prefix"),
    ngx_string("timeout"),
    ngx_string("db"),
    ngx_null_string
};

#define NGX_HTTP_ERROR_ABUSE_LOG_PARAM_NAME_MAX  32

/*
 * F-4, RA02-EA-12: invalid and duplicate error_abuse_zone, error_abuse and
 * error_abuse_redis parameters are echoed into the error log. A parameter
 * may carry secret material (persist_secret=, password=), including when its
 * name is misspelled, differently cased or given to the wrong directive, so
 * the echo follows an allowlist rather than a list of known secrets:
 *
 *   - a "name=value" token whose name exactly matches one of the directive's
 *     known non-secret options (public_names) and whose value contains no
 *     further "=" is returned unchanged, so "threshold=0" or "on_full=maybe"
 *     still print in full;
 *   - any other "name=value" token returns "name=<redacted>": known secrets,
 *     every unknown name ("passwd=", "persist_secrt=") and an allowlisted
 *     name whose value contains another "=", which may be a second option
 *     joined without a space ("port=6390password=...");
 *   - the name itself is kept only when it looks like an option name,
 *     1..32 bytes of [a-z0-9_] starting with [a-z]. A token without "=",
 *     with an empty, over-long or upper/mixed-case name ("PASSWORD=",
 *     "Persist_Secret="), or with any other byte before the first "="
 *     becomes "<redacted>" as a whole, so a bare secret is never printed.
 *     A "="-padded base64 value prints only the
 *     part before its first "=", and only if that part itself passes the
 *     name check (all lowercase, at most 32 bytes); mixed-case random
 *     base64 practically never does. nginx's "in file:line" suffix still
 *     locates the offending parameter.
 */
static ngx_str_t
ngx_http_error_abuse_log_safe_param(ngx_conf_t *cf, ngx_str_t *param,
    ngx_str_t *public_names)
{
    u_char      c, *eq, *p;
    size_t      i, len;
    ngx_str_t   safe, *name;

    static ngx_str_t  redacted = ngx_string("<redacted>");

    eq = ngx_strlchr(param->data, param->data + param->len, '=');
    if (eq == NULL) {
        return redacted;
    }

    len = (size_t) (eq - param->data);
    if (len == 0 || len > NGX_HTTP_ERROR_ABUSE_LOG_PARAM_NAME_MAX) {
        return redacted;
    }

    for (i = 0; i < len; i++) {
        c = param->data[i];
        if (!((c >= 'a' && c <= 'z')
              || (i != 0 && ((c >= '0' && c <= '9') || c == '_'))))
        {
            return redacted;
        }
    }

    for (name = public_names; name->len != 0; name++) {
        if (name->len == len && ngx_strncmp(name->data, param->data, len) == 0
            && ngx_strlchr(eq + 1, param->data + param->len, '=') == NULL)
        {
            return *param;
        }
    }

    safe.len = len + sizeof("=<redacted>") - 1;
    safe.data = ngx_pnalloc(cf->pool, safe.len);
    if (safe.data == NULL) {
        return redacted;
    }

    p = ngx_cpymem(safe.data, param->data, len);
    ngx_memcpy(p, "=<redacted>", sizeof("=<redacted>") - 1);

    return safe;
}

#if !(NGX_WIN32)
/* The writer replaces a directory entry, not an inode. Resolve the existing
 * parent once, keeping distinct hardlink names as distinct save destinations.
 * Do not resolve a final symlink: restore deliberately refuses to follow it. */
static ngx_int_t
ngx_http_error_abuse_persist_path(ngx_conf_t *cf, ngx_str_t *path)
{
    u_char           *leaf, *p;
    u_char            first;
    u_char            parent[NGX_MAX_PATH];
    size_t            len, leaf_len;
    ngx_err_t         err;
    ngx_file_info_t   fi;

    leaf = path->data + path->len;
    while (leaf > path->data && leaf[-1] != '/') {
        leaf--;
    }
    leaf_len = path->data + path->len - leaf;
    if (leaf == path->data || leaf_len == 0
        || (leaf_len == 1 && leaf[0] == '.')
        || (leaf_len == 2 && leaf[0] == '.' && leaf[1] == '.'))
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid error_abuse persistence filename");
        return NGX_ERROR;
    }

    /* A prior cycle may still hold this inode.  Reserving the suffix for all
     * persistence paths also covers reloads where the other zone is gone. */
    if (leaf_len >= sizeof(".eab-publish") - 1
        && ngx_strncasecmp(leaf + leaf_len - (sizeof(".eab-publish") - 1),
                           (u_char *) ".eab-publish",
                           sizeof(".eab-publish") - 1) == 0)
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "error_abuse persistence filename overlaps a "
                           "publication lease");
        return NGX_ERROR;
    }

    /* Keep the slash so the root directory is also a valid parent. */
    p = leaf;
    first = *p;
    err = 0;
    *p = '\0';
    if (ngx_realpath(path->data, parent) == NULL) {
        err = ngx_errno;
    }
    *p = first;
    if (err != 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, err,
                           "cannot resolve error_abuse persistence parent");
        return NGX_ERROR;
    }

    len = ngx_strlen(parent);
    p = ngx_pnalloc(cf->pool, len + 1 + leaf_len + 1);
    if (p == NULL) {
        return NGX_ERROR;
    }
    path->data = p;
    p = ngx_cpymem(p, parent, len);
    if (p[-1] != '/') {
        *p++ = '/';
    }
    p = ngx_cpymem(p, leaf, leaf_len);
    *p = '\0';
    path->len = p - path->data;

    if (ngx_link_info(path->data, &fi) == NGX_FILE_ERROR) {
        err = ngx_errno;
        if (err == NGX_ENOENT) {
            return NGX_OK;
        }
        ngx_conf_log_error(NGX_LOG_EMERG, cf, err,
                           "cannot inspect error_abuse persistence file");
        return NGX_ERROR;
    }
    if (!ngx_is_file(&fi)) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "error_abuse persistence file must be regular "
                           "and not a symlink");
        return NGX_ERROR;
    }

    return NGX_OK;
}
#endif

static char *
ngx_http_error_abuse_zone(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    u_char                            *p;
    size_t                             size;
    ssize_t                            parsed_size;
    ngx_str_t                         *value, name, key, statuses, persist;
    ngx_int_t                          n;
    ngx_uint_t                         i;
    ngx_msec_t                         parsed_time;
    ngx_uint_t                         seen;
    ngx_http_compile_complex_value_t   ccv;
    ngx_http_error_abuse_zone_t       *zone, **slot;
    ngx_http_error_abuse_main_conf_t  *mcf;

    enum {
        NGX_HTTP_ERROR_ABUSE_SEEN_ZONE = 1 << 0,
        NGX_HTTP_ERROR_ABUSE_SEEN_KEY = 1 << 1,
        NGX_HTTP_ERROR_ABUSE_SEEN_STATUSES = 1 << 2,
        NGX_HTTP_ERROR_ABUSE_SEEN_INTERVAL = 1 << 3,
        NGX_HTTP_ERROR_ABUSE_SEEN_THRESHOLD = 1 << 4,
        NGX_HTTP_ERROR_ABUSE_SEEN_BLOCK = 1 << 5,
        NGX_HTTP_ERROR_ABUSE_SEEN_INACTIVE = 1 << 6,
        NGX_HTTP_ERROR_ABUSE_SEEN_PERSIST = 1 << 7,
        NGX_HTTP_ERROR_ABUSE_SEEN_PERSIST_INTERVAL = 1 << 8,
        NGX_HTTP_ERROR_ABUSE_SEEN_REDIS = 1 << 9,
        NGX_HTTP_ERROR_ABUSE_SEEN_PERSIST_SECRET = 1 << 10,
        NGX_HTTP_ERROR_ABUSE_SEEN_ON_FULL = 1 << 11
    };

    mcf = conf;
    value = cf->args->elts;
    size = 0;
    seen = 0;
    key.len = 0;
    statuses.len = 0;
    persist.len = 0;
    persist.data = NULL;

    zone = ngx_pcalloc(cf->pool, sizeof(ngx_http_error_abuse_zone_t));
    if (zone == NULL) {
        return NGX_CONF_ERROR;
    }

    for (i = 1; i < cf->args->nelts; i++) {
        if (ngx_strncmp(value[i].data, "zone=", 5) == 0) {
            if (seen & NGX_HTTP_ERROR_ABUSE_SEEN_ZONE) {
                goto duplicate;
            }
            seen |= NGX_HTTP_ERROR_ABUSE_SEEN_ZONE;

            name.data = value[i].data + 5;
            p = (u_char *) ngx_strchr(name.data, ':');
            if (p == NULL) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "error_abuse zone requires name:size");
                return NGX_CONF_ERROR;
            }

            name.len = p - name.data;
            parsed_size = ngx_parse_size(&(ngx_str_t) {
                (size_t) (value[i].data + value[i].len - p - 1), p + 1
            });
            if (parsed_size == NGX_ERROR) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "error_abuse zone has invalid size");
                return NGX_CONF_ERROR;
            }
            if (parsed_size < (ssize_t) (8 * ngx_pagesize)) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "error_abuse zone is too small");
                return NGX_CONF_ERROR;
            }
            size = (size_t) parsed_size;
            zone->name = name;

        } else if (ngx_strncmp(value[i].data, "key=", 4) == 0) {
            if (seen & NGX_HTTP_ERROR_ABUSE_SEEN_KEY) {
                goto duplicate;
            }
            seen |= NGX_HTTP_ERROR_ABUSE_SEEN_KEY;
            key.data = value[i].data + 4;
            key.len = value[i].len - 4;
            if (key.len == 0) {
                goto invalid;
            }

        } else if (ngx_strncmp(value[i].data, "statuses=", 9) == 0) {
            if (seen & NGX_HTTP_ERROR_ABUSE_SEEN_STATUSES) {
                goto duplicate;
            }
            seen |= NGX_HTTP_ERROR_ABUSE_SEEN_STATUSES;
            statuses.data = value[i].data + 9;
            statuses.len = value[i].len - 9;
            if (statuses.len == 0) {
                goto invalid;
            }

        } else if (ngx_strncmp(value[i].data, "interval=", 9) == 0) {
            if (seen & NGX_HTTP_ERROR_ABUSE_SEEN_INTERVAL) {
                goto duplicate;
            }
            seen |= NGX_HTTP_ERROR_ABUSE_SEEN_INTERVAL;
            if (ngx_http_error_abuse_parse_seconds(value[i].data + 9,
                    value[i].len - 9, &zone->interval) != NGX_OK)
            {
                goto invalid;
            }

        } else if (ngx_strncmp(value[i].data, "threshold=", 10) == 0) {
            if (seen & NGX_HTTP_ERROR_ABUSE_SEEN_THRESHOLD) {
                goto duplicate;
            }
            seen |= NGX_HTTP_ERROR_ABUSE_SEEN_THRESHOLD;
            n = ngx_atoi(value[i].data + 10, value[i].len - 10);
            if (n < 1 || n > NGX_HTTP_ERROR_ABUSE_MAX_THRESHOLD) {
                goto invalid;
            }
            zone->threshold = (ngx_uint_t) n;

        } else if (ngx_strncmp(value[i].data, "block=", 6) == 0) {
            if (seen & NGX_HTTP_ERROR_ABUSE_SEEN_BLOCK) {
                goto duplicate;
            }
            seen |= NGX_HTTP_ERROR_ABUSE_SEEN_BLOCK;
            if (ngx_http_error_abuse_parse_seconds(value[i].data + 6,
                    value[i].len - 6, &zone->block) != NGX_OK)
            {
                goto invalid;
            }

        } else if (ngx_strncmp(value[i].data, "inactive=", 9) == 0) {
            if (seen & NGX_HTTP_ERROR_ABUSE_SEEN_INACTIVE) {
                goto duplicate;
            }
            seen |= NGX_HTTP_ERROR_ABUSE_SEEN_INACTIVE;
            if (ngx_http_error_abuse_parse_seconds(value[i].data + 9,
                    value[i].len - 9, &zone->inactive) != NGX_OK)
            {
                goto invalid;
            }

        } else if (ngx_strncmp(value[i].data, "persist=", 8) == 0) {
            if (seen & NGX_HTTP_ERROR_ABUSE_SEEN_PERSIST) {
                goto duplicate;
            }
            seen |= NGX_HTTP_ERROR_ABUSE_SEEN_PERSIST;
            persist.data = value[i].data + 8;
            persist.len = value[i].len - 8;
            if (persist.len == 0) {
                goto invalid;
            }

        } else if (ngx_strncmp(value[i].data, "persist_interval=", 17) == 0) {
            if (seen & NGX_HTTP_ERROR_ABUSE_SEEN_PERSIST_INTERVAL) {
                goto duplicate;
            }
            seen |= NGX_HTTP_ERROR_ABUSE_SEEN_PERSIST_INTERVAL;
            ngx_str_t s = { value[i].len - 17, value[i].data + 17 };
            parsed_time = ngx_parse_time(&s, 0);
            if (parsed_time == (ngx_msec_t) NGX_ERROR || parsed_time < 100) {
                goto invalid;
            }
            zone->persist_interval = parsed_time;

        } else if (ngx_strncmp(value[i].data, "persist_secret=", 15) == 0) {
            u_char     *hexp;
            size_t      hexlen, keylen, b;

            if (seen & NGX_HTTP_ERROR_ABUSE_SEEN_PERSIST_SECRET) {
                goto duplicate;
            }
            seen |= NGX_HTTP_ERROR_ABUSE_SEEN_PERSIST_SECRET;
            hexp = value[i].data + 15;
            hexlen = value[i].len - 15;
            /* SEC-5: even-length hex string -> raw HMAC key bytes. */
            if (hexlen == 0 || (hexlen & 1)) {
                goto invalid;
            }
            keylen = hexlen / 2;
            /* F-5: enforce minimum HMAC key size before allocation */
            if (keylen < NGX_HTTP_ERROR_ABUSE_MIN_PERSIST_SECRET_BYTES) {
                ngx_int_t   min_bytes;

                min_bytes = NGX_HTTP_ERROR_ABUSE_MIN_PERSIST_SECRET_BYTES;
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "persist_secret: min %d bytes (%d hex "
                                   "chars); got %uz bytes", min_bytes,
                                   min_bytes * 2, keylen);
                return NGX_CONF_ERROR;
            }
            zone->persist_secret.data =
                ngx_http_error_abuse_secret_alloc(cf->pool, keylen);
            if (zone->persist_secret.data == NULL) {
                return NGX_CONF_ERROR;
            }
            for (b = 0; b < keylen; b++) {
                ngx_int_t hi = ngx_hextoi(hexp + b * 2, 1);
                ngx_int_t lo = ngx_hextoi(hexp + b * 2 + 1, 1);
                if (hi == NGX_ERROR || lo == NGX_ERROR) {
                    goto invalid;
                }
                zone->persist_secret.data[b] = (u_char) ((hi << 4) | lo);
            }
            zone->persist_secret.len = keylen;

        } else if (ngx_strncmp(value[i].data, "redis=", 6) == 0) {
            if (seen & NGX_HTTP_ERROR_ABUSE_SEEN_REDIS) {
                goto duplicate;
            }
            seen |= NGX_HTTP_ERROR_ABUSE_SEEN_REDIS;
            ngx_str_t s = { value[i].len - 6, value[i].data + 6 };
            if (s.len == 2
                && ngx_strcasecmp(s.data, (u_char *) "on") == 0)
            {
                zone->redis = 1;
            } else if (s.len == 3
                       && ngx_strcasecmp(s.data, (u_char *) "off") == 0)
            {
                zone->redis = 0;
            } else {
                goto invalid;
            }

        } else if (ngx_strncmp(value[i].data, "on_full=", 8) == 0) {
            if (seen & NGX_HTTP_ERROR_ABUSE_SEEN_ON_FULL) {
                goto duplicate;
            }
            seen |= NGX_HTTP_ERROR_ABUSE_SEEN_ON_FULL;
            ngx_str_t s = { value[i].len - 8, value[i].data + 8 };
            if (s.len == 5
                && ngx_strncmp(s.data, (u_char *) "allow", 5) == 0)
            {
                zone->on_full_reject = 0;
            } else if (s.len == 6
                       && ngx_strncmp(s.data, (u_char *) "reject", 6) == 0)
            {
                zone->on_full_reject = 1;
            } else {
                goto invalid;
            }

        } else {
            goto invalid;
        }
    }

    if (zone->name.len == 0 || size == 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "error_abuse_zone requires zone=name:size");
        return NGX_CONF_ERROR;
    }

    if (key.len == 0) {
        ngx_str_set(&key, NGX_HTTP_ERROR_ABUSE_DEFAULT_KEY);
    }
    if (statuses.len == 0) {
        ngx_str_set(&statuses, NGX_HTTP_ERROR_ABUSE_DEFAULT_STATUSES);
    }
    if (zone->interval == 0) {
        zone->interval = NGX_HTTP_ERROR_ABUSE_DEFAULT_INTERVAL;
    }
    if (zone->threshold == 0) {
        zone->threshold = NGX_HTTP_ERROR_ABUSE_DEFAULT_THRESHOLD;
    }
    if (zone->block == 0) {
        zone->block = NGX_HTTP_ERROR_ABUSE_DEFAULT_BLOCK;
    }

    if (ngx_http_error_abuse_find_zone(mcf, &zone->name) != NULL) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "duplicate error_abuse zone \"%V\"", &zone->name);
        return NGX_CONF_ERROR;
    }

    if (zone->inactive == 0) {
        zone->inactive = 3600;
        if (zone->inactive < zone->interval) {
            zone->inactive = zone->interval;
        }
        if (zone->inactive < zone->block) {
            zone->inactive = zone->block;
        }
    } else if (zone->inactive < zone->interval
               || zone->inactive < zone->block)
    {
        /* COR-3: an explicit inactive shorter than the sliding window or the
         * block deadline would evict live event sets early (locally and via
         * Redis PEXPIRE), silently weakening enforcement. Reject it. */
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "error_abuse_zone \"%V\" inactive must be >= "
                           "interval and >= block", &zone->name);
        return NGX_CONF_ERROR;
    }

    if (ngx_http_error_abuse_parse_statuses_conf(cf, zone, &statuses)
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    ngx_memzero(&ccv, sizeof(ngx_http_compile_complex_value_t));
    ccv.cf = cf;
    ccv.value = &key;
    ccv.complex_value = &zone->key;

    if (ngx_http_compile_complex_value(&ccv) != NGX_OK) {
        return NGX_CONF_ERROR;
    }

    if (persist.len != 0) {
        zone->persist.data = ngx_pnalloc(cf->pool, persist.len + 1);
        if (zone->persist.data == NULL) {
            return NGX_CONF_ERROR;
        }
        ngx_memcpy(zone->persist.data, persist.data, persist.len);
        zone->persist.data[persist.len] = '\0';
        zone->persist.len = persist.len;

        if (ngx_conf_full_name(cf->cycle, &zone->persist, 0) != NGX_OK) {
            return NGX_CONF_ERROR;
        }
#if !(NGX_WIN32)
        if (ngx_http_error_abuse_persist_path(cf, &zone->persist) != NGX_OK) {
            return NGX_CONF_ERROR;
        }
#endif

        {
            ngx_http_error_abuse_zone_t  **zones;

            zones = mcf->zones.elts;
            for (i = 0; i < mcf->zones.nelts; i++) {
                if (zones[i]->persist.len == zone->persist.len
                    && ngx_strncmp(zones[i]->persist.data,
                                   zone->persist.data,
                                   zone->persist.len)
                       == 0)
                {
                    ngx_conf_log_error(
                        NGX_LOG_EMERG, cf, 0,
                        "error_abuse zones \"%V\" and \"%V\" use the same "
                        "persistence file \"%V\"",
                        &zones[i]->name, &zone->name, &zone->persist);
                    return NGX_CONF_ERROR;
                }
            }
        }

        if (zone->persist_interval == 0) {
            zone->persist_interval = 5000;
        }
    } else if (zone->persist_interval != 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "persist_interval requires persist");
        return NGX_CONF_ERROR;
    } else if (zone->persist_secret.len != 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "persist_secret requires persist");
        return NGX_CONF_ERROR;
    }

    if (ngx_strlchr(zone->name.data, zone->name.data + zone->name.len, '{')
        != NULL
        || ngx_strlchr(zone->name.data, zone->name.data + zone->name.len, '}')
           != NULL)
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "error_abuse zone name may not contain braces");
        return NGX_CONF_ERROR;
    }

    zone->shm_zone = ngx_shared_memory_add(cf, &zone->name, size,
                                           &ngx_http_error_abuse_module);
    if (zone->shm_zone == NULL) {
        return NGX_CONF_ERROR;
    }

    if (zone->shm_zone->data != NULL) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "shared memory zone \"%V\" is already used",
                           &zone->name);
        return NGX_CONF_ERROR;
    }

    zone->shm_zone->init = ngx_http_error_abuse_init_zone;
    zone->shm_zone->data = zone;

    slot = ngx_array_push(&mcf->zones);
    if (slot == NULL) {
        return NGX_CONF_ERROR;
    }
    *slot = zone;

    return NGX_CONF_OK;

invalid:
    {
        ngx_str_t safe = ngx_http_error_abuse_log_safe_param(cf, &value[i],
                             ngx_http_error_abuse_zone_public_params);
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid error_abuse_zone parameter \"%V\"",
                           &safe);
    }
    return NGX_CONF_ERROR;

duplicate:
    {
        ngx_str_t safe = ngx_http_error_abuse_log_safe_param(cf, &value[i],
                             ngx_http_error_abuse_zone_public_params);
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "duplicate error_abuse_zone parameter \"%V\"",
                           &safe);
    }
    return NGX_CONF_ERROR;
}

static char *
ngx_http_error_abuse_enable(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_str_t                         *value, name;
    ngx_int_t                          status;
    ngx_uint_t                         i, seen;
    ngx_http_error_abuse_loc_conf_t   *lcf;
    ngx_http_error_abuse_main_conf_t  *mcf;

    enum {
        NGX_HTTP_ERROR_ABUSE_ENABLE_SEEN_ZONE = 1 << 0,
        NGX_HTTP_ERROR_ABUSE_ENABLE_SEEN_STATUS = 1 << 1,
        NGX_HTTP_ERROR_ABUSE_ENABLE_SEEN_DRY_RUN = 1 << 2,
        NGX_HTTP_ERROR_ABUSE_ENABLE_SEEN_LOG_LEVEL = 1 << 3
    };

    lcf = conf;
    value = cf->args->elts;
    seen = 0;

    /* COR-6: reject same-level duplicates before the special "off" branch so
     * ordering is irrelevant; "error_abuse off; error_abuse zone=x;" and the
     * reverse both fail, as do repeated "off" directives. */
    if (lcf->enabled != NGX_CONF_UNSET) {
        return "is duplicate";
    }

    if (cf->args->nelts == 2
        && value[1].len == 3
        && ngx_strncmp(value[1].data, "off", 3) == 0)
    {
        lcf->enabled = 0;
        lcf->zone = NULL;
        return NGX_CONF_OK;
    }

    mcf = ngx_http_conf_get_module_main_conf(cf,
                                             ngx_http_error_abuse_module);
    lcf->enabled = 1;

    for (i = 1; i < cf->args->nelts; i++) {
        if (ngx_strncmp(value[i].data, "zone=", 5) == 0) {
            if (seen & NGX_HTTP_ERROR_ABUSE_ENABLE_SEEN_ZONE) {
                goto duplicate;
            }
            seen |= NGX_HTTP_ERROR_ABUSE_ENABLE_SEEN_ZONE;
            name.data = value[i].data + 5;
            name.len = value[i].len - 5;
            lcf->zone = ngx_http_error_abuse_find_zone(mcf, &name);
            if (lcf->zone == NULL) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "unknown error_abuse zone \"%V\"",
                                   ngx_http_error_abuse_log_safe_value(&name));
                return NGX_CONF_ERROR;
            }

        } else if (ngx_strncmp(value[i].data, "status=", 7) == 0) {
            if (seen & NGX_HTTP_ERROR_ABUSE_ENABLE_SEEN_STATUS) {
                goto duplicate;
            }
            seen |= NGX_HTTP_ERROR_ABUSE_ENABLE_SEEN_STATUS;
            status = ngx_atoi(value[i].data + 7, value[i].len - 7);
            if (status < 400 || status > 599) {
                goto invalid;
            }
            lcf->reject_status = (ngx_uint_t) status;

        } else if (ngx_strncmp(value[i].data, "dry_run=", 8) == 0) {
            if (seen & NGX_HTTP_ERROR_ABUSE_ENABLE_SEEN_DRY_RUN) {
                goto duplicate;
            }
            seen |= NGX_HTTP_ERROR_ABUSE_ENABLE_SEEN_DRY_RUN;
            if (value[i].len == 10
                && ngx_strncmp(value[i].data + 8, "on", 2) == 0)
            {
                lcf->dry_run = 1;
            } else if (value[i].len == 11
                       && ngx_strncmp(value[i].data + 8, "off", 3) == 0)
            {
                lcf->dry_run = 0;
            } else {
                goto invalid;
            }

        } else if (ngx_strncmp(value[i].data, "log_level=", 10) == 0) {
            ngx_uint_t log_level;

            if (seen & NGX_HTTP_ERROR_ABUSE_ENABLE_SEEN_LOG_LEVEL) {
                goto duplicate;
            }
            seen |= NGX_HTTP_ERROR_ABUSE_ENABLE_SEEN_LOG_LEVEL;

            for (log_level = 0;
                 ngx_http_error_abuse_log_levels[log_level].name.len != 0;
                 log_level++)
            {
                if (value[i].len - 10
                    == ngx_http_error_abuse_log_levels[log_level].name.len
                    && ngx_strncmp(value[i].data + 10,
                       ngx_http_error_abuse_log_levels[log_level].name.data,
                       value[i].len - 10) == 0)
                {
                    lcf->log_level =
                        ngx_http_error_abuse_log_levels[log_level].value;
                    break;
                }
            }
            if (ngx_http_error_abuse_log_levels[log_level].name.len == 0) {
                goto invalid;
            }

        } else {
            goto invalid;
        }
    }

    if (lcf->zone == NULL) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "error_abuse requires zone=name");
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;

invalid:
    {
        ngx_str_t safe = ngx_http_error_abuse_log_safe_param(cf, &value[i],
                             ngx_http_error_abuse_enable_public_params);
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid error_abuse parameter \"%V\"", &safe);
    }
    return NGX_CONF_ERROR;

duplicate:
    {
        ngx_str_t safe = ngx_http_error_abuse_log_safe_param(cf, &value[i],
                             ngx_http_error_abuse_enable_public_params);
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "duplicate error_abuse parameter \"%V\"", &safe);
    }
    return NGX_CONF_ERROR;
}

/* host= is an address only; port= is the sole source of the TCP port.
 * Validate before resolution so syntax errors cannot enter the DNS fallback
 * or expose URL credentials in its warning. TLS schemes are stripped first. */
static ngx_int_t
ngx_http_error_abuse_redis_host_valid(ngx_str_t *host)
{
    size_t      i, len, label;
    u_char      c;
#if (NGX_HAVE_INET6)
    u_char      address[16], *p;
    size_t      n;
#endif

    len = host->len;
    if (len == 0) {
        return NGX_ERROR;
    }

    if (host->data[0] == '[') {
#if (NGX_HAVE_INET6)
        if (len > 2 && host->data[len - 1] == ']') {
            /* ngx_inet6_addr() skips one leading colon and tolerates a
             * single trailing one, so "[:0:0:0:0:0:0:0:1]" or "[1::2:]"
             * would parse; only a "::" may start or end the address. */
            p = host->data + 1;
            n = len - 2;
            if ((p[0] == ':' && (n < 2 || p[1] != ':'))
                || (p[n - 1] == ':' && (n < 2 || p[n - 2] != ':')))
            {
                return NGX_ERROR;
            }
            /* ngx_inet_addr() reads an empty dotted octet as zero, so
             * "[::ffff:127..0.1]" would parse; each dot needs digits on
             * both sides. */
            for (i = 0; i < n; i++) {
                if (p[i] == '.'
                    && (i == 0 || i + 1 == n
                        || p[i - 1] < '0' || p[i - 1] > '9'
                        || p[i + 1] < '0' || p[i + 1] > '9'))
                {
                    return NGX_ERROR;
                }
            }
            return ngx_inet6_addr(p, n, address);
        }
#endif
        return NGX_ERROR;
    }

    /* DNS labels use ASCII letters, digits and interior hyphens. Keep an
     * optional final root dot; reject ports, URLs, userinfo and scoped IPs. */
    if (host->data[len - 1] == '.') {
        len--;
    }
    if (len == 0 || len > 253) {
        return NGX_ERROR;
    }

    label = 0;
    for (i = 0; i < len; i++) {
        c = host->data[i];
        if (c == '.') {
            if (label == 0 || host->data[i - 1] == '-') {
                return NGX_ERROR;
            }
            label = 0;
            continue;
        }
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
              || (c >= '0' && c <= '9') || (c == '-' && label != 0)))
        {
            return NGX_ERROR;
        }
        if (++label > 63) {
            return NGX_ERROR;
        }
    }

    return (label != 0 && host->data[len - 1] != '-') ? NGX_OK : NGX_ERROR;
}

static char *
ngx_http_error_abuse_redis(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_int_t                         n, db;
    ngx_uint_t                        i, seen, tls;
    ngx_msec_t                        timeout;
    ngx_str_t                        *value, host, prefix, user, password;
    ngx_http_error_abuse_main_conf_t *mcf;

    enum {
        NGX_HTTP_ERROR_ABUSE_REDIS_SEEN_HOST = 1 << 0,
        NGX_HTTP_ERROR_ABUSE_REDIS_SEEN_PORT = 1 << 1,
        NGX_HTTP_ERROR_ABUSE_REDIS_SEEN_PREFIX = 1 << 2,
        NGX_HTTP_ERROR_ABUSE_REDIS_SEEN_TIMEOUT = 1 << 3,
        NGX_HTTP_ERROR_ABUSE_REDIS_SEEN_USER = 1 << 4,
        NGX_HTTP_ERROR_ABUSE_REDIS_SEEN_PASSWORD = 1 << 5,
        NGX_HTTP_ERROR_ABUSE_REDIS_SEEN_DB = 1 << 6
    };

    mcf = conf;
    if (mcf->redis.configured) {
        return "is duplicate";
    }

    value = cf->args->elts;
    host.data = NULL;
    host.len = 0;
    ngx_str_set(&prefix, "ea_");
    user.data = NULL;
    user.len = 0;
    password.data = NULL;
    password.len = 0;
    db = 0;
    tls = 0;
    timeout = 100;
    seen = 0;

    for (i = 1; i < cf->args->nelts; i++) {
        if (ngx_strncmp(value[i].data, "host=", 5) == 0) {
            if (seen & NGX_HTTP_ERROR_ABUSE_REDIS_SEEN_HOST) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                    "duplicate error_abuse_redis parameter host");
                return NGX_CONF_ERROR;
            }
            seen |= NGX_HTTP_ERROR_ABUSE_REDIS_SEEN_HOST;
            host.data = value[i].data + 5;
            host.len = value[i].len - 5;
            /* optional tls:// (or rediss://) scheme enables TLS transport */
            if (host.len >= 6
                && ngx_strncmp(host.data, "tls://", 6) == 0)
            {
                tls = 1;
                host.data += 6;
                host.len -= 6;
            } else if (host.len >= 9
                       && ngx_strncmp(host.data, "rediss://", 9) == 0)
            {
                tls = 1;
                host.data += 9;
                host.len -= 9;
            }
            if (ngx_http_error_abuse_redis_host_valid(&host) != NGX_OK) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                    "invalid error_abuse_redis parameter host; use a DNS "
                    "name, IPv4 or bracketed IPv6 address and a separate "
                    "port=");
                return NGX_CONF_ERROR;
            }
        } else if (ngx_strncmp(value[i].data, "port=", 5) == 0) {
            if (seen & NGX_HTTP_ERROR_ABUSE_REDIS_SEEN_PORT) {
                goto duplicate;
            }
            seen |= NGX_HTTP_ERROR_ABUSE_REDIS_SEEN_PORT;
            n = ngx_atoi(value[i].data + 5, value[i].len - 5);
            if (n < 1 || n > 65535) {
                goto invalid;
            }
            mcf->redis.port = (in_port_t) n;
        } else if (ngx_strncmp(value[i].data, "prefix=", 7) == 0) {
            if (seen & NGX_HTTP_ERROR_ABUSE_REDIS_SEEN_PREFIX) {
                goto duplicate;
            }
            seen |= NGX_HTTP_ERROR_ABUSE_REDIS_SEEN_PREFIX;
            prefix.data = value[i].data + 7;
            prefix.len = value[i].len - 7;
            if (prefix.len == 0
                || ngx_strlchr(prefix.data, prefix.data + prefix.len, '{')
                   != NULL
                || ngx_strlchr(prefix.data, prefix.data + prefix.len, '}')
                   != NULL)
            {
                goto invalid;
            }
        } else if (ngx_strncmp(value[i].data, "timeout=", 8) == 0) {
            ngx_str_t s;

            if (seen & NGX_HTTP_ERROR_ABUSE_REDIS_SEEN_TIMEOUT) {
                goto duplicate;
            }
            seen |= NGX_HTTP_ERROR_ABUSE_REDIS_SEEN_TIMEOUT;
            s.data = value[i].data + 8;
            s.len = value[i].len - 8;
            timeout = ngx_parse_time(&s, 0);
            if (timeout == (ngx_msec_t) NGX_ERROR || timeout == 0) {
                goto invalid;
            }
        } else if (ngx_strncmp(value[i].data, "user=", 5) == 0) {
            if (seen & NGX_HTTP_ERROR_ABUSE_REDIS_SEEN_USER) {
                goto duplicate;
            }
            seen |= NGX_HTTP_ERROR_ABUSE_REDIS_SEEN_USER;
            user.data = value[i].data + 5;
            user.len = value[i].len - 5;
            if (user.len == 0) {
                goto invalid;
            }
        } else if (ngx_strncmp(value[i].data, "password=", 9) == 0) {
            if (seen & NGX_HTTP_ERROR_ABUSE_REDIS_SEEN_PASSWORD) {
                goto duplicate;
            }
            seen |= NGX_HTTP_ERROR_ABUSE_REDIS_SEEN_PASSWORD;
            password.data = value[i].data + 9;
            password.len = value[i].len - 9;
            if (password.len == 0) {
                goto invalid;
            }
        } else if (ngx_strncmp(value[i].data, "db=", 3) == 0) {
            if (seen & NGX_HTTP_ERROR_ABUSE_REDIS_SEEN_DB) {
                goto duplicate;
            }
            seen |= NGX_HTTP_ERROR_ABUSE_REDIS_SEEN_DB;
            db = ngx_atoi(value[i].data + 3, value[i].len - 3);
            if (db < 0 || db > 65535) {
                goto invalid;
            }
        } else {
            goto invalid;
        }
    }

    if (host.len == 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "error_abuse_redis requires host");
        return NGX_CONF_ERROR;
    }

    /* a username only makes sense with a password (Redis 6 ACL AUTH) */
    if (user.len != 0 && password.len == 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "error_abuse_redis user= requires password=");
        return NGX_CONF_ERROR;
    }

    /* Resolve the host to a numeric address at config time. redisAsyncConnect
     * otherwise calls getaddrinfo() synchronously inside the worker event
     * loop on every (re)connect; a slow or hung resolver would then stall all
     * request processing in that worker for the duration of a Redis outage
     * (reconnects fire on a 1s..30s backoff). Handing hiredis a numeric
     * address keeps the connect path non-blocking. */
    {
        ngx_url_t        u;
        struct addrinfo  hints, *numeric;
        u_char           text[NGX_SOCKADDR_STRLEN];
        size_t           tlen;

        /* Keep the original host text for TLS SNI + certificate hostname
         * verification, since the connect address is now numeric. */
        mcf->redis.sni.data = ngx_pnalloc(cf->pool, host.len + 1);
        if (mcf->redis.sni.data == NULL) {
            return NGX_CONF_ERROR;
        }
        ngx_memcpy(mcf->redis.sni.data, host.data, host.len);
        mcf->redis.sni.data[host.len] = '\0';
        mcf->redis.sni.len = host.len;

        /* The resolver may accept legacy IPv4 forms (127.1, 0x7f000001).
         * Reject those for TLS rather than authenticating them as DNS names.
         * AI_NUMERICHOST never performs DNS resolution. nginx's own dotted
         * decimal parser remains authoritative, including zero-padded
         * octets. */
        if (tls && host.data[0] != '['
            && ngx_inet_addr(host.data, host.len) == INADDR_NONE
            && !(host.len == sizeof("255.255.255.255") - 1
                 && ngx_strncmp(host.data, "255.255.255.255", host.len) == 0))
        {
            ngx_memzero(&hints, sizeof(hints));
            hints.ai_family = AF_INET;
            hints.ai_socktype = SOCK_STREAM;
            hints.ai_flags = AI_NUMERICHOST;
            if (getaddrinfo((char *) mcf->redis.sni.data, NULL, &hints,
                            &numeric) == 0)
            {
                freeaddrinfo(numeric);
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                    "error_abuse_redis TLS requires dotted-decimal IPv4");
                return NGX_CONF_ERROR;
            }
        }

        ngx_memzero(&u, sizeof(ngx_url_t));
        u.url = host;
        u.default_port = mcf->redis.port;

        /* Resolve to a numeric address at config time so redisAsyncConnect does
         * not call getaddrinfo() synchronously inside the worker event loop on
         * every (re)connect. Only u.addrs[0] is used, so a multi-A / DNS-
         * failover name is pinned to its first address for the life of the
         * config. If resolution fails (e.g. a transient DNS outage at reload),
         * do NOT fail the whole configuration — that would couple every reload
         * to Redis DNS and contradict the module's fail-open-on-Redis design.
         * Fall back to handing hiredis the hostname (worker-time resolution,
         * which can block the event loop on reconnect during an outage but
         * keeps reloads working) and warn the operator to use a numeric IP. */
        if (ngx_parse_url(cf->pool, &u) != NGX_OK || u.naddrs == 0) {
            ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                               "error_abuse_redis cannot resolve host "
                               "\"%V\" at "
                               "config time%s%s; falling back to worker-time "
                               "resolution (may block the event loop on "
                               "reconnect); use a numeric IP to avoid this",
                               &host, u.err ? ": " : "",
                               u.err ? u.err : "");
            mcf->redis.host = mcf->redis.sni;
        } else {
            tlen = ngx_sock_ntop(u.addrs[0].sockaddr, u.addrs[0].socklen,
                                 text, NGX_SOCKADDR_STRLEN, 0);

            mcf->redis.host.data = ngx_pnalloc(cf->pool, tlen + 1);
            if (mcf->redis.host.data == NULL) {
                return NGX_CONF_ERROR;
            }
            ngx_memcpy(mcf->redis.host.data, text, tlen);
            mcf->redis.host.data[tlen] = '\0';
            mcf->redis.host.len = tlen;
        }
    }

    mcf->redis.prefix.data = ngx_pnalloc(cf->pool, prefix.len);
    if (mcf->redis.prefix.data == NULL) {
        return NGX_CONF_ERROR;
    }
    ngx_memcpy(mcf->redis.prefix.data, prefix.data, prefix.len);
    mcf->redis.prefix.len = prefix.len;

    if (user.len != 0) {
        mcf->redis.user.data = ngx_pnalloc(cf->pool, user.len);
        if (mcf->redis.user.data == NULL) {
            return NGX_CONF_ERROR;
        }
        ngx_memcpy(mcf->redis.user.data, user.data, user.len);
        mcf->redis.user.len = user.len;
    }

    if (password.len != 0) {
        mcf->redis.password.data =
            ngx_http_error_abuse_secret_alloc(cf->pool, password.len);
        if (mcf->redis.password.data == NULL) {
            return NGX_CONF_ERROR;
        }
        ngx_memcpy(mcf->redis.password.data, password.data, password.len);
        mcf->redis.password.len = password.len;
    }

    mcf->redis.db = db;
    mcf->redis.tls = tls ? 1 : 0;
    mcf->redis.timeout = timeout;
    mcf->redis.configured = 1;

    if (password.len != 0 && !tls) {
        ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                           "error_abuse_redis AUTH credentials will be sent "
                           "without TLS; use host=tls:// or host=rediss:// "
                           "with a trusted server certificate");
    }

    return NGX_CONF_OK;

invalid:
    {
        ngx_str_t safe = ngx_http_error_abuse_log_safe_param(cf, &value[i],
                             ngx_http_error_abuse_redis_public_params);
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid error_abuse_redis parameter \"%V\"",
                           &safe);
    }
    return NGX_CONF_ERROR;

duplicate:
    {
        ngx_str_t safe = ngx_http_error_abuse_log_safe_param(cf, &value[i],
                             ngx_http_error_abuse_redis_public_params);
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "duplicate error_abuse_redis parameter \"%V\"",
                           &safe);
    }
    return NGX_CONF_ERROR;
}

static void *
ngx_http_error_abuse_create_main_conf(ngx_conf_t *cf)
{
    ngx_http_error_abuse_main_conf_t  *mcf;

    mcf = ngx_pcalloc(cf->pool, sizeof(ngx_http_error_abuse_main_conf_t));
    if (mcf == NULL) {
        return NULL;
    }

    if (ngx_array_init(&mcf->zones, cf->pool, 2,
                       sizeof(ngx_http_error_abuse_zone_t *)) != NGX_OK)
    {
        return NULL;
    }
    mcf->redis.port = 6379;

    return mcf;
}

static void *
ngx_http_error_abuse_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_error_abuse_loc_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_error_abuse_loc_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    conf->enabled = NGX_CONF_UNSET;
    conf->reject_status = NGX_CONF_UNSET_UINT;
    conf->log_level = NGX_CONF_UNSET_UINT;
    conf->dry_run = NGX_CONF_UNSET;
    conf->stats_format = NGX_CONF_UNSET_UINT;

    return conf;
}

static char *
ngx_http_error_abuse_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_error_abuse_loc_conf_t  *prev = parent;
    ngx_http_error_abuse_loc_conf_t  *conf = child;

    ngx_conf_merge_value(conf->enabled, prev->enabled, 0);
    ngx_conf_merge_uint_value(conf->reject_status, prev->reject_status,
                              NGX_HTTP_TOO_MANY_REQUESTS);
    ngx_conf_merge_uint_value(conf->log_level, prev->log_level,
                              NGX_LOG_NOTICE);
    ngx_conf_merge_value(conf->dry_run, prev->dry_run, 0);
    ngx_conf_merge_uint_value(conf->stats_format, prev->stats_format,
                              NGX_HTTP_ERROR_ABUSE_STATS_JSON);
    /* An "if" block inside the stats location keeps the content handler but
     * gets its own loc conf; inherit the zone so the handler still has it. */
    if (conf->stats_zone == NULL) {
        conf->stats_zone = prev->stats_zone;
    }

    if (conf->zone == NULL && conf->enabled) {
        conf->zone = prev->zone;
    }

    return NGX_CONF_OK;
}

#ifdef NGX_TEST_HARNESS

/* ---- error_abuse_probe: CI-only introspection endpoint ----------------- */

/*
 * error_abuse_probe <zone>;
 *
 * Installs a content handler in this location that renders worker + shm state
 * as JSON. The renderer itself lives in ci/t/harness (nginx-module-testkit);
 * this module supplies only the HTTP surface and, via
 * ngx_http_error_abuse_probe_hooks.c, the module-specific zone semantics.
 * Compiled out entirely unless NGX_TEST_HARNESS is defined.
 *
 * The zone is resolved with a size of 0, which is nginx's documented "attach
 * to an already-declared zone" form. Declaring the zone remains
 * error_abuse_zone's job -- a probe must observe state, never create it.
 */
static char *
ngx_http_error_abuse_probe(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_error_abuse_loc_conf_t  *elcf = conf;

    ngx_str_t                 *value;
    ngx_http_core_loc_conf_t  *clcf;

    value = cf->args->elts;

    if (elcf->probe_zone != NULL) {
        return "is duplicate";
    }

    elcf->probe_zone = ngx_shared_memory_add(cf, &value[1], 0,
                                             &ngx_http_error_abuse_module);
    if (elcf->probe_zone == NULL) {
        return NGX_CONF_ERROR;
    }

    clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);
    clcf->handler = ngx_http_error_abuse_probe_handler;

    return NGX_CONF_OK;
}


static ngx_int_t
ngx_http_error_abuse_probe_handler(ngx_http_request_t *r)
{
    size_t                            size;
    u_char                           *buf, *last;
    ngx_int_t                         rc;
    ngx_buf_t                        *b;
    ngx_chain_t                       out;
    ngx_http_error_abuse_loc_conf_t  *elcf;

    if (!(r->method & (NGX_HTTP_GET|NGX_HTTP_HEAD))) {
        return NGX_HTTP_NOT_ALLOWED;
    }

    rc = ngx_http_discard_request_body(r);
    if (rc != NGX_OK) {
        return rc;
    }

    elcf = ngx_http_get_module_loc_conf(r, ngx_http_error_abuse_module);

    /* Applied before rendering, so the response reports the state the caller
     * just asked for rather than the state from before the request. */
    (void) ngx_test_probe_arm(elcf->probe_zone, &r->args);

    /*
     * NGX_TEST_PROBE_JSON_MAX bounds the harness's GENERIC document only; the
     * zone name and whatever the module hook appends are the caller's to add.
     * NGX_HTTP_ERROR_ABUSE_PROBE_ZONE_MAX is the bound reserved for this
     * module's hook output.
     *
     * Undersizing here does not overflow (rendering is ngx_slprintf-based and
     * truncates at `last`), but a truncated document fails to parse in the
     * prober, which surfaces as "broken probe" on every case rather than as a
     * wrong answer on one.
     */
    size = NGX_TEST_PROBE_JSON_MAX + NGX_HTTP_ERROR_ABUSE_PROBE_ZONE_MAX;
    if (elcf->probe_zone != NULL) {
        size += elcf->probe_zone->shm.name.len;
    }

    buf = ngx_pnalloc(r->pool, size);
    if (buf == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    last = ngx_test_probe_json(buf, buf + size, elcf->probe_zone);

    r->headers_out.status = NGX_HTTP_OK;
    r->headers_out.content_length_n = last - buf;
    ngx_str_set(&r->headers_out.content_type, "application/json");
    r->headers_out.content_type_len = r->headers_out.content_type.len;
    r->headers_out.content_type_lowcase = NULL;

    rc = ngx_http_send_header(r);
    if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) {
        return rc;
    }

    b = ngx_calloc_buf(r->pool);
    if (b == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    b->pos = buf;
    b->last = last;
    b->memory = 1;
    b->last_buf = (r == r->main) ? 1 : 0;
    b->last_in_chain = 1;

    out.buf = b;
    out.next = NULL;

    return ngx_http_output_filter(r, &out);
}

#endif /* NGX_TEST_HARNESS */


/* ---- error_abuse_stats: operator-facing counters endpoint -------------- */

/*
 * error_abuse_stats <zone>;
 *
 * Installs a content handler reporting the zone's counters as JSON (default)
 * or Prometheus/OpenMetrics text; see error_abuse_stats_format. A PRODUCTION
 * feature, unlike error_abuse_probe.
 *
 * Deliberately not self-protecting, matching shield_ban_status: the counters
 * are operational detail, and restricting the location (allow/deny,
 * auth_basic, a management listener) is the operator's job. A built-in
 * half-measure would invite trusting it as access control.
 *
 * Size 0 is nginx's "attach to an already-declared zone" form: the zone must
 * be declared by error_abuse_zone, or configuration fails with nginx's own
 * zero-size-zone error. A same-named zone of another module fails on the tag.
 */
static char *
ngx_http_error_abuse_stats(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_error_abuse_loc_conf_t  *elcf = conf;

    ngx_str_t                 *value;
    ngx_http_core_loc_conf_t  *clcf;

    if (elcf->stats_zone != NULL) {
        return "is duplicate";
    }

    value = cf->args->elts;

    /* Both renderers emit the zone name in a UTF-8 body (JSON string,
     * Prometheus label value), so refuse a name that is not valid UTF-8.
     * Zones that are never exposed through stats keep any name. */
    if (ngx_http_error_abuse_stats_valid_utf8(&value[1]) != NGX_OK) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "zone name \"%V\" is not valid UTF-8",
                           &value[1]);
        return NGX_CONF_ERROR;
    }

    elcf->stats_zone = ngx_shared_memory_add(cf, &value[1], 0,
                                             &ngx_http_error_abuse_module);
    if (elcf->stats_zone == NULL) {
        return NGX_CONF_ERROR;
    }

    clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);
    clcf->handler = ngx_http_error_abuse_stats_handler;

    return NGX_CONF_OK;
}


/* Copy the counters and derive the gauges under ONE hold of the slab mutex,
 * so every figure comes from one locked snapshot. blocked_clients uses nginx's
 * cached time, like the enforcement paths, and is therefore approximate to the
 * cache update cadence. nodes and blocked_clients need a walk of the LRU
 * queue: O(nodes), the same cost as shield_ban_status, which the README tells
 * operators to scrape at a sane interval. Rendering happens after unlock. */
static ngx_int_t
ngx_http_error_abuse_stats_snapshot(ngx_http_error_abuse_zone_t *zone,
    ngx_http_error_abuse_stats_snapshot_t *snapshot)
{
    time_t                        now;
    uint64_t                      size, nodes, blocked;
    ngx_queue_t                  *q;
    ngx_http_error_abuse_node_t  *ean;

    nodes = 0;
    blocked = 0;
    now = ngx_time();

    ngx_shmtx_lock(&zone->shpool->mutex);

    snapshot->counters = zone->sh->stats;

    size = (u_char *) zone->shpool->end - (u_char *) zone->shpool;
    if (zone->shpool->pfree > size / ngx_pagesize) {
        ngx_shmtx_unlock(&zone->shpool->mutex);
        return NGX_ERROR;
    }
    snapshot->size = size;
    snapshot->used = size - (uint64_t) zone->shpool->pfree * ngx_pagesize;

    for (q = ngx_queue_head(&zone->sh->queue);
         q != ngx_queue_sentinel(&zone->sh->queue);
         q = ngx_queue_next(q))
    {
        ean = ngx_queue_data(q, ngx_http_error_abuse_node_t, queue);
        nodes++;

        /* An expired ban is not a ban: record() and is_blocked() clear it
         * lazily, so compare against now like every decision path does. */
        if (ean->blocked_until > now) {
            blocked++;
        }
    }

    ngx_shmtx_unlock(&zone->shpool->mutex);

    snapshot->nodes = nodes;
    snapshot->blocked_clients = blocked;

    return NGX_OK;
}


/* OpenMetrics only when Accept explicitly prefers it (ties go to OpenMetrics,
 * wildcards never opt in); any malformed or over-budget Accept falls back to
 * Prometheus 0.0.4. Repeated Accept fields share one budget. */
static ngx_flag_t
ngx_http_error_abuse_stats_openmetrics(ngx_http_request_t *r)
{
    size_t            bytes;
    ngx_int_t         om_q, plain_q;
    ngx_uint_t        i, items, om_specificity, plain_specificity;
    ngx_list_part_t  *part;
    ngx_table_elt_t  *h;

    om_q = 0;
    plain_q = 0;
    items = 0;
    om_specificity = plain_specificity = 0;
    bytes = 0;

    part = &r->headers_in.headers.part;
    h = part->elts;

    for (i = 0; /* void */ ; i++) {

        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            h = part->elts;
            i = 0;
        }

        if (h[i].key.len != sizeof("Accept") - 1
            || ngx_strncasecmp(h[i].key.data, (u_char *) "Accept",
                               sizeof("Accept") - 1) != 0)
        {
            continue;
        }

        if (ngx_http_error_abuse_accept_field(&h[i].value, &bytes, &items,
                                       &om_q, &plain_q, &om_specificity,
                                       &plain_specificity)
            != NGX_OK)
        {
            return 0;
        }
    }

    return om_q > 0 && om_q >= plain_q;
}


static ngx_int_t
ngx_http_error_abuse_stats_handler(ngx_http_request_t *r)
{
    size_t                                  size;
    u_char                                 *buf, *start, *last;
    ngx_int_t                               rc;
    ngx_buf_t                              *b;
    ngx_uint_t                              format;
    ngx_flag_t                              openmetrics;
    ngx_chain_t                             out;
    ngx_table_elt_t                        *vary, *allow;
    ngx_http_error_abuse_zone_t            *zone;
    ngx_http_error_abuse_loc_conf_t        *elcf;
    ngx_http_error_abuse_stats_snapshot_t   snapshot;

    if (!(r->method & (NGX_HTTP_GET|NGX_HTTP_HEAD))) {
        /* RFC 9110 15.5.6: a 405 carries Allow. The special response keeps
         * headers_out.headers, as ngx_http_dav_module relies on. */
        allow = ngx_list_push(&r->headers_out.headers);
        if (allow == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }
        allow->hash = 1;
#if (nginx_version >= 1023000)
        allow->next = NULL;
#endif
        ngx_str_set(&allow->key, "Allow");
        ngx_str_set(&allow->value, "GET, HEAD");
        return NGX_HTTP_NOT_ALLOWED;
    }

    rc = ngx_http_discard_request_body(r);
    if (rc != NGX_OK) {
        return rc;
    }

    elcf = ngx_http_get_module_loc_conf(r, ngx_http_error_abuse_module);

    format = elcf->stats_format;
    if (ngx_http_error_abuse_stats_query_format(&r->args, &format) != NGX_OK) {
        return NGX_HTTP_BAD_REQUEST;
    }

    /* Stock nginx initializes or reuses the zone in the master before workers
     * serve requests; keep the pointer checks defensive anyway. */
    if (elcf->stats_zone == NULL) {
        return NGX_HTTP_SERVICE_UNAVAILABLE;
    }

    zone = elcf->stats_zone->data;
    if (zone == NULL || zone->sh == NULL || zone->shpool == NULL) {
        return NGX_HTTP_SERVICE_UNAVAILABLE;
    }

    if (ngx_http_error_abuse_stats_snapshot(zone, &snapshot) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    if (format == NGX_HTTP_ERROR_ABUSE_STATS_PROMETHEUS) {
        openmetrics = ngx_http_error_abuse_stats_openmetrics(r);
        size = ngx_http_error_abuse_stats_prometheus_size(&zone->name);

    } else {
        openmetrics = 0;
        size = ngx_http_error_abuse_stats_json_size(&zone->name);
    }

    if (size == 0) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    buf = ngx_pnalloc(r->pool, size);
    if (buf == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    if (format == NGX_HTTP_ERROR_ABUSE_STATS_PROMETHEUS) {
        last = ngx_http_error_abuse_stats_prometheus(buf, buf + size,
                                                     &zone->name, &snapshot,
                                                     openmetrics, &start);
        if (openmetrics) {
            ngx_str_set(&r->headers_out.content_type,
                        "application/openmetrics-text; version=1.0.0; "
                        "charset=utf-8");
        } else {
            ngx_str_set(&r->headers_out.content_type,
                        "text/plain; version=0.0.4; charset=utf-8");
        }

    } else {
        start = buf;
        last = ngx_http_error_abuse_stats_json(buf, buf + size, &zone->name,
                                               &snapshot);
        ngx_str_set(&r->headers_out.content_type, "application/json");
    }

    if (last == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    /* The representation depends on Accept whenever prometheus may be
     * negotiated, so caches must key on it. */
    vary = ngx_list_push(&r->headers_out.headers);
    if (vary == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    vary->hash = 1;
#if (nginx_version >= 1023000)
    vary->next = NULL;
#endif
    ngx_str_set(&vary->key, "Vary");
    ngx_str_set(&vary->value, "Accept");

    r->headers_out.status = NGX_HTTP_OK;
    r->headers_out.content_length_n = last - start;
    r->headers_out.content_type_len = r->headers_out.content_type.len;
    r->headers_out.content_type_lowcase = NULL;

    /* Allocate before sending the header: once a 200 with Content-Length
     * is out, a 500 can no longer replace it. HEAD needs no body. */
    b = NULL;
    if (r->method != NGX_HTTP_HEAD) {
        b = ngx_calloc_buf(r->pool);
        if (b == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }
    }

    rc = ngx_http_send_header(r);
    if (rc == NGX_ERROR || rc > NGX_OK || r->header_only || b == NULL) {
        return rc;
    }

    b->pos = start;
    b->last = last;
    b->memory = 1;
    b->last_buf = (r == r->main) ? 1 : 0;
    b->last_in_chain = 1;

    out.buf = b;
    out.next = NULL;

    return ngx_http_output_filter(r, &out);
}


static ngx_int_t
ngx_http_error_abuse_init(ngx_conf_t *cf)
{
    ngx_uint_t                  i;
    ngx_http_handler_pt        *handler;
    ngx_http_error_abuse_zone_t **zones;
    ngx_http_error_abuse_main_conf_t *mcf;
    ngx_http_core_main_conf_t  *cmcf;
    ngx_http_variable_t        *var;

#if (NGX_TEST_HARNESS)
    /* Registering is what makes the probe report zone.nodes / zone.blocked and
     * accept fault_slab=. A missed call degrades to "every module-specific
     * assertion fails", not to a crash. */
    ngx_http_error_abuse_probe_hooks_register();
#endif

    mcf = ngx_http_conf_get_module_main_conf(
        cf, ngx_http_error_abuse_module);
    zones = mcf->zones.elts;
    for (i = 0; i < mcf->zones.nelts; i++) {
        if (zones[i]->redis && !mcf->redis.configured) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "redis=on in zone \"%V\" requires "
                               "error_abuse_redis", &zones[i]->name);
            return NGX_ERROR;
        }
#if (NGX_THREADS)
        /* PERF-1: ensure the default thread pool exists so persistence I/O can
         * run off the event loop. Falls back to synchronous saves if the build
         * has no threads or the pool cannot be created. */
        if (zones[i]->persist.len != 0) {
            (void) ngx_thread_pool_add(cf, NULL);
        }
#endif
    }

#if !(NGX_WIN32)
    /* Keep one publication lock through persistence-off cycles.  A draining
     * writer and a later replacement must never use different locks. */
    if (ngx_http_error_abuse_register_persist_epoch(cf, mcf) != NGX_OK) {
        return NGX_ERROR;
    }
#endif

    for (var = ngx_http_error_abuse_variables; var->name.len; var++) {
        ngx_http_variable_t *v = ngx_http_add_variable(
            cf, &var->name, var->flags);
        if (v == NULL) {
            return NGX_ERROR;
        }
        v->get_handler = var->get_handler;
        v->data = var->data;
    }

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
    handler = ngx_array_push(
        &cmcf->phases[NGX_HTTP_PREACCESS_PHASE].handlers);
    if (handler == NULL) {
        return NGX_ERROR;
    }
    *handler = ngx_http_error_abuse_preaccess;

    ngx_http_error_abuse_next_header_filter = ngx_http_top_header_filter;
    ngx_http_top_header_filter = ngx_http_error_abuse_header_filter;

    return NGX_OK;
}

static ngx_int_t
ngx_http_error_abuse_redis_keys(ngx_pool_t *pool,
    ngx_http_error_abuse_req_ctx_t *ctx, ngx_str_t *events, ngx_str_t *block)
{
    u_char       *p;
    size_t        base_len;
    ngx_str_t    *prefix;

    /* PERF-3: the keys are stable for the life of the request; build the hex
     * encoding once and reuse it across the preaccess GET and the response
     * filter's EVAL instead of re-encoding (twice) per call. */
    if (ctx->redis_block.len != 0) {
        *events = ctx->redis_events;
        *block = ctx->redis_block;
        return NGX_OK;
    }

    prefix = &ngx_http_error_abuse_redis_worker.conf->prefix;
    base_len = ngx_http_error_abuse_redis_key_len(prefix->len,
                                                  ctx->zone->name.len,
                                                  ctx->key.len);

    events->len = base_len + sizeof(":events") - 1;
    events->data = ngx_pnalloc(pool, events->len);
    block->len = base_len + sizeof(":block") - 1;
    block->data = ngx_pnalloc(pool, block->len);
    if (events->data == NULL || block->data == NULL) {
        return NGX_ERROR;
    }

    p = ngx_http_error_abuse_redis_key_write(events->data,
                                             prefix->data, prefix->len,
                                             ctx->zone->name.data,
                                             ctx->zone->name.len,
                                             ctx->key.data, ctx->key.len);
    (void) ngx_cpymem(p, ":events", sizeof(":events") - 1);

    ngx_memcpy(block->data, events->data, base_len);
    ngx_memcpy(block->data + base_len, ":block", sizeof(":block") - 1);

    ctx->redis_events = *events;
    ctx->redis_block = *block;

    return NGX_OK;
}

static ngx_flag_t
ngx_http_error_abuse_redis_available(time_t now)
{
    ngx_http_error_abuse_redis_worker_t *worker;

    worker = &ngx_http_error_abuse_redis_worker;

    return worker->circuit_breaker_until <= now
           && worker->ready
           && worker->context != NULL;
}

static void
ngx_http_error_abuse_redis_record_failure(time_t now)
{
    ngx_http_error_abuse_redis_worker_t *worker;

    worker = &ngx_http_error_abuse_redis_worker;

    if (++worker->consecutive_failures
        >= NGX_HTTP_ERROR_ABUSE_REDIS_CIRCUIT_BREAKER_THRESHOLD)
    {
        worker->circuit_breaker_until = ngx_http_error_abuse_time_add_saturate(
            now, NGX_HTTP_ERROR_ABUSE_REDIS_CIRCUIT_BREAKER_DURATION);
        worker->consecutive_failures = 0;
        ngx_log_error(NGX_LOG_ERR, worker->log, 0,
                      "error_abuse: Redis circuit breaker triggered, "
                      "suspending for %ui seconds",
                      (ngx_uint_t)
                      NGX_HTTP_ERROR_ABUSE_REDIS_CIRCUIT_BREAKER_DURATION);
    }
}

/* A queued Redis check owns this heap token until hiredis completes it,
 * including NULL replies on disconnect/exit. Request cleanup invalidates
 * request before termination can free its pool, but leaves the token for that
 * callback.
 * A live callback disables cleanup and frees the token before resuming phases;
 * a cancelled callback frees only the token and never touches request memory.
 * All transitions run on the worker event loop. The park reference is released
 * only by a live callback; nginx termination owns cancelled-request
 * teardown. */
typedef struct {
    ngx_http_request_t  *request;
    ngx_http_cleanup_t  *cleanup;
} ngx_http_error_abuse_redis_check_t;

static void
ngx_http_error_abuse_redis_check_cleanup(void *data)
{
    ngx_http_error_abuse_redis_check_t *check = data;

#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
    ngx_http_error_abuse_test_get_parked--;
    ngx_log_error(NGX_LOG_NOTICE, ngx_http_error_abuse_redis_worker.log, 0,
                  "EA_GET cleanup id=%uA",
                  check->request->connection->number);
#endif
    check->request = NULL;
    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, ngx_http_error_abuse_redis_worker.log, 0,
                   "error_abuse: Redis check request invalidated");
}

static ngx_int_t
ngx_http_error_abuse_redis_check(ngx_http_request_t *r,
    ngx_http_error_abuse_req_ctx_t *ctx)
{
    int         rc;
    time_t      now;
    ngx_str_t   events, block;
    const char *argv[4];
    size_t      argvlen[4];
    ngx_http_cleanup_t                 *cln;
    ngx_http_error_abuse_redis_check_t *check;

    if (ctx->redis_pending) {
        return NGX_AGAIN;
    }

    /* Circuit breaker / readiness: skip Redis when unavailable */
    now = ngx_time();
    if (!ngx_http_error_abuse_redis_available(now)) {
        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "error_abuse: Redis unavailable, skipping check");
        ctx->redis_checked = 1;
        return NGX_DECLINED;
    }

    if (ngx_http_error_abuse_redis_keys(r->pool, ctx, &events, &block)
        != NGX_OK)
    {
        ctx->redis_checked = 1;
        return NGX_DECLINED;
    }

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "error_abuse: checking Redis block key \"%V\" "
                   "for client_sha256=\"%V\"",
                   &block, &ctx->log_key);

    argv[0] = "EVALSHA";
    argvlen[0] = 7;
    argv[1] = (const char *) ngx_http_error_abuse_check_script_sha;
    argvlen[1] = sizeof(ngx_http_error_abuse_check_script_sha);
    argv[2] = "1";
    argvlen[2] = 1;
    argv[3] = (const char *) block.data;
    argvlen[3] = block.len;
    check = ngx_alloc(sizeof(ngx_http_error_abuse_redis_check_t),
                      r->connection->log);
    if (check == NULL) {
        ctx->redis_checked = 1;
        return NGX_DECLINED;
    }
    cln = ngx_http_cleanup_add(r, 0);
    if (cln == NULL) {
        ngx_free(check);
        ctx->redis_checked = 1;
        return NGX_DECLINED;
    }
    check->request = r;
    check->cleanup = cln;
    cln->data = check;
    cln->handler = ngx_http_error_abuse_redis_check_cleanup;

    ctx->redis_pending = 1;
    rc = ngx_http_error_abuse_redis_command_argv(
        ngx_http_error_abuse_redis_worker.context,
        ngx_http_error_abuse_redis_check_callback, check, 4, argv, argvlen);
    if (rc != REDIS_OK) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "error_abuse: failed to queue Redis check command");
        ngx_http_error_abuse_redis_record_failure(now);

        cln->handler = NULL;
        ngx_free(check);
        ctx->redis_pending = 0;
        ctx->redis_checked = 1;
        return NGX_DECLINED;
    }

    /* Async park: hold a reference so the request survives until the Redis
     * callback resumes it. Released by ngx_http_finalize_request(NGX_DONE)
     * in ngx_http_error_abuse_redis_check_callback. */
    r->write_event_handler = ngx_http_request_empty_handler;
    r->main->count++;

#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
    ngx_http_error_abuse_test_get_tokens++;
    ngx_http_error_abuse_test_get_parked++;
    ngx_log_error(NGX_LOG_NOTICE, ngx_http_error_abuse_redis_worker.log, 0,
                  "EA_GET park id=%uA", r->connection->number);
    ngx_http_error_abuse_test_get_snapshot(
        &ngx_http_error_abuse_redis_worker.adapter, "park");
#endif

    return NGX_AGAIN;
}

static void
ngx_http_error_abuse_redis_check_callback(redisAsyncContext *ac, void *data,
    void *privdata)
{
    redisReply                        *reply;
    ngx_http_request_t               *r;
    ngx_connection_t                  *c;
    ngx_http_error_abuse_req_ctx_t   *ctx;
    ngx_http_error_abuse_redis_check_t *check = privdata;
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
    ngx_atomic_uint_t                  test_id;
#endif

    r = check->request;
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
    ngx_http_error_abuse_test_get_tokens--;
    ngx_log_error(NGX_LOG_NOTICE, ngx_http_error_abuse_redis_worker.log, 0,
                  "EA_SCRIPT get_kind=%d",
                  data != NULL ? ((redisReply *) data)->type : 0);
#endif
    if (r == NULL) {
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
        ngx_log_error(NGX_LOG_NOTICE, ngx_http_error_abuse_redis_worker.log, 0,
                      "EA_GET cancelled tokens=%ui parked=%ui",
                      ngx_http_error_abuse_test_get_tokens,
                      ngx_http_error_abuse_test_get_parked);
#endif
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP,
                       ngx_http_error_abuse_redis_worker.log, 0,
                       "error_abuse: Redis check completed after cleanup "
                       "(null=%d)", data == NULL);
        ngx_free(check);
        return;
    }
    check->cleanup->handler = NULL;
    ngx_free(check);

    c = r->connection;
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
    test_id = c->number;
    ngx_log_error(NGX_LOG_NOTICE, ngx_http_error_abuse_redis_worker.log, 0,
                  "EA_GET callback id=%uA", test_id);
#endif
    ctx = ngx_http_get_module_ctx(r, ngx_http_error_abuse_module);
    if (ctx == NULL) {
        /* release the reference taken at park time */
        ngx_http_finalize_request(r, NGX_DONE);
        return;
    }

    reply = data;
    ctx->redis_pending = 0;
    ctx->redis_checked = 1;
    ctx->redis_blocked = 0;

    if (reply == NULL) {
        /* connection-level failure */
        ngx_http_error_abuse_redis_record_failure(ngx_time());
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "error_abuse: Redis check failed (consecutive=%ui)",
                      ngx_http_error_abuse_redis_worker.consecutive_failures);

    } else if (reply->type == REDIS_REPLY_STRING) {
        /* COR-4: the block value is the absolute Unix deadline. */
        time_t    max_deadline, now;
        ngx_int_t deadline;

        now = ngx_time();
        max_deadline = ngx_http_error_abuse_time_add_saturate(
            now, ctx->zone->block);
        deadline = ngx_atoi((u_char *) reply->str, reply->len);
        ctx->redis_blocked = 1;
        ctx->blocked_until = (deadline > 0)
                             ? (time_t) deadline
                             : max_deadline;
        /* A live key outlives a floored seconds deadline by up to ~1 s (older
         * writers floor; the key TTL is in ms). Never let a live ban carry a
         * deadline that is already due, or Retry-After would be omitted. */
        if (deadline > 0 && ctx->blocked_until <= now) {
            ctx->blocked_until = now + 1;
        }
        /* Clamp a Redis-provided deadline to now+block (mirrors the snapshot
         * SNAP-CLAMP on load) so a rogue or corrupt block value cannot drive a
         * multi-decade Retry-After or local deadline. */
        if (ctx->blocked_until > max_deadline) {
            ctx->blocked_until = max_deadline;
        }
        ctx->count = ctx->zone->threshold;
        ngx_http_error_abuse_redis_worker.consecutive_failures = 0;
        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "error_abuse: Redis check for client_sha256=\"%V\" "
                       "returned BLOCKED until %T",
                       &ctx->log_key, ctx->blocked_until);

    } else if (reply->type == REDIS_REPLY_NIL) {
        /* not blocked: a valid, successful answer — reset the breaker. */
        ngx_http_error_abuse_redis_worker.consecutive_failures = 0;
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "error_abuse: Redis check for client_sha256=\"%V\" "
                       "returned not blocked", &ctx->log_key);

    } else if (reply->type == REDIS_REPLY_ERROR && reply->str
               && ngx_strncmp(reply->str, "NOSCRIPT", 8) == 0)
    {
        /* Fail open for this request and restore the atomic check for the
         * next one. A cache miss is not a connection failure. */
        (void) ngx_http_error_abuse_redis_command(ac,
            ngx_http_error_abuse_redis_handshake_callback, NULL,
            "SCRIPT LOAD %b",
            (const char *) ngx_http_error_abuse_redis_check_script,
            (size_t) (sizeof(ngx_http_error_abuse_redis_check_script) - 1));
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "error_abuse: Redis check script cache miss "
                      "(NOSCRIPT); reloading check script");

    } else {
        /* COR-5: REDIS_REPLY_ERROR (NOAUTH, WRONGTYPE, ...) or an unexpected
         * type is a failure, not a success — trip the breaker. */
        ngx_http_error_abuse_redis_record_failure(ngx_time());
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "error_abuse: Redis check returned unexpected reply "
                      "(type=%d, detail_len=%uz)", reply->type,
                      reply->type == REDIS_REPLY_ERROR && reply->str
                          ? reply->len : 0);
    }

    /* F-3: a phase/filter downstream of preaccess (on_full=reject's
     * ngx_http_filter_finalize_request) can finish the request
     * synchronously from inside run_phases() -- including via
     * ngx_http_terminate_request(), which closes the request UNCONDITIONALLY
     * (it does not consult r->main->count, so holding an extra reference
     * does not protect it). `r` and its connection may therefore be fully
     * freed by the time run_phases() returns, so nothing after that call may
     * touch `r` -- only the already-captured `c`. Release our park
     * reference and resume phases in that order, same as
     * ngx_http_finalize_request(r, NGX_DECLINED) resuming its own NGX_AGAIN:
     * ngx_http_core_run_phases(r) is its last statement, nothing after it
     * touches r either. run_posted_requests(c) then runs LAST, off the
     * pre-captured connection, the same way ngx_http_request_handler() calls
     * it after its event handler, never re-touching r itself. */
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
    ngx_log_error(NGX_LOG_NOTICE, ngx_http_error_abuse_redis_worker.log, 0,
                  "EA_COALESCE get id=%uA kind=%d failures=%ui", test_id,
                  reply != NULL ? reply->type : 0,
                  ngx_http_error_abuse_redis_worker.consecutive_failures);
#endif
    r->write_event_handler = ngx_http_core_run_phases;
    ngx_http_finalize_request(r, NGX_DONE);
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
    ngx_http_error_abuse_test_get_parked--;
    ngx_log_error(NGX_LOG_NOTICE, ngx_http_error_abuse_redis_worker.log, 0,
                  "EA_GET release id=%uA", test_id);
    ngx_log_error(NGX_LOG_NOTICE, ngx_http_error_abuse_redis_worker.log, 0,
                  "EA_GET resume id=%uA", test_id);
#endif
    ngx_http_core_run_phases(r);
    ngx_http_run_posted_requests(c);
}

static void
ngx_http_error_abuse_redis_record_callback_impl(redisAsyncContext *ac,
    void *data, ngx_http_error_abuse_zone_t *zone, ngx_flag_t local_armed,
    ngx_flag_t timed_out)
{
    ngx_flag_t   armed_now, marker;
    redisReply  *reply;

    reply = data;
    armed_now = 0;
    marker = 0;

    if (timed_out) {
        ngx_http_error_abuse_redis_record_failure(ngx_time());
    }
    if (reply == NULL) {
        if (!timed_out) {
            ngx_http_error_abuse_redis_record_failure(ngx_time());
        }
        if (local_armed) {
            ngx_http_error_abuse_stats_count_ban(zone);
        }
        return;
    }

    if (reply->type == REDIS_REPLY_ARRAY
        && (reply->elements == 2 || reply->elements == 3
            || reply->elements == 4)
        && reply->element != NULL
        && reply->element[0] != NULL
        && reply->element[1] != NULL
        && reply->element[0]->type == REDIS_REPLY_INTEGER
        && reply->element[1]->type == REDIS_REPLY_INTEGER
        && reply->element[0]->integer >= 0
        && reply->element[0]->integer <= 1
        && reply->element[1]->integer >= 0
        && (reply->elements < 3
            || (reply->element[2] != NULL
                && reply->element[2]->type == REDIS_REPLY_INTEGER
                && reply->element[2]->integer >= 0))
        && (reply->elements < 4
            || (reply->element[2] != NULL
                && reply->element[3] != NULL
                && reply->element[2]->type == REDIS_REPLY_INTEGER
                && reply->element[3]->type == REDIS_REPLY_INTEGER
                && reply->element[3]->integer >= 0
                && reply->element[3]->integer <= 1
                && (reply->element[3]->integer == 0
                    || reply->element[0]->integer == 1))))
    {
        /* New writers return a fixed [blocked, count, deadline, armed_now]
         * tuple. The fourth integer is the atomic ownership decision: only
         * the EVAL that created the block key reports 1. During a rolling
         * upgrade, accept the former two/three-integer replies and preserve
         * their local-only ban accounting. */
        if (reply->elements >= 4) {
            marker = 1;
            armed_now = (reply->element[3]->integer == 1);
        }
        if (!timed_out) {
            ngx_http_error_abuse_redis_worker.consecutive_failures = 0;
        }
        if (armed_now || (!marker && local_armed)) {
            ngx_http_error_abuse_stats_count_ban(zone);
        }
        return;
    }

    if (!timed_out && reply->type == REDIS_REPLY_ERROR && reply->str
        && ngx_strncmp(reply->str, "NOSCRIPT", 8) == 0)
    {
        /* The script cache was flushed (e.g. SCRIPT FLUSH on the server). This
         * one request's event is lost, but it is not a connection failure, so
         * do not trip the breaker; re-prime the cache so subsequent EVALSHA
         * calls succeed. */
        (void) ngx_http_error_abuse_redis_command(ac,
            ngx_http_error_abuse_redis_handshake_callback, NULL,
            "SCRIPT LOAD %b",
            (const char *) ngx_http_error_abuse_redis_record_script,
            (size_t) (sizeof(ngx_http_error_abuse_redis_record_script) - 1));
        ngx_log_error(NGX_LOG_WARN, ngx_http_error_abuse_redis_worker.log, 0,
                      "error_abuse: Redis script cache miss (NOSCRIPT); "
                      "reloading record script");
        if (local_armed) {
            ngx_http_error_abuse_stats_count_ban(zone);
        }
        return;
    }

    if (!timed_out) {
        ngx_http_error_abuse_redis_record_failure(ngx_time());
        ngx_log_error(NGX_LOG_WARN, ngx_http_error_abuse_redis_worker.log, 0,
                      "error_abuse: Redis EVAL returned unexpected reply "
                      "(type=%d, detail_len=%uz)", reply->type,
                      reply->type == REDIS_REPLY_ERROR && reply->str
                          ? reply->len : 0);
    }
    if (local_armed) {
        ngx_http_error_abuse_stats_count_ban(zone);
    }
}

/* Preserve a late write acknowledgement for atomic ban ownership while
 * retaining its timeout status. No request pointer or extra token is needed. */
static void
ngx_http_error_abuse_redis_record_done(redisAsyncContext *ac, void *data,
    void *privdata, ngx_flag_t local_armed, ngx_flag_t timed_out)
{
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
    uint64_t                       before, after;
    ngx_http_error_abuse_zone_t   *zone = privdata;
    void                          *reported = timed_out ? NULL : data;

    before = ngx_http_error_abuse_test_record_bans(zone);
    ngx_http_error_abuse_test_record_called++;
    ngx_http_error_abuse_test_record_nulls += (reported == NULL);
    ngx_http_error_abuse_redis_record_callback_impl(ac, data, zone, local_armed,
                                                    timed_out);
    after = ngx_http_error_abuse_test_record_bans(zone);
    ngx_log_error(NGX_LOG_NOTICE, ngx_http_error_abuse_redis_worker.log, 0,
                  "EA_COALESCE record id=%ui kind=%d failures=%ui",
                  ngx_http_error_abuse_test_record_called,
                  reported != NULL ? ((redisReply *) reported)->type : 0,
                  ngx_http_error_abuse_redis_worker.consecutive_failures);
    ngx_http_error_abuse_test_record_snapshot("callback", local_armed, reported,
                                               before, after);
#else
    ngx_http_error_abuse_redis_record_callback_impl(ac, data, privdata,
                                                    local_armed, timed_out);
#endif
}

static void
ngx_http_error_abuse_redis_record_callback(redisAsyncContext *ac, void *data,
    void *privdata)
{
    ngx_http_error_abuse_redis_record_done(ac, data, privdata, 0, 0);
}

static void
ngx_http_error_abuse_redis_record_local_callback(redisAsyncContext *ac,
    void *data, void *privdata)
{
    ngx_http_error_abuse_redis_record_done(ac, data, privdata, 1, 0);
}

static void
ngx_http_error_abuse_redis_record(ngx_http_request_t *r,
    ngx_http_error_abuse_req_ctx_t *ctx, ngx_flag_t local_armed)
{
    char        interval[NGX_INT64_LEN + 1];
    char        threshold[NGX_INT_T_LEN + 1];
    char        block_ms[NGX_INT64_LEN + 1];
    char        inactive[NGX_INT64_LEN + 1];
    char        nonce[NGX_INT64_LEN * 2 + 2];
    u_char     *p;
    time_t      now;
    ngx_str_t   events, block;
    redisCallbackFn *callback;
    const char *argv[10];
    size_t      argvlen[10];

    /* Circuit breaker / readiness: skip Redis when unavailable */
    now = ngx_time();
    if (!ngx_http_error_abuse_redis_available(now)
        || ngx_http_error_abuse_redis_keys(r->pool, ctx, &events, &block)
           != NGX_OK)
    {
        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "error_abuse: Redis unavailable for record");
        if (local_armed) {
            ngx_http_error_abuse_stats_count_ban(ctx->zone);
        }
        return;
    }

    ngx_log_debug3(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "error_abuse: recording event to Redis for "
                   "client_sha256=\"%V\", "
                   "events_key=\"%V\", block_key=\"%V\"",
                   &ctx->log_key, &events, &block);

#define NGX_ERROR_ABUSE_REDIS_NUMBER(buf, value)                              \
    (size_t) (ngx_snprintf((u_char *) (buf), sizeof(buf), "%L",               \
                           (int64_t) (value)) - (u_char *) (buf))

    argv[0] = "EVALSHA";
    argvlen[0] = 7;
    argv[1] = (const char *) ngx_http_error_abuse_script_sha;
    argvlen[1] = sizeof(ngx_http_error_abuse_script_sha);   /* 40 hex chars */
    argv[2] = "2";
    argvlen[2] = 1;
    argv[3] = (const char *) events.data;
    argvlen[3] = events.len;
    argv[4] = (const char *) block.data;
    argvlen[4] = block.len;
    argv[5] = interval;
    argvlen[5] = NGX_ERROR_ABUSE_REDIS_NUMBER(interval,
                                       (int64_t) ctx->zone->interval * 1000);
    argv[6] = threshold;
    argvlen[6] = NGX_ERROR_ABUSE_REDIS_NUMBER(threshold,
                                               ctx->zone->threshold);
    argv[7] = block_ms;
    argvlen[7] = NGX_ERROR_ABUSE_REDIS_NUMBER(block_ms,
                                       (int64_t) ctx->zone->block * 1000);
    argv[8] = inactive;
    argvlen[8] = NGX_ERROR_ABUSE_REDIS_NUMBER(inactive,
                                       (int64_t) ctx->zone->inactive * 1000);
    p = ngx_snprintf((u_char *) nonce, sizeof(nonce), "%uL:%ui",
                     ngx_http_error_abuse_redis_worker.nonce,
                     ++ngx_http_error_abuse_redis_worker.sequence);
    argv[9] = nonce;
    argvlen[9] = (size_t) (p - (u_char *) nonce);

    callback = local_armed
               ? ngx_http_error_abuse_redis_record_local_callback
               : ngx_http_error_abuse_redis_record_callback;
    if (ngx_http_error_abuse_redis_command_argv(
            ngx_http_error_abuse_redis_worker.context, callback,
            ctx->zone, 10, argv, argvlen) != REDIS_OK)
    {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "error_abuse could not queue Redis event");
        if (local_armed) {
            ngx_http_error_abuse_stats_count_ban(ctx->zone);
        }
    }
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
    else {
        uint64_t  bans;

        ngx_http_error_abuse_test_record_queued++;
        bans = ngx_http_error_abuse_test_record_bans(ctx->zone);
        ngx_http_error_abuse_test_record_snapshot("queue", local_armed, NULL,
                                                   bans, bans);
        /* Establish the completed previous frame before the peer releases
         * any record bytes; CI derives frame-relative decoder state from it. */
        ngx_http_error_abuse_test_get_snapshot(
            &ngx_http_error_abuse_redis_worker.adapter, "record_queue");
    }
#endif

#undef NGX_ERROR_ABUSE_REDIS_NUMBER
}

/* nginx's event notification may be edge-triggered, and
 * redisAsyncHandleRead does a single recv() per call, so a notification can
 * leave replies buffered with no further edge. Drain while the platform says
 * the socket is still readable. The context may be freed mid-drain (a reply
 * callback can trigger disconnect), so re-check it each iteration — the
 * cleanup callback NULLs adapter.context before the context is freed. */
static void
ngx_http_error_abuse_redis_read_handler(ngx_event_t *rev)
{
    ngx_connection_t                    *c;
    ngx_http_error_abuse_redis_event_t  *ev;
    ngx_http_error_abuse_redis_command_t *oldest;

    c = rev->data;
    ev = c->data;

#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
    /* Witness actual dispatch after SIGCONT, independently of loop cache. */
    ngx_time_update();
    ngx_http_error_abuse_test_drain++;
    ngx_http_error_abuse_test_drain_snapshot("begin", c->fd);
#endif
    while (ev->context != NULL) {
        /* A readable incomplete reply must not monopolize the event loop
         * beyond its command deadline. The armed timer owns settlement. */
        ngx_time_update();
        if (!ngx_queue_empty(&ev->commands)) {
            oldest = ngx_queue_data(ngx_queue_head(&ev->commands),
                                   ngx_http_error_abuse_redis_command_t, queue);
            if ((ngx_msec_int_t) (oldest->due - ngx_current_msec) <= 0) {
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
                ngx_log_error(NGX_LOG_NOTICE,
                              ngx_http_error_abuse_redis_worker.log, 0,
                              "EA_DRAIN yield id=%ui owner=%ui due=%M now=%M",
                              ngx_http_error_abuse_test_drain, oldest->id,
                              oldest->due, ngx_current_msec);
#endif
                break;
            }
        }
        redisAsyncHandleRead(ev->context);

        if (ev->context == NULL) {
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
            ngx_log_error(NGX_LOG_NOTICE,
                          ngx_http_error_abuse_redis_worker.log, 0,
                          "EA_SCRIPT settled tokens=%ui parked=%ui",
                          ngx_http_error_abuse_test_get_tokens,
                          ngx_http_error_abuse_test_get_parked);
            ngx_http_error_abuse_test_script_snapshot("drained", 0, NULL);
#endif
            break;
        }

#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
        ngx_http_error_abuse_test_get_snapshot(ev, "read");
#endif

        if (ngx_http_error_abuse_platform_socket_readable(c->fd, c->log)
            != NGX_OK)
        {
            break;
        }
    }
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
    /* The connection may have been released by a callback; do not touch c. */
    ngx_http_error_abuse_test_drain_snapshot("end", -1);
#endif
}

static void
ngx_http_error_abuse_redis_write_handler(ngx_event_t *wev)
{
    ngx_connection_t                    *c;
    ngx_http_error_abuse_redis_event_t  *ev;

    c = wev->data;
    ev = c->data;

    if (ev->context != NULL) {
        /* redisAsyncHandleWrite drains its own write buffer to EAGAIN */
        redisAsyncHandleWrite(ev->context);
    }
}

static void
ngx_http_error_abuse_redis_timeout_handler(ngx_event_t *t)
{
    ngx_http_error_abuse_redis_event_t *ev = t->data;

#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
    ngx_http_error_abuse_redis_command_t *oldest = NULL;

    /* nginx clears an expired timer key before dispatch. The queued command
     * retains its original owner/due even when expiry precedes suffix read. */
    if (!ngx_queue_empty(&ev->commands)) {
        oldest = ngx_queue_data(ngx_queue_head(&ev->commands),
                               ngx_http_error_abuse_redis_command_t, queue);
    }
    ngx_time_update();
    ngx_log_error(NGX_LOG_NOTICE, ngx_http_error_abuse_redis_worker.log, 0,
                  "EA_DEADLINE expiry owner=%ui due=%M now=%M",
                  oldest != NULL ? oldest->id : 0,
                  oldest != NULL ? oldest->due : 0, ngx_current_msec);
#endif
    if (ev->context != NULL) {
        redisAsyncHandleTimeout(ev->context);
    }
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
    ngx_http_error_abuse_test_get_snapshot(ev, "timeout");
#endif
}

/* Each submitted command retains its enqueue deadline independently of
 * hiredis's read/write refreshes. Remove it before invoking the application
 * callback: a callback may queue another command or disconnect the context. */
static void
ngx_http_error_abuse_redis_command_done(redisAsyncContext *ac, void *reply,
    void *privdata)
{
    ngx_http_error_abuse_redis_command_t *command = privdata;
    ngx_http_error_abuse_redis_event_t   *ev;
    redisCallbackFn                    *callback;
    void                               *data, *original_reply = reply;
    ngx_flag_t                          timed_out;
    struct timeval                      tv;

    ev = &ngx_http_error_abuse_redis_worker.adapter;
    callback = command->callback;
    data = command->data;
    /* Read dispatch can precede expiry dispatch. Sample completion time
     * independently of the event-loop cache and reject replies at or after
     * the original due time, using nginx's wrap-safe signed difference. */
    ngx_time_update();
    timed_out = (ngx_msec_int_t) (command->due - ngx_current_msec) <= 0;
    if (timed_out
        && !(callback == ngx_http_error_abuse_redis_handshake_callback
             && reply != NULL
             && ((redisReply *) reply)->type == REDIS_REPLY_ERROR))
    {
        /* AUTH/SELECT rejection must invalidate readiness even if late.
         * Ordinary request replies, including errors, expire as NULL. */
        reply = NULL;
    }
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
    ngx_log_error(NGX_LOG_NOTICE, ngx_http_error_abuse_redis_worker.log, 0,
                  "EA_DEADLINE complete id=%ui queued=%M due=%M now=%M null=%d",
                  command->id, command->queued, command->due, ngx_current_msec,
                  reply == NULL);
#endif
    ngx_queue_remove(&command->queue);
    ngx_free(command);
    if (!ngx_queue_empty(&ev->commands)) {
        tv.tv_sec = ngx_http_error_abuse_redis_worker.conf->timeout / 1000;
        tv.tv_usec = (ngx_http_error_abuse_redis_worker.conf->timeout % 1000)
                     * 1000;
        ngx_http_error_abuse_redis_schedule_timer(ev, tv);
    }
    /* An empty queue has no command owner. Keep hiredis's harmless idle
     * wakeup; HandleTimeout ignores it when no callbacks remain. */
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
    else {
        ngx_log_error(NGX_LOG_NOTICE, ngx_http_error_abuse_redis_worker.log, 0,
                      "EA_DEADLINE idle owner=0 now=%M", ngx_current_msec);
    }
#endif
    if (timed_out) {
        /* A resumed request can synchronously reach log phase. Publish the
         * lost connection before that callback can submit another record.
         * Reconnect primes both scripts on a new connection. */
        ngx_http_error_abuse_redis_worker.ready = 0;
    }
    if (timed_out
        && (callback == ngx_http_error_abuse_redis_record_callback
            || callback == ngx_http_error_abuse_redis_record_local_callback))
    {
        ngx_http_error_abuse_redis_record_done(ac, original_reply, data,
            callback == ngx_http_error_abuse_redis_record_local_callback, 1);
    } else {
        callback(ac, reply, data);
    }
    if (timed_out && original_reply != NULL
        && !(ac->c.flags & REDIS_FREEING))
    {
        /* Match timer-first connection expiry after request/record accounting.
         * HandleTimeout cannot run inside a hiredis callback.
         * Disconnect rejects new commands; Free defers the pending NULL drain
         * until this callback returns, before another buffered reply is used.
         * A callback's own Free already owns that drain. NULL replies arrive
         * from an error/free drain and must not initiate another one. */
        redisAsyncDisconnect(ac);
        redisAsyncFree(ac);
    }
}

static ngx_http_error_abuse_redis_command_t *
ngx_http_error_abuse_redis_command_begin(redisCallbackFn *callback, void *data)
{
    ngx_http_error_abuse_redis_command_t *command;
    ngx_http_error_abuse_redis_event_t   *ev;

    ev = &ngx_http_error_abuse_redis_worker.adapter;
    command = ngx_alloc(sizeof(*command),
                        ngx_http_error_abuse_redis_worker.log);
    if (command == NULL) {
        return NULL;
    }
    command->callback = callback;
    command->data = data;
    ngx_time_update();
    command->queued = ngx_current_msec;
    command->due = command->queued
                   + ngx_http_error_abuse_redis_worker.conf->timeout;
    command->id = ++ev->command_sequence;
    ngx_queue_insert_tail(&ev->commands, &command->queue);
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
    ngx_log_error(NGX_LOG_NOTICE, ngx_http_error_abuse_redis_worker.log, 0,
                  "EA_DEADLINE queue id=%ui queued=%M due=%M",
                  command->id, command->queued, command->due);
#endif
    return command;
}

static int
ngx_http_error_abuse_redis_command_end(
    ngx_http_error_abuse_redis_command_t *command, int rc)
{
    if (rc != REDIS_OK) {
        ngx_queue_remove(&command->queue);
        ngx_free(command);
    }
    return rc;
}

static int
ngx_http_error_abuse_redis_command(redisAsyncContext *ac,
    redisCallbackFn *callback, void *data, const char *format, ...)
{
    ngx_http_error_abuse_redis_command_t *command;
    va_list                             ap;
    int                                 rc;

    command = ngx_http_error_abuse_redis_command_begin(callback, data);
    if (command == NULL) {
        return REDIS_ERR;
    }
    va_start(ap, format);
    rc = redisvAsyncCommand(ac, ngx_http_error_abuse_redis_command_done,
                           command, format, ap);
    va_end(ap);
    return ngx_http_error_abuse_redis_command_end(command, rc);
}

static int
ngx_http_error_abuse_redis_command_argv(redisAsyncContext *ac,
    redisCallbackFn *callback, void *data, int argc, const char **argv,
    const size_t *argvlen)
{
    ngx_http_error_abuse_redis_command_t *command;
    int                                 rc;

    command = ngx_http_error_abuse_redis_command_begin(callback, data);
    if (command == NULL) {
        return REDIS_ERR;
    }
    rc = redisAsyncCommandArgv(ac, ngx_http_error_abuse_redis_command_done,
                              command, argc, argv, argvlen);
    return ngx_http_error_abuse_redis_command_end(command, rc);
}

/* hiredis refreshes on read/write activity; only connection establishment
 * uses a relative timer. Connected commands always use the oldest deadline. */
static ngx_inline void
ngx_http_error_abuse_redis_update_timer(ngx_event_t *timer, ngx_msec_t delay)
{
    ngx_msec_t key = ngx_current_msec + delay;

    if (timer->timer_set && timer->timer.key == key) {
        return;
    }
    if (timer->timer_set) {
        ngx_del_timer(timer);
    }
    ngx_add_timer(timer, delay);
}

static void
ngx_http_error_abuse_redis_schedule_timer(void *privdata, struct timeval tv)
{
    ngx_msec_t                           t;
    ngx_msec_int_t                       remaining;
    ngx_http_error_abuse_redis_command_t *oldest;
    ngx_http_error_abuse_redis_event_t  *ev = privdata;

    if (ev->conn == NULL) {
        return;
    }

    t = (ngx_msec_t) tv.tv_sec * 1000 + (ngx_msec_t) tv.tv_usec / 1000;
    if (t == 0) {
        t = 1;
    }

    oldest = NULL;
    if (ev->context != NULL && (ev->context->c.flags & REDIS_CONNECTED)
        && !ngx_queue_empty(&ev->commands))
    {
        oldest = ngx_queue_data(ngx_queue_head(&ev->commands),
                               ngx_http_error_abuse_redis_command_t, queue);
    }
    if (oldest != NULL) {
        remaining = (ngx_msec_int_t) (oldest->due - ngx_current_msec);
        t = remaining > 0 ? (ngx_msec_t) remaining : 0;
    }
    ngx_http_error_abuse_redis_update_timer(&ev->timeout, t);
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
    ngx_log_error(NGX_LOG_NOTICE, ngx_http_error_abuse_redis_worker.log, 0,
                  "EA_DEADLINE arm owner=%ui queued=%M due=%M now=%M timer=%M",
                  oldest != NULL ? oldest->id : 0,
                  oldest != NULL ? oldest->queued : 0,
                  oldest != NULL ? oldest->due : 0,
                  ngx_current_msec, ev->timeout.timer.key);
#endif
}

static void
ngx_http_error_abuse_redis_add_read(void *privdata)
{
    ngx_http_error_abuse_redis_event_t *ev = privdata;

    if (ev->conn != NULL && !ev->conn->read->active) {
        /* STAB-5: a failed registration leaves the context unable to receive
         * replies; mark the worker not ready so requests fail open to local
         * enforcement and the timeout/disconnect path can recover it. */
        if (ngx_handle_read_event(ev->conn->read, 0) != NGX_OK) {
            ngx_http_error_abuse_redis_worker.ready = 0;
            ngx_log_error(NGX_LOG_ERR, ev->conn->log, 0,
                          "error_abuse: ngx_handle_read_event failed for "
                          "Redis connection");
        }
    }
}

static void
ngx_http_error_abuse_redis_del_read(void *privdata)
{
    ngx_http_error_abuse_redis_event_t *ev = privdata;

    if (ev->conn != NULL && ev->conn->read->active) {
        (void) ngx_del_event(ev->conn->read, NGX_READ_EVENT, 0);
    }
}

static void
ngx_http_error_abuse_redis_add_write(void *privdata)
{
    ngx_http_error_abuse_redis_event_t *ev = privdata;

    if (ev->conn == NULL) {
        return;
    }

    if (!ev->conn->write->active) {
        if (ngx_handle_write_event(ev->conn->write, 0) != NGX_OK) {
            ngx_http_error_abuse_redis_worker.ready = 0;
            ngx_log_error(NGX_LOG_ERR, ev->conn->log, 0,
                          "error_abuse: ngx_handle_write_event failed for "
                          "Redis connection");
        }
    }

    /* Edge-triggered epoll only signals empty->writable transitions. Once the
     * connect edge is consumed the socket stays writable with no further edge,
     * so a freshly queued command would never flush. If the socket is already
     * writable, post the write handler to run it this event cycle. */
    if (ev->conn->write->ready) {
        ngx_post_event(ev->conn->write, &ngx_posted_events);
    }
}

static void
ngx_http_error_abuse_redis_del_write(void *privdata)
{
    ngx_http_error_abuse_redis_event_t *ev = privdata;

    if (ev->conn != NULL && ev->conn->write->active) {
        (void) ngx_del_event(ev->conn->write, NGX_WRITE_EVENT, 0);
    }
}

/* hiredis calls this just before it closes the fd and frees the context.
 * Detach the nginx connection (delete its epoll events, return the slot) but
 * leave the fd open — hiredis closes it. Never free the adapter struct itself;
 * it lives in the worker and may be on the stack of redis_read_handler. */
static void
ngx_http_error_abuse_redis_cleanup(void *privdata)
{
    ngx_connection_t                    *c;
    ngx_http_error_abuse_redis_event_t  *ev = privdata;

#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
    ngx_http_error_abuse_test_script_cleanup++;
#endif
    c = ev->conn;
    ev->context = NULL;
    ev->conn = NULL;

    if (c == NULL) {
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
        ngx_http_error_abuse_test_script_snapshot("cleanup", 0, NULL);
#endif
        return;
    }

    if (c->read->active) {
        (void) ngx_del_event(c->read, NGX_READ_EVENT, 0);
    }
    if (c->write->active) {
        (void) ngx_del_event(c->write, NGX_WRITE_EVENT, 0);
    }
    if (c->read->timer_set) {
        ngx_del_timer(c->read);
    }
    if (c->write->timer_set) {
        ngx_del_timer(c->write);
    }
    if (ev->timeout.timer_set) {
        ngx_del_timer(&ev->timeout);
    }
    if (c->read->posted) {
        ngx_delete_posted_event(c->read);
    }
    if (c->write->posted) {
        ngx_delete_posted_event(c->write);
    }

    ngx_free_connection(c);
    c->fd = (ngx_socket_t) -1;
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
    ngx_http_error_abuse_test_script_snapshot("cleanup", 0, NULL);
#endif
}

static ngx_int_t
ngx_http_error_abuse_redis_attach(redisAsyncContext *ac, ngx_log_t *log)
{
    ngx_connection_t                    *c;
    ngx_http_error_abuse_redis_event_t  *ev;

    if (ac->ev.addRead != NULL) {
        /* already attached to an event loop */
        return NGX_ERROR;
    }

    c = ngx_get_connection(ac->c.fd, log);
    if (c == NULL) {
        return NGX_ERROR;
    }

    c->log = log;
    c->read->log = log;
    c->write->log = log;
    c->read->handler = ngx_http_error_abuse_redis_read_handler;
    c->write->handler = ngx_http_error_abuse_redis_write_handler;

    ev = &ngx_http_error_abuse_redis_worker.adapter;
    ev->context = ac;
    ev->conn = c;
    ngx_queue_init(&ev->commands);
    ev->command_sequence = 0;
    ev->timeout.handler = ngx_http_error_abuse_redis_timeout_handler;
    ev->timeout.data = ev;
    ev->timeout.log = log;
    ev->timeout.cancelable = 1;
    c->data = ev;

    ac->ev.data = ev;
    ac->ev.addRead = ngx_http_error_abuse_redis_add_read;
    ac->ev.delRead = ngx_http_error_abuse_redis_del_read;
    ac->ev.addWrite = ngx_http_error_abuse_redis_add_write;
    ac->ev.delWrite = ngx_http_error_abuse_redis_del_write;
    ac->ev.scheduleTimer = ngx_http_error_abuse_redis_schedule_timer;
    ac->ev.cleanup = ngx_http_error_abuse_redis_cleanup;

    return NGX_OK;
}

static void
ngx_http_error_abuse_redis_handshake_callback(redisAsyncContext *ac,
    void *data, void *privdata)
{
    redisReply                          *reply = data;
    ngx_http_error_abuse_redis_worker_t *worker = ac->data;
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
    ngx_http_error_abuse_test_script_t *test = privdata;

    if (test != NULL) {
        ngx_http_error_abuse_test_script_called++;
        ngx_log_error(NGX_LOG_NOTICE, worker->log, 0,
                      "EA_SCRIPT callback_gen=%ui", test->generation);
        ngx_http_error_abuse_test_script_snapshot(
            "callback", test->slot, reply);
    }
#endif

    if (reply == NULL) {
        /* connection-level error; disconnect callback drives reconnect */
        return;
    }
    if (reply->type == REDIS_REPLY_ERROR) {
        worker->ready = 0;
        ngx_log_error(NGX_LOG_ERR, worker->log, 0,
                      "error_abuse: Redis handshake (AUTH/SELECT) failed "
                      "(type=%d, detail_len=%uz); disconnecting", reply->type,
                      reply->str ? reply->len : 0);
        redisAsyncDisconnect(ac);
    }
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
    if (test != NULL) {
        ngx_http_error_abuse_test_script_snapshot("post", test->slot, reply);
    }
#endif
}

static void
ngx_http_error_abuse_redis_connect_callback(const redisAsyncContext *ac,
    int status)
{
    ngx_http_error_abuse_redis_worker_t *worker;
    int                                  rc = REDIS_OK;

    worker = ac->data;
    if (status == REDIS_OK) {
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
        ngx_http_error_abuse_test_script_snapshot("previous", 0, NULL);
        ngx_http_error_abuse_test_script_generation++;
        ngx_http_error_abuse_test_script_queued = 0;
        ngx_http_error_abuse_test_script_called = 0;
        ngx_http_error_abuse_test_record_generation++;
        ngx_http_error_abuse_test_record_queued = 0;
        ngx_http_error_abuse_test_record_called = 0;
        ngx_http_error_abuse_test_record_nulls = 0;
#endif
        worker->ready = 1;
        worker->reconnect_backoff = 0;   /* PERF-4: reset on success */
        ngx_log_error(NGX_LOG_NOTICE, worker->log, 0,
                      "error_abuse connected to Redis at \"%V:%ui\"",
                      &worker->conf->host, worker->conf->port);

        /* Send AUTH and SELECT first; hiredis preserves command order so
         * these complete before any GET/EVAL queued by a request. COR-5: if a
         * handshake command cannot even be queued, the connection is unusable —
         * disconnect so the reconnect path retries cleanly. */
        if (worker->conf->password.len) {
            if (worker->conf->user.len) {
                rc = ngx_http_error_abuse_redis_command(worker->context,
                    ngx_http_error_abuse_redis_handshake_callback, NULL,
                    "AUTH %b %b",
                    worker->conf->user.data,
                    (size_t) worker->conf->user.len,
                    worker->conf->password.data,
                    (size_t) worker->conf->password.len);
            } else {
                rc = ngx_http_error_abuse_redis_command(worker->context,
                    ngx_http_error_abuse_redis_handshake_callback, NULL,
                    "AUTH %b",
                    worker->conf->password.data,
                    (size_t) worker->conf->password.len);
            }
        }
        if (rc == REDIS_OK && worker->conf->db > 0) {
            rc = ngx_http_error_abuse_redis_command(worker->context,
                ngx_http_error_abuse_redis_handshake_callback, NULL,
                "SELECT %d", (int) worker->conf->db);
        }
        if (rc == REDIS_OK) {
            /* Prime the script cache so request-path EVALSHA calls hit. hiredis
             * preserves order, so this completes before any queued EVALSHA. */
            rc = ngx_http_error_abuse_redis_command(worker->context,
                ngx_http_error_abuse_redis_handshake_callback,
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
                &ngx_http_error_abuse_test_scripts[0],
#else
                NULL,
#endif
                "SCRIPT LOAD %b",
                (const char *) ngx_http_error_abuse_redis_check_script,
                (size_t) (sizeof(ngx_http_error_abuse_redis_check_script)
                          - 1));
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
            ngx_http_error_abuse_test_script_queue(rc, 1);
#endif
        }
        if (rc == REDIS_OK) {
            rc = ngx_http_error_abuse_redis_command(worker->context,
                ngx_http_error_abuse_redis_handshake_callback,
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
                &ngx_http_error_abuse_test_scripts[1],
#else
                NULL,
#endif
                "SCRIPT LOAD %b",
                (const char *) ngx_http_error_abuse_redis_record_script,
                (size_t) (sizeof(ngx_http_error_abuse_redis_record_script)
                          - 1));
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
            ngx_http_error_abuse_test_script_queue(rc, 2);
#endif
        }
        if (rc != REDIS_OK) {
            worker->ready = 0;
            ngx_log_error(NGX_LOG_ERR, worker->log, 0,
                          "error_abuse: failed to queue Redis handshake; "
                          "disconnecting");
            if (worker->context != NULL) {
                redisAsyncDisconnect(worker->context);
            }
        }
    } else {
        worker->ready = 0;
        ngx_log_error(NGX_LOG_WARN, worker->log, 0,
                      "error_abuse Redis connection failed "
                      "(status=%d, error=%d)", status, ac->err);
        /* hiredis frees an initial connect failure without invoking the
         * disconnect callback. Drop the borrowed context now; its event
         * cleanup still owns detaching nginx before hiredis closes the fd. */
        worker->context = NULL;
        ngx_http_error_abuse_redis_arm_reconnect();
    }
}

static void
ngx_http_error_abuse_redis_disconnect_callback(const redisAsyncContext *ac,
    int status)
{
    ngx_http_error_abuse_redis_worker_t *worker;

    worker = ac->data;
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
    ngx_log_error(NGX_LOG_NOTICE, worker->log, 0,
                  "EA_BREAK disconnect status=%d error=%d text=%s",
                  status, ac->err, ac->errstr);
#endif
    worker->context = NULL;
    worker->ready = 0;
    ngx_http_error_abuse_redis_arm_reconnect();
}

/* Configure identity before hiredis can advance the TLS handshake. SNI alone
 * does not authenticate the peer. SSL_write withholds queued AUTH/SELECT/SCRIPT
 * bytes until OpenSSL has verified the chain and the configured identity. */
static ngx_int_t
ngx_http_error_abuse_redis_start_tls(redisAsyncContext *ac,
    ngx_http_error_abuse_redis_worker_t *worker)
{
    SSL         *ssl;
    ngx_str_t    identity;
    in_addr_t    addr4;
    u_char      *address;
    size_t       address_len;
    char         ip[NGX_INET6_ADDRSTRLEN + 1];
#if (NGX_HAVE_INET6)
    u_char      addr6[16];
#endif

    identity = worker->conf->sni;
    /* ngx_parse_url accepts bracketed IPv6; OpenSSL expects the bare IP. */
    if (identity.len > 2 && identity.data[0] == '['
        && identity.data[identity.len - 1] == ']')
    {
        identity.data++;
        identity.len -= 2;
    }
    address = NULL;
    address_len = 0;
    addr4 = ngx_inet_addr(identity.data, identity.len);
    if (addr4 != INADDR_NONE
        || (identity.len == sizeof("255.255.255.255") - 1
            && ngx_strncmp(identity.data, "255.255.255.255",
                           identity.len) == 0))
    {
        address = (u_char *) &addr4;
        address_len = sizeof(addr4);
    }
#if (NGX_HAVE_INET6)
    if (ngx_inet6_addr(identity.data, identity.len, addr6) == NGX_OK) {
        address = addr6;
        address_len = sizeof(addr6);
    }
#endif
    /* sni remains the original config text; make a terminated copy only
     * for bracketed IPv6. Other identities are already terminated. */
    if (identity.data != worker->conf->sni.data) {
        if (identity.len >= sizeof(ip)) {
            return NGX_ERROR;
        }
        ngx_memcpy(ip, identity.data, identity.len);
        ip[identity.len] = '\0';
        identity.data = (u_char *) ip;
    }
    if (worker->ssl == NULL) {
        redisInitOpenSSL();
        worker->ssl = ngx_http_error_abuse_tls_context();
        if (worker->ssl == NULL) {
            ngx_log_error(NGX_LOG_ERR, worker->log, 0,
                "error_abuse: Redis TLS context init failed");
            return NGX_ERROR;
        }
    }
    ssl = ngx_http_error_abuse_tls_session(worker->ssl,
                                         (char *) identity.data,
                                         address, address_len);
    if (ssl == NULL) {
        ngx_log_error(NGX_LOG_ERR, worker->log, 0,
            "error_abuse: Redis TLS identity setup failed");
        return NGX_ERROR;
    }
    /* redisInitiateSSL transfers ownership only on REDIS_OK. */
    if (redisInitiateSSL(&ac->c, ssl) != REDIS_OK) {
        SSL_free(ssl);
        ngx_log_error(NGX_LOG_ERR, worker->log, 0,
            "error_abuse: Redis TLS handshake init failed (error=%d)",
            ac->c.err);
        return NGX_ERROR;
    }

    return NGX_OK;
}

static ngx_int_t
ngx_http_error_abuse_redis_connect(void)
{
    struct timeval                       timeout;
    redisAsyncContext                   *ac;
    ngx_http_error_abuse_redis_worker_t *worker;

    worker = &ngx_http_error_abuse_redis_worker;
    ac = redisAsyncConnect((char *) worker->conf->host.data,
                           worker->conf->port);
    if (ac == NULL) {
        return NGX_ERROR;
    }
    if (ac->err) {
        redisAsyncFree(ac);
        return NGX_ERROR;
    }

    if (worker->conf->tls
        && ngx_http_error_abuse_redis_start_tls(ac, worker) != NGX_OK)
    {
        redisAsyncFree(ac);
        return NGX_ERROR;
    }

    ac->data = worker;
    if (ngx_http_error_abuse_redis_attach(ac, worker->log) != NGX_OK) {
        redisAsyncFree(ac);
        return NGX_ERROR;
    }

    worker->context = ac;
    timeout.tv_sec = worker->conf->timeout / 1000;
    timeout.tv_usec = (worker->conf->timeout % 1000) * 1000;
    (void) redisAsyncSetTimeout(ac, timeout);
    (void) redisAsyncSetConnectCallback(
        ac, ngx_http_error_abuse_redis_connect_callback);
    (void) redisAsyncSetDisconnectCallback(
        ac, ngx_http_error_abuse_redis_disconnect_callback);

    return NGX_OK;
}

/* PERF-4: arm the reconnect timer with capped exponential backoff and
 * per-worker jitter so an outage does not produce a synchronized 1 Hz
 * reconnect storm across every worker. Reset by a successful connect. */
static void
ngx_http_error_abuse_redis_arm_reconnect(void)
{
    ngx_http_error_abuse_redis_worker_t *w;
    ngx_msec_t                           base, delay, jitter;

    w = &ngx_http_error_abuse_redis_worker;
    if (w->exiting || w->reconnect.timer_set) {
        return;
    }

#if (NGX_HTTP_ERROR_ABUSE_TEST_REDIS_BACKOFF_CAP)
    /* Reach the production cap on the first disconnected test-peer session,
     * instead of waiting through 1+2+4+8+16 seconds of real backoff. */
    if (w->reconnect_backoff == 0) {
        w->reconnect_backoff = NGX_HTTP_ERROR_ABUSE_REDIS_RECONNECT_MAX;
    }
#endif

    base = w->reconnect_backoff ? w->reconnect_backoff
                                : NGX_HTTP_ERROR_ABUSE_REDIS_RECONNECT;

    /* delay in [0.75*base, 1.25*base) */
    jitter = (ngx_msec_t) (ngx_random() % (base / 2 + 1));
    delay = base - base / 4 + jitter;

    w->reconnect_backoff =
        (base * 2 > NGX_HTTP_ERROR_ABUSE_REDIS_RECONNECT_MAX)
            ? NGX_HTTP_ERROR_ABUSE_REDIS_RECONNECT_MAX
            : base * 2;

#if (NGX_HTTP_ERROR_ABUSE_TEST_REDIS_BACKOFF_TRACE)
    ngx_log_error(NGX_LOG_NOTICE, w->log, 0,
                  "error_abuse test reconnect delay=%M next=%M", delay,
                  w->reconnect_backoff);
#endif

    ngx_add_timer(&w->reconnect, delay);
}

static void
ngx_http_error_abuse_redis_reconnect(ngx_event_t *ev)
{
    ngx_http_error_abuse_redis_worker_t *worker;

    worker = ev->data;
    if (!worker->exiting && ngx_http_error_abuse_redis_connect() != NGX_OK)
    {
        ngx_http_error_abuse_redis_arm_reconnect();
    }
}

static ngx_int_t
ngx_http_error_abuse_init_process(ngx_cycle_t *cycle)
{
    ngx_uint_t                         i;
    ngx_http_error_abuse_zone_t      **zones;
    ngx_http_error_abuse_main_conf_t  *mcf;

    mcf = ngx_http_cycle_get_module_main_conf(cycle,
                                              ngx_http_error_abuse_module);
    if (mcf == NULL) {
        return NGX_OK;
    }

    /* STAB-3: cache manager/loader helpers also call init_process. They never
     * serve HTTP, so they must not open Redis connections, reconnect timers,
     * TLS contexts or persistence timers. Only real request-serving processes
     * proceed; worker-0 restriction below applies to persistence only. */
    if (ngx_process != NGX_PROCESS_SINGLE
        && ngx_process != NGX_PROCESS_WORKER)
    {
        return NGX_OK;
    }

    if (mcf->redis.configured) {
        static const u_char  hex[] = "0123456789abcdef";
        u_char               digest[20];
        u_char               check_sha[40], record_sha[40];
        ngx_uint_t           k;

        /* Precompute the EVALSHA digests of the constant scripts. */
        if (SHA1((const unsigned char *)
                 ngx_http_error_abuse_redis_check_script,
                 sizeof(ngx_http_error_abuse_redis_check_script) - 1, digest)
            == NULL)
        {
            ngx_log_error(NGX_LOG_ERR, cycle->log, 0,
                          "error_abuse: failed to digest Redis check script");
            return NGX_ERROR;
        }
        for (k = 0; k < 20; k++) {
            check_sha[k * 2] = hex[digest[k] >> 4];
            check_sha[k * 2 + 1] = hex[digest[k] & 0x0f];
        }

        if (SHA1((const unsigned char *)
                 ngx_http_error_abuse_redis_record_script,
                 sizeof(ngx_http_error_abuse_redis_record_script) - 1, digest)
            == NULL)
        {
            ngx_log_error(NGX_LOG_ERR, cycle->log, 0,
                          "error_abuse: failed to digest Redis record script");
            return NGX_ERROR;
        }
        for (k = 0; k < 20; k++) {
            record_sha[k * 2] = hex[digest[k] >> 4];
            record_sha[k * 2 + 1] = hex[digest[k] & 0x0f];
        }
        ngx_memcpy(ngx_http_error_abuse_check_script_sha, check_sha,
                   sizeof(check_sha));
        ngx_memcpy(ngx_http_error_abuse_script_sha, record_sha,
                   sizeof(record_sha));

        ngx_memzero(&ngx_http_error_abuse_redis_worker,
                    sizeof(ngx_http_error_abuse_redis_worker));
        ngx_http_error_abuse_redis_worker.conf = &mcf->redis;
        ngx_http_error_abuse_redis_worker.log = cycle->log;
        ngx_http_error_abuse_redis_worker.nonce =
            ((uint64_t) ngx_current_msec << 32)
            ^ (uint64_t) ngx_random()
            ^ (uint64_t) ngx_pid;
        ngx_http_error_abuse_redis_worker.reconnect.handler =
            ngx_http_error_abuse_redis_reconnect;
        ngx_http_error_abuse_redis_worker.reconnect.data =
            &ngx_http_error_abuse_redis_worker;
        ngx_http_error_abuse_redis_worker.reconnect.log = cycle->log;
        ngx_http_error_abuse_redis_worker.reconnect.cancelable = 1;
        if (ngx_http_error_abuse_redis_connect() != NGX_OK) {
            ngx_http_error_abuse_redis_arm_reconnect();
        }
    }

#if !(NGX_WIN32)
    if (ngx_process != NGX_PROCESS_SINGLE
        && (ngx_process != NGX_PROCESS_WORKER || ngx_worker != 0))
    {
        return NGX_OK;
    }
    ngx_http_error_abuse_adopt_persist_epoch(mcf);
#endif

    zones = mcf->zones.elts;
    for (i = 0; i < mcf->zones.nelts; i++) {
        if (zones[i]->persist.len == 0) {
            continue;
        }

#if (NGX_WIN32)
        if (ngx_http_error_abuse_platform_owner_try(zones[i], cycle->log)
            == NGX_ERROR)
        {
            continue;
        }
#endif

        ngx_memzero(&zones[i]->persist_event, sizeof(ngx_event_t));
        zones[i]->persist_event.handler =
            ngx_http_error_abuse_persist_handler;
        zones[i]->persist_event.data = zones[i];
        zones[i]->persist_event.log = cycle->log;
        zones[i]->persist_event.cancelable = 1;

#if (NGX_THREADS)
        /* PERF-1: one reusable thread task per zone (guarded by persist_busy,
         * so only one save is ever in flight). */
        zones[i]->persist_task = ngx_thread_task_alloc(cycle->pool,
            sizeof(ngx_http_error_abuse_save_ctx_t));
        if (zones[i]->persist_task != NULL) {
            ngx_http_error_abuse_save_ctx_t *tctx =
                zones[i]->persist_task->ctx;
            tctx->zone = zones[i];
            zones[i]->persist_task->handler =
                ngx_http_error_abuse_persist_thread;
            zones[i]->persist_task->event.handler =
                ngx_http_error_abuse_persist_complete;
            zones[i]->persist_task->event.data = tctx;
        }
#endif

        ngx_add_timer(&zones[i]->persist_event,
                      zones[i]->persist_interval);
    }

    return NGX_OK;
}

/* Keep periodic writes nonblocking; only shutdown waits briefly for a peer.
 * Invalid ownership and I/O errors are permanent for this attempt. */
static void
ngx_http_error_abuse_save_final(ngx_http_error_abuse_zone_t *zone,
    ngx_log_t *log)
{
    ngx_uint_t  attempt;
    ngx_int_t   rc;

    for (attempt = 0; /* void */; attempt++) {
        rc = ngx_http_error_abuse_save(zone, log);
        if (rc != NGX_AGAIN || attempt == 10) {
            break;
        }
        ngx_msleep(10);
    }
    if (rc != NGX_OK && rc != NGX_DECLINED) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "error_abuse: final snapshot save failed for \"%V\"",
                      &zone->persist);
    }
}

static void
ngx_http_error_abuse_exit_process(ngx_cycle_t *cycle)
{
    ngx_uint_t                         i;
    ngx_http_error_abuse_zone_t      **zones;
    ngx_http_error_abuse_main_conf_t  *mcf;

    if (ngx_http_error_abuse_redis_worker.conf != NULL) {
        ngx_http_error_abuse_redis_worker.exiting = 1;
        if (ngx_http_error_abuse_redis_worker.reconnect.timer_set) {
            ngx_del_timer(&ngx_http_error_abuse_redis_worker.reconnect);
        }
        if (ngx_http_error_abuse_redis_worker.context != NULL) {
            redisAsyncFree(ngx_http_error_abuse_redis_worker.context);
            ngx_http_error_abuse_redis_worker.context = NULL;
        }
        if (ngx_http_error_abuse_redis_worker.ssl != NULL) {
            SSL_CTX_free(ngx_http_error_abuse_redis_worker.ssl);
            ngx_http_error_abuse_redis_worker.ssl = NULL;
        }
    }

    mcf = ngx_http_cycle_get_module_main_conf(cycle,
                                              ngx_http_error_abuse_module);
    if (mcf == NULL) {
        return;
    }

#if !(NGX_WIN32)
    if (ngx_process != NGX_PROCESS_SINGLE
        && (ngx_process != NGX_PROCESS_WORKER || ngx_worker != 0))
    {
        return;
    }
#endif

    zones = mcf->zones.elts;
    for (i = 0; i < mcf->zones.nelts; i++) {
        if (zones[i]->persist.len != 0) {
#if (NGX_WIN32)
            if (!zones[i]->persist_owner.owned) {
                ngx_http_error_abuse_platform_owner_release(zones[i],
                                                             cycle->log);
                continue;
            }
#endif
            ngx_http_error_abuse_save_final(zones[i], cycle->log);
            /* Release the reused serialize buffer (the thread pool has already
             * been drained by its own earlier exit handler, so no in-flight
             * write still references it). */
            if (zones[i]->persist_buf != NULL) {
                ngx_free(zones[i]->persist_buf);
                zones[i]->persist_buf = NULL;
                zones[i]->persist_buf_cap = 0;
            }
            ngx_http_error_abuse_platform_owner_release(zones[i], cycle->log);
        }
    }
}

#if (NGX_THREADS)
static void
ngx_http_error_abuse_persist_thread(void *data, ngx_log_t *log)
{
    ngx_http_error_abuse_save_ctx_t  *ctx = data;

    ctx->rc = ngx_http_error_abuse_write_file(ctx->buffer, ctx->len,
                                              &ctx->zone->persist, log);
}

static void
ngx_http_error_abuse_persist_complete(ngx_event_t *ev)
{
    ngx_http_error_abuse_save_ctx_t  *ctx = ev->data;

    /* ctx->buffer points at the zone-owned reusable serialize buffer; the next
     * serialize reuses it. Just clear the handle and release the in-flight
     * guard so the next tick can serialize again. */
    ctx->buffer = NULL;
    ctx->zone->persist_busy = 0;
}
#endif

static void
ngx_http_error_abuse_persist_handler(ngx_event_t *ev)
{
    ngx_int_t                     owner_rc;
    ngx_http_error_abuse_zone_t  *zone;

    zone = ev->data;

#if !(NGX_WIN32)
    if (ngx_http_error_abuse_persist_epoch_pool != NULL
        && *(ngx_atomic_t *) ngx_http_error_abuse_persist_epoch_pool->data
           != ngx_http_error_abuse_persist_generation)
    {
        return;
    }
#endif

    owner_rc = ngx_http_error_abuse_platform_owner_try(zone, ev->log);
    if (owner_rc != NGX_OK) {
        if (owner_rc == NGX_DECLINED) {
            ngx_add_timer(ev, zone->persist_interval);
        }
        return;
    }

#if (NGX_THREADS)
    {
        ngx_thread_pool_t  *tp;
        ngx_str_t           tp_name = ngx_string("default");

        tp = ngx_thread_pool_get((ngx_cycle_t *) ngx_cycle, &tp_name);
        if (tp != NULL && zone->persist_task != NULL) {
            if (!zone->persist_busy) {
                ngx_http_error_abuse_save_ctx_t *ctx = zone->persist_task->ctx;

                ctx->buffer = ngx_http_error_abuse_serialize(zone, ev->log,
                                                             &ctx->len);
                if (ctx->buffer != NULL) {
                    zone->persist_busy = 1;
                    if (ngx_thread_task_post(tp, zone->persist_task)
                        != NGX_OK)
                    {
                        /* Could not queue: fall back to a synchronous write
                         * this tick rather than dropping the snapshot. The
                         * buffer is zone-owned and reused — do not free. */
                        zone->persist_busy = 0;
                        (void) ngx_http_error_abuse_write_file(ctx->buffer,
                            ctx->len, &zone->persist, ev->log);
                        ctx->buffer = NULL;
                    }
                }
            }
            /* busy: a previous save is still in flight — skip this tick. */
            ngx_add_timer(ev, zone->persist_interval);
            return;
        }
    }
#endif

    (void) ngx_http_error_abuse_save(zone, ev->log);
    ngx_add_timer(ev, zone->persist_interval);
}

static ngx_inline ngx_uint_t
ngx_http_error_abuse_platform_interrupted(ngx_err_t err)
{
#if (NGX_WIN32)
    return ngx_http_error_abuse_win32_interrupted(err);
#else
    return err == NGX_EINTR;
#endif
}

static ngx_inline ngx_fd_t
ngx_http_error_abuse_platform_create_temp(u_char *path, ngx_log_t *log)
{
#if (NGX_WIN32)
    return ngx_http_error_abuse_win32_create_temp(path, log);
#else
    (void) log;
    return ngx_open_file(path, NGX_FILE_WRONLY,
                         O_CREAT|O_EXCL|O_NOFOLLOW, NGX_FILE_OWNER_ACCESS);
#endif
}

static ngx_inline ngx_int_t
ngx_http_error_abuse_platform_flush_file(ngx_fd_t fd)
{
#if (NGX_WIN32)
    return ngx_http_error_abuse_win32_flush_file(fd);
#else
    return fsync(fd) == 0 ? NGX_OK : NGX_ERROR;
#endif
}

static ngx_inline ngx_int_t
ngx_http_error_abuse_platform_replace(u_char *from, ngx_str_t *to,
    ngx_log_t *log)
{
#if (NGX_WIN32)
    return ngx_http_error_abuse_win32_replace(from, to, log);
#else
    (void) log;
    return ngx_rename_file(from, to->data) == NGX_FILE_ERROR
           ? NGX_ERROR : NGX_OK;
#endif
}

static ngx_int_t
ngx_http_error_abuse_write_all(ngx_fd_t fd, u_char *data, size_t len)
{
    ssize_t  n;

    while (len != 0) {
#if (NGX_HTTP_ERROR_ABUSE_TEST_SHORT_WRITE)
        n = ngx_write_fd(fd, data, len > 1 ? 1 : len);
#else
        n = ngx_write_fd(fd, data, len);
#endif
        if (n > 0) {
            data += n;
            len -= (size_t) n;
            continue;
        }

        if (n == NGX_ERROR
            && ngx_http_error_abuse_platform_interrupted(ngx_errno))
        {
            continue;
        }

        return NGX_ERROR;
    }

    return NGX_OK;
}

static ngx_int_t
ngx_http_error_abuse_read_all(ngx_fd_t fd, u_char *data, size_t len)
{
    ssize_t  n;

    while (len != 0) {
#if (NGX_HTTP_ERROR_ABUSE_TEST_SHORT_READ)
        n = ngx_read_fd(fd, data, len > 1 ? 1 : len);
#else
        n = ngx_read_fd(fd, data, len);
#endif
        if (n > 0) {
            data += n;
            len -= (size_t) n;
            continue;
        }

        if (n == NGX_ERROR
            && ngx_http_error_abuse_platform_interrupted(ngx_errno))
        {
            continue;
        }

        return NGX_ERROR;
    }

    return NGX_OK;
}

/* STAB-2: sync the directory containing `path` where the platform supports it.
 * Best-effort: logs but does not fail the save on error. */
static void
ngx_http_error_abuse_platform_sync_parent(u_char *path, ngx_log_t *log)
{
#if (NGX_WIN32)
    ngx_http_error_abuse_win32_sync_parent(path, log);
#else
    u_char    *slash;
    ngx_fd_t   dfd;
    u_char     dir[NGX_MAX_PATH];
    size_t     len;

    slash = (u_char *) strrchr((char *) path, '/');
    if (slash == NULL || slash == path) {
        ngx_memcpy(dir, slash == path ? (u_char *) "/" : (u_char *) ".", 2);
    } else {
        len = slash - path;
        if (len >= sizeof(dir)) {
            return;
        }
        ngx_memcpy(dir, path, len);
        dir[len] = '\0';
    }

    dfd = open((const char *) dir, O_RDONLY|O_DIRECTORY);
    if (dfd == -1) {
        ngx_log_error(NGX_LOG_WARN, log, ngx_errno,
                      "open(\"%s\") for fsync failed", dir);
        return;
    }
    if (fsync(dfd) == -1) {
        ngx_log_error(NGX_LOG_WARN, log, ngx_errno,
                      "fsync(\"%s\") failed", dir);
    }
    (void) close(dfd);
#endif
}

/* RA02-EA-11: with persist_secret, the v3 HMAC input is
 *   "NGEAB-HMAC-v3" || u32le(len(zone name)) || zone name
 *   || u32le(len(key expression)) || key expression || header || payload
 * so a snapshot authenticated for one zone (or one key expression) fails
 * verification in any other zone that shares the secret and threshold. */
static ngx_str_t  ngx_http_error_abuse_mac_domain =
    ngx_string("NGEAB-HMAC-v3");

/* Bytes the caller reserves in front of the snapshot header for the binding
 * prefix; zero when no secret is configured. */
static size_t
ngx_http_error_abuse_mac_bind_len(ngx_http_error_abuse_zone_t *zone)
{
    if (zone->persist_secret.len == 0) {
        return 0;
    }

    return ngx_http_error_abuse_mac_domain.len
           + 4 + zone->name.len + 4 + zone->key.value.len;
}

/* Compute the v3 HMAC of the `len` snapshot bytes at `in` into `mac`. The
 * binding prefix is built in the mac_bind_len() bytes the caller reserved
 * directly before `in`, so one contiguous HMAC() call covers prefix, header
 * and payload without copying the payload. */
static ngx_int_t
ngx_http_error_abuse_snapshot_mac(ngx_http_error_abuse_zone_t *zone,
    u_char *in, size_t len, u_char *mac)
{
    u_char        *start, *p;
    size_t         bind;
    unsigned int   maclen;

    if (zone->persist_secret.len > INT_MAX) {
        return NGX_ERROR;
    }

    bind = ngx_http_error_abuse_mac_bind_len(zone);
    start = in - bind;

    p = ngx_cpymem(start, ngx_http_error_abuse_mac_domain.data,
                   ngx_http_error_abuse_mac_domain.len);
    p = ngx_http_error_abuse_put_u32(p, (uint32_t) zone->name.len);
    p = ngx_cpymem(p, zone->name.data, zone->name.len);
    p = ngx_http_error_abuse_put_u32(p, (uint32_t) zone->key.value.len);
    (void) ngx_cpymem(p, zone->key.value.data, zone->key.value.len);

    maclen = NGX_HTTP_ERROR_ABUSE_MAC_LEN;
    if (HMAC(EVP_sha256(), zone->persist_secret.data,
             (int) zone->persist_secret.len, start, bind + len, mac, &maclen)
        == NULL
        || maclen != NGX_HTTP_ERROR_ABUSE_MAC_LEN)
    {
        return NGX_ERROR;
    }

    return NGX_OK;
}

/* PERF-1: serialize the whole zone into the zone-owned grow-only buffer while
 * holding the slab mutex only for the copy (no I/O under the lock). Returns the
 * borrowed buffer and its length, or NULL; the caller must not free it. */
static u_char *
ngx_http_error_abuse_serialize(ngx_http_error_abuse_zone_t *zone,
    ngx_log_t *log, size_t *outlen)
{
    u_char                       *buffer, *p, *last, *h;
    size_t                        capacity, key_len, total, bind;
    uint32_t                      records, crc;
    ngx_uint_t                    i;
    ngx_queue_t                  *q;
    time_t                       *events;
    ngx_http_error_abuse_node_t  *ean;

    capacity = zone->shm_zone->shm.size;
    bind = ngx_http_error_abuse_mac_bind_len(zone);
    /* SEC-5: reserve room for the trailing HMAC when a secret is configured,
     * and (RA02-EA-11) for the v3 HMAC binding prefix in front of the header.
     * PERF: serialize runs single-threaded (event loop, never concurrent with
     * an in-flight write — persist_busy gates that), so keep one grow-only
     * buffer per zone instead of mmap/munmap-ing the whole shm size every
     * persist tick. Owned by the zone; never freed by the caller. */
    {
        size_t  need = bind + capacity + NGX_HTTP_ERROR_ABUSE_MAC_LEN;

        if (zone->persist_buf == NULL || zone->persist_buf_cap < need) {
            u_char  *nb = ngx_alloc(need, log);
            if (nb == NULL) {
                return NULL;
            }
            if (zone->persist_buf != NULL) {
                ngx_free(zone->persist_buf);
            }
            zone->persist_buf = nb;
            zone->persist_buf_cap = need;
        }
    }
    buffer = zone->persist_buf + bind;

    p = buffer + NGX_HTTP_ERROR_ABUSE_FILE_HDR_LEN;
    last = buffer + capacity;
    records = 0;

    ngx_shmtx_lock(&zone->shpool->mutex);

    for (q = ngx_queue_last(&zone->sh->queue);
         q != ngx_queue_sentinel(&zone->sh->queue);
         q = ngx_queue_prev(q))
    {
        ean = ngx_queue_data(q, ngx_http_error_abuse_node_t, queue);
        key_len = ean->key_len;

        if ((size_t) (last - p)
            < ngx_http_error_abuse_serialize_rec_len(key_len,
                                                      ean->event_count))
        {
            break;
        }

        /* RFC-3: each field written explicitly little-endian. */
        p = ngx_http_error_abuse_put_u16(p, (uint16_t) ean->key_len);
        p = ngx_http_error_abuse_put_u16(p, (uint16_t) ean->event_count);
        p = ngx_http_error_abuse_put_u64(p, (uint64_t) ean->blocked_until);
        p = ngx_http_error_abuse_put_u64(p, (uint64_t) ean->last_seen);
        p = ngx_cpymem(p, ean->data, key_len);

        events = ngx_http_error_abuse_events(ean);
        for (i = 0; i < ean->event_count; i++) {
            p = ngx_http_error_abuse_put_u64(p, (uint64_t)
                events[(ean->event_head + i) % zone->threshold]);
        }
        records++;
    }

    ngx_shmtx_unlock(&zone->shpool->mutex);

    /* RFC-3: header is magic(8) + version + threshold + records + crc32, all
     * little-endian. CRC32 covers the payload after the header. */
    crc = ngx_crc32_long(buffer + NGX_HTTP_ERROR_ABUSE_FILE_HDR_LEN,
                         p - buffer - NGX_HTTP_ERROR_ABUSE_FILE_HDR_LEN);
    h = buffer;
    ngx_memcpy(h, NGX_HTTP_ERROR_ABUSE_FILE_MAGIC,
               NGX_HTTP_ERROR_ABUSE_FILE_MAGIC_LEN);
    h += NGX_HTTP_ERROR_ABUSE_FILE_MAGIC_LEN;
    h = ngx_http_error_abuse_put_u32(h, NGX_HTTP_ERROR_ABUSE_VERSION);
    h = ngx_http_error_abuse_put_u32(h, (uint32_t) zone->threshold);
    h = ngx_http_error_abuse_put_u32(h, records);
    (void) ngx_http_error_abuse_put_u32(h, crc);

    total = (size_t) (p - buffer);

    /* SEC-5: authenticate header + payload with HMAC-SHA256 (appended);
     * RA02-EA-11: the MAC is bound to this zone (see snapshot_mac()). */
    if (zone->persist_secret.len != 0) {
        if (ngx_http_error_abuse_snapshot_mac(zone, buffer, total, p)
            != NGX_OK)
        {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "error_abuse: HMAC computation failed for \"%V\"",
                          &zone->persist);
            return NULL;   /* buffer is zone-owned; reused next tick */
        }
        p += NGX_HTTP_ERROR_ABUSE_MAC_LEN;
    }

    *outlen = (size_t) (p - buffer);
    return buffer;
}

#if (NGX_WIN32 || NGX_HTTP_ERROR_ABUSE_HAVE_FLOCK)

/* A permanent marker owns this reserved namespace.  Never adopt an existing
 * directory without it: a filename, PID or age cannot establish ownership.
 * The lease stays open through rename; closing it releases the kernel lock
 * after a crash as well as on normal completion.  flock locks each open file
 * description: process-associated fcntl locks would let alias zones in the
 * same worker delete one another's active slot. */
static ngx_fd_t
ngx_http_error_abuse_temp_lease(u_char *directory, u_char *owner,
    ngx_uint_t *fresh, ngx_int_t *status, ngx_log_t *log)
{
#if (NGX_WIN32)
    return ngx_http_error_abuse_win32_temp_lease(directory, owner, fresh,
                                                status, log);
#else
    ngx_fd_t         fd;
    ngx_file_info_t  fi;

    (void) log;
    *status = NGX_ERROR;
    *fresh = ngx_create_dir(directory, 0700) == 0;
    if (!*fresh && ngx_errno != NGX_EEXIST) {
        return NGX_INVALID_FILE;
    }
    if (lstat((char *) directory, &fi) == -1 || !ngx_is_dir(&fi)
        || fi.st_uid != geteuid() || (fi.st_mode & 0777) != 0700)
    {
        return NGX_INVALID_FILE;
    }
    fd = ngx_open_file(owner, NGX_FILE_RDWR,
                       O_NOFOLLOW|O_NONBLOCK
                       | (*fresh ? O_CREAT|O_EXCL : 0), 0600);
    if (fd == NGX_INVALID_FILE) {
        return fd;
    }
    /* An existing opener must not lease an unpublished marker before its
     * creator can lock it.  A fresh file reaches this size only after its
     * creator holds the lease and writes the immutable marker. */
    if (ngx_fd_info(fd, &fi) == NGX_FILE_ERROR || !ngx_is_file(&fi)
        || fi.st_uid != geteuid() || (fi.st_mode & 0777) != 0600
        || fi.st_nlink != 1
        || (!*fresh && fi.st_size != sizeof("NGEAB-TEMP-v1\n") - 1))
    {
        if (*fresh) {
            (void) ngx_delete_file(owner);
        }
        (void) ngx_close_file(fd);
        return NGX_INVALID_FILE;
    }
    if (flock(fd, LOCK_EX|LOCK_NB) != 0) {
        if (ngx_errno == NGX_EAGAIN) {
            *status = NGX_AGAIN;
        }
        if (*fresh) {
            (void) ngx_delete_file(owner);
        }
        (void) ngx_close_file(fd);
        return NGX_INVALID_FILE;
    }
    return fd;
#endif
}

static ngx_fd_t
ngx_http_error_abuse_prepare_temp(ngx_str_t *persist, u_char *tmp,
    ngx_int_t *status, ngx_log_t *log)
{
    static const u_char  magic[] = "NGEAB-TEMP-v1\n";
    u_char               marker[sizeof(magic)], *directory, *owner;
    ngx_fd_t             lease;
    ngx_uint_t           fresh;
    ssize_t              n;

    *status = NGX_ERROR;
    directory = ngx_alloc(2 * persist->len + 64, log);
    if (directory == NULL) {
        return NGX_INVALID_FILE;
    }
    owner = directory + persist->len + 16;
    ngx_sprintf(directory, "%V.eab-tmp%Z", persist);
    ngx_sprintf(owner, "%V.eab-tmp/owner%Z", persist);
    ngx_sprintf(tmp, "%V.eab-tmp/snapshot%Z", persist);

    lease = ngx_http_error_abuse_temp_lease(directory, owner, &fresh, status,
                                             log);
    if (lease == NGX_INVALID_FILE) {
        if (fresh) {
            (void) ngx_delete_dir(directory);
        }
        ngx_free(directory);
        return lease;
    }
    if (fresh) {
        if (ngx_http_error_abuse_write_all(lease, (u_char *) magic,
                                          sizeof(magic) - 1) != NGX_OK)
        {
            /* Unpublished: no contender can validate this partial marker.
             * Remove only our exclusive creation; never a published marker. */
            (void) ngx_delete_file(owner);
            (void) ngx_close_file(lease);
            (void) ngx_delete_dir(directory);
            ngx_free(directory);
            return NGX_INVALID_FILE;
        }
        if (ngx_http_error_abuse_platform_flush_file(lease) != NGX_OK) {
            (void) ngx_close_file(lease);
            ngx_free(directory);
            return NGX_INVALID_FILE;
        }
    } else {
        n = ngx_read_fd(lease, marker, sizeof(marker));
        if (n != sizeof(magic) - 1
            || ngx_memcmp(marker, magic, sizeof(magic) - 1) != 0)
        {
            (void) ngx_close_file(lease);
            ngx_free(directory);
            return NGX_INVALID_FILE;
        }
    }
    ngx_free(directory);

    /* Only this one reserved slot belongs to the validated marker.  Do not
     * enumerate the directory or touch legacy .tmp.PID.nonce siblings. */
    if (ngx_delete_file(tmp) == NGX_FILE_ERROR && ngx_errno != NGX_ENOENT) {
        (void) ngx_close_file(lease);
        return NGX_INVALID_FILE;
    }
    return lease;
}

/* PERF-1: write a prepared snapshot buffer off the event loop.  The shared
 * lock covers only the final epoch check and rename, never the bulk write or
 * fsync. Does not free `buffer`. */
static ngx_int_t
ngx_http_error_abuse_write_file(u_char *buffer, size_t len,
    ngx_str_t *persist, ngx_log_t *log)
{
    u_char     *tmp;
    ngx_fd_t    fd, lease;
    ngx_int_t   status;

    tmp = ngx_alloc(persist->len + 64, log);
    if (tmp == NULL) {
        return NGX_ERROR;
    }

    lease = ngx_http_error_abuse_prepare_temp(persist, tmp, &status, log);
    if (lease == NGX_INVALID_FILE) {
        if (status != NGX_AGAIN) {
            ngx_log_error(NGX_LOG_WARN, log, 0,
                          "error_abuse: temporary snapshot ownership "
                          "unavailable for \"%V\"", persist);
        }
        ngx_free(tmp);
        return status;
    }
#if !(NGX_WIN32)
    if (ngx_http_error_abuse_persist_epoch_pool == NULL
        || *(ngx_atomic_t *) ngx_http_error_abuse_persist_epoch_pool->data
           != ngx_http_error_abuse_persist_generation)
    {
        (void) ngx_close_file(lease);
        ngx_free(tmp);
        return NGX_DECLINED;
    }
#endif
    fd = ngx_http_error_abuse_platform_create_temp(tmp, log);
    if (fd == NGX_INVALID_FILE) {
        ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
                      ngx_open_file_n " \"%s\" failed", tmp);
        (void) ngx_close_file(lease);
        ngx_free(tmp);
        return NGX_ERROR;
    }

    if (ngx_http_error_abuse_write_all(fd, buffer, len) != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
                      ngx_write_fd_n " \"%s\" failed", tmp);
        (void) ngx_close_file(fd);
        (void) ngx_delete_file(tmp);
        (void) ngx_close_file(lease);
        ngx_free(tmp);
        return NGX_ERROR;
    }

    /* STAB-2: flush data before the rename so a crash cannot leave an empty
     * renamed snapshot. */
#if (NGX_HTTP_ERROR_ABUSE_TEST_FAIL_PERSIST_FSYNC)
    ngx_errno = EIO;
    if (1) {
#else
    if (ngx_http_error_abuse_platform_flush_file(fd) != NGX_OK) {
#endif
        ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
                      "fsync() \"%s\" failed", tmp);
        (void) ngx_close_file(fd);
        (void) ngx_delete_file(tmp);
        (void) ngx_close_file(lease);
        ngx_free(tmp);
        return NGX_ERROR;
    }

    if (ngx_close_file(fd) == NGX_FILE_ERROR) {
        ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
                      ngx_close_file_n " \"%s\" failed", tmp);
        (void) ngx_delete_file(tmp);
        (void) ngx_close_file(lease);
        ngx_free(tmp);
        return NGX_ERROR;
    }

#if !(NGX_WIN32)
    if (!ngx_shmtx_trylock(&ngx_http_error_abuse_persist_epoch_pool->mutex)) {
        (void) ngx_delete_file(tmp);
        (void) ngx_close_file(lease);
        ngx_free(tmp);
        return NGX_AGAIN;
    }
    if (*(ngx_atomic_t *) ngx_http_error_abuse_persist_epoch_pool->data
        != ngx_http_error_abuse_persist_generation)
    {
        ngx_shmtx_unlock(&ngx_http_error_abuse_persist_epoch_pool->mutex);
        (void) ngx_delete_file(tmp);
        (void) ngx_close_file(lease);
        ngx_free(tmp);
        return NGX_DECLINED;
    }
#endif
    if (ngx_http_error_abuse_platform_replace(tmp, persist, log) != NGX_OK) {
#if !(NGX_WIN32)
        ngx_shmtx_unlock(&ngx_http_error_abuse_persist_epoch_pool->mutex);
#endif
        ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
                      ngx_rename_file_n " \"%s\" to \"%V\" failed",
                      tmp, persist);
        (void) ngx_delete_file(tmp);
        (void) ngx_close_file(lease);
        ngx_free(tmp);
        return NGX_ERROR;
    }
#if !(NGX_WIN32)
    ngx_shmtx_unlock(&ngx_http_error_abuse_persist_epoch_pool->mutex);
#endif

    /* STAB-2: fsync the parent directory so the rename itself is durable. */
    ngx_http_error_abuse_platform_sync_parent(persist->data, log);

    (void) ngx_close_file(lease);
    ngx_free(tmp);
    return NGX_OK;
}

#else

/* Preserve snapshot writing on Unix targets without description-scoped locks.
 * Their legacy unique temps cannot be reclaimed safely. */
/* A no-http reload drops the shared epoch zone.  Its old writer and a later
 * writer then have different shared mutexes.  A stable record lock closes that
 * gap without making the master wait for a worker.  The sidecar is never
 * removed: unlinking it would let two generations lock different inodes. */
static ngx_fd_t
ngx_http_error_abuse_publication_lease(ngx_str_t *persist, ngx_log_t *log,
    ngx_int_t *status)
{
    u_char           *path;
    ngx_fd_t          fd;
    ngx_file_info_t   fi;
    ngx_uint_t        fresh;
    struct flock      lock;

    *status = NGX_ERROR;
    path = ngx_alloc(persist->len + sizeof(".eab-publish"), log);
    if (path == NULL) {
        return NGX_INVALID_FILE;
    }
    ngx_sprintf(path, "%V.eab-publish%Z", persist);
    fd = ngx_open_file(path, NGX_FILE_RDWR,
                       O_CREAT|O_EXCL|O_NOFOLLOW, 0600);
    fresh = fd != NGX_INVALID_FILE;
    if (!fresh && ngx_errno == NGX_EEXIST) {
        fd = ngx_open_file(path, NGX_FILE_RDWR, O_NOFOLLOW, 0600);
    }
    if (fd == NGX_INVALID_FILE) {
        ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
                      "cannot open error_abuse publication lease \"%s\"", path);
        ngx_free(path);
        return fd;
    }
    /* A restrictive inherited umask may remove owner write permission.  Set
     * the mode only on our new inode; never repair an existing sidecar. */
    if (fresh && fchmod(fd, 0600) == -1) {
        ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
                      "cannot set error_abuse publication lease mode \"%s\"",
                      path);
        (void) ngx_close_file(fd);
        ngx_free(path);
        return NGX_INVALID_FILE;
    }
    if (ngx_fd_info(fd, &fi) == NGX_FILE_ERROR) {
        ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
                      "cannot inspect error_abuse publication lease \"%s\"",
                      path);
        (void) ngx_close_file(fd);
        ngx_free(path);
        return NGX_INVALID_FILE;
    }
    if (!ngx_is_file(&fi) || fi.st_uid != geteuid()
        || (fi.st_mode & 0777) != 0600
        || fi.st_nlink != 1)
    {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "error_abuse publication lease \"%s\" must be a "
                      "single-link regular mode-0600 file owned by the worker",
                      path);
        (void) ngx_close_file(fd);
        ngx_free(path);
        return NGX_INVALID_FILE;
    }
    ngx_memzero(&lock, sizeof(lock));
    lock.l_type = F_WRLCK;
    lock.l_whence = SEEK_SET;
    if (fcntl(fd, F_SETLK, &lock) == -1) {
        if (ngx_errno == NGX_EACCES || ngx_errno == NGX_EAGAIN) {
            *status = NGX_AGAIN;
        } else {
            ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
                          "cannot lock error_abuse publication lease \"%s\"",
                          path);
        }
        (void) ngx_close_file(fd);
        ngx_free(path);
        return NGX_INVALID_FILE;
    }
    ngx_free(path);
    *status = NGX_OK;
    return fd;
}

/* PERF-1: write a prepared snapshot off the event loop.  The shared and
 * per-snapshot locks cover only the final epoch check and rename. */
static ngx_int_t
ngx_http_error_abuse_write_file(u_char *buffer, size_t len,
    ngx_str_t *persist, ngx_log_t *log)
{
    u_char     *tmp;
    ngx_fd_t    fd, lease;
    ngx_int_t   status;
    ngx_uint_t  i;

    tmp = ngx_alloc(persist->len + 64, log);
    if (tmp == NULL) {
        return NGX_ERROR;
    }

    /* SEC-4: create the temp exclusively (O_CREAT|O_EXCL|O_NOFOLLOW) with an
     * unpredictable suffix, retrying on collision, so no pre-created symlink
     * can redirect our write. */
    fd = NGX_INVALID_FILE;
    for (i = 0; i < 8; i++) {
        ngx_sprintf(tmp, "%V.tmp.%P.%xL%Z", persist, ngx_pid,
                    (uint64_t) ngx_random() ^ ((uint64_t) ngx_random() << 24)
                    ^ ((uint64_t) i << 48));
        fd = ngx_http_error_abuse_platform_create_temp(tmp, log);
        if (fd != NGX_INVALID_FILE || ngx_errno != NGX_EEXIST) {
            break;
        }
    }
    if (fd == NGX_INVALID_FILE) {
        ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
                      ngx_open_file_n " \"%s\" failed", tmp);
        ngx_free(tmp);
        return NGX_ERROR;
    }

    if (ngx_http_error_abuse_write_all(fd, buffer, len) != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
                      ngx_write_fd_n " \"%s\" failed", tmp);
        (void) ngx_close_file(fd);
        (void) ngx_delete_file(tmp);
        ngx_free(tmp);
        return NGX_ERROR;
    }

    /* STAB-2: flush data before the rename so a crash cannot leave an empty
     * renamed snapshot. */
#if (NGX_HTTP_ERROR_ABUSE_TEST_FAIL_PERSIST_FSYNC)
    ngx_errno = EIO;
    if (1) {
#else
    if (ngx_http_error_abuse_platform_flush_file(fd) != NGX_OK) {
#endif
        ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
                      "fsync() \"%s\" failed", tmp);
        (void) ngx_close_file(fd);
        (void) ngx_delete_file(tmp);
        ngx_free(tmp);
        return NGX_ERROR;
    }

    if (ngx_close_file(fd) == NGX_FILE_ERROR) {
        ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
                      ngx_close_file_n " \"%s\" failed", tmp);
        (void) ngx_delete_file(tmp);
        ngx_free(tmp);
        return NGX_ERROR;
    }

    /* No flock lease exists on this Unix target. Serialize publication with
     * the cycle's shared lock and the stable per-snapshot record lock. */
    if (ngx_http_error_abuse_persist_epoch_pool == NULL
        || !ngx_shmtx_trylock(&ngx_http_error_abuse_persist_epoch_pool->mutex))
    {
        (void) ngx_delete_file(tmp);
        ngx_free(tmp);
        return NGX_AGAIN;
    }
    lease = ngx_http_error_abuse_publication_lease(persist, log, &status);
    if (lease == NGX_INVALID_FILE) {
        ngx_shmtx_unlock(&ngx_http_error_abuse_persist_epoch_pool->mutex);
        (void) ngx_delete_file(tmp);
        ngx_free(tmp);
        return status;
    }
    if (*(ngx_atomic_t *) ngx_http_error_abuse_persist_epoch_pool->data
        != ngx_http_error_abuse_persist_generation)
    {
        (void) ngx_close_file(lease);
        ngx_shmtx_unlock(&ngx_http_error_abuse_persist_epoch_pool->mutex);
        (void) ngx_delete_file(tmp);
        ngx_free(tmp);
        return NGX_DECLINED;
    }
    if (ngx_http_error_abuse_platform_replace(tmp, persist, log) != NGX_OK) {
        (void) ngx_close_file(lease);
        ngx_shmtx_unlock(&ngx_http_error_abuse_persist_epoch_pool->mutex);
        ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
                      ngx_rename_file_n " \"%s\" to \"%V\" failed",
                      tmp, persist);
        (void) ngx_delete_file(tmp);
        ngx_free(tmp);
        return NGX_ERROR;
    }
    (void) ngx_close_file(lease);
    ngx_shmtx_unlock(&ngx_http_error_abuse_persist_epoch_pool->mutex);

    /* STAB-2: fsync the parent directory so the rename itself is durable. */
    ngx_http_error_abuse_platform_sync_parent(persist->data, log);

    ngx_free(tmp);
    return NGX_OK;
}

#endif

static ngx_int_t
ngx_http_error_abuse_save(ngx_http_error_abuse_zone_t *zone, ngx_log_t *log)
{
    u_char     *buffer;
    size_t      len;
    ngx_int_t   rc;

    buffer = ngx_http_error_abuse_serialize(zone, log, &len);
    if (buffer == NULL) {
        return NGX_ERROR;
    }

    rc = ngx_http_error_abuse_write_file(buffer, len, &zone->persist, log);
    /* buffer is zone-owned and reused on the next serialize — do not free. */
    return rc;
}

/* Keep FIFO opens bounded and reject final-component symlinks on POSIX.
 * O_NONBLOCK does not suppress device open side effects: the descriptor type
 * check below guarantees only that nonregular inputs are never read. */
static ngx_fd_t
ngx_http_error_abuse_open_snapshot(ngx_str_t *path, ngx_file_info_t *fi,
    ngx_log_t *log)
{
#if !(NGX_WIN32) && (!defined(O_NONBLOCK) || !defined(O_NOFOLLOW))
    (void) fi;
    ngx_log_error(NGX_LOG_WARN, log, 0,
                  "error_abuse persistence file \"%V\" restore unsupported: "
                  "nonblocking no-follow open unavailable", path);
    return NGX_INVALID_FILE;
#else
    ngx_fd_t  fd;

#if (NGX_WIN32)
    fd = ngx_open_file(path->data, NGX_FILE_RDONLY, NGX_FILE_OPEN, 0);
#else
    fd = ngx_open_file(path->data, NGX_FILE_RDONLY|O_NONBLOCK|O_NOFOLLOW,
                       NGX_FILE_OPEN, 0);
#endif
    if (fd == NGX_INVALID_FILE) {
        if (ngx_errno != NGX_ENOENT) {
            ngx_log_error(NGX_LOG_WARN, log, ngx_errno,
                          ngx_open_file_n " \"%V\" failed", path);
        }
        return NGX_INVALID_FILE;
    }

    if (ngx_fd_info(fd, fi) == NGX_FILE_ERROR) {
        ngx_log_error(NGX_LOG_WARN, log, ngx_errno,
                      ngx_fd_info_n " \"%V\" failed", path);
        (void) ngx_close_file(fd);
        return NGX_INVALID_FILE;
    }

    if (!ngx_is_file(fi)) {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "error_abuse persistence file \"%V\" is not regular; "
                      "ignoring", path);
        (void) ngx_close_file(fd);
        return NGX_INVALID_FILE;
    }

    return fd;
#endif
}

static ngx_int_t
ngx_http_error_abuse_load(ngx_http_error_abuse_zone_t *zone, ngx_log_t *log)
{
    u_char                       *base, *buffer, *p, *last;
    off_t                         file_size;
    size_t                        mac_len, payload_size, bind;
    uint32_t                      hash, record_index, version;
    uint32_t                      loaded, retained, dropped, f_records;
    uint16_t                      rec_key_len, rec_event_count;
    int64_t                       rec_blocked, rec_seen, stored_when;
    ngx_fd_t                      fd;
    ngx_file_info_t               fi;
    ngx_uint_t                    i;
    time_t                        now, *events;
    ngx_str_t                     key;
    ngx_queue_t                  *q;
    ngx_http_error_abuse_node_t  *ean;

    fd = ngx_http_error_abuse_open_snapshot(&zone->persist, &fi, log);
    if (fd == NGX_INVALID_FILE) {
        return NGX_OK;
    }

    mac_len = (zone->persist_secret.len != 0)
              ? NGX_HTTP_ERROR_ABUSE_MAC_LEN : 0;

    file_size = ngx_file_size(&fi);
    if (file_size < (off_t) (NGX_HTTP_ERROR_ABUSE_FILE_HDR_LEN + mac_len)
        || file_size > (off_t) (zone->shm_zone->shm.size + mac_len))
    {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "error_abuse persistence file \"%V\" has invalid size",
                      &zone->persist);
        (void) ngx_close_file(fd);
        return NGX_OK;
    }

    /* RA02-EA-11: leave room for the v3 HMAC binding prefix in front of the
     * file bytes so the MAC is computed over one contiguous buffer. */
    bind = ngx_http_error_abuse_mac_bind_len(zone);
    base = ngx_alloc(bind + (size_t) file_size, log);
    if (base == NULL) {
        (void) ngx_close_file(fd);
        return NGX_ERROR;
    }
    buffer = base + bind;

    if (ngx_http_error_abuse_read_all(fd, buffer, (size_t) file_size)
        != NGX_OK)
    {
        ngx_log_error(NGX_LOG_WARN, log, ngx_errno,
                      ngx_read_fd_n " \"%V\" failed", &zone->persist);
        (void) ngx_close_file(fd);
        ngx_free(base);
        return NGX_OK;
    }

    (void) ngx_close_file(fd);

    payload_size = (size_t) file_size - mac_len;

    /* RFC-3: peek the magic and version before the HMAC so an authenticated
     * v2 snapshot can be told apart from a forged or foreign v3 one. Nothing
     * else in the header is trusted until the HMAC (if any) verifies. v2 and
     * v3 share the on-disk layout. */
    version = ngx_http_error_abuse_get_u32(buffer + 8);
    if (ngx_memcmp(buffer, NGX_HTTP_ERROR_ABUSE_FILE_MAGIC,
                   NGX_HTTP_ERROR_ABUSE_FILE_MAGIC_LEN) != 0
        || (version != NGX_HTTP_ERROR_ABUSE_VERSION
            && version != NGX_HTTP_ERROR_ABUSE_VERSION_V2))
    {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "error_abuse persistence file \"%V\" is incompatible",
                      &zone->persist);
        ngx_free(base);
        return NGX_OK;
    }

    /* SEC-5: verify the trailing HMAC before trusting any further field. A
     * mismatch means tampering, a wrong key, or (RA02-EA-11) a snapshot from
     * another zone or key expression. Preserve rejected bytes during load;
     * the next successful timer/exit save replaces them with current state.
     * Never retry as CRC-only or guess an authentication trailer: v3 has no
     * authentication-mode flag. Back up the file before changing the key. */
    if (mac_len != 0) {
        u_char  mac[NGX_HTTP_ERROR_ABUSE_MAC_LEN];

        /* RA02-EA-11: a v2 HMAC is not bound to its zone, so it cannot prove
         * the file belongs here. Ignore it (keep the file); the next save
         * rewrites it as v3. */
        if (version == NGX_HTTP_ERROR_ABUSE_VERSION_V2) {
            ngx_log_error(NGX_LOG_WARN, log, 0,
                          "error_abuse persistence file \"%V\" is a legacy "
                          "version 2 authenticated snapshot not bound to its "
                          "zone; ignoring", &zone->persist);
            ngx_free(base);
            return NGX_OK;
        }

        if (ngx_http_error_abuse_snapshot_mac(zone, buffer, payload_size, mac)
            != NGX_OK
            || CRYPTO_memcmp(mac, buffer + payload_size,
                             NGX_HTTP_ERROR_ABUSE_MAC_LEN) != 0)
        {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "error_abuse persistence file \"%V\" failed HMAC "
                          "verification; ignoring", &zone->persist);
            ngx_free(base);
            return NGX_OK;
        }
    }

    /* RFC-3: parse the rest of the little-endian header. Without a secret,
     * accept only complete CRC-valid v2/v3 payloads; never strip a trailer. */
    if (ngx_http_error_abuse_get_u32(buffer + 12) != zone->threshold) {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "error_abuse persistence file \"%V\" is incompatible",
                      &zone->persist);
        ngx_free(base);
        return NGX_OK;
    }
    f_records = ngx_http_error_abuse_get_u32(buffer + 16);

    p = buffer + NGX_HTTP_ERROR_ABUSE_FILE_HDR_LEN;
    last = buffer + payload_size;

    /* Verify CRC32 checksum to detect corruption */
    if (ngx_http_error_abuse_get_u32(buffer + 20)
        != ngx_crc32_long(p, last - p))
    {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "error_abuse persistence file \"%V\" is corrupted "
                      "(CRC32 mismatch); ignoring",
                      &zone->persist);
        ngx_free(base);
        return NGX_OK;
    }

    if (ngx_http_error_abuse_validate_snapshot(p, last, f_records,
                                               zone->threshold)
        != NGX_OK)
    {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "error_abuse persistence file \"%V\" is malformed",
                      &zone->persist);
        ngx_free(base);
        return NGX_OK;
    }

    now = ngx_time();
    loaded = 0;
    dropped = 0;

    ngx_shmtx_lock(&zone->shpool->mutex);

    for (record_index = 0; record_index < f_records; record_index++) {
        if ((size_t) (last - p) < NGX_HTTP_ERROR_ABUSE_FILE_REC_LEN) {
            dropped = f_records - record_index;
            break;
        }

        rec_key_len = ngx_http_error_abuse_get_u16(p);
        rec_event_count = ngx_http_error_abuse_get_u16(p + 2);
        rec_blocked = (int64_t) ngx_http_error_abuse_get_u64(p + 4);
        rec_seen = (int64_t) ngx_http_error_abuse_get_u64(p + 12);
        p += NGX_HTTP_ERROR_ABUSE_FILE_REC_LEN;

        if (rec_key_len != NGX_HTTP_ERROR_ABUSE_DIGEST_LEN
            || rec_event_count > zone->threshold
            || (size_t) (last - p)
               < (size_t) rec_key_len + (size_t) rec_event_count * 8)
        {
            dropped += f_records - record_index;
            break;
        }

        key.data = p;
        key.len = rec_key_len;
        p += rec_key_len;

        if (rec_blocked <= (int64_t) now && rec_event_count == 0) {
            continue;
        }

        hash = ngx_crc32_short(key.data, key.len);
        ean = ngx_http_error_abuse_lookup(zone, hash, &key);
        if (ean == NULL) {
            ean = ngx_http_error_abuse_create_node(zone, hash, &key, now);
            if (ean == NULL) {
                /* STAB-4: shared memory exhausted mid-load; remaining records
                 * are dropped. Report rather than appear healthy. */
                dropped += f_records - record_index;
                break;
            }
            loaded++;
        }

        /* Clamp a restored ban to at most now+block so a forged or stale
         * snapshot cannot install a ban decades in the future (and the
         * (time_t) cast cannot truncate on 32-bit) — mirrors STAB-1. */
        if (rec_blocked > (int64_t) now) {
            time_t  max_deadline = ngx_http_error_abuse_time_add_saturate(
                now, zone->block);
            ean->blocked_until = (time_t) (rec_blocked < max_deadline
                                           ? rec_blocked : max_deadline);
        } else {
            ean->blocked_until = 0;
        }
        ean->last_seen = (rec_seen > 0 && rec_seen <= (int64_t) now)
                         ? (time_t) rec_seen : now;
        ean->event_head = 0;
        ean->event_count = 0;
        events = ngx_http_error_abuse_events(ean);

        for (i = 0; i < rec_event_count; i++) {
            stored_when = (int64_t) ngx_http_error_abuse_get_u64(p);
            p += 8;
            if (stored_when > (int64_t) (now - zone->interval)
                && stored_when <= (int64_t) now)
            {
                events[ean->event_count++] = (time_t) stored_when;
            }
        }

        /* RA02-EA-17: older snapshots may contain a full ring. Keep accepting
         * that layout, but publish the same state as the threshold writer
         * after filtering stale/future events. With no live saved deadline,
         * start the ban at load time, like other restored deadline clamps. */
        if (ean->event_count == zone->threshold) {
            if (ean->blocked_until == 0) {
                ean->blocked_until = ngx_http_error_abuse_time_add_saturate(
                    now, zone->block);
            }
            ean->event_count = 0;
        }
    }

    /* init_zone() loads only into a fresh, empty zone. Count distinct nodes
     * still retained: later allocations can expire/evict earlier restores,
     * and duplicate records update an existing node rather than add one.
     * Each lost admission counts once as dropped, even if its key reappears;
     * failed/unprocessed records were already counted above. */
    retained = 0;
    for (q = ngx_queue_head(&zone->sh->queue);
         q != ngx_queue_sentinel(&zone->sh->queue);
         q = ngx_queue_next(q))
    {
        retained++;
    }
    dropped += loaded - retained;
    loaded = retained;

    ngx_shmtx_unlock(&zone->shpool->mutex);
    ngx_free(base);

    if (dropped != 0) {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "error_abuse persistence file \"%V\" partially loaded: "
                      "%uD records restored, %uD dropped (insufficient shared "
                      "memory, eviction, expiry or truncated file)",
                      &zone->persist, loaded, dropped);
    } else {
        ngx_log_error(NGX_LOG_INFO, log, 0,
                      "error_abuse persistence file \"%V\" loaded: %uD records",
                      &zone->persist, loaded);
    }

    return NGX_OK;
}

static ngx_http_error_abuse_req_ctx_t *
ngx_http_error_abuse_get_req_ctx(ngx_http_request_t *r)
{
    return ngx_http_get_module_ctx(r, ngx_http_error_abuse_module);
}

static ngx_int_t
ngx_http_error_abuse_set_variable(ngx_http_variable_value_t *v,
    u_char *data, size_t len)
{
    v->data = data;
    v->len = len;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;
    return NGX_OK;
}

static ngx_int_t
ngx_http_error_abuse_variable_status(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    static ngx_str_t states[] = {
        ngx_string("BYPASSED"),
        ngx_string("PASSED"),
        ngx_string("COUNTED"),
        ngx_string("BLOCKED"),
        ngx_string("DRY_RUN")
    };
    ngx_http_error_abuse_req_ctx_t  *ctx;

    ctx = ngx_http_error_abuse_get_req_ctx(r);
    if (ctx == NULL || ctx->state > NGX_HTTP_ERROR_ABUSE_DRY_RUN) {
        return ngx_http_error_abuse_set_variable(
            v, states[NGX_HTTP_ERROR_ABUSE_BYPASSED].data,
            states[NGX_HTTP_ERROR_ABUSE_BYPASSED].len);
    }

    return ngx_http_error_abuse_set_variable(
        v, states[ctx->state].data, states[ctx->state].len);
}

static ngx_int_t
ngx_http_error_abuse_variable_count(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    u_char                              *p;
    ngx_http_error_abuse_req_ctx_t      *ctx;

    ctx = ngx_http_error_abuse_get_req_ctx(r);
    p = ngx_pnalloc(r->pool, NGX_INT_T_LEN);
    if (p == NULL) {
        return NGX_ERROR;
    }

    return ngx_http_error_abuse_set_variable(v, p,
        ngx_sprintf(p, "%ui", ctx ? ctx->count : 0) - p);
}

static ngx_int_t
ngx_http_error_abuse_variable_blocked_until(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    u_char                              *p;
    ngx_http_error_abuse_req_ctx_t      *ctx;

    ctx = ngx_http_error_abuse_get_req_ctx(r);
    p = ngx_pnalloc(r->pool, NGX_TIME_T_LEN);
    if (p == NULL) {
        return NGX_ERROR;
    }

    return ngx_http_error_abuse_set_variable(v, p,
        ngx_sprintf(p, "%T", ctx ? ctx->blocked_until : 0) - p);
}

/* Issue #86: "1" when this request matched the zone's rule -- its response
 * status was counted, it was (or in dry-run would have been) blocked, or a
 * dry-run location observed a tracked status. Empty otherwise, so
 * `access_log ... if=$error_abuse_matched;` writes only matching requests. */
static ngx_int_t
ngx_http_error_abuse_variable_matched(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_error_abuse_req_ctx_t  *ctx;

    ctx = ngx_http_error_abuse_get_req_ctx(r);
    if (ctx != NULL
        && (ctx->state == NGX_HTTP_ERROR_ABUSE_COUNTED
            || ctx->state == NGX_HTTP_ERROR_ABUSE_BLOCKED
            || ctx->state == NGX_HTTP_ERROR_ABUSE_DRY_RUN))
    {
        return ngx_http_error_abuse_set_variable(v, (u_char *) "1", 1);
    }

    return ngx_http_error_abuse_set_variable(v, (u_char *) "", 0);
}
