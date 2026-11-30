/* Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * Compile the exact production completion wrapper with captured API boundaries.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/time.h>

typedef MSEC_TYPE ngx_msec_t;
typedef MSEC_INT_TYPE ngx_msec_int_t;
typedef struct { void *data; } redisAsyncContext;
typedef struct { int type; char *str; size_t len; } redisReply;
#define REDIS_REPLY_ERROR 6
typedef void redisCallbackFn(redisAsyncContext *, void *, void *);
typedef struct { int linked; } ngx_queue_t;
typedef struct {
    ngx_queue_t queue;
    redisCallbackFn *callback;
    void *data;
    ngx_msec_t queued, due;
    unsigned id;
} ngx_http_error_abuse_redis_command_t;
typedef struct { ngx_queue_t commands; } ngx_http_error_abuse_redis_event_t;
typedef struct { ngx_http_error_abuse_redis_event_t adapter;
    struct { unsigned timeout; } *conf; void *log;
    int ready;
} ngx_http_error_abuse_redis_worker_t;
static ngx_http_error_abuse_redis_worker_t ngx_http_error_abuse_redis_worker;
static ngx_msec_t ngx_current_msec, sampled;
static int freed, calls, schedules, remaining_commands;
static void *expected_reply;
static redisAsyncContext context;
static redisReply payload = {1, NULL, 0};
static void require(int ok, const char *message);
static int disconnects;
static void redisAsyncDisconnect(redisAsyncContext *ac)
{
    require(ac == &context, "disconnect context identity");
    disconnects++;
}


static void require(int ok, const char *message)
{
    if (!ok) { fprintf(stderr, "FAIL: %s\n", message); exit(1); }
}
static void ngx_time_update(void) { ngx_current_msec = sampled; }
static void ngx_queue_remove(ngx_queue_t *queue)
{
    require(queue->linked, "token linked exactly once"); queue->linked = 0;
}
static void ngx_free(void *ptr)
{
    ngx_http_error_abuse_redis_command_t *command = ptr;
    require(!command->queue.linked, "unlink before free");
    freed++; free(ptr);
}
static int ngx_queue_empty(ngx_queue_t *queue)
{
    (void) queue; return !remaining_commands;
}
static void ngx_http_error_abuse_redis_schedule_timer(void *ev, struct timeval tv)
{
    require(ev == &ngx_http_error_abuse_redis_worker.adapter, "timer adapter");
    require(tv.tv_sec == 1 && tv.tv_usec == 0, "timer timeout preserved");
    schedules++;
}
#define ngx_log_error(...) ((void) 0)
#include "redis_deadline.inc"
static void callback(redisAsyncContext *ac, void *reply, void *data)
{
    require(ac == &context && data == &payload, "callback identity preserved");
    require(freed == 1, "token freed before application callback");
    require(reply == expected_reply, "completion deadline reply classification");
    calls++;
}
static void run(ngx_msec_t due, ngx_msec_t now, int null_input, int late, int pending)
{
    ngx_http_error_abuse_redis_command_t *command = calloc(1, sizeof(*command));
    if (command == NULL) {
        fputs("FAIL: fixture allocation\n", stderr);
        exit(1);
    }
    command->queue.linked = 1;
    command->callback = callback; command->data = &payload; command->due = due;
    sampled = now; ngx_current_msec = due - 20; /* stale event-loop cache */
    freed = calls = schedules = 0; remaining_commands = pending;
    expected_reply = (null_input || late) ? NULL : &payload;
    ngx_http_error_abuse_redis_command_done(&context, null_input ? NULL : &payload, command);
    require(calls == 1 && freed == 1, "exactly one settlement");
    require(schedules == pending, "remaining owner rescheduled");
}
static void run_handshake(ngx_msec_t now, int type, int null_input)
{
    redisReply reply = {type, NULL, 0};
    ngx_http_error_abuse_redis_command_t *command = calloc(1, sizeof(*command));
    if (command == NULL) { fputs("FAIL: fixture allocation\n", stderr); exit(1); }
    command->queue.linked = 1;
    command->callback = ngx_http_error_abuse_redis_handshake_callback;
    command->due = 1000;
    sampled = now; ngx_current_msec = 980;
    freed = disconnects = 0; remaining_commands = 0;
    ngx_http_error_abuse_redis_worker.ready = 1;
    context.data = &ngx_http_error_abuse_redis_worker;
    ngx_http_error_abuse_redis_command_done(&context, null_input ? NULL : &reply, command);
    require(freed == 1, "handshake token freed once");
    if (type == REDIS_REPLY_ERROR && !null_input) {
        require(!ngx_http_error_abuse_redis_worker.ready && disconnects == 1,
                "handshake error clears ready and disconnects even at/after due");
    } else {
        require(ngx_http_error_abuse_redis_worker.ready && !disconnects,
                "handshake success/NULL retains connection-level error handling");
    }
}
int main(void)
{
    static typeof(*ngx_http_error_abuse_redis_worker.conf) conf = {1000};
    ngx_http_error_abuse_redis_worker.conf = &conf;
    run(1000, 999, 0, 0, 0); /* one ms remains */
    run(1000, 1000, 0, 1, 0); /* exact boundary */
    run(1000, 1001, 0, 1, 1); /* read dispatch after due */
    run(1000, 999, 1, 0, 1); /* hiredis error stays NULL */
    run(2, (ngx_msec_t) -1, 0, 0, 1); /* future across wrap */
    run((ngx_msec_t) -1, 2, 0, 1, 0); /* expired across wrap */
    payload.type = REDIS_REPLY_ERROR;
    run(1000, 1001, 0, 1, 0); /* ordinary late error is still NULL */
    for (unsigned now = 999; now <= 1001; now++) {
        run_handshake(now, REDIS_REPLY_ERROR, 0);
        run_handshake(now, 1, 0);
        run_handshake(now, REDIS_REPLY_ERROR, 1);
    }
    puts("OK: handshake early/boundary/late errors and ordinary late error");
    puts("OK: production completion early/boundary/late/NULL/wrap/ownership");
    return 0;
}
