/* Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * Compile the exact production completion wrapper with captured API boundaries.
 */
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

typedef MSEC_TYPE ngx_msec_t;
typedef MSEC_INT_TYPE ngx_msec_int_t;
#define ngx_inline inline
typedef struct {
    struct { ngx_msec_t key; } timer;
    unsigned timer_set;
    void *data;
} ngx_event_t;
#define REDIS_DISCONNECTING 0x4
#define REDIS_FREEING 0x8
#define REDIS_IN_CALLBACK 0x10
typedef struct { void *data; struct { int flags; } c; } redisAsyncContext;
typedef struct redisReply {
    int type; char *str; size_t len; long long integer;
    size_t elements; struct redisReply **element;
} redisReply;
typedef int ngx_flag_t;
typedef struct { unsigned bans; } ngx_http_error_abuse_zone_t;
#define REDIS_REPLY_ARRAY 2
#define REDIS_REPLY_INTEGER 3
#define REDIS_OK 0
#define REDIS_ERR -1
#define ngx_strncmp strncmp
#define REDIS_REPLY_ERROR 6
typedef void redisCallbackFn(redisAsyncContext *, void *, void *);
typedef struct ngx_queue_s ngx_queue_t;
struct ngx_queue_s { int linked; ngx_queue_t *next, *prev; };
typedef struct {
    ngx_queue_t queue;
    redisCallbackFn *callback;
    void *data;
    ngx_msec_t queued, due;
    unsigned id;
} ngx_http_error_abuse_redis_command_t;
typedef struct { ngx_queue_t commands; redisAsyncContext *context;
    unsigned command_sequence; } ngx_http_error_abuse_redis_event_t;
typedef struct { unsigned timeout; } test_conf_t;
typedef struct { ngx_http_error_abuse_redis_event_t adapter;
    test_conf_t *conf; void *log;
    int ready; unsigned consecutive_failures;
} ngx_http_error_abuse_redis_worker_t;
static ngx_http_error_abuse_redis_worker_t ngx_http_error_abuse_redis_worker;
static ngx_msec_t ngx_current_msec, sampled;
static int freed, calls, schedules, remaining_commands;
static int timer_adds, timer_deletes;
static int submission_tracking, allocation_fails, allocation_calls, submissions;
static int submission_result;
static ngx_http_error_abuse_redis_command_t *submitted;
static void *expected_reply;
static redisAsyncContext context;
static redisReply payload = {.type=1};
static void require(int ok, const char *message);
static int disconnects, free_requests, callback_action, expected_ready;
static unsigned reentrant_records;
static void reset_connection(void)
{
    context.c.flags = REDIS_IN_CALLBACK;
    disconnects = free_requests = 0;
    ngx_http_error_abuse_redis_worker.ready = 1;
    reentrant_records = 0;
}
static void redisAsyncDisconnect(redisAsyncContext *ac)
{
    require(ac == &context, "disconnect context identity");
    require(ac->c.flags & REDIS_IN_CALLBACK, "disconnect defers inside callback");
    if (!(ac->c.flags & REDIS_DISCONNECTING)) { disconnects++; }
    ac->c.flags |= REDIS_DISCONNECTING;
}
static void redisAsyncFree(redisAsyncContext *ac)
{
    require(ac == &context && (ac->c.flags & REDIS_IN_CALLBACK),
            "free defers inside callback");
    require(!(ac->c.flags & REDIS_FREEING), "callback free is never requested twice");
    ac->c.flags |= REDIS_FREEING;
    free_requests++;
}



static void require(int ok, const char *message)
{
    if (!ok) { fprintf(stderr, "FAIL: %s\n", message); exit(1); }
}
static void ngx_time_update(void) { ngx_current_msec = sampled; }
static void ngx_del_timer(ngx_event_t *timer)
{
    require(timer->timer_set, "delete only an armed timer");
    timer->timer_set = 0;
    timer_deletes++;
}
static void ngx_add_timer(ngx_event_t *timer, ngx_msec_t delay)
{
    require(!timer->timer_set, "add only an unarmed timer");
    timer->timer.key = ngx_current_msec + delay;
    timer->timer_set = 1;
    timer_adds++;
}
static void ngx_queue_remove(ngx_queue_t *queue)
{
    require(queue->linked, "token linked exactly once");
    if (submission_tracking) {
        queue->prev->next = queue->next;
        queue->next->prev = queue->prev;
        remaining_commands--;
    }
    queue->linked = 0;
}
static void ngx_free(void *ptr)
{
    ngx_http_error_abuse_redis_command_t *command = ptr;
    require(!command->queue.linked, submission_tracking
            ? "rejected submission removed from queue before free"
            : "unlink before free");
    freed++; free(ptr);
}
static void *ngx_alloc(size_t size, void *log)
{
    (void) log;
    allocation_calls++;
    return allocation_fails ? NULL : calloc(1, size);
}
static void ngx_queue_insert_tail(ngx_queue_t *head, ngx_queue_t *queue)
{
    require(submission_tracking && !queue->linked, "submission queue ownership");
    queue->next = head;
    queue->prev = head->prev;
    head->prev->next = queue;
    head->prev = queue;
    queue->linked = 1;
    remaining_commands++;
}
static void ngx_http_error_abuse_redis_command_done(redisAsyncContext *, void *, void *);
static int redisvAsyncCommand(redisAsyncContext *ac, redisCallbackFn *callback,
                              void *data, const char *format, va_list ap)
{
    require(submission_tracking && ac == &context,
            "submission uses original connection");
    require(callback == ngx_http_error_abuse_redis_command_done && data != NULL,
            "submission keeps production completion wrapper");
    require(!strcmp(format, "PING %d") && va_arg(ap, int) == 17,
            "submission forwards format and variadic arguments");
    submitted = data;
    submissions++;
    return submission_result;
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
static unsigned handshake_errors;
static void capture_log(const char *format)
{
    if (strstr(format, "Redis handshake (AUTH/SELECT) failed") != NULL) {
        handshake_errors++;
    }
}
#define ngx_log_error(level, log, err, format, ...) capture_log(format)
static const char ngx_http_error_abuse_redis_check_script[] = "check";
static const char ngx_http_error_abuse_redis_record_script[] = "record";
static unsigned check_loads, record_loads;
static void ngx_http_error_abuse_redis_handshake_callback(redisAsyncContext *, void *, void *);
static void ngx_http_error_abuse_redis_record_callback(redisAsyncContext *, void *, void *);
static void ngx_http_error_abuse_redis_record_local_callback(redisAsyncContext *, void *, void *);
/* The extracted paths submit only SCRIPT LOAD; model that exact boundary. */
static int ngx_http_error_abuse_redis_command(redisAsyncContext *ac,
    redisCallbackFn *cb, void *data, const char *format,
    const char *script, size_t length)
{
    require(ac == &context && cb == ngx_http_error_abuse_redis_handshake_callback && data == NULL,
            "script recovery callback identity");
    require(!(ac->c.flags & (REDIS_DISCONNECTING | REDIS_FREEING)),
            "cache recovery submitted before disconnect/free");
    require(!strcmp(format, "SCRIPT LOAD %b"), "cache recovery never replays a record");
    if (script == ngx_http_error_abuse_redis_check_script) {
        require(length == sizeof(ngx_http_error_abuse_redis_check_script)-1, "check script length");check_loads++;
    } else {
        require(script == ngx_http_error_abuse_redis_record_script && length == sizeof(ngx_http_error_abuse_redis_record_script)-1, "record script identity/length");record_loads++;
    }
    return REDIS_OK;
}
static int ngx_time(void) { return 100; }
static void ngx_http_error_abuse_redis_record_failure(int now)
{
    require(now == 100, "failure timestamp");ngx_http_error_abuse_redis_worker.consecutive_failures++;
}
static void ngx_http_error_abuse_stats_count_ban(ngx_http_error_abuse_zone_t *zone) { zone->bans++; }
static void ngx_http_error_abuse_redis_check_callback(redisAsyncContext *ac, void *reply, void *data)
{
    require(ac == &context && data == &payload && freed == 1, "check callback ownership");
    require(reply == expected_reply, "check timeout classification");calls++;
    require(ngx_http_error_abuse_redis_worker.ready == expected_ready,
            "callback observes readiness before synchronous log phase");
    if (ngx_http_error_abuse_redis_worker.ready) { reentrant_records++; }
    if (reply != NULL) {
        (void) ngx_http_error_abuse_redis_command(ac,
            ngx_http_error_abuse_redis_handshake_callback, NULL, "SCRIPT LOAD %b",
            ngx_http_error_abuse_redis_check_script,
            sizeof(ngx_http_error_abuse_redis_check_script)-1);
    }
}
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
static unsigned ngx_http_error_abuse_test_record_called, ngx_http_error_abuse_test_record_nulls;
static void *expected_reported;
static uint64_t ngx_http_error_abuse_test_record_bans(ngx_http_error_abuse_zone_t *zone) { return zone->bans; }
static void ngx_http_error_abuse_test_record_snapshot(const char *where, int local, void *reported, uint64_t before, uint64_t after)
{
    (void) where; (void) local; (void) before; (void) after;
    require(reported == expected_reported, "record trace retains timeout classification");
}
#endif
/* Execute the extracted production read adapter against explicit API edges. */
typedef struct { void *data, *log; int fd; } ngx_connection_t;
static ngx_http_error_abuse_redis_command_t read_oldest, read_next;
static ngx_http_error_abuse_redis_command_t *read_head;
#define ngx_queue_head(head) (&read_head->queue)
#define ngx_queue_data(q, type, member) ((type *) (q))
#define NGX_OK 0
static unsigned reads, readable_polls, read_mode;
static void redisAsyncHandleRead(redisAsyncContext *ac)
{
    require(ac == &context, "read uses live context");
    reads++;
    sampled++;
    if (read_mode == 1) {
        ngx_http_error_abuse_redis_worker.adapter.context = NULL;
    } else if (read_mode == 2 && reads == 1) {
        /* On-time completion transfers ownership to a younger queued peer. */
        read_head = &read_next;
    }
    require(reads < 8, "read loop yields at oldest deadline");
}
static int ngx_http_error_abuse_platform_socket_readable(int fd, void *log)
{
    (void) log;
    require(fd == 10 && ngx_http_error_abuse_redis_worker.adapter.context != NULL,
            "released connection never polled");
    readable_polls++;
    return read_mode == 3 ? -1 : NGX_OK;
}
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
static unsigned ngx_http_error_abuse_test_drain;
static unsigned ngx_http_error_abuse_test_get_tokens, ngx_http_error_abuse_test_get_parked;
static void ngx_http_error_abuse_test_drain_snapshot(const char *where, int fd) { (void) where; (void) fd; }
static void ngx_http_error_abuse_test_script_snapshot(const char *where, int slot, void *reply) { (void) where; (void) slot; (void) reply; }
static void ngx_http_error_abuse_test_get_snapshot(void *ev, const char *where) { (void) ev; (void) where; (void) ngx_http_error_abuse_test_get_tokens; (void) ngx_http_error_abuse_test_get_parked; }
#endif
#include "redis_deadline.inc"
static void run_timer_update(ngx_msec_t now, ngx_msec_t key, int armed,
                             ngx_msec_t delay, int deletes, int adds)
{
    ngx_event_t timer = {.timer = {.key = key}, .timer_set = (unsigned) armed};
    ngx_current_msec = now;
    timer_adds = timer_deletes = 0;
    ngx_http_error_abuse_redis_update_timer(&timer, delay);
    require(timer.timer_set, "timer armed after update");
    require(timer.timer.key == now + delay, "timer keeps requested absolute key");
    require(timer_deletes == deletes && timer_adds == adds,
            "timer tree changes only when absolute key changes");
}
static void callback(redisAsyncContext *ac, void *reply, void *data)
{
    require(ac == &context && data == &payload, "callback identity preserved");
    require(freed == 1, "token freed before application callback");
    require(reply == expected_reply, "completion deadline reply classification");
    require(ngx_http_error_abuse_redis_worker.ready == expected_ready,
            "callback observes readiness before synchronous log phase");
    if (ngx_http_error_abuse_redis_worker.ready) { reentrant_records++; }
    calls++;
    if (callback_action == 1) { redisAsyncDisconnect(ac); }
    if (callback_action == 2) { redisAsyncFree(ac); }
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
    reset_connection();
    sampled = now; ngx_current_msec = due - 20; /* stale event-loop cache */
    freed = calls = schedules = 0; remaining_commands = pending;
    expected_reply = (null_input || late) ? NULL : &payload;
    expected_ready = !late;
    ngx_http_error_abuse_redis_command_done(&context, null_input ? NULL : &payload, command);
    require(calls == 1 && freed == 1, "exactly one settlement");
    require(reentrant_records == (unsigned) expected_ready,
            "resumed log phase never submits a doomed record");
    require(schedules == pending, "remaining owner rescheduled");
    require(free_requests == ((late && !null_input) || callback_action == 2),
            "late read forces pending NULL drain");
    require(disconnects == (((late && !null_input) && callback_action != 2)
                            || callback_action == 1),
            "late read disconnects before pending drain");
}
static void run_handshake(ngx_msec_t now, int type, int null_input)
{
    redisReply reply = {.type=type};
    ngx_http_error_abuse_redis_command_t *command = calloc(1, sizeof(*command));
    if (command == NULL) { fputs("FAIL: fixture allocation\n", stderr); exit(1); }
    command->queue.linked = 1;
    command->callback = ngx_http_error_abuse_redis_handshake_callback;
    command->due = 1000;
    sampled = now; ngx_current_msec = 980;
    reset_connection();
    freed = 0; remaining_commands = 0; handshake_errors = 0;
    ngx_http_error_abuse_redis_worker.ready = 1;
    context.data = &ngx_http_error_abuse_redis_worker;
    ngx_http_error_abuse_redis_command_done(&context, null_input ? NULL : &reply, command);
    require(freed == 1, "handshake token freed once");
    require(handshake_errors == (unsigned) (type == REDIS_REPLY_ERROR && !null_input),
            "handshake error clears ready and disconnects even at/after due");
    require(free_requests == (now >= 1000 && !null_input),
            "late handshake forces pending NULL drain");
    if (type == REDIS_REPLY_ERROR && !null_input) {
        require(!ngx_http_error_abuse_redis_worker.ready && disconnects == 1,
                "handshake error clears ready and disconnects even at/after due");
    } else {
        require(ngx_http_error_abuse_redis_worker.ready == !(now >= 1000)
                && disconnects == (now >= 1000 && !null_input),
                "handshake success/NULL retains connection-level error handling");
    }
}
static void run_check_noscript(unsigned now)
{
    redisReply reply = {.type=REDIS_REPLY_ERROR, .str="NOSCRIPT missing", .len=16};
    ngx_http_error_abuse_redis_command_t *command = calloc(1, sizeof(*command));
    if (command == NULL) { fputs("FAIL: fixture allocation\n", stderr);exit(1); }
    command->queue.linked=1;command->callback=ngx_http_error_abuse_redis_check_callback;
    command->data=&payload;command->due=1000;sampled=now;
    reset_connection();
    freed=calls=0;remaining_commands=0;check_loads=record_loads=0;
    expected_reply=now < 1000 ? &reply : NULL;
    expected_ready=now < 1000;
    ngx_http_error_abuse_redis_command_done(&context,&reply,command);
    require(freed==1 && calls==1,"check NOSCRIPT exactly one timeout settlement");
    require(check_loads==(now<1000) && record_loads==0,"late check never reloads doomed connection");
    require(reentrant_records==(unsigned)(now<1000),"late check never submits doomed record");
    require(disconnects==(now>=1000) && free_requests==(now>=1000),
            "late check recovery still expires connection");
}
static void run_record(unsigned now, int local, int kind, int armed)
{
    const unsigned failure_seed=7;
    redisReply fields[4]={{.type=REDIS_REPLY_INTEGER,.integer=1},{.type=REDIS_REPLY_INTEGER,.integer=10},{.type=REDIS_REPLY_INTEGER,.integer=10000},{.type=REDIS_REPLY_INTEGER,.integer=armed}};
    redisReply *elements[4]={&fields[0],&fields[1],&fields[2],&fields[3]};
    redisReply reply={.type=REDIS_REPLY_ARRAY,.elements=4,.element=elements};
    ngx_http_error_abuse_zone_t zone={0};
    int late=now>=1000;
    if (kind==1) { reply.type=REDIS_REPLY_ERROR;reply.str="NOSCRIPT missing";reply.len=16; }
    if (kind==2) { reply.elements=2; } /* legacy acknowledgement */
    if (kind==3) { elements[3]=NULL; } /* malformed acknowledgement */
    ngx_http_error_abuse_redis_command_t *command=calloc(1,sizeof(*command));
    if (command==NULL) { fputs("FAIL: fixture allocation\n",stderr);exit(1); }
    command->queue.linked=1;command->callback=local ? ngx_http_error_abuse_redis_record_local_callback : ngx_http_error_abuse_redis_record_callback;
    command->data=&zone;command->due=1000;sampled=now;
    reset_connection();
    freed=0;remaining_commands=0;check_loads=record_loads=0;
    ngx_http_error_abuse_redis_worker.consecutive_failures=failure_seed;
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
    expected_reported=(late || kind==4) ? NULL : &reply;
    ngx_http_error_abuse_test_record_called=ngx_http_error_abuse_test_record_nulls=0;
#endif
    ngx_http_error_abuse_redis_command_done(&context,kind==4 ? NULL : &reply,command);
    require(freed==1,"record token freed exactly once");
    require(disconnects==(late && kind!=4) && free_requests==(late && kind!=4),
            "late record accounting still expires connection");
    require(zone.bans==(unsigned)(kind==0 ? armed : local),"record acknowledgement owns ban accounting");
    require(record_loads==(kind==1 && !late) && !check_loads,"record cache recovery without replay");
    require(ngx_http_error_abuse_redis_worker.consecutive_failures==
            (late ? failure_seed+1 : kind==0 || kind==2 ? 0 : kind==1 ? failure_seed : failure_seed+1),
            "record timeout failure classification preserved");
#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)
    require(ngx_http_error_abuse_test_record_called==1 && ngx_http_error_abuse_test_record_nulls==(unsigned)(late || kind==4),"one classified record callback");
#endif
}
/* Model the documented hiredis deferred-free boundary: once the first
 * callback returns, queued peers receive NULL instead of buffered replies. */
static int peer_calls[2];
static void peer_callback(redisAsyncContext *ac, void *reply, void *data)
{
    int identity = *(int *) data;
    require(ac == &context && identity >= 0 && identity < 2, "peer identity");
    require(reply == NULL, "late owner and future peer both settle NULL");
    require(!ngx_http_error_abuse_redis_worker.ready,
            "owner and younger peer observe unavailable connection");
    require(++peer_calls[identity] == 1, "pending peers settle exactly once");
}
static void run_peers(int null_input)
{
    int ids[2] = {0, 1};
    ngx_http_error_abuse_redis_command_t *commands[2];
    reset_connection();
    peer_calls[0] = peer_calls[1] = freed = 0;
    remaining_commands = 1;
    sampled = 1001;
    for (int i = 0; i < 2; i++) {
        commands[i] = calloc(1, sizeof(*commands[i]));
        require(commands[i] != NULL, "peer fixture allocation");
        commands[i]->queue.linked = 1;
        commands[i]->callback = peer_callback;
        commands[i]->data = &ids[i];
        commands[i]->due = i == 0 ? 1000 : 1100;
    }
    if (null_input) { context.c.flags |= REDIS_DISCONNECTING; }
    ngx_http_error_abuse_redis_command_done(&context,
        null_input ? NULL : &payload, commands[0]);
    require(null_input || (context.c.flags & REDIS_FREEING),
            "late read forces pending NULL drain");
    /* Free's NULL drain invokes the future command before its own due time. */
    remaining_commands = 0;
    ngx_http_error_abuse_redis_command_done(&context, NULL, commands[1]);
    require(peer_calls[0] == 1 && peer_calls[1] == 1 && freed == 2,
            "owner and future peer settled once");
    require(free_requests == !null_input && disconnects == !null_input,
            "NULL error drain never starts another free/disconnect");
}
static void run_read(ngx_msec_t due, ngx_msec_t now, unsigned mode,
                     unsigned expected_reads, int pending)
{
    ngx_http_error_abuse_redis_event_t *ev = &ngx_http_error_abuse_redis_worker.adapter;
    ngx_connection_t connection = {.data=ev, .fd=10};
    ngx_event_t rev = {.data=&connection};
    ev->context = &context;
    read_oldest.due = due;
    read_next.due = due + 2;
    read_head = &read_oldest;
    remaining_commands = pending;
    sampled = now;
    ngx_current_msec = now - 20;
    reads = readable_polls = 0;
    read_mode = mode;
    ngx_http_error_abuse_redis_read_handler(&rev);
    require(reads == expected_reads, "read loop yields at oldest deadline");
    require(mode != 1 || readable_polls == 0, "released connection never polled");
}
static void run_rejected_submission(void)
{
    ngx_http_error_abuse_redis_event_t *ev = &ngx_http_error_abuse_redis_worker.adapter;
    ngx_http_error_abuse_redis_command_t *owner;
    int rc;
    submission_tracking = 1;
    allocation_fails = allocation_calls = submissions = remaining_commands = 0;
    freed = calls = schedules = timer_adds = timer_deletes = 0;
    ev->commands.next = ev->commands.prev = &ev->commands;
    ev->command_sequence = 0;
    ev->context = &context;
    sampled = 100;
    ngx_current_msec = 80;
    submission_result = REDIS_OK;
    rc = ngx_http_error_abuse_redis_submit(&context, callback, &payload, "PING %d", 17);
    owner = submitted;
    require(rc == REDIS_OK && freed == 0 && remaining_commands == 1,
            "accepted submission retains queued token");
    require(owner->callback == callback && owner->data == &payload
            && owner->queued == 100 && owner->due == 1100 && owner->id == 1,
            "accepted submission retains callback and fresh deadline");
    require(ev->commands.next == &owner->queue && ev->commands.prev == &owner->queue,
            "accepted submission owns queue head");
    sampled = 101;
    submission_result = REDIS_ERR;
    rc = ngx_http_error_abuse_redis_submit(&context, callback, &payload, "PING %d", 17);
    require(rc == REDIS_ERR && freed == 1 && remaining_commands == 1,
            "rejected submission returns error and frees exactly once");
    require(ev->commands.next == &owner->queue && ev->commands.prev == &owner->queue
            && owner->queue.next == &ev->commands && owner->queue.prev == &ev->commands,
            "rejected submission removed from queue preserves prior owner");
    require(owner->callback == callback && owner->data == &payload
            && owner->queued == 100 && owner->due == 1100 && owner->id == 1
            && ev->context == &context,
            "rejected submission preserves prior callback deadline and connection");
    allocation_fails = 1;
    rc = ngx_http_error_abuse_redis_submit(&context, callback, &payload, "PING %d", 17);
    require(rc == REDIS_ERR && allocation_calls == 3 && submissions == 2
            && freed == 1 && remaining_commands == 1 && ev->command_sequence == 2,
            "allocation failure never submits queues or frees a token");
    require(ev->commands.next == &owner->queue && ev->commands.prev == &owner->queue
            && !calls && !schedules && !timer_adds && !timer_deletes,
            "failed submission preserves queue owner callback and timer state");
    ngx_queue_remove(&owner->queue);
    ngx_free(owner);
    require(remaining_commands == 0 && freed == 2,
            "accepted submission token remains owned until explicit cleanup");
    submission_tracking = 0;
    puts("OK: production rejected-submission rollback and accepted/allocation ownership");
}
int main(int argc, char **argv)
{
    static test_conf_t conf = {1000};
    ngx_http_error_abuse_redis_worker.conf = &conf;
    run_rejected_submission();
    if (argc == 3 && !strcmp(argv[1], "--case")
        && !strcmp(argv[2], "rejected-submission")) {
        return 0;
    }
    require(argc == 1 || (argc == 3 && !strcmp(argv[1], "--case")
                         && !strcmp(argv[2], "all")), "known native deadline case");
    run_timer_update(100, 0, 0, 25, 0, 1);       /* initially unarmed */
    run_timer_update(100, 125, 1, 25, 0, 0);     /* same absolute key */
    run_timer_update(100, 124, 1, 25, 1, 1);     /* changed absolute key */
    run_timer_update((ngx_msec_t) -5, 2, 1, 8, 1, 1); /* wrap-safe key */
    run(1000, 999, 0, 0, 0); /* one ms remains */
    run(1000, 1000, 0, 1, 0); /* exact boundary */
    run(1000, 1001, 0, 1, 1); /* read dispatch after due */
    run(1000, 999, 1, 0, 1); /* hiredis error stays NULL */
    run(1000, 1000, 1, 1, 1); /* timer-first NULL at due clears readiness */
    run(1000, 1001, 1, 1, 1); /* timer-first late NULL clears readiness */
    run(2, (ngx_msec_t) -1, 0, 0, 1); /* future across wrap */
    run((ngx_msec_t) -1, 2, 0, 1, 0); /* expired across wrap */
    for (callback_action=1;callback_action<=2;callback_action++) {
        run(1000, 999, 0, 0, 1); /* callback disconnect/free on time */
        run(1000, 1001, 0, 1, 1); /* callback disconnect/free after due */
    }
    callback_action=0;
    payload.type = REDIS_REPLY_ERROR;
    run(1000, 1001, 0, 1, 0); /* ordinary late error is still NULL */
    for (unsigned now = 999; now <= 1001; now++) {
        run_handshake(now, REDIS_REPLY_ERROR, 0);
        run_handshake(now, 1, 0);
        run_handshake(now, REDIS_REPLY_ERROR, 1);
    }
    for (unsigned now=999;now<=1001;now++) {
        run_check_noscript(now);
        for (int local=0;local<=1;local++) {
            for (int kind=0;kind<=4;kind++) {
                run_record(now,local,kind,0);
                run_record(now,local,kind,1);
            }
        }
    }
    run_read(1000, 999, 0, 1, 1); /* continuous incomplete reply */
    run_read(1000, 1000, 0, 0, 1); /* exact due yields before recv */
    run_read(1000, 1001, 0, 0, 1); /* late dispatch */
    run_read(1000, 999, 1, 1, 1); /* reentrant cleanup */
    run_read(1000, 999, 2, 3, 1); /* on-time next-owner transfer */
    run_read(1000, 1000, 3, 1, 0); /* ownerless idle read */
    run_read(2, (ngx_msec_t) -1, 0, 3, 1); /* future across wrap */
    run_read((ngx_msec_t) -1, 2, 0, 0, 1); /* expired across wrap */
    puts("OK: actual adapter yields at due while readable; on-time next owner and cleanup");
    run_peers(0);
    run_peers(1);
    puts("OK: late owner/future peer NULL drain and callback-initiated disconnect/free");
    puts("OK: reconnect-only late NOSCRIPT recovery, record acknowledgement ownership and timeout classification");
    puts("OK: handshake early/boundary/late errors and ordinary late error");
    puts("OK: production completion early/boundary/late/NULL/wrap/ownership");
    return 0;
}
