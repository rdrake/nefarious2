/*
 * replay_slot_cmocka.c - a bouncer catch-up leg waiting for a federation
 * request slot (REPLAY_LEG_DEFERRED; Codex round 2 on H7)
 *
 * A leg the reserve holds out waits, at most until ONE absolute deadline
 * set at its first wait: a CHATHISTORY_TIMEOUT changed meanwhile moves
 * nothing, and the queue's timer never re-arms at a time already past (it
 * used to spin there inside timer_run).  A wait is keyed by its own number:
 * an entry left by a catch-up that is gone never matches a new wait of the
 * same client.  A freed slot lets the first waiter go at once.  A wait that
 * runs out stops every later leg of that catch-up from waiting, and a wait
 * for a target skipped on its retry does not pass to the next one.
 *
 * This includes the real ircd_events.c (the timer queue) and replay.c,
 * compiled with -ffunction-sections and linked with --gc-sections.
 * chathistory_replay_leg -- the leg itself -- is a stub that records the
 * deadline it is given and answers as the test says.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "../ircd_events.c"
#include "../replay.c"

/* ------------------------------------------------------------------ */
/* The ircd around the queue                                           */
/* ------------------------------------------------------------------ */

time_t CurrentTime;
int log_inassert;
struct Client me;
struct Client *GlobalClientList;
const char *msg_type_cmd[] = { "PRIVMSG" };

static int timeout = 5;          /**< CHATHISTORY_TIMEOUT */
static int slot_open;            /**< chathistory_catchup_slot_open() */

#define MAX_LEGS 16
static int legs;                 /**< chathistory_replay_leg calls */
static char leg_target[MAX_LEGS][32];
static time_t leg_deadline[MAX_LEGS];
static int answer[MAX_LEGS];     /**< what call n answers (0: nothing to replay) */
static const char *gone;         /**< a channel that is no longer there */

static void never(const char *what)
{
  fail_msg("%s called", what);
}

void log_write(enum LogSys a, enum LogLevel b, unsigned int c, const char *f, ...)
{ (void)a; (void)b; (void)c; (void)f; }
void debug(int level, const char *form, ...) { (void)level; (void)form; }
void *DoMalloc(size_t len, const char *t, const char *f, int l)
{ void *p = malloc(len); (void)t; (void)f; (void)l; assert_non_null(p); return p; }
void *DoMallocZero(size_t len, const char *t, const char *f, int l)
{ void *p = calloc(1, len); (void)t; (void)f; (void)l; assert_non_null(p); return p; }
int ircd_snprintf(struct Client *to, char *buf, size_t len, const char *fmt, ...)
{
  va_list ap;
  int n;
  (void)to;
  va_start(ap, fmt);
  n = vsnprintf(buf, len, fmt, ap);
  va_end(ap);
  return n;
}
char *ircd_strncpy(char *d, const char *s, size_t n)
{ if (n) { strncpy(d, s, n - 1); d[n - 1] = '\0'; } return d; }
int ircd_strcmp(const char *a, const char *b) { return strcasecmp(a, b); }

int feature_int(enum Feature f) { return f == FEAT_CHATHISTORY_TIMEOUT ? timeout : 0; }
int feature_bool(enum Feature f) { (void)f; return 0; }
int chathistory_catchup_slot_open(void) { return slot_open; }

static struct Client cl, srv;
static struct Connection con;
static struct User usr;
static struct Channel chan;
static struct Membership memb;

struct Client *findNUser(const char *yxx)
{ return !strcmp(yxx, "ABAAA") ? &cl : NULL; }
struct Channel *hSeekChannel(const char *name)
{ return gone && !strcmp(name, gone) ? NULL : &chan; }
struct Membership *find_member_link(struct Channel *c, const struct Client *p)
{ (void)c; (void)p; return &memb; }
void update_write(struct Client *c) { (void)c; }
unsigned int get_sendq(struct Client *c) { (void)c; return 0; }

int chathistory_replay_leg(struct Client *sptr, const char *target, int limit,
                           const char *since_timestamp, const char *since_msgid,
                           unsigned long seq, int may_federate, time_t slot_deadline,
                           struct HistoryMessage **out, int *flags)
{
  (void)sptr; (void)limit; (void)since_timestamp; (void)since_msgid; (void)seq;
  (void)may_federate;
  assert_true(legs < MAX_LEGS);   /* a spin would run past this */
  snprintf(leg_target[legs], sizeof leg_target[0], "%s", target);
  leg_deadline[legs] = slot_deadline;
  *out = NULL;
  *flags = 0;
  return answer[legs++];
}

unsigned int chathistory_type_mask(struct Client *s) { (void)s; return 0; }
const char *bounce_last_hold_reason(struct Client *c) { (void)c; return NULL; }
void history_free_messages(struct HistoryMessage *l) { (void)l; }
void history_free_targets(struct HistoryTarget *l) { (void)l; }
uint64_t history_parse_ms(const char *ts) { (void)ts; return 0; }
void history_pm_identity(struct Client *c, char *b, size_t n) { (void)c; (void)b; (void)n; never("history_pm_identity"); }
int history_identity_pm_targets(const char *i, uint64_t lo, uint64_t hi, int inc, int max,
                                struct HistoryTarget **r, history_target_filter_fn f, void *a)
{ (void)i; (void)lo; (void)hi; (void)inc; (void)max; (void)r; (void)f; (void)a; never("history_identity_pm_targets"); return -1; }
int history_pm_identity_matches(struct Client *c, const char *h, size_t n) { (void)c; (void)h; (void)n; return 0; }
int history_unix_to_iso(const char *u, char *b, size_t n) { (void)u; if (n) b[0] = '\0'; return -1; }
int rcv_pm_leg_may_federate(int a, int b, int c) { (void)a; (void)b; (void)c; return 0; }
void generate_batch_id(char *b, size_t n, struct Client *s) { (void)s; snprintf(b, n, "b"); }
void send_gap_marker(struct Client *s, const char *t, const char *b, const char *ts,
                     const char *m, const char *se, int c)
{ (void)s; (void)t; (void)b; (void)ts; (void)m; (void)se; (void)c; }
void send_history_message(struct Client *s, struct HistoryMessage *m, const char *t,
                          const char *ob, const char *ts, const char *c)
{ (void)s; (void)m; (void)t; (void)ob; (void)ts; (void)c; }
void sendcmdto_one(struct Client *f, const char *c, const char *t, struct Client *to,
                   const char *p, ...)
{ (void)f; (void)c; (void)t; (void)to; (void)p; }
void sendrawto_one(struct Client *to, const char *p, ...) { (void)to; (void)p; }
struct Client *hSeekClient(const char *n, int m) { (void)n; (void)m; return NULL; }

/* ------------------------------------------------------------------ */
/* Fixtures                                                            */
/* ------------------------------------------------------------------ */

#define T0 ((time_t)1700000000)

/** A channel catch-up over @a names (NULL-terminated), installed on cl. */
static struct ReplayState *catchup(const char *const *names)
{
  struct ReplayState *rs = (struct ReplayState *)calloc(1, sizeof(*rs));
  int n = 0;

  while (names[n])
    n++;
  rs->phase = REPLAY_PHASE_CHANNELS;
  rs->chan_names = (char **)calloc((size_t)n, sizeof(char *));
  for (rs->num_channels = 0; rs->num_channels < n; rs->num_channels++)
    rs->chan_names[rs->num_channels] = strdup(names[rs->num_channels]);
  rs->replay_limit = 50;
  cli_replay(&cl) = rs;
  return rs;
}

static int setup(void **state)
{
  (void)state;
  memset(&cl, 0, sizeof cl);
  memset(&con, 0, sizeof con);
  memset(&srv, 0, sizeof srv);
  memset(&usr, 0, sizeof usr);
  cli_connect(&cl) = &con;
  con_client(&con) = &cl;
  cli_user(&cl) = &usr;
  usr.server = &srv;
  strcpy(cli_yxx(&srv), "AB");
  strcpy(cli_yxx(&cl), "AAA");
  CurrentTime = T0;
  timeout = 5;
  slot_open = 0;
  legs = 0;
  memset(answer, 0, sizeof answer);
  gone = NULL;
  return 0;
}

static int teardown(void **state)
{
  (void)state;
  replay_forget(&cl);
  while (slot_waiters) {   /* what a test left queued */
    struct SlotWaiter *w = slot_waiters;
    slot_waiters = w->next;
    free(w);
  }
  slot_waiters_tail = &slot_waiters;
  if (t_active(&slot_timer))
    timer_del(&slot_timer);
  return 0;
}

/* ------------------------------------------------------------------ */
/* Tests                                                               */
/* ------------------------------------------------------------------ */

/** The deadline is set once: raising the timeout while a leg waits moves
 * nothing, and at the deadline the leg goes on once, unasked -- no spin. */
static void a_raised_timeout_moves_no_deadline(void **state)
{
  static const char *const names[] = { "#a", NULL };
  struct ReplayState *rs;

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;
  rs = catchup(names);
  replay_continue(&cl);
  assert_int_equal(legs, 1);
  assert_int_equal(leg_deadline[0], 0);          /* its first try */
  assert_int_equal(rs->slot_deadline, T0 + 5);

  timeout = 60;
  CurrentTime = T0 + 5;
  timer_run();
  assert_int_equal(legs, 2);                     /* once: no spin */
  assert_string_equal(leg_target[1], "#a");
  assert_int_equal(leg_deadline[1], T0 + 5);     /* the same deadline */
}

/** A lowered timeout does not cut the wait short either: the leg waits to
 * the deadline its first wait set. */
static void a_lowered_timeout_moves_no_deadline(void **state)
{
  static const char *const names[] = { "#a", NULL };

  (void)state;
  timeout = 60;
  answer[0] = REPLAY_LEG_DEFERRED;
  catchup(names);
  replay_continue(&cl);
  timeout = 5;
  CurrentTime = T0 + 5;
  timer_run();
  assert_int_equal(legs, 1);                     /* still waiting */
  CurrentTime = T0 + 60;
  timer_run();
  assert_int_equal(legs, 2);
  assert_int_equal(leg_deadline[1], T0 + 60);
}

/** No timeout any more while a leg waits: the wait it has keeps its
 * deadline, and at it the leg goes on with its local rows -- it is not
 * asked as a leg that never waited would be. */
static void a_timeout_turned_off_keeps_the_deadline(void **state)
{
  static const char *const names[] = { "#a", NULL };

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;
  catchup(names);
  replay_continue(&cl);
  timeout = 0;
  CurrentTime = T0 + 5;
  timer_run();
  assert_int_equal(legs, 2);
  assert_int_equal(leg_deadline[1], T0 + 5);     /* not -1: not asked */
}

/** An entry left by a catch-up that is gone never matches the new wait of
 * the same client (a revived device keeps its numeric): the new wait keeps
 * its own deadline, and the old one's time passes without a spin. */
static void a_stale_wait_never_matches_a_new_one(void **state)
{
  static const char *const names[] = { "#a", NULL };
  struct ReplayState *rs;

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;
  answer[1] = REPLAY_LEG_DEFERRED;
  catchup(names);
  replay_continue(&cl);                          /* waits to T0+5 */
  replay_forget(&cl);                            /* the catch-up is gone */

  CurrentTime = T0 + 3;
  rs = catchup(names);                           /* a new one, same client */
  replay_continue(&cl);                          /* waits to T0+8 */
  assert_int_equal(legs, 2);
  assert_int_equal(rs->slot_deadline, T0 + 8);

  CurrentTime = T0 + 5;
  timer_run();                                   /* the stale entry goes */
  assert_int_equal(legs, 2);
  assert_true(rs->leg_pending);
  CurrentTime = T0 + 8;
  timer_run();
  assert_int_equal(legs, 3);
  assert_int_equal(leg_deadline[2], T0 + 8);
}

/** A freed slot lets the waiter go at once, within its wait. */
static void a_freed_slot_lets_the_waiter_go(void **state)
{
  static const char *const names[] = { "#a", NULL };

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;
  catchup(names);
  replay_continue(&cl);
  CurrentTime = T0 + 1;
  replay_fed_slot_freed();                       /* but none past the reserve */
  timer_run();
  assert_int_equal(legs, 1);
  slot_open = 1;
  replay_fed_slot_freed();
  timer_run();
  assert_int_equal(legs, 2);
  assert_int_equal(leg_deadline[1], T0 + 5);
}

/** A wait that ran out: the next leg of the catch-up may not wait (-1). */
static void after_a_wait_runs_out_no_leg_waits(void **state)
{
  static const char *const names[] = { "#a", "#b", NULL };
  struct ReplayState *rs;

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;
  rs = catchup(names);
  replay_continue(&cl);
  CurrentTime = T0 + 5;
  timer_run();
  assert_int_equal(legs, 3);
  assert_string_equal(leg_target[2], "#b");
  assert_int_equal(leg_deadline[2], -1);
  (void)rs;
}

/** No timeout: a leg may not wait at all. */
static void with_no_timeout_no_leg_waits(void **state)
{
  static const char *const names[] = { "#a", NULL };

  (void)state;
  timeout = 0;
  catchup(names);
  replay_continue(&cl);
  assert_int_equal(legs, 1);
  assert_int_equal(leg_deadline[0], -1);
}

/** A target skipped on its retry takes its wait with it: the next one
 * starts with none. */
static void a_skipped_target_takes_its_wait(void **state)
{
  static const char *const names[] = { "#a", "#b", NULL };

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;
  catchup(names);
  replay_continue(&cl);
  gone = "#a";                                   /* gone before the retry */
  CurrentTime = T0 + 2;
  slot_open = 1;
  replay_fed_slot_freed();
  timer_run();
  assert_int_equal(legs, 2);
  assert_string_equal(leg_target[1], "#b");
  assert_int_equal(leg_deadline[1], 0);
}

/** A target skipped after its wait ran out still ran out: the next leg
 * may not wait. */
static void a_target_skipped_past_its_wait_still_ran_out(void **state)
{
  static const char *const names[] = { "#a", "#b", NULL };

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;
  catchup(names);
  replay_continue(&cl);
  gone = "#a";
  CurrentTime = T0 + 5;
  timer_run();
  assert_int_equal(legs, 2);
  assert_string_equal(leg_target[1], "#b");
  assert_int_equal(leg_deadline[1], -1);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(a_raised_timeout_moves_no_deadline, setup, teardown),
    cmocka_unit_test_setup_teardown(a_lowered_timeout_moves_no_deadline, setup, teardown),
    cmocka_unit_test_setup_teardown(a_timeout_turned_off_keeps_the_deadline, setup, teardown),
    cmocka_unit_test_setup_teardown(a_stale_wait_never_matches_a_new_one, setup, teardown),
    cmocka_unit_test_setup_teardown(a_freed_slot_lets_the_waiter_go, setup, teardown),
    cmocka_unit_test_setup_teardown(after_a_wait_runs_out_no_leg_waits, setup, teardown),
    cmocka_unit_test_setup_teardown(with_no_timeout_no_leg_waits, setup, teardown),
    cmocka_unit_test_setup_teardown(a_skipped_target_takes_its_wait, setup, teardown),
    cmocka_unit_test_setup_teardown(a_target_skipped_past_its_wait_still_ran_out, setup, teardown),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
