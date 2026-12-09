/*
 * mdsync_floor_cmocka.c - a CLEAR's floor travels (M4)
 *
 * A CLEAR's floor ("$cleared", a stamped tombstone row) now goes on the
 * wire: "=<acct> <stamp> $cleared D", and "%<#chan> ..." for a channel.
 * These cases hold the REAL mdsync_floor_receive / mdsync_floor_send and
 * the pull answer to that:
 *
 *  - a floor that raises ours is relayed to every other link, attributed
 *    to its origin; one already here or higher stops here;
 *  - a server that keeps no floor for it (no store; no such channel)
 *    relays it all the same, as does one whose store refused it;
 *  - a CLEAR's own floor is sent only with METADATA_SEND_CLEAR_FLOOR
 *    (receiving and relaying do not wait for it); then to every link, or
 *    to the one given;
 *  - a pull answer carries the floor row only with the feature on.
 *
 * metadata_sync.c is included, compiled with -ffunction-sections and
 * linked with --gc-sections, so the program keeps only what these reach.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "../metadata_sync.c"

time_t CurrentTime;
int log_inassert;
struct Client me;

void debug(int level, const char *form, ...) { (void)level; (void)form; }
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  (void)subsys; (void)severity; (void)flags; (void)fmt;
}
void db_casefold_bytes(char *out, const char *in, size_t len)
{
  memcpy(out, in, len);
}

static int send_floor;
int feature_bool(enum Feature feat)
{
  return feat == FEAT_METADATA_SEND_CLEAR_FLOOR ? send_floor : 0;
}

static int have_store;
int metadata_lmdb_is_available(void) { return have_store; }

/** What the floors answer: 1 raised, 0 not, -1 refused. */
static int account_raise_rc, channel_raise_rc;
static int n_account_raises, n_channel_raises;
int metadata_account_floor_raise(const char *account, const struct md_stamp *tc)
{
  (void)account; (void)tc;
  n_account_raises++;
  return account_raise_rc;
}
int metadata_channel_floor_raise(struct Channel *chptr, const struct md_stamp *st)
{
  (void)chptr; (void)st;
  n_channel_raises++;
  return channel_raise_rc;
}
static struct Channel *the_channel;
struct Channel *hSeekChannel(const char *name)
{
  (void)name;
  return the_channel;
}

/* The pull answer's reads: one live key and the floor. */
int metadata_account_foreach_version(const char *account,
                       int (*cb)(const char *, const struct md_version *, void *),
                       void *arg)
{
  struct md_version v;

  (void)account;
  memset(&v, 0, sizeof(v));
  v.st.ms = 1000;
  v.value = "x";
  v.vlen = 1;
  cb("bio", &v, arg);
  memset(&v, 0, sizeof(v));
  v.st.ms = 2000;
  v.tombstone = 1;
  cb(MD_KEY_CLEAR_FLOOR, &v, arg);
  return 2;
}
int metadata_readmarker_foreach(const char *account,
                                int (*cb)(const char *, const char *, void *),
                                void *arg)
{
  (void)account; (void)cb; (void)arg;
  return 0;
}
int metadata_account_floor_in_force(const char *account)
{
  (void)account;
  return 0;
}

/** Lines sent: to whom (NULL: every link but butone), and the line. */
#define MAX_SENT 8
static struct { struct Client *to, *butone, *from; char line[256]; } sent[MAX_SENT];
static int n_sent;

void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...)
{
  va_list ap;
  (void)cmd; (void)tok;
  assert_true(n_sent < MAX_SENT);
  va_start(ap, pattern);
  vsnprintf(sent[n_sent].line, sizeof(sent[0].line), pattern, ap);
  va_end(ap);
  sent[n_sent].from = from;
  sent[n_sent].butone = NULL;
  sent[n_sent++].to = to;
}

void sendcmdto_serv_butone_v3(struct Client *from, const char *cmd,
                              const char *tok, struct Client *one,
                              const char *pattern, ...)
{
  va_list ap;
  (void)cmd; (void)tok;
  assert_true(n_sent < MAX_SENT);
  va_start(ap, pattern);
  vsnprintf(sent[n_sent].line, sizeof(sent[0].line), pattern, ap);
  va_end(ap);
  sent[n_sent].from = from;
  sent[n_sent].butone = one;
  sent[n_sent++].to = NULL;
}

static struct Client link_, origin;
static const struct md_stamp st = { 1700000000000ULL, 2, 9 };
static char stamp_text[MD_STAMP_BUFSIZE];

static int setup(void **state)
{
  (void)state;
  memset(&link_, 0, sizeof(link_));
  SetIRCv3Aware(&link_);
  send_floor = 0;
  have_store = 1;
  account_raise_rc = channel_raise_rc = 1;
  n_account_raises = n_channel_raises = 0;
  the_channel = NULL;
  n_sent = 0;
  assert_true(md_stamp_format(stamp_text, sizeof(stamp_text), &st) > 0);
  return 0;
}

/** sent[i] is "<sigil><target> <stamp> $cleared D". */
static void is_floor_line(int i, const char *target)
{
  char want[256];

  snprintf(want, sizeof(want), "%s %s $cleared D", target, stamp_text);
  assert_string_equal(sent[i].line, want);
}

/* ------------------------------------------------------------------ */
/* Cases                                                               */
/* ------------------------------------------------------------------ */

static void a_floor_that_raises_is_relayed_on(void **state)
{
  (void)state;
  assert_int_equal(mdsync_floor_receive(&link_, &origin, '=', "ann", &st), 1);
  assert_int_equal(n_account_raises, 1);
  assert_int_equal(n_sent, 1);
  assert_null(sent[0].to);
  assert_ptr_equal(sent[0].butone, &link_);     /* not back where it came */
  assert_ptr_equal(sent[0].from, &origin);
  is_floor_line(0, "=ann");
}

static void a_floor_already_here_stops(void **state)
{
  (void)state;
  account_raise_rc = 0;
  assert_int_equal(mdsync_floor_receive(&link_, &origin, '=', "ann", &st), 0);
  assert_int_equal(n_sent, 0);
  the_channel = (struct Channel *)&origin;      /* any non-NULL channel */
  channel_raise_rc = 0;
  assert_int_equal(mdsync_floor_receive(&link_, &origin, '%', "#c", &st), 0);
  assert_int_equal(n_sent, 0);
}

static void without_a_floor_kept_here_it_is_relayed(void **state)
{
  (void)state;
  have_store = 0;                                 /* no store */
  assert_int_equal(mdsync_floor_receive(&link_, &origin, '=', "ann", &st), 1);
  assert_int_equal(n_account_raises, 0);
  have_store = 1;
  account_raise_rc = -1;                          /* the store refused */
  assert_int_equal(mdsync_floor_receive(&link_, &origin, '=', "ann", &st), 1);
  assert_int_equal(mdsync_floor_receive(&link_, &origin, '%', "#c", &st), 1);
  assert_int_equal(n_channel_raises, 0);          /* no such channel */
  assert_int_equal(n_sent, 3);
  is_floor_line(2, "%#c");
}

static void sending_waits_for_the_feature(void **state)
{
  (void)state;
  mdsync_floor_send(NULL, '=', "ann", &st);
  assert_int_equal(n_sent, 0);
  send_floor = 1;
  mdsync_floor_send(NULL, '=', "ann", &st);
  mdsync_floor_send(&link_, '%', "#c", &st);
  assert_int_equal(n_sent, 2);
  assert_null(sent[0].to);
  assert_null(sent[0].butone);
  assert_ptr_equal(sent[0].from, &me);
  is_floor_line(0, "=ann");
  assert_ptr_equal(sent[1].to, &link_);
  is_floor_line(1, "%#c");
}

static void a_pull_answer_carries_the_floor_once_it_is_sent(void **state)
{
  char *accounts[1] = { "ann" };
  int i, floors = 0;
  (void)state;
  mdsync_answer_pull(&link_, 3, 'R', accounts, 1);
  for (i = 0; i < n_sent; i++)
    floors += strstr(sent[i].line, "$cleared") != NULL;
  assert_int_equal(floors, 0);
  assert_int_equal(n_sent, 2);                    /* bio, MD . */
  n_sent = 0;
  send_floor = 1;
  mdsync_answer_pull(&link_, 3, 'R', accounts, 1);
  assert_int_equal(n_sent, 3);
  for (i = 0; i < n_sent; i++)
    floors += strstr(sent[i].line, "=ann") && strstr(sent[i].line, "$cleared D");
  assert_int_equal(floors, 1);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup(a_floor_that_raises_is_relayed_on, setup),
    cmocka_unit_test_setup(a_floor_already_here_stops, setup),
    cmocka_unit_test_setup(without_a_floor_kept_here_it_is_relayed, setup),
    cmocka_unit_test_setup(sending_waits_for_the_feature, setup),
    cmocka_unit_test_setup(a_pull_answer_carries_the_floor_once_it_is_sent, setup),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
