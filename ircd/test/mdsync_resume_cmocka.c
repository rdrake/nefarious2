/*
 * mdsync_resume_cmocka.c - a pull answer cut at its row cap is resumed (M1)
 *
 * An answer sends at most MDSYNC_MAX_ROWS rows of an account, the newest.
 * The answerer now names the accounts it cut in the end line, and the
 * requester asks each again, rows only, in store-key order from a resume
 * key, until an answer comes back uncut.  These cases hold the REAL
 * mdsync_answer_pull / mdsync_on_pull_cut to that:
 *
 *  - an account within the cap: a bare "MD . seq";
 *  - an account over it: its name in the end line, the other not;
 *  - a cut mark is answered with "? 0 R <acct> +" (from the first key),
 *    one ask per account;
 *  - a resumed ask sends rows after the key in key order, up to the cap,
 *    and names the last key when more remain; the last page is uncut;
 *  - a resumed answer's mark is asked on from its key;
 *  - an attach pull's mark pages only an account held nowhere here, the
 *    sweep's every one; a page ending at the last row is uncut;
 *  - a malformed mark or resume key asks nothing.
 *
 * metadata_sync.c is included, compiled with -ffunction-sections and
 * linked with --gc-sections, so the program keeps only what these reach;
 * the store is the test's: account "big" has 300 keys k000..k299, "small"
 * has 3.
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
int metadata_lmdb_is_available(void) { return 1; }

/** The accounts this server holds rows of. */
static const char *held = "";
int metadata_account_count_keys(const char *account, int limit)
{
  (void)limit;
  return strstr(held, account) ? 1 : 0;
}
void db_casefold_bytes(char *out, const char *in, size_t len)
{
  memcpy(out, in, len);
}
void sendcmdto_serv_butone_v3(struct Client *from, const char *cmd,
                              const char *tok, struct Client *one,
                              const char *pattern, ...)
{
  (void)from; (void)cmd; (void)tok; (void)one; (void)pattern;
  fail();   /* a pull answer goes to the asking link alone */
}
int metadata_account_floor_in_force(const char *account)
{
  (void)account;
  return 0;
}
struct Channel *hSeekChannel(const char *name) { (void)name; return NULL; }
int metadata_readmarker_foreach(const char *account,
                                int (*cb)(const char *, const char *, void *),
                                void *arg)
{
  (void)account; (void)cb; (void)arg;
  return 0;
}

/* The store: "big" k000..k299, "small" k000..k002, stamps by index. */
static int keys_of(const char *account)
{
  if (!strcmp(account, "big"))
    return 300;
  if (!strcmp(account, "small"))
    return 3;
  if (!strcmp(account, "even"))
    return 256;
  return 0;
}

static int visit(const char *account, int from,
                 int (*cb)(const char *, const struct md_version *, void *),
                 void *arg)
{
  int i, n = keys_of(account), visited = 0;

  for (i = from; i < n; i++) {
    char key[8];
    struct md_version v;

    snprintf(key, sizeof(key), "k%03d", i);
    memset(&v, 0, sizeof(v));
    v.st.ms = 1000 + (uint64_t)i;
    v.value = "v";
    v.vlen = 1;
    visited++;
    if (cb(key, &v, arg))
      break;
  }
  return visited;
}

int metadata_account_foreach_version(const char *account,
                       int (*cb)(const char *, const struct md_version *, void *),
                       void *arg)
{
  return visit(account, 0, cb, arg);
}

int metadata_account_foreach_version_after(const char *account,
                       const char *after,
                       int (*cb)(const char *, const struct md_version *, void *),
                       void *arg)
{
  return visit(account, after[0] ? atoi(after + 1) + 1 : 0, cb, arg);
}

/** Rows sent ("=<acct> <stamp> <key> ..."): the first and last key, and
 * how many; and the other lines, in order. */
static int n_rows;
static char first_key[16], last_key[16];
#define MAX_SENT 16
static char sent[MAX_SENT][256];
static int n_sent;

void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...)
{
  char line[512], key[16];
  va_list ap;
  (void)from; (void)cmd; (void)tok; (void)to;
  va_start(ap, pattern);
  vsnprintf(line, sizeof(line), pattern, ap);
  va_end(ap);
  if (line[0] == '=') {
    assert_int_equal(sscanf(line, "%*s %*s %15s", key), 1);
    if (!n_rows++)
      strcpy(first_key, key);
    strcpy(last_key, key);
    return;
  }
  assert_true(n_sent < MAX_SENT);
  snprintf(sent[n_sent++], sizeof(sent[0]), "%s", line);
}

static struct Client link_;

static int setup(void **state)
{
  (void)state;
  memset(&link_, 0, sizeof(link_));
  SetIRCv3Aware(&link_);
  n_rows = n_sent = 0;
  first_key[0] = last_key[0] = '\0';
  held = "";
  return 0;
}

static void answer(char *a, char *b, const char *resume)
{
  char *accounts[2] = { a, b };

  n_rows = n_sent = 0;
  mdsync_answer_pull(&link_, 7, 'R', accounts, b ? 2 : 1, resume);
}

/* ------------------------------------------------------------------ */
/* Cases                                                               */
/* ------------------------------------------------------------------ */

static void an_answer_within_the_cap_is_not_marked(void **state)
{
  (void)state;
  answer("small", NULL, NULL);
  assert_int_equal(n_rows, 3);
  assert_int_equal(n_sent, 1);
  assert_string_equal(sent[0], ". 7");
}

static void a_cut_account_is_named_in_the_end_line(void **state)
{
  (void)state;
  answer("small", "big", NULL);
  assert_int_equal(n_rows, 3 + MDSYNC_MAX_ROWS);
  assert_int_equal(n_sent, 1);
  assert_string_equal(sent[0], ". 7 big");
}

static void a_cut_mark_is_asked_from_the_first_key(void **state)
{
  char mark[] = "big,small";
  (void)state;
  n_sent = 0;
  mdsync_on_pull_cut(&link_, 7, mark, NULL);
  assert_int_equal(n_sent, 2);
  assert_string_equal(sent[0], "? 0 R big +");
  assert_string_equal(sent[1], "? 0 R small +");
}

static void resumed_answers_page_through_in_key_order(void **state)
{
  (void)state;
  answer("big", NULL, "");
  assert_int_equal(n_rows, MDSYNC_MAX_ROWS);
  assert_string_equal(first_key, "k000");
  assert_string_equal(last_key, "k127");
  assert_string_equal(sent[0], ". 7 big +k127");

  answer("big", NULL, "k127");
  assert_int_equal(n_rows, MDSYNC_MAX_ROWS);
  assert_string_equal(first_key, "k128");
  assert_string_equal(sent[0], ". 7 big +k255");

  answer("big", NULL, "k255");                   /* the rest: uncut */
  assert_int_equal(n_rows, 300 - 256);
  assert_string_equal(last_key, "k299");
  assert_string_equal(sent[0], ". 7");
}

static void a_resumed_mark_is_asked_on_from_its_key(void **state)
{
  char mark[] = "big";
  (void)state;
  n_sent = 0;
  mdsync_on_pull_cut(&link_, 0, mark, "k127");
  assert_int_equal(n_sent, 1);
  assert_string_equal(sent[0], "? 0 R big +k127");
}

static void a_malformed_mark_asks_nothing(void **state)
{
  char two[] = "big,small", empty[] = "big,,small", spaced[] = "big";
  char long_name[64];
  (void)state;
  memset(long_name, 'x', sizeof(long_name) - 1);
  long_name[sizeof(long_name) - 1] = '\0';
  n_sent = 0;
  mdsync_on_pull_cut(&link_, 7, two, "k127");    /* a key for two */
  mdsync_on_pull_cut(&link_, 7, empty, NULL);
  mdsync_on_pull_cut(&link_, 7, long_name, NULL);
  mdsync_on_pull_cut(&link_, 7, spaced, "k 1");
  assert_int_equal(n_sent, 0);
  ClrFlag(&link_, FLAG_IRCV3AWARE);
  mdsync_on_pull_cut(&link_, 7, spaced, NULL);    /* not a fork link */
  assert_int_equal(n_sent, 0);
}

/* An attach pull (seq 0) is cut for any account past one answer's rows;
 * only one held nowhere here is paged.  The sweep pages all. */
static void an_attach_pages_only_an_account_held_nowhere_here(void **state)
{
  char mark[] = "big,small", again[] = "big,small";
  (void)state;
  held = "big";
  n_sent = 0;
  mdsync_on_pull_cut(&link_, 0, mark, NULL);
  assert_int_equal(n_sent, 1);
  assert_string_equal(sent[0], "? 0 R small +");
  n_sent = 0;
  mdsync_on_pull_cut(&link_, 9, again, NULL);    /* the sweep */
  assert_int_equal(n_sent, 2);
}

/* A page that ends exactly at the last row is not cut. */
static void a_page_ending_at_the_last_row_is_uncut(void **state)
{
  (void)state;
  answer("even", NULL, "k127");
  assert_int_equal(n_rows, MDSYNC_MAX_ROWS);
  assert_string_equal(last_key, "k255");
  assert_string_equal(sent[0], ". 7");
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup(an_answer_within_the_cap_is_not_marked, setup),
    cmocka_unit_test_setup(a_cut_account_is_named_in_the_end_line, setup),
    cmocka_unit_test_setup(a_cut_mark_is_asked_from_the_first_key, setup),
    cmocka_unit_test_setup(resumed_answers_page_through_in_key_order, setup),
    cmocka_unit_test_setup(a_resumed_mark_is_asked_on_from_its_key, setup),
    cmocka_unit_test_setup(a_malformed_mark_asks_nothing, setup),
    cmocka_unit_test_setup(an_attach_pages_only_an_account_held_nowhere_here, setup),
    cmocka_unit_test_setup(a_page_ending_at_the_last_row_is_uncut, setup),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
