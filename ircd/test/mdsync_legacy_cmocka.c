/*
 * mdsync_legacy_cmocka.c - servers reached only through a legacy server
 * (M9)
 *
 * A stock server relays a SERVER line without the flags it does not
 * know, so a fork server behind one shows no 'v' and gets no metadata
 * from this side.  At a server's end of burst, mdsync_legacy_path_notice
 * tells opers of every server it brings that is behind a server without
 * 'v', on the REAL code:
 *
 *  - a fork link with only fork servers behind it: nothing;
 *  - a direct stock link: itself is not behind one, nothing; a server
 *    behind it is named, with the stock server;
 *  - a stock server further out: the servers behind it are named, with
 *    the stock server nearest us;
 *  - a server joining behind a stock hub later, at its own end of burst;
 *  - services are left out.
 *
 * metadata_sync.c is included, compiled with -ffunction-sections and
 * linked with --gc-sections, so the program keeps only what the notice
 * reaches.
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

static char logged[1024];
static int n_logged;
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  va_list ap;
  (void)subsys; (void)severity; (void)flags;
  va_start(ap, fmt);
  vsnprintf(logged, sizeof(logged), fmt, ap);
  va_end(ap);
  n_logged++;
}

static char notice[1024];
static int n_notices;
void sendto_opmask_butone(struct Client *one, unsigned int mask,
                          const char *pattern, ...)
{
  va_list ap;
  (void)one;
  assert_int_equal(mask, SNO_NETWORK);
  va_start(ap, pattern);
  vsnprintf(notice, sizeof(notice), pattern, ap);
  va_end(ap);
  n_notices++;
}

/* ------------------------------------------------------------------ */
/* A tree of servers                                                   */
/* ------------------------------------------------------------------ */

#define MAX_SRV 8
static struct srv {
  struct Client cli;
  struct Server serv;
  struct DLink dl;
} srv[MAX_SRV];
static struct Server me_serv;
static int n_srv;

/** A server named @a name below @a up, 'v' when @a fork. */
static struct Client *server(const char *name, struct Client *up, int fork)
{
  struct srv *s = &srv[n_srv++];

  assert_true(n_srv <= MAX_SRV);
  memset(s, 0, sizeof(*s));
  cli_serv(&s->cli) = &s->serv;
  cli_status(&s->cli) = STAT_SERVER;
  ircd_strncpy(cli_name(&s->cli), name, sizeof(cli_name(&s->cli)));
  if (fork)
    SetIRCv3Aware(&s->cli);
  s->serv.up = up;
  s->dl.value.cptr = &s->cli;
  s->dl.next = cli_serv(up)->down;
  cli_serv(up)->down = &s->dl;
  return &s->cli;
}

static void eob(struct Client *s)
{
  n_notices = n_logged = 0;
  notice[0] = logged[0] = '\0';
  mdsync_legacy_path_notice(s);
}

static int setup(void **state)
{
  (void)state;
  memset(&me, 0, sizeof(me));
  memset(&me_serv, 0, sizeof(me_serv));
  cli_serv(&me) = &me_serv;
  cli_status(&me) = STAT_ME;
  SetIRCv3Aware(&me);
  n_srv = 0;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Cases                                                               */
/* ------------------------------------------------------------------ */

static void fork_servers_behind_a_fork_link_are_not_told(void **state)
{
  struct Client *b = server("b.net", &me, 1);
  (void)state;
  server("c.net", b, 1);
  eob(b);
  assert_int_equal(n_notices, 0);
  assert_int_equal(n_logged, 0);
}

static void a_server_behind_a_direct_stock_link_is_told(void **state)
{
  struct Client *s = server("stock.net", &me, 0);
  (void)state;
  eob(s);                                       /* a stock leaf: as meant */
  assert_int_equal(n_notices, 0);
  server("f.net", s, 1);                        /* shows no 'v' here */
  eob(s);
  assert_int_equal(n_notices, 1);
  assert_non_null(strstr(notice, "1 server reaches"));
  assert_non_null(strstr(notice, "f.net (via stock.net)"));
  assert_int_equal(n_logged, 1);
}

static void the_stock_server_named_is_the_nearest(void **state)
{
  struct Client *b = server("b.net", &me, 1);
  struct Client *s1 = server("s1.net", b, 0);
  struct Client *s2 = server("s2.net", s1, 0);
  (void)state;
  server("f1.net", s2, 1);
  server("x3.net", s2, 0);
  SetService(&srv[n_srv - 1].cli);              /* services are left out */
  eob(b);
  assert_int_equal(n_notices, 1);
  assert_non_null(strstr(notice, "2 servers reach"));
  assert_non_null(strstr(notice, "s2.net (via s1.net)"));
  assert_non_null(strstr(notice, "f1.net (via s1.net)"));
  assert_null(strstr(notice, "x3.net"));
  assert_null(strstr(notice, "b.net ("));
}

static void a_server_joining_behind_a_stock_hub_later_is_told(void **state)
{
  struct Client *b = server("b.net", &me, 1);
  struct Client *s = server("s.net", b, 0);
  struct Client *f;
  (void)state;
  eob(b);
  assert_int_equal(n_notices, 0);
  f = server("f.net", s, 1);
  server("g.net", f, 1);
  eob(f);
  assert_int_equal(n_notices, 1);
  assert_non_null(strstr(notice, "2 servers reach"));
  assert_non_null(strstr(notice, "f.net (via s.net)"));
  assert_non_null(strstr(notice, "g.net (via s.net)"));
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup(fork_servers_behind_a_fork_link_are_not_told, setup),
    cmocka_unit_test_setup(a_server_behind_a_direct_stock_link_is_told, setup),
    cmocka_unit_test_setup(the_stock_server_named_is_the_nearest, setup),
    cmocka_unit_test_setup(a_server_joining_behind_a_stock_hub_later_is_told, setup),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
