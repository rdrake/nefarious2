/* sasl_throttle_cmocka.c - unit tests for ircd/sasl_throttle.c.
 * Compiled against 1-bucket, 4-slot tables (see test/Makefile.in) so the
 * replacement paths are reachable with arbitrary keys. */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <cmocka.h>

#include "sasl_throttle.h"

#define T0 1000000

/* Sources and accounts are opaque keyed hashes to the module. */
#define ALICE   UINT64_C(0xa11ce)
#define BOB     UINT64_C(0xb0b)
#define HOME    UINT64_C(0x1001)
#define ATK1    UINT64_C(0x2001)
#define ATK2    UINT64_C(0x2002)
#define ATK3    UINT64_C(0x2003)

static const struct sasl_throttle_limits lim = {
  .src_limit = 3, .src_period = 600,
  .acct_limit = 2, .acct_period = 600,
  .known_ttl = 86400,
};

static int setup(void **state)
{
  (void)state;
  sasl_throttle_clear();
  return 0;
}

static void fail_n(uint64_t acct, uint64_t src, time_t now, int n)
{
  while (n-- > 0)
    sasl_throttle_failed(acct, src, now, &lim);
}

/* One source: src_limit failures, then refused until the window ends. */
static void test_source_limit(void **state)
{
  (void)state;
  /* Spread over accounts so only the source limit can trip. */
  sasl_throttle_failed(ALICE, ATK1, T0, &lim);
  sasl_throttle_failed(BOB, ATK1, T0, &lim);
  assert_int_equal(sasl_throttle_check(UINT64_C(7), ATK1, T0, &lim), SASL_THROTTLE_OK);
  sasl_throttle_failed(UINT64_C(7), ATK1, T0, &lim);
  assert_int_equal(sasl_throttle_check(UINT64_C(8), ATK1, T0 + 1, &lim), SASL_THROTTLE_SOURCE);
  assert_int_equal(sasl_throttle_check(UINT64_C(8), ATK1, T0 + 599, &lim), SASL_THROTTLE_SOURCE);
  /* Another source is not affected. */
  assert_int_equal(sasl_throttle_check(UINT64_C(8), ATK2, T0 + 1, &lim), SASL_THROTTLE_OK);
  /* The window opened at the first failure and ends period later. */
  assert_int_equal(sasl_throttle_check(UINT64_C(8), ATK1, T0 + 600, &lim), SASL_THROTTLE_OK);
}

/* Many sources, one account: acct_limit failures in all, then every
 * unknown source is refused -- the attack the source limit alone misses. */
static void test_account_limit_across_sources(void **state)
{
  (void)state;
  sasl_throttle_failed(ALICE, ATK1, T0, &lim);
  sasl_throttle_failed(ALICE, ATK2, T0 + 1, &lim);
  assert_int_equal(sasl_throttle_check(ALICE, ATK3, T0 + 2, &lim), SASL_THROTTLE_ACCOUNT);
  assert_int_equal(sasl_throttle_check(ALICE, ATK1, T0 + 2, &lim), SASL_THROTTLE_ACCOUNT);
  /* Other accounts are not affected. */
  assert_int_equal(sasl_throttle_check(BOB, ATK3, T0 + 2, &lim), SASL_THROTTLE_OK);
  assert_int_equal(sasl_throttle_check(ALICE, ATK3, T0 + 600, &lim), SASL_THROTTLE_OK);
}

/* The owner's known-good source is not refused by the account limit an
 * attacker used up, and is still bound by its own source limit. */
static void test_known_source_exempt(void **state)
{
  (void)state;
  sasl_throttle_succeeded(ALICE, HOME, T0, &lim);
  fail_n(ALICE, ATK1, T0 + 1, 1);
  fail_n(ALICE, ATK2, T0 + 1, 1);
  assert_int_equal(sasl_throttle_check(ALICE, ATK3, T0 + 2, &lim), SASL_THROTTLE_ACCOUNT);
  assert_int_equal(sasl_throttle_check(ALICE, HOME, T0 + 2, &lim), SASL_THROTTLE_OK);
  /* Known good for alice only. */
  assert_int_equal(sasl_throttle_known(BOB, HOME, T0 + 2, &lim), 0);
  /* Its own typos count against the source, not against alice. */
  fail_n(ALICE, HOME, T0 + 3, 3);
  assert_int_equal(sasl_throttle_check(ALICE, HOME, T0 + 4, &lim), SASL_THROTTLE_SOURCE);
  sasl_throttle_clear();
  sasl_throttle_succeeded(ALICE, HOME, T0, &lim);
  fail_n(ALICE, HOME, T0 + 1, 2);
  assert_int_equal(sasl_throttle_check(ALICE, ATK1, T0 + 2, &lim), SASL_THROTTLE_OK);
}

/* Known good lasts known_ttl after the last success, then not. */
static void test_known_expires(void **state)
{
  (void)state;
  sasl_throttle_succeeded(ALICE, HOME, T0, &lim);
  assert_int_equal(sasl_throttle_known(ALICE, HOME, T0 + 86399, &lim), 1);
  assert_int_equal(sasl_throttle_known(ALICE, HOME, T0 + 86400, &lim), 0);
  sasl_throttle_succeeded(ALICE, HOME, T0 + 86400, &lim);
  assert_int_equal(sasl_throttle_known(ALICE, HOME, T0 + 86400 + 86399, &lim), 1);
}

/* A success clears nothing: an attacker who owns an account cannot reset
 * their source's count by logging in to it between guesses. */
static void test_success_resets_nothing(void **state)
{
  (void)state;
  fail_n(ALICE, ATK1, T0, 2);
  sasl_throttle_succeeded(UINT64_C(0xa77ac), ATK1, T0 + 1, &lim);
  sasl_throttle_failed(BOB, ATK1, T0 + 2, &lim);
  assert_int_equal(sasl_throttle_check(BOB, ATK1, T0 + 3, &lim), SASL_THROTTLE_SOURCE);
  assert_int_equal(sasl_throttle_check(ALICE, ATK2, T0 + 3, &lim), SASL_THROTTLE_ACCOUNT);
}

/* check() records nothing: a refused client gets back in when the window
 * of its counted failures ends, however often it was refused. */
static void test_check_records_nothing(void **state)
{
  int i;
  (void)state;
  fail_n(ALICE, ATK1, T0, 2);
  for (i = 0; i < 100; ++i)
    assert_int_equal(sasl_throttle_check(ALICE, ATK2, T0 + i, &lim), SASL_THROTTLE_ACCOUNT);
  assert_int_equal(sasl_throttle_check(ALICE, ATK2, T0 + 600, &lim), SASL_THROTTLE_OK);
  assert_int_equal(sasl_throttle_check(BOB, ATK2, T0 + 1, &lim), SASL_THROTTLE_OK);
}

/* Limits <= 0 turn each part off. */
static void test_disabled(void **state)
{
  const struct sasl_throttle_limits off = { 0, 600, 0, 600, 0 };
  (void)state;
  fail_n(ALICE, ATK1, T0, 50);
  assert_int_equal(sasl_throttle_check(ALICE, ATK1, T0, &off), SASL_THROTTLE_OK);
  sasl_throttle_failed(ALICE, ATK1, T0, &off);
  sasl_throttle_succeeded(ALICE, HOME, T0, &off);
  assert_int_equal(sasl_throttle_known(ALICE, HOME, T0, &off), 0);
}

/* A full bucket (one bucket of four here) replaces its oldest entry; the
 * newest windows survive. */
static void test_full_bucket(void **state)
{
  uint64_t a;
  (void)state;
  for (a = 1; a <= 4; ++a)
    fail_n(a, ATK1 + a * 16, T0 + (time_t)a, 2);   /* four exhausted accounts */
  fail_n(UINT64_C(5), ATK2 + 99, T0 + 10, 1);       /* replaces account 1 */
  assert_int_equal(sasl_throttle_check(UINT64_C(1), ATK3, T0 + 11, &lim), SASL_THROTTLE_OK);
  assert_int_equal(sasl_throttle_check(UINT64_C(4), ATK3, T0 + 11, &lim), SASL_THROTTLE_ACCOUNT);
  assert_int_equal(sasl_throttle_check(UINT64_C(2), ATK3, T0 + 11, &lim), SASL_THROTTLE_ACCOUNT);
}

/* Admission counts at once: attempts admitted together (none answered
 * yet) stop at the limit. */
static void test_admit_counts_in_flight(void **state)
{
  int charged;

  (void)state;
  assert_int_equal(sasl_throttle_admit(ALICE, ATK1, T0, &lim, &charged), SASL_THROTTLE_OK);
  assert_int_equal(charged, 1);
  assert_int_equal(sasl_throttle_admit(ALICE, ATK2, T0, &lim, &charged), SASL_THROTTLE_OK);
  assert_int_equal(sasl_throttle_admit(ALICE, ATK3, T0, &lim, &charged), SASL_THROTTLE_ACCOUNT);
  assert_int_equal(charged, 0);
  /* Source: three admitted from ATK1 (over several accounts), the fourth not. */
  assert_int_equal(sasl_throttle_admit(UINT64_C(7), ATK1, T0, &lim, &charged), SASL_THROTTLE_OK);
  assert_int_equal(sasl_throttle_admit(UINT64_C(8), ATK1, T0, &lim, &charged), SASL_THROTTLE_OK);
  assert_int_equal(sasl_throttle_admit(UINT64_C(9), ATK1, T0, &lim, &charged), SASL_THROTTLE_SOURCE);
}

/* A refund gives the charge back; a known source charges no account. */
static void test_refund(void **state)
{
  int c1, c2;

  (void)state;
  assert_int_equal(sasl_throttle_admit(ALICE, ATK1, T0, &lim, &c1), SASL_THROTTLE_OK);
  assert_int_equal(sasl_throttle_admit(ALICE, ATK2, T0, &lim, &c2), SASL_THROTTLE_OK);
  assert_int_equal(sasl_throttle_check(ALICE, ATK3, T0, &lim), SASL_THROTTLE_ACCOUNT);
  sasl_throttle_refund(ALICE, ATK2, T0, c2, T0 + 1, &lim);
  assert_int_equal(sasl_throttle_check(ALICE, ATK3, T0 + 1, &lim), SASL_THROTTLE_OK);

  sasl_throttle_succeeded(BOB, HOME, T0, &lim);
  assert_int_equal(sasl_throttle_admit(BOB, HOME, T0, &lim, &c1), SASL_THROTTLE_OK);
  assert_int_equal(c1, 0);
}

/* A refund for a window that has since ended leaves the new window alone. */
static void test_refund_spares_a_newer_window(void **state)
{
  int c1, c2;

  (void)state;
  assert_int_equal(sasl_throttle_admit(ALICE, ATK1, T0, &lim, &c1), SASL_THROTTLE_OK);
  /* The window ends; two new failures fill the next one. */
  assert_int_equal(sasl_throttle_admit(ALICE, ATK2, T0 + 600, &lim, &c2), SASL_THROTTLE_OK);
  assert_int_equal(sasl_throttle_admit(ALICE, ATK3, T0 + 600, &lim, &c2), SASL_THROTTLE_OK);
  /* The old attempt's answer comes late: no refund from the new window. */
  sasl_throttle_refund(ALICE, ATK1, T0, c1, T0 + 601, &lim);
  assert_int_equal(sasl_throttle_check(ALICE, UINT64_C(0x2004), T0 + 601, &lim),
                   SASL_THROTTLE_ACCOUNT);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup(test_source_limit, setup),
    cmocka_unit_test_setup(test_account_limit_across_sources, setup),
    cmocka_unit_test_setup(test_known_source_exempt, setup),
    cmocka_unit_test_setup(test_known_expires, setup),
    cmocka_unit_test_setup(test_success_resets_nothing, setup),
    cmocka_unit_test_setup(test_check_records_nothing, setup),
    cmocka_unit_test_setup(test_disabled, setup),
    cmocka_unit_test_setup(test_full_bucket, setup),
    cmocka_unit_test_setup(test_admit_counts_in_flight, setup),
    cmocka_unit_test_setup(test_refund, setup),
    cmocka_unit_test_setup(test_refund_spares_a_newer_window, setup),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
