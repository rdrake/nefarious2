/* include/sasl_throttle.h
 * Cross-connection limits on failed SASL password logins.
 *
 * SASL_MAX_FAILURES counts per connection; Keycloak counts per account but
 * sees every attempt as coming from the ircd, so its only lever is to lock
 * the account -- which anyone who knows an account name can then trigger.
 * This module counts failures across connections, before Keycloak is asked:
 *
 *  - per source (an address, /64 for IPv6): `src_limit` failures per
 *    fixed window of `src_period` seconds;
 *  - per account, from sources that are not known good for it:
 *    `acct_limit` failures per fixed window of `acct_period` seconds.
 *    A source is known good for an account for `known_ttl` seconds after a
 *    successful password login from it, so the owner's usual address is
 *    never refused by the account limit an attacker exhausted.
 *
 * A window opens at the first counted failure.  A refused attempt records
 * nothing.  A success clears no counter: an attacker who owns an account
 * must not be able to reset their source's count by logging in to it.
 *
 * Deliberately pure: the caller supplies the clock, the limits, and keyed
 * 64-bit hashes of the account (case-folded) and of the canonical source,
 * so bucket placement cannot be chosen by a client.  No struct Client, no
 * feature reads, no logging -- ircd/test/sasl_throttle_cmocka.c gates it.
 */
#ifndef INCLUDED_sasl_throttle_h
#define INCLUDED_sasl_throttle_h
#ifndef INCLUDED_sys_types_h
#include <sys/types.h>      /* time_t */
#define INCLUDED_sys_types_h
#endif
#include <stdint.h>

struct sasl_throttle_limits {
  int src_limit;    /* <= 0: no per-source limit */
  int src_period;
  int acct_limit;   /* <= 0: no per-account limit */
  int acct_period;
  int known_ttl;    /* <= 0: no source is ever known good */
};

enum sasl_throttle_result {
  SASL_THROTTLE_OK = 0,
  SASL_THROTTLE_SOURCE,    /* this source used its failures */
  SASL_THROTTLE_ACCOUNT    /* unknown sources used this account's failures */
};

/* May this attempt go to the password check?  Records nothing. */
extern enum sasl_throttle_result
sasl_throttle_check(uint64_t acct, uint64_t src, time_t now,
                    const struct sasl_throttle_limits *lim);
/* The password check said no (a wrong password, or an account that does
 * not exist or is disabled). */
extern void sasl_throttle_failed(uint64_t acct, uint64_t src, time_t now,
                                 const struct sasl_throttle_limits *lim);
/* The password check said yes. */
extern void sasl_throttle_succeeded(uint64_t acct, uint64_t src, time_t now,
                                    const struct sasl_throttle_limits *lim);
/* Admission, for checks that answer later (a Keycloak request): as
 * sasl_throttle_check(), and when it answers SASL_THROTTLE_OK the attempt
 * is counted as a failure at once, so attempts in flight at the same time
 * use up the limits as they are admitted rather than when their answers
 * arrive.  *acct_charged says whether the account window was charged (not
 * for a known-good source).  An attempt that turns out not to be a failed
 * password gives its charge back with sasl_throttle_refund(). */
extern enum sasl_throttle_result
sasl_throttle_admit(uint64_t acct, uint64_t src, time_t now,
                    const struct sasl_throttle_limits *lim, int *acct_charged);
/* Gives back what sasl_throttle_admit() at time `at` charged, if the
 * window it charged is still the live one. */
extern void sasl_throttle_refund(uint64_t acct, uint64_t src, time_t at,
                                 int acct_charged, time_t now,
                                 const struct sasl_throttle_limits *lim);
/* Is src known good for acct? (tests, and the caller's log line) */
extern int sasl_throttle_known(uint64_t acct, uint64_t src, time_t now,
                               const struct sasl_throttle_limits *lim);
/* Full reset (tests). */
extern void sasl_throttle_clear(void);

#endif /* INCLUDED_sasl_throttle_h */
