/* ircd/sasl_throttle.c
 * Cross-connection limits on failed SASL password logins; see
 * include/sasl_throttle.h for what is counted and why.
 *
 * Storage: three fixed-size open hashes (sources, accounts, known-good
 * pairs), so memory never grows with the number of attackers.  The keys
 * are keyed SipHash values chosen by the caller, so a client cannot aim
 * many names or addresses at one bucket.  When a bucket is full the
 * oldest entry is replaced: for a window that hands its owner a fresh
 * budget, which an attacker cannot aim at a chosen account; for a
 * known-good pair it costs the owner nothing but the exemption.  Expiry
 * is lazy (on contact).
 */
#include "config.h"
#include "sasl_throttle.h"

#include <string.h>

/* Overridable so the CMocka build can shrink the tables (test/Makefile.in). */
#ifndef SASL_THROTTLE_SRC_BITS
#define SASL_THROTTLE_SRC_BITS 10
#endif
#ifndef SASL_THROTTLE_ACCT_BITS
#define SASL_THROTTLE_ACCT_BITS 12
#endif
#ifndef SASL_THROTTLE_KNOWN_BITS
#define SASL_THROTTLE_KNOWN_BITS 13
#endif
#ifndef SASL_THROTTLE_DEPTH
#define SASL_THROTTLE_DEPTH 4
#endif

struct st_window {
  uint64_t key;
  time_t start;     /* when the window opened */
  int count;        /* failures counted in it */
  int in_use;
};

struct st_known {
  uint64_t acct;
  uint64_t src;
  time_t last;      /* last success from src for acct */
  int in_use;
};

static struct st_window src_table[1 << SASL_THROTTLE_SRC_BITS][SASL_THROTTLE_DEPTH];
static struct st_window acct_table[1 << SASL_THROTTLE_ACCT_BITS][SASL_THROTTLE_DEPTH];
static struct st_known known_table[1 << SASL_THROTTLE_KNOWN_BITS][SASL_THROTTLE_DEPTH];

/* The live window for key, or NULL.  A window is live for `period` seconds
 * after it opened. */
static struct st_window *
win_find(struct st_window *bucket, uint64_t key, time_t now, int period)
{
  int i;

  for (i = 0; i < SASL_THROTTLE_DEPTH; ++i)
    if (bucket[i].in_use && bucket[i].key == key && now - bucket[i].start < period)
      return &bucket[i];
  return 0;
}

static void
win_count(struct st_window *bucket, uint64_t key, time_t now, int period)
{
  struct st_window *e = win_find(bucket, key, now, period);
  int i;

  if (e) {
    ++e->count;
    return;
  }
  /* A free or expired slot first (an expired one of this key included),
   * else the oldest live window. */
  for (i = 0; i < SASL_THROTTLE_DEPTH; ++i) {
    struct st_window *s = &bucket[i];
    if (!s->in_use || now - s->start >= period) {
      e = s;
      break;
    }
    if (!e || s->start < e->start)
      e = s;
  }
  e->key = key;
  e->start = now;
  e->count = 1;
  e->in_use = 1;
}

static struct st_known *
known_bucket(uint64_t acct, uint64_t src)
{
  /* Both keys are keyed hashes already; mixing them spreads the pairs. */
  uint64_t h = acct ^ (src * UINT64_C(0x9e3779b97f4a7c15));
  return known_table[(h >> 7) & ((1u << SASL_THROTTLE_KNOWN_BITS) - 1)];
}

int
sasl_throttle_known(uint64_t acct, uint64_t src, time_t now,
                    const struct sasl_throttle_limits *lim)
{
  struct st_known *bucket;
  int i;

  if (lim->known_ttl <= 0)
    return 0;
  bucket = known_bucket(acct, src);
  for (i = 0; i < SASL_THROTTLE_DEPTH; ++i)
    if (bucket[i].in_use && bucket[i].acct == acct && bucket[i].src == src
        && now - bucket[i].last < lim->known_ttl)
      return 1;
  return 0;
}

enum sasl_throttle_result
sasl_throttle_check(uint64_t acct, uint64_t src, time_t now,
                    const struct sasl_throttle_limits *lim)
{
  struct st_window *e;

  if (lim->src_limit > 0 && lim->src_period > 0) {
    e = win_find(src_table[src & ((1u << SASL_THROTTLE_SRC_BITS) - 1)],
                 src, now, lim->src_period);
    if (e && e->count >= lim->src_limit)
      return SASL_THROTTLE_SOURCE;
  }
  if (lim->acct_limit > 0 && lim->acct_period > 0
      && !sasl_throttle_known(acct, src, now, lim)) {
    e = win_find(acct_table[acct & ((1u << SASL_THROTTLE_ACCT_BITS) - 1)],
                 acct, now, lim->acct_period);
    if (e && e->count >= lim->acct_limit)
      return SASL_THROTTLE_ACCOUNT;
  }
  return SASL_THROTTLE_OK;
}

void
sasl_throttle_failed(uint64_t acct, uint64_t src, time_t now,
                     const struct sasl_throttle_limits *lim)
{
  if (lim->src_limit > 0 && lim->src_period > 0)
    win_count(src_table[src & ((1u << SASL_THROTTLE_SRC_BITS) - 1)],
              src, now, lim->src_period);
  /* The owner's own typos from a known-good source do not use up the
   * budget unknown sources share. */
  if (lim->acct_limit > 0 && lim->acct_period > 0
      && !sasl_throttle_known(acct, src, now, lim))
    win_count(acct_table[acct & ((1u << SASL_THROTTLE_ACCT_BITS) - 1)],
              acct, now, lim->acct_period);
}

enum sasl_throttle_result
sasl_throttle_admit(uint64_t acct, uint64_t src, time_t now,
                    const struct sasl_throttle_limits *lim, int *acct_charged)
{
  enum sasl_throttle_result res = sasl_throttle_check(acct, src, now, lim);

  *acct_charged = 0;
  if (res != SASL_THROTTLE_OK)
    return res;
  if (lim->src_limit > 0 && lim->src_period > 0)
    win_count(src_table[src & ((1u << SASL_THROTTLE_SRC_BITS) - 1)],
              src, now, lim->src_period);
  if (lim->acct_limit > 0 && lim->acct_period > 0
      && !sasl_throttle_known(acct, src, now, lim)) {
    win_count(acct_table[acct & ((1u << SASL_THROTTLE_ACCT_BITS) - 1)],
              acct, now, lim->acct_period);
    *acct_charged = 1;
  }
  return res;
}

/* Takes one count off key's live window, if that window was open at `at`
 * (a window opened since is another one's, and keeps its counts). */
static void
win_uncount(struct st_window *bucket, uint64_t key, time_t at, time_t now, int period)
{
  struct st_window *e = win_find(bucket, key, now, period);

  if (e && e->start <= at && e->count > 0)
    --e->count;
}

void
sasl_throttle_refund(uint64_t acct, uint64_t src, time_t at, int acct_charged,
                     time_t now, const struct sasl_throttle_limits *lim)
{
  if (lim->src_limit > 0 && lim->src_period > 0)
    win_uncount(src_table[src & ((1u << SASL_THROTTLE_SRC_BITS) - 1)],
                src, at, now, lim->src_period);
  if (acct_charged && lim->acct_limit > 0 && lim->acct_period > 0)
    win_uncount(acct_table[acct & ((1u << SASL_THROTTLE_ACCT_BITS) - 1)],
                acct, at, now, lim->acct_period);
}

void
sasl_throttle_succeeded(uint64_t acct, uint64_t src, time_t now,
                        const struct sasl_throttle_limits *lim)
{
  struct st_known *bucket, *e = 0;
  int i;

  if (lim->known_ttl <= 0)
    return;
  bucket = known_bucket(acct, src);
  for (i = 0; i < SASL_THROTTLE_DEPTH; ++i)
    if (bucket[i].in_use && bucket[i].acct == acct && bucket[i].src == src) {
      e = &bucket[i];
      break;
    }
  if (!e)
    for (i = 0; i < SASL_THROTTLE_DEPTH; ++i) {
      struct st_known *s = &bucket[i];
      if (!s->in_use || now - s->last >= lim->known_ttl) {
        e = s;
        break;
      }
      if (!e || s->last < e->last)
        e = s;
    }
  e->acct = acct;
  e->src = src;
  e->last = now;
  e->in_use = 1;
}

void
sasl_throttle_clear(void)
{
  memset(src_table, 0, sizeof(src_table));
  memset(acct_table, 0, sizeof(acct_table));
  memset(known_table, 0, sizeof(known_table));
}
