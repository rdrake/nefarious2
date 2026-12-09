# MrLenin's review (2026-12-09): fixes and open points

All 16 PRs with findings are fixed locally, one amended commit each (stacks kept), authored as rdrake, no trailers. Every new behaviour test was red-checked (fails without its fix). Full CMocka passes on each branch (126 to 128 programs, 0 failures). Nothing is pushed to the PR branches yet. All heads are on the rdrake carrier branch (432a09bb). Patches: `<item>/round2-review/` next to this file.

#333 H3, #337 H8 and #344 M7 were "Ready" and are unchanged.

## Per PR

| PR | Item | New head | Fixed | Left (open, or why) |
|---|---|---|---|---|
| #334 | H1 | f00b539f | F1 partial boot read leaves interval open; F3 undecodable row logged and counted away; F4 boot log + STATS A lines; pair-format reader dropped; same-start match; heartbeat-past-boot fallback; once-per-streak logs; stale comments | F2 waits on the STALE_AFTER decision |
| #335 | H4 | cd266e02 | F1 new suite on real m_chathistory.c (each store asked from its own mark; touch rules) and real-row scan tests; F2 commit message says users may see old messages redacted at first link after upgrade | open points only |
| #336 | H7 | 6e7dbc0e | F1 new suite on the real reserve rule (8 cases); F4 STATS counters for legs that waited / went unasked; 4 queue cases | F2, F3, F4 client view, F5 are open points; minor 1 disputed (a leg is never context) |
| #338 | H6 | 825d24a6 | F1 SEARCH line measured with its wire id; F2 test name/comments/message say the hop answers `E 0 U`; `fed_note_asked` guard; STATS counters (stores counted off, replies refused) | wire-change question open |
| #339 | H5 | 1a8840c7 | F1 reproduced, then fixed (lost copy of a held row no longer marks the page partial); F2 request-level tests; reply tag not lent across a semantic match | open points only |
| #340 | H10 | 1dd33dc3 | F1 STATS counters for context cuts; F2 comments match the code; per-row read bound (400); lighter read in `redacted_reaction_link`; missing tests | open points only |
| #341 | H11 | 9c591402 | F3 tests now bite (6 red-checks); F1 message no longer claims H11 closed; F2 investigated (below) | F1 behaviour is the open point |
| #342 | H9 | f590b964 | F2 hidden member's QUIT/NICK rows not stored; reveal JOIN clamped to the CLEARMODE event time; membership restamped with the reveal id (devices too); do_clearmode tests | F1 open point |
| #343 | H2 | e0a87d36 | Rebased on new #338. F1 copies of children no longer use the budget (third store's child survives); F2 timer-path tests and the visible splice; guard before the second ask; STATS second-ask counters | open points only |
| #345 | M6 | d00a0cdc | F2 any `MD .` proves the link takes part, so the first request is passed over like any other; wrong rationale fixed | F1 open point |
| #346 | M8 | 26c12b9a | F1 stamp table folds key case; F2 store error relays and warns (rate-limited, SNO); F3 scrub on any account change of a remote user; tie rules, unstamped forms noted, oldest-first eviction, unchanged row not re-announced | table ageing (known limit) |
| #347 | M5 | 251e15bb | margin comment corrected + known limit; one stamp minted per write; restart no longer jumps the clock to a far row; undecodable clock = no clock; stamp with no successor refused; new receiver suite | F1, F2 open points |
| #348 | M2 | cb364d6b (on #344) | marker walk capped at 8192 visits; pool/slot layout; sweep test now fails without the fix; dead scope field gone | end-to-end test noted |
| #349 | M1 | c611e748 | requester takes a cut mark only for the account and key it asked, further on, within a 64-page budget; attach ring; store errors not read as the end; malformed-mark test now bites | F2 (account held in part) known limit |
| #350 | M4 | 751dbac6 | floor moves the clock; sweep's tombstones sent on; no store = relay only, quiet; floor sent after deletes; dead floor goes nowhere; no-store CLEAR sends a floor; new receiver harness | "ours goes on" broadcast left |
| #351 | M9 | 96169f17 | each server told once per boot, every name logged; also told at a relayed end of burst; wording | open points answered as built |

## Recommendations on his open points

**#334 H1.** No row: keep "no absence", document "upgrade while every store is linked". STALE_AFTER: (a) accept and document, and do F2 as "move known forward by boot − alive". Partial-read machinery: drop in a follow-up. Retiring a store: yes, a local `CHATHISTORY FORGET <store>`, separate PR.

**#335 H4.** Keep the STALE_AFTER distrust for now (it can only over-fetch), replace it later with #334's absence record. Keep "ask from last complete catch-up"; later min(mark, absence start). Make #334's record the single one in a follow-up after both land.

**#336 H7.** At the deadline with a slot open: ask once. First-come admission: yes. REDACT catch-up leaves the reserve; storeless chain once storeless servers are settled. A per-catch-up wait budget of 2 × CHATHISTORY_TIMEOUT. Unasked leg with no rows: empty batch tagged partial, never "No missed messages".

**#338 H6.** Keep per-store ids. Drop the hop's `E 0 U` (it only helps an older origin in a narrow case); else mark it for removal next release.

**#339 H5.** Accept "lost declared REDACT fails closed" (now only when no copy is held). Keep local-row copies against the cap as a known limit. Take it as one subject.

**#340 H10.** Keep the oldest 100 with the new counters; a per-row "context truncated" signal later if cuts show up. Accept the unbounded index walk (failing closed lets anyone hide a message). Keep the page budget for K. Let old 'C' reply links age out.

**#341 H11.** His finding 2 is real: the filter uses only the account record, and a store answers pages before the link-time presence sync ends (no end marker). Recommend: filter an unresolved `A<account>` requester by the record only when it has an open interval for the channel, else walk unfiltered; `F` stays unfiltered. That closes H11 for aliases and BX lag. File the relink-lag hole (all requesters) as its own issue, e.g. a PN sync end marker.

**#342 H9.** CLEARMODE tag: receiver first, tag a release later. Leave status/ban line order and chunk-2 ids.

**#343 H2.** Split the `hm_merge` sort into its own commit ahead of this one. Second ask: skip it when the only K-capable store answered the page leg. No time floor yet; measure with the new counters.

**#345 M6.** Keep the queue for the life of the link and resume on a late answer; drop MDSYNC_PULL_GRACE. One SNO_NETWORK notice per sweep only when a link has never answered.

**#346 M8.** Keep the stamp table. Burst with the table's stamps as a small follow-up. No pull at attach yet.

**#347 M5.** -R wipe: (c), keep "HLC now, beaten past a far row" here, the redesign as its own PR with a bed test. Floor margin: raise the floor from the wall clock, floored at the previous floor.

**#349 M1.** Account held in part: put the answerer's row count in the cut mark, or fold into the fingerprint work. Leave markers past 256. Per-account page budget. Keep the 300 s window. Ship one pull form only; lean to his `MD +`.

**#351 M9.** As built: tell at relayed EB, once per server per boot, the notice is enough for now.

## Merge carries (in whichever lands second)
- #333 with #335 / #336: chunk test stubs (watermark signatures, `replay_fed_slot_freed`). Also in #338, #339, #343.
- #338 with #339: `chathistory_fed_store_gone` calls `hm_decl_drop_from`; #339's cases use `wire_id` / `fed_note_asked`.
- #337 with #338: `rdx_catchup_out()` tests `store_left` if only that mark is kept.
- #339 with #343: `hm_merge_walk` calls `hm_lend_copy_tags`; #339's `hm_same_copy` replaces #343's copy test.
- #345 with #349: deadline set on resume asks, resume state cleared in `mdsync_eob_end`.
- #344 with #345: sweep test setup signatures.
- #347 with #350: rows keep 2x, received floor 1x (or stamp past a floor in force).
- #346 with #347: storeless writer stamps past the noted row; keep one of `md_hlc_adopt` / `metadata_stamp_seen`.

## PR body corrections
Stale bodies on #334, #335, #336, #338, #339, #340, #341, #343 get the corrected text the reviewer asked for (drafts kept with the fix reports).
