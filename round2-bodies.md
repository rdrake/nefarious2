# PR body corrections for round 2 (apply only with Richard's OK)

Edit only the named part of each body; keep the rest. No attribution lines, no links to chats.

## #334: replace the first "Known limits" bullet, and drop any mention of reading the 16-byte pair rows
A build before this change (b51f53a8) neither reads nor deletes the absence rows (its only walk of recv_windows skips keys that start with NUL), so they are frozen while it runs. At the next upgrade, a "linked" row reopens at the older build's last heartbeat, so a split that began during the downgraded run is not recorded (the behaviour before this change). An open row whose store came back meanwhile closes at that store's next CH A S, wider than true. Nothing is corrupted.

## #335: replace the "Not in this PR" line about a reused name; drop "call sites and the scan are not yet tested"
A server that takes a retired store's name inherits that store's REDACT watermark only while the mark is younger than `STALE_AFTER`, counted from when the old store left. Inside that limit it is asked only from the old store's mark, so REDACTs it holds older than that mark are not fetched. Past the limit the mark is not trusted and the name starts from 0, a full catch-up. Binding the mark to a store identity (H1's incarnation stamp) would close the inside-the-limit case; it is not in this PR.

## #336: replace the first "Not in this PR" bullet
The REDACT catch-up at a store's relink (`start_redact_catchup`) still takes any free slot, the reserve included: one per returning store, so after a restart with N other stores up to N of the 16 reserve slots go as the reconnect storm starts (it already retries on a miss, so honouring the reserve is cheap; open). The storeless alias replay (`autoreplay_next_channel`) also takes any free slot; on a server with no store it is the only catch-up, so H7 is unchanged there. (The replay state is now dropped on a silent alias or held-ghost exit and on `BX X` (`replay_forget`), and a rebind runs after the hold has already dropped it.)

## #338: replace the "Not in this PR" section
**Wire changes in this PR (the brief said none; there are three):**
- Every query goes out under a per-store id, `<reqid>[K].<YY>` (`fed_wire_id`). A reply line (C/R/D/Z/B/T/E) counts only from the store the id names, and only while that store still owes that leg its answer (`fed_reply_request`). Responders only echo the id, so an older responder answers a newer origin unchanged. A bare id from an older origin is relayed as before.
- EXACT (the REDACT lookup) is addressed to each storage server it counts, `Q <chan> X M<msgid> 1 <id>.<YY> <YY>`, instead of flooded to the direct links. A store behind a direct link with no ad is now reached. Before, it was counted but never asked, so the lookup waited 5 s.
- A hop that gets a query addressed to a store it no longer knows answers `E <id> 0 U` once per query. It neither forwards the query nor answers it from its own store. A newer origin drops that E, since it is not from the store the id names, and counts the store off when its SQUIT arrives. The E exists only for an older origin.

**Not in this PR:** a live two-build test of the above against an older fork server. Compatibility was checked by reading only.

## #339: bring the body up to the commit message
- Copies of a row or child are dropped uncounted, on both legs, decided by `hm_same_copy` (same msgid, time, type, placement and own parent). The children leg checks for a copy before the cap.
- CH C declarations are bound to their responder, the row-ahead move is gone, and a responder's CH E drops what it declared and never sent.
- A lost page-leg REDACT fails the page closed only when no intact copy of it is held (`hm_leg_settle_lost`, wired from `fed_seed_side`).
- A lost undeclared page row no longer marks the page partial when another copy is held.
- The reply tag is lent to a kept copy that has other tags only from a copy of the same message; a semantic match lends only to a kept row with no tags.
- A REDACT without a target is not a copy of one with a target. A children-leg REDACT dropped for an unlisted parent still hides its target.
- Remove from "Not in this PR" the reply-tag lending, the target-less REDACT rule and the "withholds the whole page" narrowing (all done). Keep the out-of-order pages note (#343 sorts).

## #340: replace the children-request paragraph and add two sections
A children request (CH Q K) is answered under the same bounds as a page's context: HISTORY_CTX_BUDGET (2000) fetches of children other than REDACTs per line, HISTORY_CTX_PER_PARENT (100) attached per row, and at most HISTORY_CTX_ROW_READ_FACTOR (4) times that fetched per row. Every REDACT is read besides. Of what was read, it sends at most its own `<cap>` of children other than REDACTs, and every REDACT. The budget is not tied to `<cap>`: the fetches include replies, which are never sent, so a budget of `<cap>` would answer short while more children exist. One K line may therefore cost up to 2000 fetches to send at most 500.

Cuts are counted: STATS chathistory has a new "Context attach:" line with the rows cut at their attach bound, at their read bound and by the budget, and the children cut.

**Stored data changes.** The on-disk reply index gains a third link value, `'U'`, for a child the context attach never shows, and the attach skips it without a fetch. A reply that is not a TAGMSG or a REDACT is written `'U'` when stored. A reaction's link is rewritten from `'C'` to `'U'` in the same batch that stores its REDACT, but only if that link is in the index (`redacted_reaction_link`). Replies stored before this change keep `'C'` and are fetched; they spend the budget and the row's read bound, but never its attach bound.

**Rollback.** Rolling a server back to the previous build is safe: it reads `'U'` as an untyped link. Each `'U'` link then costs a row read in redaction lookups and counts against CTX_REDACT_CHILDREN_MAX (32) in the bounded lookup used for context reactions, so a reaction with more than 32 such children would be withheld there. Worth a line in the release notes.

## #341: replace the body's summary and tests lines
A page query (CH Q L/B/A/R/W) named its requester by numeric alone, so a storage responder whose numeric had been reused (a BX swap, a client gone and its numeric reissued) filtered the page with another account's presence. The query now carries the identity token TARGETS already sends, `A<account>` else `S<session id>`, last and trailing, on channel pages only (the autoreplay page included). A responder filters only when the numeric still carries that identity (`targets_requester`); an older origin without the token is read by numeric as before, and older responders ignore it.

This puts the token on the wire and fixes the reused-numeric case. It does not close H11: a requester the responder cannot resolve still walks unfiltered (no leak; wasted rows and possible false "truncated"). What a responder should do with `A<account>` in that case is still open.

Tests: new and extended cases in the CMocka suite `chathistory_search_job_cmocka` (the presence suite is unchanged). These cover the responder (known, unknown and reused numeric; account and session tokens; no token; `:full`), a SEARCH line whose selectors start with `A`, and the asking side's lines (channel page, PM page, autoreplay).

## #343: replace the stale "Not in this PR" item about hm_leg_derive
Rows hm_leg_derive would reclassify as context are now moved to context before the second ask (hm_leg_derive_in_place), so they are never asked about; the case is tested. Still not in this PR: PM targets (both asks and the K responder are channel-only), the three-store bed test for H2, and #339's copy check, which should replace this PR's msgid/time/type copy test in add_fed_child once both are in.

Also note in #343's body that it now sits on #338's new head 825d24a6.
