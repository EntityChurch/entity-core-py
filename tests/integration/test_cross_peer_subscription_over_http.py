"""R1 gate — cross-peer subscription delivery over HTTP.

PROPOSAL-TRANSPORT-FAMILY-LIVE-REACHABILITY-AND-SESSION-LIFECYCLE §7.3
(Round-2 LOCKED): the single-peer-local subscription pass
does NOT pin Amendment 7's reachability claim. This file does:
publisher and subscriber are two distinct peers each running only
``HttpServer`` (no TCP listener); the publisher dispatches notifications
to the subscriber's HTTP listener via a fresh outbound POST, and the
subscriber drains its own ``system/inbox`` tree.

Validates:
- R1 multi-profile outbound: ``RemoteConnectionPool.get_connection``
  walks the HTTP profile and returns an ``HttpConnection``.
- ``HttpConnection.execute`` accepts ``capability_override`` /
  ``deliver_token_*`` (the per-delivery back-direction cap, INBOX §2).
- End-to-end subscription delivery has no TCP dependency.
"""

# ⛔ **EVERY ROW IN THIS MODULE IS WITHDRAWN** (0.8.3.26): it drove
# cross-peer subscription delivery over live `http`, and live `http` carries no session.
#
# §4.0: *"every connection begins with a key exchange, and nothing crosses it
# in the clear … there is no plaintext mode."* A POST per request is not a
# channel — there is no exchange for a session proof to bind to — and
# `EXTENSION-NETWORK` §6.5.2c therefore has **no conformant definition** at
# this revision. The cohort has ruled on it rather than left it open: it is
# keystone's D-3 and proposal B's **C-16**, *"theirs: both"*, and the replay
# proposal that would define what a POSTed request may be (a **carried**
# request, verified on its own signature) **is held by the operator**.
#
# ⚠ **What this module tested is not lost, only its carrier.** Subscription
# delivery and the CLI's own listener are driven over TCP by their own rows;
# what cannot be driven is the HTTP transport underneath them. The rows come
# back when the replay proposal lands and says what a POST may carry — and
# they will be *better* rows then, because a carried request is verified on
# its own signature rather than on a connection, which is a stronger claim
# than the one deleted here.
#
# Deleted rather than skipped, per `AGENTS.md`: *"as the spec lands, delete
# legacy / deprecated / dual-format paths — and tests that only assert them."*
# A skip would read as *not measured yet*, which is the opposite of what
# happened.
