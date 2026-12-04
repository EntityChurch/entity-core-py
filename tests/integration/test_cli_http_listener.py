"""End-to-end smoke: `entity-core start --http-addr ...` boots an HTTP-live peer.

Spawns the CLI as a subprocess with the new Chunk D flags, waits for the
HTTP listener to bind, then drives a real connect handshake + system/status
round-trip against it from `HttpConnection`. Mirrors what validate-peer
will do across impls.
"""

# ⛔ **EVERY ROW IN THIS MODULE IS WITHDRAWN** (0.8.3.26): it drove
# the CLI's `--http-addr` listener serving EXECUTEs, and live `http` carries no session.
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
