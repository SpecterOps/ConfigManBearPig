---
id: con-7741
status: closed
deps: []
links: [con-6198]
created: 2026-07-31T21:44:29Z
type: task
priority: 3
tags: [sccm, http, lowpriv, collection]
updated: 2026-09-30T20:30:02Z
---

# SMS Provider probe is skipped when port 80 is filtered despite being HTTPS-only

collectors/http.py: the SMS Provider probe is HTTPS-only, but it sits behind the per-protocol connection_failed short-circuit that the port-80 MP/DP probes drive. So a host with port 80 filtered and 443 open loses its SMS Provider role tag even though the provider is perfectly reachable. Consequence observed indirectly during con-6198: the SMS Provider tag feeds SCCM_CoerceAndRelayToAdminService's coercionVictimAndRelayTargetPairs list, so losing it silently truncates that edge's pair list rather than failing loudly. Fix direction: move the sms_provider() call outside the per-protocol loop, or reset/ignore connection_failed before it, so an HTTPS-reachable provider is still detected when HTTP/80 is filtered. Low priority: it needs an unusual firewall posture (80 closed, 443 open) to bite, and no mayyhem host currently has it.

## Acceptance Criteria

A host with port 80 filtered and 443 serving the AdminService still gains its SMS Provider role tag; a regression test covers the filtered-80 case.

## Notes

**2026-07-31T22:13:35Z**

FIXED via TDD. Two tests written first: (1) 80 filtered + 443 serving the AdminService must still tag the host, which failed with the probe never reaching HTTPS (URLs tried stopped at http://.../MPKEYINFORMATION); (2) a guard that the normal path does not gain a duplicate probe.
The SMS Provider probe now runs OUTSIDE the protocol loop and is not gated on connection_failed. It builds an https:// URL regardless of the loop protocol (PS1 8834 treats it as protocol-independent) but used to sit at the end of the loop body behind the MP/DP breaks, which are driven by the port-80 pass. It self-guards on is_sms so hoisting cannot double-probe.
Updated test_connection_failure_stops_all_probing -> test_connection_failure_stops_protocol_loop_probing: it pinned 'no DP AND no SMS after a connection failure'. The DP half still holds and is still asserted; the SMS half is now a deliberate, documented exception rather than a silently loosened assertion. It also now asserts the SMS probe runs EXACTLY once, so the carve-out cannot become a double-probe.
Cost accepted: at most one extra HTTPS connect attempt against an entirely unreachable host. Verified: 35 passed in the http modules, ruff and mypy clean.
