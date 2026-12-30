---
id: con-0170
status: closed
deps: []
links: []
created: 2026-07-31T15:07:47Z
type: bug
priority: 2
tags: [http, sccm, robustness, logging]
updated: 2026-09-30T20:30:02Z
---

# Guard the remote sitesigncert X.509 parse and log parse failures distinctly

collectors/http.py:127 calls x509.load_der_x509_certificate(bytes.fromhex(hex_der)) with no local try/except. Both calls raise ValueError on hostile input (malformed hex, malformed DER), and the bytes come from the unauthenticated remote endpoint http(s)://<mp>/SMS_MP/.sms_aut?sitesigncert. The only handler is the broad 'except Exception' at http.py:492, which logs at VERBOSE as 'failed or not applicable' -- collapsing endpoint-absent, network-failure and parser-rejected into one indistinguishable message. The sitesigncert probe is the only credential-free way to identify the Site Server, so a silent parse failure loses that identification with no diagnosable trace at default log level. Also the reason cryptography 49.0.0 was rejected: it newly raises ValueError on certs with NULL AlgorithmIdentifier params.

## Acceptance Criteria

A malformed hex payload and a malformed DER payload each produce a distinct WARNING naming the target and the reason, and the probe still returns cleanly without aborting HTTP collection. Regression tests cover both.

## Notes

**2026-07-31T17:11:59Z**

Fixed via TDD. Three tests written first and watched fail (ValueError from bytes.fromhex, and 'error parsing asn1 value: ParseError { kind: InvalidLength }' from load_der_x509_certificate). Split the two decode steps in _cert_issuer_and_dns so each failure gets its own WARNING naming which step broke, returning (None, None) to keep the probe best-effort. Note: the third test initially PASSED because collect_http's broad 'except Exception' already caught it -- strengthened to assert the specific WARNING appears AND the generic 'failed or not applicable' does not, which made it genuinely red. Also confirmed _parse_sitesigncert_hex validates length and parity but never that the payload is hex, so both failure modes are reachable from a remote MP. Verified: 903 passed / 5 skipped / 0 failed; ruff and mypy clean.
