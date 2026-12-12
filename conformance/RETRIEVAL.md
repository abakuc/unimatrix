# Public retrieval fixture

retrieval.umxb is a 1649-byte integrity fixture derived from the independently
generated bundle-valid vector in portable-vectors.mjs. retrieval.expected gives its
package identity. Its object payloads are test strings, not a mathematical proof.
It contains no customer data or operational secrets and follows this repository's
MIT example licensing. It is committed so the HTTPS control can select immutable
source bytes without publishing generated execution evidence or a hosted service.

The loopback suite starts its own temporary HTTP server in a namespace with external
networking disabled. It checks target restrictions, tampering, limits, content
metadata, redirects, failures, output privacy and offline revalidation. The explicit
HTTPS control separately retrieves this same fixture from the exact source revision
over TLS, using no account, injected credentials or ambient proxies. GitHub is only
the selected test host; the client protocol does not require it.

Retained receipts distinguish these modes. These controls do not establish public
registry availability, private disclosure authorisation, operator independence,
mathematical validity, exhaustive TLS implementation correctness or DNS isolation
for a multi-tenant server. No such server is deployed by the tests.
