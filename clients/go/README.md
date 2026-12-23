# Go transport adapter (MIT)

Optional adapter for Go consumers under the supported 0.1 transport contract. No FFI, runtime account or external Go
dependency. This module retrieves **untrusted bytes**; it does not verify signatures,
canonical objects, mathematical proofs or applicability.

```go
id, err := unimatrix.ParsePackageID(requiredPackageID)
if err != nil { return err }
client := unimatrix.NewClient(false) // HTTPS; no ambient proxy or credentials
 defer client.Close()
bundle, err := client.FetchBundle(ctx, id, operatorSelectedURL)
if err != nil { return err }
// bundle.Bytes() remains untrusted. Use the independently selected native CLI to
// check its identity and all seven expected checker inputs before consuming it.
```

Use explicit subprocess argument arrays when invoking a trusted pinned CLI. Never
execute retrieved content as instructions or substitute remote verification reports
for local reproduction. Keep existing Vinculum qualification/publication boundaries.
This module does not alter Vinculum, expose managed tenant authority or charge Quarks.
Pin an exact source revision; the root release tag does not publish a nested Go module version.
See ../../specs/go-client.md (from the repository root: specs/go-client.md).

## Explicit registration intake

`SignRegistration` prepares a dedicated DSSE request; `SendRegistration` explicitly
submits, queries, corrects or reviews a private discovery proposal.
`FetchRegistrationSchema` retrieves presentation metadata. These operations do not
publish packages or verify proofs. Signed requests retain exact bytes for retries;
remote review results remain remote claims. See [registration API](../../docs/registration-api.md)
for policy setup, schema, authority boundaries and a complete calling example.

Managed accounts use the separate `ManagedRegistration(ctx, origin, token, action)`
API (`nil` action lists visible records) and `ManagedRegistrationSchema`. Supply an
explicit resource token admitted by the operator's installed scopes and grants.
The gateway authenticates the account and workspace; these records are not user
signatures. `RegistrationAction` selects submit/query/revise/review, retaining exact
IDs and review sequences. The transport does not refresh tokens, retry mutations,
follow redirects or infer rights. Hosted deployment is recorded by its own release,
not by the existence of this SDK method. Self-hosted signed registration remains
available independently of accounts and managed infrastructure.

### Feed reads

Use one Feed per pinned origin. The default makes one attempt. Call
`reader.WithRetries()` to share its four slots and allow up to three further
attempts on 429, 503 or a truncated response body within 15 seconds total.
Delays start at 250 ms and double. A single Retry-After in whole seconds up to
four seconds sets a minimum delay. Other values defer the decision to the
caller. Count retries against operator quotas. Never retry a refused or
malformed representation as a successful read. Results remain untrusted.
See [feed adapters](../../specs/feed-adapters.md) for replay obligations.
