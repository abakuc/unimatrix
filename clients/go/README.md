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
