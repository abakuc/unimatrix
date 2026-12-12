# Explicit bounded package retrieval

This client retrieves a portable bundle from an explicitly selected URL. It is not
a registry, discovery service, publication operation or mathematical checker.
The caller independently selects the expected PackageId. Remote response status,
headers and bytes are untrusted; no server-supplied verification verdict is accepted.

```
unimatrix fetch PACKAGE_ID --url HTTPS_URL --output NEW_BUNDLE
```

Validate the target before network access: absolute HTTPS URL, at most 8192 bytes,
no user information, query or fragment. No cookies, ambient proxy, authentication,
redirects, compression or content-derived dependency requests. The expected ID is
used locally, not added to request headers. TLS uses the operator's OS
trust store (including its host trust configuration); transport authentication never substitutes for package integrity.
The caller deliberately chooses the destination and remains responsible for URL
disclosure. This CLI is not suitable as an arbitrary-URL proxy for a hosted service.

For local conformance and independently operated local mirrors only, an explicit
`--allow-loopback-http` suffix permits HTTP to a literal loopback IP. It does not
permit hostnames, arbitrary cleartext hosts or redirects. HTTPS remains available
without this option. There is no implicit insecure fallback or TLS bypass option.

Require status 200, a single Content-Type of application/vnd.unimatrix.bundle or
application/octet-stream, and absent or identity Content-Encoding. Bound response
headers to 16 KiB, total request/body budget to 15 seconds and connect phase to five
seconds. Read at most MAX_BUNDLE+1 bytes, reject oversized declared or actual bodies,
and run the existing exact-closure/identity validation before creating any output.
Missing objects (404), other HTTP failures and transport failures remain distinct
from invalid packages and mathematical failures. Do not expose raw remote diagnostics
or URLs in error JSON. All non-integrity dimensions remain not evaluated.

Outputs use the existing Linux private exclusive-file procedure; no overwrite or
automatic publication is permitted. The operator controls quiescent ancestor
directories. Unsupported output hosts fail before connecting. Failed retrieval or
validation creates no output; a filesystem failure during the final write may leave
a partial new file, which future validation must reject. Existing files are retained.

Implementation candidate: pinned ureq 3.6.0 with native-tls-no-default and explicit
NativeTls/PlatformVerifier configuration, without default compression or bundled
roots. The initial rustls/default-root candidate failed the existing licence policy
for webpki-roots; the policy remains unchanged. This pinned low-level feature requires
review on upgrades. Native TLS and the operator-maintained OS certificate store are
trusted runtime inputs; host trust environment configuration is operator authority.
Its declared MSRV is Rust 1.85; actual dependency/toolchain compatibility and licence
policy must pass remotely before adoption. HTTP parsing, native TLS, OS crypto libraries and roots,
OS resolver and host network are runtime trusted components. The deterministic core
and WASM adapter acquire no network dependency. No custom crypto or HTTP parser.
References: [pinned manifest](https://github.com/algesten/ureq/blob/3.6.0/Cargo.toml)
and [configuration](https://github.com/algesten/ureq/blob/3.6.0/src/config.rs).

Allium models target selection, bounds, expected binding and complete integrity as
adapter facts, with one guard-removal control each. It proves no TLS, DNS, HTTP,
filesystem or Rust refinement property. Conformance must cover valid retrieval,
wrong identity, tampering, truncation, declared/streamed limits, content type and
encoding, redirects, HTTP failures, invalid targets, ambient proxy isolation and
no-clobber. Successful retained bytes must verify again offline. HTTPS qualification
must be explicit; loopback HTTP controls alone do not qualify TLS.
