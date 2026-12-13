# Standalone registry operation

Candidate reference service; consult exact-source qualification before deployment.
This Linux HTTP/1 service stores public packages only. It never executes uploaded
proofs. The host and operator-controlled store ancestors are trusted. Use a dedicated
unprivileged static account; do not put private customer artifacts or signing seeds
in its filesystem. The service has publisher public keys, never publisher private keys.

1. Obtain a qualified registry binary and verify its release inventory using an
   independently obtained verifier/root. Install it as a non-writable executable at
   /usr/local/lib/unimatrix/unimatrix-registry. The current alpha.1 release predates
   this service; do not mistake that release for a registry build.
2. Create the dedicated `unimatrix` OS user/group and parent /var/lib/unimatrix owned
   by that account with mode 0700. The registry directory must not already exist.
3. Supply the operator-reviewed publication policy described in
   ../../specs/registry-publication.md. Use real enrolled publisher public keys and
   explicit rights/licence rules. Test fixture keys confer no production authority.
4. As that account run:

   ```sh
   unimatrix-registry init /var/lib/unimatrix/registry --policy policy.json --quota-bytes 1073741824 --max-packages 128
   unimatrix-registry serve /var/lib/unimatrix/registry --listen 127.0.0.1:8080
   ```

5. Install the supplied systemd unit after reviewing its paths/resource limits.
   Configure an independently qualified TLS ingress if remote access is required.
   The reference service refuses non-loopback listeners. Ingress must preserve
   bounded request/connection time, prohibit caching sensitive operational errors
   and not expose the store or private review records. No ingress is provisioned by
   the unit. `/capabilities` is the read-only liveness/capability endpoint.

POST /packages consumes the signed packet documented in the contract. A successful
response means authorised hosting of immutable content, not a mathematical proof.
GET /packages/{typed-id} returns the portable bundle. The standalone `unimatrix fetch`
command can retrieve that URL with an expected identity. Discovery is bounded to 16
IDs; pass its non-null `after` value as the exclusive cursor for the next page.

Activate a new policy as the host operator with `unimatrix-registry policy activate
/var/lib/unimatrix/registry --policy new-policy.json`. Activation serializes with
commits; both new requests and retries use current authority. Retained policy IDs
are explicit historical trust anchors, not automatically supplied by a packet.
Historic publication remains revalidatable after revocation. Hosting removal and
enterprise tenancy are not exposed by this initial service.

503 means bounded work/lock contention; retry with backoff using the same package
ID. An interrupted response may follow a committed publication. 507 means quota or
staging exhaustion; do not invent a new package identity to retry. Administrative
failures are not mathematical failures.

Stop the service and all policy writers before copying the entire private store to
an independently retained backup. Preserve its ownership/modes and operator trust
configuration. Restore into a new private directory, start an isolated listener and
retrieve/revalidate every expected package ID before switching ingress. A backup
hash or run URL does not preserve bytes. Keep original failed records for diagnosis.
Abandoned staging is never automatically promoted or deleted. Inspect it under the
operator's retention policy; missing/corrupted commits need independently retained
valid copies. The loopback qualification rig covers controlled interruption/restart,
not a real disk power loss. Use external filesystem quotas for block/metadata overhead.

Cloudflare Containers have ephemeral filesystems and are not an authorised durable
home for this store. The existing Abakuc knowledge gateway has separate tenant and
publication authority; a managed adapter must preserve its reviewed ownership and
trust contracts rather than bypass it with this standalone publisher policy.
