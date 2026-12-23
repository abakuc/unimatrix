# Replay a retained public feed on Linux

These proposed commands operate on existing private mirror state. The host
and ancestor directories must be trusted. Set a filesystem quota first.
Retain the original subscription, the mirror init result, the independent
pins and a copy of each committed checkpoint ID outside the mirror host.

Obtain the [pin fields](../specs/mirror-feed.md) from the operator. The
subscription field is the EvidenceId returned by mirror init. Use the exact
same pin file on each call, including whitespace. Check the registry, log,
policy, Ed25519 signer and genesis ID independently. Copy only authorised
material into a private directory. Use mode 0700 for directories and 0600
for files. Do not use symlinks or hard links. The controls directory holds
the unmodified response bodies for one extension. Keep only capabilities,
checkpoint, consistency and the page files named by their starting index.
For 17 new leaves after index zero the two names are page-1 and page-17.

```sh
unimatrix mirror anchor "$mirror" --pins "$pins" --checkpoint "$genesis"
unimatrix mirror advance "$mirror" --pins "$pins" --from "$old" --target "$next" --controls "$controls"
unimatrix mirror check "$mirror" --pins "$pins" --expect "$next"
```

Supply the expected and target IDs independently. The commands never contact
the origin. Retain selected bundles before advancing through their positions,
using existing mirror sync while online. Skipped packages remain explicit.
An integrity check does not authenticate transport or establish authority,
freshness, current revocation, qualification or mathematical reproduction.

After interruption check the expected old and new IDs separately. A pending
pointer alone cannot advance a read. If the old prefix verifies, retry with
the identical inputs. If the new prefix verifies, use the new ID as both
arguments for an unchanged retry. A feed_commit_uncertain error means the
rename happened but directory durability was not confirmed. Preserve all
inputs if neither verifies or the feed reports a conflict. Do not delete
pending data, restore an older prefix or reset the subscription to clear a
failure. Isolate the directory and compare independently retained checkpoints.
Existing selected mirror export remains available separately.
