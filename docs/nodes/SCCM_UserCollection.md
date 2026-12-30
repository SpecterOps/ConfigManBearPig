# SCCM_UserCollection

**Status.** Design option for a more specific collection kind. The collector
currently uses `SCCM_Collection` and records the collection type.

**What it would represent.** A collection SCCM reports as a user collection.
Its members can be users or user groups. Use the reported type and retain the
existing collection identity if this option is selected.

## Why consider a separate node kind?

The kind would distinguish a deployment audience of users from a collection of
devices in the graph and in queries. A group listed in an SCCM user collection
is a collection member. Its AD group relationships still come from AD evidence.

```mermaid
flowchart LR
    A["Recipient grant: SCCM_RoleAssignment"] -. SCCM_Contains .-> C["Recipients: proposed SCCM_UserCollection"]
    C -. SCCM_HasMember .-> U["Bob: User"]
    C -. SCCM_HasMember .-> G["Office Users: Group"]
```

## Alternatives

- **Keep a single `SCCM_Collection` kind and read its type property.** This is
  the current approach and avoids adding kind-specific queries and schema rules.
- **Represent the SCCM collection as an AD group.** An SCCM collection and an
  AD group have different owners, identifiers, and membership rules. They can
  change independently.
- **Traverse user collection membership as identity control.** An application
  can target an SCCM audience without the actor controlling each AD identity.
  A direct user action needs checked evidence for that user and the execution
  conditions.

**What to verify.** Check the collection type and the kind and identity of each
member. Confirm that a graph change preserves assignment evidence and does not
open a route to a user or group from membership alone. [Membership edge](../edges/SCCM_HasMember.md) ·
[Device collection option](SCCM_DeviceCollection.md) ·
[User-targeted application example](../edges/SCCM_DeployApplication.md)
