# SCCM_DeviceCollection

**Status.** Design option for a more specific collection kind. The collector
currently uses `SCCM_Collection` and records the collection type.

**What it would represent.** A collection SCCM reports as a device collection.
Use the reported type even when the collection has zero members. Keep the
collection's existing identity if this option is selected.

## Why consider a separate node kind?

The kind would show at a glance that Servers is a device target. The graph
could define which device actions may target this kind and state that its
member links go to device records. An empty device collection would remain a
valid destination for proven deployment authority.

```mermaid
flowchart LR
    A["Verified application deployment access: SCCM_AdminScope"] -->|SCCM_DeployApplication| C["Servers: proposed SCCM_DeviceCollection"]
    C -. SCCM_HasMember .-> D["Client1: SCCM_ClientDevice"]
```

The proposed action reaches the collection. Becoming a member supplies no
device execution path by itself.

## Alternatives

- **Keep a single `SCCM_Collection` kind and read its type property.** This is the
  current approach. It keeps queries and the list of kinds simpler, while
  requiring each action definition to check the collection type.
- **Guess the type from the members.** An empty collection or partial read can
  have no visible members. Use the SCCM type and report missing or conflicting
  type evidence instead of guessing.
- **Make all device membership traversable after splitting the kinds.** The
  split would clarify valid member types. Each device still needs evidence for
  the action that reaches it.

**What to verify.** Check the reported collection type, stable ID, schema and
query changes, and the handling of unknown types. [Current collection](SCCM_Collection.md) ·
[User collection option](SCCM_UserCollection.md) ·
[Collection type and permissions](../proposals/2026-12-29-shared-sccm-device-action-results.md#what-collection-type-can-tell-us)
