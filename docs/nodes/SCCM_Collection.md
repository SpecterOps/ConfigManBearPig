# SCCM_Collection

**Status.** Current collector output. Splitting known device and user collection
types is an option under review.

**What it represents.** A named SCCM collection used to target deployments and
limit administrator assignments. The current collector uses one node kind and
records whether the collection is for devices or users. The node ID combines
the SCCM collection ID and the hierarchy root.

## Why this node exists

The collection is an object administrators can assign, target, and change.
Several grants can reference it. An actor can have authority to deploy to a
confirmed empty device collection, so its membership list cannot replace the
collection node. Use membership in Composition to show who or what belongs.

```mermaid
flowchart LR
    A["Application deployment grant: SCCM_RoleAssignment"] -. SCCM_Contains .-> C["Servers: SCCM_Collection"]
    C -. SCCM_HasMember .-> D["Client1: SCCM_ClientDevice"]
```

The assignment edge is selected for the new design. Membership is informational
in both the current collector and the selected design.

## Alternatives

- **Store collection names only on grants or devices.** This hides the shared
  SCCM object and makes deployments, membership, and remediation harder to trace.
- **Use the collection as a shortcut to its members.** An action aimed at a
  collection can have different results on different devices. Reaching the
  collection cannot establish each member's eligibility.
- **Use separate kinds for device and user collections.** This could make valid
  endpoints clearer. See the [device](SCCM_DeviceCollection.md) and
  [user](SCCM_UserCollection.md) collection options.

**What to verify.** Check the collection ID, hierarchy, reported type, and
membership completeness. A failed read cannot establish that a collection is
empty. [Model](../../src/openhound_sccm/models/sccm_collection.py) ·
[Membership edge](../edges/SCCM_HasMember.md) ·
[Collection rules](../proposals/2026-12-08-permission-edge-review.md#collection-membership-in-attack-paths)
