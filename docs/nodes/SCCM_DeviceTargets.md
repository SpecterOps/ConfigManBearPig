# SCCM_DeviceTargets

**Status.** Selected as a separate node from `SCCM_Collection`. Test savings
and actor-specific Composition with application deployment before using it.

**What it represents.** A list of devices shared by scopes that can take
the same verified action on every device on the list. The collector builds the
list for BloodHound from the current run. To remove a path, change the source
grant or execution conditions SCCM reports.

## Why use a separate node?

When many scopes can take the same action on the same devices, drawing the
list once could save many edges. Membership in an ordinary SCCM collection
cannot show that two actors have the same verified result.

```mermaid
flowchart LR
    A["Alice's SCCM_AdminScope"] -->|SCCM_DeployApplication| R["Application deployment as SYSTEM: 3 devices"]
    B["Bob's SCCM_AdminScope"] -->|SCCM_DeployApplication| R
    R -->|SCCM_Targets| C["Client1: SCCM_ClientDevice"]
    R -->|SCCM_Targets| D["Client2: SCCM_ClientDevice"]
    R -->|SCCM_Targets| E["Client3: SCCM_ClientDevice"]
```

The list only makes sense when every incoming scope qualifies for every device.
Keep the scope's proof with its action edge. Check whether the saving justifies
the extra step before sharing the list.

## Alternatives

- **Use direct action edges.** This is the baseline and the preferred fallback
  when sharing saves little, the lists differ, or the extra step hides evidence.
- **Use the SCCM collection and follow its members.** Scopes can target the same
  collection while qualifying for different devices. They would inherit the
  same outgoing paths through the shared collection.
- **Merge partly matching device lists.** Giving both scopes every device adds
  unsupported paths. Keeping only their common devices drops verified paths.
  Sharing the common devices and keeping the rest direct is an option for later.

**What to verify.** Confirm the same action, effects, conditions, and exact
device identities before sharing. Check that Composition for Alice and Client1
shows Alice's evidence without borrowing Bob's. Measure savings after existing
AdminScope sharing and after counting overlapping devices once.
[Shared device targets proposal](../proposals/2026-12-29-shared-sccm-device-action-results.md) ·
[Targets edge](../edges/SCCM_Targets.md)
