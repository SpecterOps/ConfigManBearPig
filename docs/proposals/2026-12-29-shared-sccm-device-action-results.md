# Share verified SCCM device targets

**Decision.** Keep the verified target list separate from the SCCM collection.
Draw direct device edges by default. When several
`SCCM_AdminScope` nodes can take the same action on exactly the same devices,
compare the cost of sharing the device list. Keep collection membership
informational. A collection tells us where an action is aimed. The verified
device list tells us where that action can take effect.

**Status.** Selected in the [permission-edge proposal](2026-11-20-sccm-permission-edges.md#shared-device-targets).
Start with application deployment in a saved-graph comparison. Use the shared
list only if it saves enough edges and BloodHound can show the evidence for the
actor and device in the selected path.

## Selected graph layout

Call the shared node [SCCM_DeviceTargets](../nodes/SCCM_DeviceTargets.md) and
its outgoing edge [SCCM_Targets](../edges/SCCM_Targets.md).
The action name stays on the incoming edge. Alice and Bob can each deploy
chosen code that runs as SYSTEM on Client1, Client2, and Client3. Their broader
SCCM permissions differ, so they have separate AdminScopes. They can share
this device list. Carol can deploy only to Client1, so she gets a direct edge.

| From | Edge | To | What it shows |
|---|---|---|---|
| SCCM_AdminScope | SCCM_DeployApplication | SCCM_DeviceTargets | This scope can deploy to every device on the list. |
| SCCM_DeviceTargets | SCCM_Targets | SCCM_ClientDevice | This device is on the verified list. |

```mermaid
flowchart LR
    A["Alice's AdminScope"] -->|SCCM_DeployApplication| T["Application deployment as SYSTEM: 3 devices"]
    B["Bob's AdminScope"] -->|SCCM_DeployApplication| T
    C["Carol's AdminScope"] -->|SCCM_DeployApplication| D1["Client1"]
    T -->|SCCM_Targets| D1
    T -->|SCCM_Targets| D2["Client2"]
    T -->|SCCM_Targets| D3["Client3"]
    linkStyle 0,4 stroke:#237a3b,stroke-width:3px
```

Solid arrows show paths BloodHound can follow. Green marks Alice's path to Client2.

## When to share

1. **Check each scope on its own.** Start with the devices that would each get
   a direct action edge. Count a device once even when several deployments or
   collections support the same path. Keep all the evidence.
2. **Share only identical results.** Match the action, what it can do, the
   account the code runs as, any conditions that affect reachability, and the
   complete list of device IDs. Different grants can prove the same result.
   Partly matching lists and uncertain coverage use direct edges to the
   devices independently verified.
3. **Share only when it pays off.** Count distinct scopes after sharing
   identical complete results. Two scopes and three devices take six direct
   edges or five shared edges plus a node. That small saving may be a poor trade.
   Twenty scopes and 1,000 devices take **20,000 direct edges or 1,020 shared
   edges plus a node**. Measure actual repeated lists and choose a cutoff from
   those results. One scope always uses direct edges.

Only verified action edges can enter the list. Only `SCCM_Targets` edges to the
devices on it can leave. The node ID uses the action, verified effect and
conditions, and device IDs within the SCCM hierarchy. Device order makes no
difference. If the result changes, use a different ID in the next snapshot.
The collector reports the current run. BloodHound handles earlier imports separately.

## Composition for Alice reaching Client2

Keep proof with the scope's action into the list, with enough detail to show
which proof applies to each device. The edge to Client2 says only that Client2
is on the list. When a reviewer opens Alice's path to Client2, show Alice's
grant and its boundaries, plus every other verified route that supports her
access to Client2. Bob may reach the same device through a different grant.

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Alice's AdminScope"]
    S -->|SCCM_DeployApplication| T["Application deployment as SYSTEM: 3 devices"]
    T -->|SCCM_Targets| D["Client2: SCCM_ClientDevice"]
    A -->|SCCM_IsMappedTo| R["Alice: SCCM_AdminUser"]
    R -. SCCM_HasAssignment .-> G["Application grant: SCCM_RoleAssignment"]
    G -. SCCM_Contains .-> O["Application Operator: SCCM_SecurityRole"]
    G -. SCCM_Contains .-> C["Servers: SCCM_Collection"]
    G -. SCCM_Contains .-> P["Production Apps: SCCM_SecurityScope"]
    C -. SCCM_HasMember .-> D
    linkStyle 0,1,2 stroke:#237a3b,stroke-width:3px
    linkStyle 4 stroke:#1565c0,stroke-width:2px
```

- Solid arrows show paths BloodHound can follow.
- Dotted arrows show supporting information.
- Green marks the selected path.
- Blue marks Alice's source grant to review when removing access.

The example assumes Alice's custom Application Operator role gives her both
code control and deployment authority. The supporting evidence also needs to
cover the application, delivery, and conditions for Client2. If the panel
cannot tie that evidence to Alice and Client2, keep the direct edge.

## What collection type can tell us

Device collections contain devices. User collections can contain users or
user groups. `SCCM_HasMember` is informational for both. The collection type
tells us what belongs there. It cannot tell us which devices will run a
particular deployment. Keep collection-level actions, including verified
authority to deploy to an empty collection. Site takeover still reaches
assigned clients through `SCCM_HasClient`.
[Microsoft's collection guide](https://learn.microsoft.com/en-us/configmgr/core/clients/manage/collections/create-collections) ·
[SCCM_HasMember](../edges/SCCM_HasMember.md)

## Example: Which clients will run a deployed package again?

Alice can change Inventory, which is scheduled to run again on both clients
in Servers. Bob can change Payroll, which targets the same collection and is
set to **Never rerun**. Client1 is still due to run Payroll. Client2 already
ran it. Both actors have a `SCCM_HijackDeployedPackage` route, but Bob reaches
only Client1. If both could use the same outgoing collection membership links,
BloodHound would incorrectly show Bob reaching Client2.

A required, recurring deployment set to **Always rerun** can use one schedule
as evidence for all applicable clients. Check client history when the rerun
rule depends on it. A shared schedule saves checking work. Sharing a target
list saves graph edges, and requires the independently verified results to
match. Package hijack would need its own review before using the draft design.
[Microsoft's package scheduling and rerun rules](https://learn.microsoft.com/en-us/configmgr/apps/deploy-use/packages-and-programs)

## Alternatives and why

Solid arrows show where an attack path could go in each layout. Dotted arrows
show supporting information. Red marks paths or shortcuts the design rejects.

### Baseline: Draw a direct action to each verified device

```mermaid
flowchart LR
    A["Alice's AdminScope"] -->|SCCM_DeployApplication| D1["Client1"]
    A -->|SCCM_DeployApplication| D2["Client2"]
    B["Bob's AdminScope"] -->|SCCM_DeployApplication| D1
    B -->|SCCM_DeployApplication| D2
```

Keep this as the fallback. It's the shortest path and shows whose access reaches
each device. The cost is repeating the device list across scopes.

### Rejected: Follow collection membership to devices

```mermaid
flowchart LR
    B["Bob's AdminScope"] -->|SCCM_HijackDeployedPackage| C["Servers collection"]
    C -->|"SCCM_HasMember: rejected traversal"| D1["Client1: Payroll still due"]
    C -->|"SCCM_HasMember: rejected traversal"| D2["Client2: Payroll already ran"]
    linkStyle 1,2 stroke:#c62828,stroke-width:3px
```

Client2 belongs to Servers, but the package is set to **Never rerun**. Traversing
membership would give Bob a false path even if the membership edge only led to devices.

### Rejected: Give the collection separate target edges

```mermaid
flowchart LR
    A["Alice's AdminScope: Inventory"] -->|SCCM_HijackDeployedPackage| C["Servers collection"]
    B["Bob's AdminScope: Payroll"] -->|SCCM_HijackDeployedPackage| C
    C -->|"Shared target"| D1["Client1: both packages still due"]
    C -->|"Shared target: wrong for Bob"| D2["Client2: only Inventory still due"]
    linkStyle 3 stroke:#c62828,stroke-width:3px
```

Both actors use the same action name. Once they reach Servers, both can follow
the same outgoing links. A new edge name cannot keep their device lists separate.

### Rejected: Combine unequal lists or keep only the common devices

```mermaid
flowchart LR
    A["Alice: Client1 and Client2 qualify"] -->|"Deploy application"| T["Combined list"]
    B["Bob: only Client1 qualifies"] -->|"Deploy application"| T
    T -->|SCCM_Targets| D1["Client1"]
    T -->|"SCCM_Targets: wrong for Bob"| D2["Client2"]
    linkStyle 3 stroke:#c62828,stroke-width:3px
```

Combining the lists gives Bob access to Client2. Removing Client2 from the
shared list hides Alice's real path. Sharing only Client1 **and** keeping Alice's
direct edge to Client2 could work. Defer that option until we've measured exact matches.

### Rejected: List devices only in the edge details

```mermaid
flowchart LR
    A["Alice's AdminScope"] -->|"Deploy application: details list Client1"| C["Servers collection"]
    C -. SCCM_HasMember .-> D["Client1"]
```

Composition could show Client1 in the details, but ordinary pathfinding would
stop at Servers. It could neither find Client1 as a target nor continue from it.

## What to test before choosing

1. **Same answers.** Run both layouts over the same saved data. Compare who
   can reach each client, for which action, and under what conditions. Include
   partial overlap, missing evidence, different actions, and a change to one
   actor's grant in the next run.
2. **Same proof.** Open Alice's path to Client2 in BloodHound. Check that
   Composition can use the selected scope and device together, show every
   verified route for that pair, and lead the reviewer to the source grants.
3. **Enough savings.** Measure edges, nodes, evidence size, and the extra step's
   effect on path searches and Composition. Compare after existing AdminScope
   sharing. Count each device once per scope and action. Retain direct edges
   if the savings or the path display fall short.
   [Standalone AdminScope decision](2026-12-29-sccm-adminscope-per-principal.md)
