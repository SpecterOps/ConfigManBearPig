# SCCM_ClientDevice

**Status.** Current collector output. The permission design retains this kind.

**What it represents.** A device record in SCCM. Confirmed clients use the SCCM
client identifier. The collector can also emit a possible client based on an AD
remote-control service name (`CmRcService` SPN). That case has a distinct
identifier and is marked as inferred.

## Why this node exists

SCCM uses its own device records for collection membership, deployment, and
client activity. A confirmed SCCM record can be useful even when the collector
cannot match it to an AD computer. When the identities match, a separate edge
connects the SCCM history to the Windows computer.

```mermaid
flowchart LR
    S["PS1: SCCM_Site"] -->|SCCM_HasClient| D["Client1: SCCM_ClientDevice"]
    C["Servers: SCCM_Collection"] -. SCCM_HasMember .-> D
    D -->|SCCM_SameHostAs| H["Client1: Computer"]
```

## Alternatives

- **Use the AD `Computer` for every device.** Some SCCM clients lack a verified
  AD match. SCCM management or a prior client identity also cannot be inferred
  from a computer account alone.
- **Use the collection as the final execution target for all paths.** Collection
  membership alone cannot establish that a deployment will run on a particular
  device. Keep verified device outcomes visible in pathfinding.
- **Treat an inferred client as confirmed.** A remote-control service name is
  a clue. SCCM enrollment and current site assignment require stronger evidence.

**What to verify.** Check confirmed versus inferred enrollment, client and site
identifiers, and any AD match. Check the conditions for the action separately,
including a usable future run for hijack. [Model](../../src/openhound_sccm/models/sccm_client_device.py) ·
[Host match](../edges/SCCM_SameHostAs.md) ·
[Future-run example](../proposals/2026-12-29-shared-sccm-device-action-results.md#example-which-clients-will-run-a-deployed-package-again)
