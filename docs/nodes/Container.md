# Container

**Status.** Current collector output. Native BloodHound AD kind.

**What it represents.** The AD System Management container used by SCCM to
publish site information. The collector uses the container's AD object GUID
so the endpoint can merge with the same container from SharpHound.

## Why this node exists

The directory permission is on a specific AD object. A reviewer should be
able to find that object, see which principals control it, and review the
permissions on the container itself.

```mermaid
flowchart LR
    G["Directory principal: Group"] -->|GenericAll| C["System Management: Container"]
    linkStyle 0 stroke:#237a3b,stroke-width:3px
```

## Alternatives

- **Create an SCCM-specific publishing node.** This would give the same AD
  object a second identity and split its directory permissions across nodes.
- **Point `GenericAll` at the SCCM site.** The directory permissions apply to
  the container. Any consequence for a particular site needs its own evidence.
- **Omit the object and list the permission in site details.** BloodHound
  would lose the actual target of the incoming AD relationship.

**What to verify.** Check the container GUID and distinguished name. Review the
permission on that exact object and any inheritance that explains it. The
collector's `GenericAll` reference describes which entries count.
[Model](../../src/openhound_sccm/models/container.py) ·
[GenericAll edge](../edges/GenericAll.md)
