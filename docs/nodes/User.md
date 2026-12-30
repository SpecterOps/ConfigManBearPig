# User

**Status.** Current collector output. Native BloodHound AD kind.

**What it represents.** An AD user account observed in SCCM-related data.
Examples include an administrator, a stored account resolved from SCCM, and a
user associated with a client. The collector uses the AD SID so BloodHound
can match the account to native AD collection results.

## Why this node exists

The AD account is the identity that signs in and can use its verified SCCM
permissions. In the selected design, Alice can have a path into calculated
SCCM access even if her permissions all come through group-owned grants and
she has no individual SCCM administrator record.

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Alice's calculated SCCM access: SCCM_AdminScope"]
    linkStyle 0 stroke:#237a3b,stroke-width:3px
```

## Alternatives

- **Use `SCCM_AdminUser` as the account.** A record holds SCCM grants. It might
  represent a group, and a person with inherited access may have no record.
- **Make one user node per role or collection.** The same person can hold
  several grants. Splitting the account would hide how those grants can combine.
- **Key users by display name.** Same-name users can be different accounts.
  Resolve the account identity before attaching permissions or client evidence.

**What to verify.** Check the resolution and the kind of evidence behind a
client association. A reported current logon, primary-device affinity, and
a past AD logon describe different observations. [Model](../../src/openhound_sccm/models/user.py) ·
[Current logon](../edges/SCCM_HasCurrentUser.md) ·
[Acting identity principle](../proposals/2026-12-16-general-graph-design-principles.md#start-the-access-path-at-the-identity-that-can-act)
