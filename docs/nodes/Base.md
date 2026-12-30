# Base

**Status.** Used in current output. `Base` is a general BloodHound kind.

**What it represents.** The collector adds `Base` to native nodes such as
`User`, `Group`, `Computer`, and `Container`. It can also emit a node with
only `Base` when it has an identifier for a relationship endpoint and cannot
determine a more specific kind. This incomplete endpoint can be matched later
to a richer node with the same identity.

## Why this kind is used

SCCM-related evidence can identify an account by its SID even when the run
cannot resolve its name or fully describe the account. A small endpoint lets
BloodHound retain the relationship. The collector leaves unknown names empty
so the sparse node does not overwrite a name already collected from AD.

## Alternatives

- **Drop the relationship whenever the name is unknown.** This hides valid
  relationships whose endpoints already have a usable identifier.
- **Guess the endpoint is a user, group, or computer.** Some edge kinds can
  point to more than one type. Guessing gives the endpoint a false identity.
- **Use the SID as a saved display name.** That can replace a real label on a
  node already in BloodHound.

**What to verify.** Check the endpoint ID and the evidence behind the edge.
A bare `Base` endpoint supplies no evidence about the kind of AD object it
represents or the rights it holds. [Endpoint model](../../src/openhound_sccm/models/stub_node.py) ·
[Endpoint construction](../../src/openhound_sccm/transforms.py#L5853)
