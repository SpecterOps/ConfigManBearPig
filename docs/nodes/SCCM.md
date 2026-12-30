# SCCM

**Status.** Secondary kind on SCCM nodes in current output.

**What it represents.** The collector adds `SCCM` to the nodes whose concrete
kind starts with `SCCM_`. For example, a site has both `SCCM_Site` and `SCCM`.
This is a label on the same node. The site's ID and relationships still belong
to `SCCM_Site`.

## Why this kind is used

It lets BloodHound group SCCM objects together while preserving the specific
kind that tells the viewer whether an object is a site, client, collection,
administrator record, or security role.

## Alternatives

- **Use only the broad kind.** The graph would lose the object types that make
  relationship meanings and node panels clear.
- **Create an extra service node for each SCCM object.** This would duplicate
  identities. Grouping objects only requires a label on the existing node.
- **Use the broad kind as evidence that one SCCM object controls another.** A
  common label gives no control or placement evidence. Use the specific edges.

**What to verify.** Check the concrete kind first and use its own relationships
when explaining a path. [Output code](../../src/openhound_sccm/convert_pipeline.py#L177) ·
[Node kind definitions](../../src/openhound_sccm/kinds/nodes.py)
