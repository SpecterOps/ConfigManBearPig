---
id: 3
status: open
deps: []
links: [ope-a214]
created: 2026-12-19T02:07:07Z
updated: 2026-12-19T02:07:07Z
type: task
priority: 2
---

# Evaluate combined SCCM role and assignment changes

This is follow-up work for a later version. The first permission-edge release
covers routes that require one permission-changing action, either a role
definition edit or a change to an administrator assignment.

A principal might be able to edit a custom role and assign it to an administrator
record they control. Either change alone can leave the principal without the
resulting capability. Review routes that require both changes and determine
whether the graph can represent them accurately.

- Verify each change in order using the authority and assignment boundaries
  available at that step. Check whether the first change affects the ability
  to perform the second or to use its result.
- Include a complete lab case and controls where one step is unavailable or
  the recipient is unrelated.
- Propose a graph representation and Composition proof that show both actions,
  their dependencies and the source changes that would break the route.

The [first-version scope](../docs/proposals/2026-12-08-permission-edge-review.md#first-version-boundary-for-permission-changes)
records the deferral. This item does not block the first release.
