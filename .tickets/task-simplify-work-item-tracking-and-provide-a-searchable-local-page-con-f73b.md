---
id: con-f73b
status: in_progress
deps: []
links: []
created: 2026-12-16T20:48:45Z
updated: 2026-12-17T02:34:27Z
type: task
priority: 1
tags: [workflow, work-items, documentation]
---

# Simplify work item tracking and provide a searchable local page

Replace the command-based ticket workflow with requests in conversation. Create
or update related items automatically, tell the owner, and continue the work.
New items default to Normal priority unless the owner specifies otherwise.

Provide a local HTML page generated from item files, with search, sorting and
column filters. Show open and in-progress items by default and include creation
and last-updated dates. Historical update dates are unknown when not recorded.

Complete browser checks, focused automated tests, documentation and the commit
handoff. The project environment currently lacks pytest and synchronization
reported an access-denied error; investigate the environment before claiming a
normal test run passed. Preserve the owner's existing changes to the old index
until its removal can be reviewed.

The owner reports that the page does not open in VS Code preview. Identify the
preview method and fix or document the supported way to use the page there.

The owner wants the built-in VS Code integrated browser, without extensions.
VS Code documents opening HTML files with Open in Integrated Browser; verify
that this works in the owner's installed version and that the controls work.

The owner's screenshot shows that Open in Integrated Browser is absent from the
file menu. Determine the VS Code version and connection before recommending a
compatible built-in preview method.

The owner can open the integrated browser, but the file opens in the editor.
A loopback-only Python server returned the generated HTML successfully. The
browser and interactive controls still need verification in the owner's setup.

The owner requested expandable item details on the same page and authorized
agents to start the local page server when needed. Preserve the full item text
and verify the expanded display, including Markdown formatting if supported.

The owner requested a Dependencies column showing each item's dependency tree,
with links to the referenced items. Handle missing items and dependency cycles.

The owner clarified that the Dependencies column needs a visibly drawn tree,
not merely nested list indentation. Show branch connectors for each level.

The first tree styling did not apply because the generated list lacked its CSS
class. Add the class and show the current item as the root above its branches.

The owner requested that expanded details span the full table width and render
Markdown, including headings and code blocks, rather than showing raw text.

Full-width details and Markdown rendering were implemented using the pinned
MIT-licensed markdown-it-py development dependency; browser verification is
still needed. See docs/changes/2026-12-16-work-item-page.md.

The owner requires clickable links whenever responses mention documents,
including links to each work item that was created or updated. The workflow
instructions now state this explicitly.

The owner requested resizable columns, column visibility controls, searching
item details, removing tags from the page and new items, and asking before
closing an item. The work-item workflow instructions have been updated.

The owner requested that main-search results automatically expand details and
highlight matching text while retaining Markdown formatting and links.
