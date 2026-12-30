# Work-item page: full-width Markdown details

## Problem and choice

Expanded item text was confined to the title column and showed Markdown syntax.
The page now displays a separate table row spanning every column and renders
item text when the page is generated. The built-in Python environment did not
have a Markdown renderer available, so the generator uses `markdown-it-py`
4.2.0, an MIT-licensed development dependency already present in the lockfile.
Rendering at generation time keeps the page self-contained and usable offline.
Keeping the raw text or writing a partial Markdown parser would leave formatting
incomplete. Raw HTML is disabled so item text cannot inject page scripts.

The item files remain the source of truth. The generator embeds rendered text
in the generated HTML; the browser expands and collapses a full-width row.
Links within the Markdown follow normal browser URL rules. The existing local
server exposes only `.tickets`, so links to files outside that directory may
not resolve when opened through that server.

## Checks

The focused `tests/regen_ticket_index_test.py` checks generated Markdown,
escaping, table layout and page freshness. The environment's project virtual
environment is missing developer dependencies; an offline `uv --with` overlay
was used to run the focused tests. Browser interaction remains to be verified in
VS Code because the available headless Edge process failed to start its GPU.

To check manually, open the work-items page, filter the Item column to `1`,
select **Show details**, and confirm the details span the full table and show
headings and a formatted code block. Select **Hide details** to collapse it.

## Columns and search

The table no longer displays tags. To resize a column, drag the small grip at
the right edge of its heading; the focused grip also accepts Left and Right
arrow keys. Select **Show or hide columns** and use the checkboxes to choose
which columns are visible. At least one column stays visible. Hiding a column
clears its filter, so an invisible filter cannot hide results unexpectedly.
The main search checks the item details as well as the table fields. Column
choices and widths last for the current page session.

New items omit tags. When an item appears complete, the agent asks the owner
whether to close it and waits for agreement before setting its status to closed.

When the main search contains text, matching items automatically open their
details and matching text is highlighted in the visible row and details.
Clearing the search collapses details again. Column filters continue to filter
without automatically expanding details.
