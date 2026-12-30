---
id: con-f19a
status: in_progress
deps: []
links: [con-f73b]
created: 2026-12-16T20:54:53Z
updated: 2026-12-16T22:00:41Z
type: task
priority: 2
tags: [workflow, work-items, naming]
---

# Give work item files descriptive names

Use descriptive filenames such as feature, bugfix, and research names for new
and existing items. Preserve item information and correct references when old
files are renamed. Keep existing item identifiers in renamed filenames. New items use sequential numeric IDs starting at 0 and filenames containing
at most four descriptive words. Review existing items for duplicates, update a
matching item, and ask the owner when a match is ambiguous.
Renamed the 155 existing item files and updated project links. Automated checks
confirm the renamed files exist and the generated page is current. Normal pytest
and interactive browser checks remain outstanding because the environment and
VS Code preview issues are still being investigated.

The owner chose sequential new item numbers starting at 0; the next number is
recorded in .tickets/_NEXT-ITEM-NUMBER. Existing item identifiers stay intact.
