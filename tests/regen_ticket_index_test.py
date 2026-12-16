"""Checks for the local work-items page and its source data."""
import importlib.util
import json
from pathlib import Path
import re

REPO = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("regen_ticket_index", REPO / "dev" / "regen_ticket_index.py")
assert SPEC and SPEC.loader
regen = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(regen)


def test_page_contains_complete_item_data_and_escapes_script_end(tmp_path):
    (tmp_path / "con-1.md").write_text(
        "---\nid: con-1\nstatus: open\ntype: task\npriority: 1\ntags: [sccm, ldap]\ndeps: [con-2]\ncreated: 2026-12-16T12:00:00Z\nupdated: 2026-12-16T13:00:00Z\n---\n\n# Before </script> after\n\n## Evidence\nDetails here.\n",
        encoding="utf-8",
    )
    page = regen.render_index(regen.load_tickets(tmp_path))
    embedded = re.search(r'<script id="items-data" type="application/json">(.*?)</script>', page)
    assert embedded
    item = json.loads(embedded.group(1))[0]
    assert item == {"file": "con-1.md", "tags": ["sccm", "ldap"], "deps": ["con-2"], "id": "con-1", "status": "open", "type": "task", "priority": 1, "created": "2026-12-16T12:00:00Z", "updated": "2026-12-16T13:00:00Z", "title": "Before </script> after", "details": "## Evidence\nDetails here."}
    assert "</script> after" not in page


def test_load_skips_non_items(tmp_path):
    (tmp_path / "_notes.md").write_text("# ignored", encoding="utf-8")
    (tmp_path / "notes.md").write_text("# ignored", encoding="utf-8")
    assert regen.load_tickets(tmp_path) == []


def test_generated_page_is_current():
    tickets = REPO / ".tickets"
    assert (tickets / regen.INDEX_NAME).read_text(encoding="utf-8") == regen.render_index(regen.load_tickets(tickets))
