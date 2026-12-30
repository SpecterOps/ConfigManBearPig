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
    assert item["details"] == "## Evidence\nDetails here."
    assert item["details_html"] == "<h2>Evidence</h2>\n<p>Details here.</p>\n"
    assert item["deps"] == ["con-2"]
    assert "</script> after" not in page


def test_markdown_disables_raw_html_and_renders_code():
    item = {"details": "## Heading\n\n```text\nexample\n```\n\n<script>alert(1)</script>"}
    page = regen.render_index([item])
    embedded = re.search(r'<script id="items-data" type="application/json">(.*?)</script>', page)
    assert embedded
    html = json.loads(embedded.group(1))[0]["details_html"]
    assert "<h2>Heading</h2>" in html
    assert "<pre><code" in html and "example" in html
    assert "<script>" not in html and "&lt;script&gt;" in html


def test_details_expand_across_all_columns():
    page = regen.render_index([])
    assert "detailCell.colSpan = visibleColumns.size" in page
    assert "rows.append(row, detailRow)" in page


def test_load_skips_non_items(tmp_path):
    (tmp_path / "_notes.md").write_text("# ignored", encoding="utf-8")
    (tmp_path / "notes.md").write_text("# ignored", encoding="utf-8")
    assert regen.load_tickets(tmp_path) == []


def test_generated_page_is_current():
    tickets = REPO / ".tickets"
    assert (tickets / regen.INDEX_NAME).read_text(encoding="utf-8") == regen.render_index(regen.load_tickets(tickets))
