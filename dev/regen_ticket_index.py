"""Generate the local work-items page from the item files.

Run with --check to report whether the generated page is current.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

from markdown_it import MarkdownIt

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_TICKETS = REPO_ROOT / ".tickets"
INDEX_NAME = "_WORK-ITEMS.html"
TEMPLATE_PATH = REPO_ROOT / "dev" / "work_items_template.html"
EMDASH = "—"

def parse_ticket(path: pathlib.Path) -> dict | None:
    """Read one ticket's frontmatter plus its first '# ' heading as the title.

    Returns None for a file with no YAML frontmatter -- the index itself, and any
    stray note someone drops in the directory.
    """
    text = path.read_text(encoding="utf-8")
    m = re.match(r"^---\n(.*?)\n---\n(.*)$", text, re.DOTALL)
    if not m:
        return None
    front, body = m.group(1), m.group(2)
    rec: dict = {"file": path.name, "tags": []}
    for line in front.splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key, value = key.strip(), value.strip()
        if key in ("tags", "deps", "links"):
            rec[key] = [t.strip() for t in value.strip("[]").split(",") if t.strip()]
        elif key in ("id", "status", "type", "created", "updated"):
            rec[key] = value
        elif key == "priority":
            # A non-numeric priority sorts last rather than crashing the rebuild.
            rec[key] = int(value) if value.isdigit() else 9
    heading = re.search(r"^# (.+)$", body, re.MULTILINE)
    rec["title"] = heading.group(1).strip() if heading else rec.get("id", path.stem)
    # The title is already a table column; the remaining text is the detail view.
    rec["details"] = (body[heading.end():] if heading else body).strip()
    rec.setdefault("priority", 9)
    rec.setdefault("type", "task")
    rec.setdefault("status", "open")
    rec.setdefault("id", path.stem)
    return rec


def load_tickets(tickets_dir: pathlib.Path) -> list[dict]:
    """Every ticket in *tickets_dir*, skipping underscore-prefixed generated files."""
    out = []
    for path in sorted(tickets_dir.glob("*.md")):
        if path.name.startswith("_"):
            continue
        rec = parse_ticket(path)
        if rec is None:
            print(f"skip (no frontmatter): {path.name}", file=sys.stderr)
            continue
        out.append(rec)
    return out


def render_index(tickets: list[dict]) -> str:
    """Build the whole index document from the parsed tickets."""
    # The safe preset escapes raw HTML and blocks dangerous link schemes.
    markdown = MarkdownIt("js-default")
    items = [dict(item, details_html=markdown.render(item["details"])) for item in tickets]
    # Prevent item text from closing the embedded JSON element in the browser.
    data = json.dumps(items, ensure_ascii=True).replace("<", "\\u003c")
    return TEMPLATE_PATH.read_text(encoding="utf-8-sig").replace("__ITEMS__", data)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="regen_ticket_index",
        description="Regenerate the local work-items page from item files.")
    p.add_argument("tickets_dir", nargs="?", type=pathlib.Path, default=DEFAULT_TICKETS,
                   help="Directory of ticket .md files (default: the repo's .tickets/).")
    p.add_argument("--check", action="store_true",
                   help="Do not write; exit 1 if the index is out of date.")
    args = p.parse_args(argv)

    if not args.tickets_dir.is_dir():
        print(f"regen_ticket_index: no such directory: {args.tickets_dir}", file=sys.stderr)
        return 2

    tickets = load_tickets(args.tickets_dir)
    rendered = render_index(tickets)
    index = args.tickets_dir / INDEX_NAME

    if args.check:
        current = index.read_text(encoding="utf-8") if index.exists() else ""
        if current == rendered:
            print(f"{INDEX_NAME} is up to date ({len(tickets)} tickets)")
            return 0
        print(f"{INDEX_NAME} is OUT OF DATE -- run: uv run python dev/regen_ticket_index.py",
              file=sys.stderr)
        return 1

    index.write_text(rendered, encoding="utf-8")
    print(f"wrote {index} ({len(tickets)} tickets)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
