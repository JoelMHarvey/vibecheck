"""Rules that need more than one line to decide.

The line rules in rules/__init__.py look at one line at a time. These look at
a whole file (a Stripe webhook handler with no signature check anywhere in
it, a SQL policy that spans several lines, a GitHub Actions run: block) or at
every Supabase migration together (a table that no migration ever protects).

Their patterns live in rules/__init__.py beside the rules they produce, in
the one file the self-scan skips; this module holds only the logic.
"""

from __future__ import annotations

from pathlib import PurePosixPath
from typing import Iterable, List, Tuple

from .rules import (
    CREATE_TABLE_RE,
    ENABLE_RLS_RE,
    GHA_HEAD_CHECKOUT_RE,
    GHA_PR_TARGET_CHECKOUT,
    GHA_PR_TARGET_RE,
    GHA_RUN_RE,
    GHA_SCRIPT_INJECTION,
    GHA_UNTRUSTED_EXPR_RE,
    POLICY_OPEN_WRITE_RE,
    POLICY_SERVICE_ROLE_RE,
    STRIPE_EVENT_RE,
    STRIPE_VERIFY_RE,
    STRIPE_WEBHOOK_UNVERIFIED,
    SUPABASE_POLICY_OPEN_WRITE,
    SUPABASE_TABLE_WITHOUT_RLS,
    Rule,
)

CODE_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py"}

# (rule, line number, the line itself)
Hit = Tuple[Rule, int, str]


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _line_text(text: str, line_no: int) -> str:
    lines = text.splitlines()
    return lines[line_no - 1] if 0 < line_no <= len(lines) else ""


def is_workflow(rel: PurePosixPath) -> bool:
    parts = [p.lower() for p in rel.parts]
    return (
        len(parts) >= 3
        and parts[-3:-1] == [".github", "workflows"]
        and rel.suffix.lower() in (".yml", ".yaml")
    )


def is_supabase_sql(rel: PurePosixPath) -> bool:
    return rel.suffix.lower() == ".sql" and "supabase" in (p.lower() for p in rel.parts[:-1])


def _stripe_webhook(text: str) -> List[Hit]:
    event = STRIPE_EVENT_RE.search(text)
    if not event or "stripe" not in text.lower() or STRIPE_VERIFY_RE.search(text):
        return []
    line_no = _line_of(text, event.start())
    return [(STRIPE_WEBHOOK_UNVERIFIED, line_no, _line_text(text, line_no))]


def _open_write_policies(text: str) -> List[Hit]:
    hits: List[Hit] = []
    start = 0
    for end in [i for i, ch in enumerate(text) if ch == ";"] + [len(text)]:
        statement = text[start:end]
        match = POLICY_OPEN_WRITE_RE.search(statement)
        if match and not POLICY_SERVICE_ROLE_RE.search(statement):
            line_no = _line_of(text, start + match.start())
            hits.append((SUPABASE_POLICY_OPEN_WRITE, line_no, _line_text(text, line_no)))
        start = end + 1
    return hits


def _workflow(text: str) -> List[Hit]:
    hits: List[Hit] = []
    if GHA_PR_TARGET_RE.search(text):
        checkout = GHA_HEAD_CHECKOUT_RE.search(text)
        if checkout:
            line_no = _line_of(text, checkout.start())
            hits.append((GHA_PR_TARGET_CHECKOUT, line_no, _line_text(text, line_no)))

    # Only a run: script is a shell. The same expression in `if:` or `with:`
    # is data, so lines are checked only while inside a run: block.
    block_indent = None
    for line_no, line in enumerate(text.splitlines(), start=1):
        run = GHA_RUN_RE.match(line)
        if run:
            indent, rest = len(run.group(1)), run.group(2).strip()
            if rest[:1] in ("|", ">"):
                block_indent = indent
                continue
            block_indent = None
            if GHA_UNTRUSTED_EXPR_RE.search(rest):
                hits.append((GHA_SCRIPT_INJECTION, line_no, line))
            continue
        if block_indent is not None:
            if line.strip() and len(line) - len(line.lstrip()) <= block_indent:
                block_indent = None
            elif GHA_UNTRUSTED_EXPR_RE.search(line):
                hits.append((GHA_SCRIPT_INJECTION, line_no, line))
    return hits


def file_hits(rel_path: str, text: str, frontend: bool) -> List[Hit]:
    """Findings for one file that no single line can show."""
    rel = PurePosixPath(rel_path)
    ext = rel.suffix.lower()
    hits: List[Hit] = []
    if ext in CODE_EXTS and not frontend:
        hits.extend(_stripe_webhook(text))
    if ext == ".sql":
        hits.extend(_open_write_policies(text))
    if is_workflow(rel):
        hits.extend(_workflow(text))
    return hits


def _strip_sql_comments(text: str) -> str:
    # Keep line numbers: blank the comment, keep the newline.
    return "\n".join(line.split("--", 1)[0] for line in text.split("\n"))


def _clean_identifier(raw) -> str:
    return (raw or "").strip('"').lower()


def _table_key(schema, name) -> Tuple[str, str]:
    return _clean_identifier(schema) or "public", _clean_identifier(name)


def supabase_rls_hits(sql_files: Iterable[Tuple[str, str]]) -> List[Tuple[Rule, str, int, str]]:
    """Tables created in public by Supabase migrations that no migration protects.

    Only .sql files under a supabase/ folder count: a plain Postgres app is
    not exposed through an API, so RLS there is a choice, not a hole.
    """
    created = {}
    protected = set()
    for rel_path, text in sql_files:
        body = _strip_sql_comments(text)
        for match in CREATE_TABLE_RE.finditer(body):
            key = _table_key(match.group(1), match.group(2))
            if key[0] == "public" and key not in created:
                line_no = _line_of(body, match.start())
                created[key] = (rel_path, line_no, _line_text(text, line_no))
        for match in ENABLE_RLS_RE.finditer(body):
            protected.add(_table_key(match.group(1), match.group(2)))
    return [
        (SUPABASE_TABLE_WITHOUT_RLS, rel_path, line_no, line)
        for key, (rel_path, line_no, line) in sorted(created.items(), key=lambda kv: (kv[1][0], kv[1][1]))
        if key not in protected
    ]
