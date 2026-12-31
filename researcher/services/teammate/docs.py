"""The Team workspace doc (Anirban, Dec 3; Micah, Dec 7, #81).

One shared, live, autosaved plain-text doc per session (or one open doc per
team when no session runs), written by both teammates and the AI. It is the
team's graded output.

Editing: each browser sends its whole text plus the version it started from.
The server merges it with whatever the teammate saved meanwhile (a character
three-way merge: the sender's changes are re-applied on top of the latest
text), so two people can type at once without overwriting each other.

AI text: every AI insert (Add to doc) and every paste of text copied from an
AI run is saved as its own version with the passage and its source run. The
researcher export finds those passages in the final text and tags them by
run (participants never see the tags).
"""

import difflib
import json
import logging
import re

from django.db import transaction
from django.utils import timezone

from researcher.models import Query, TeamDoc, TeamDocVersion, TeammateLogEntry, TeammateSession

from . import config, memory, prompts

logger = logging.getLogger(__name__)

MAX_DOC_CHARS = 100_000


# ---------------------------------------------------------------------------
# Which doc
# ---------------------------------------------------------------------------

def doc_for_team(team) -> TeamDoc:
    """The running session's doc, or the team's open doc when no session runs."""
    session = (TeammateSession.objects.filter(team=team, ended_at__isnull=True)
               .order_by("-started_at").first())
    if session is not None:
        doc, _ = TeamDoc.objects.get_or_create(session=session, defaults={"team": team})
        return doc
    doc, _ = TeamDoc.objects.get_or_create(team=team, session__isnull=True, defaults={"team": team})
    return doc


# ---------------------------------------------------------------------------
# Three-way merge
# ---------------------------------------------------------------------------

def _map_pos(opcodes, pos: int, at_end: bool = False) -> int:
    """Map a position in base text to the same spot in the other text."""
    for tag, i1, i2, j1, j2 in opcodes:
        if pos < i1:
            break
        if tag == "equal" and i1 <= pos <= i2:
            return j1 + (pos - i1)
        if tag != "equal" and i1 <= pos <= i2:
            # Inside (or at an edge of) a region the other side changed.
            return j2 if (at_end or pos > i1) else j1
    if opcodes:
        last = opcodes[-1]
        return last[4] + max(0, pos - last[2])
    return pos


def merge3(base: str, mine: str, theirs: str) -> str:
    """Apply the changes base -> mine on top of theirs.

    Both sides' edits survive; where both changed the same spot, theirs is
    kept and mine is added next to it (nothing is lost).
    """
    if mine == base:
        return theirs
    if theirs == base:
        return mine
    mine_ops = difflib.SequenceMatcher(None, base, mine, autojunk=False).get_opcodes()
    theirs_ops = difflib.SequenceMatcher(None, base, theirs, autojunk=False).get_opcodes()
    out = theirs
    # Apply from the end so earlier positions stay valid.
    for tag, i1, i2, j1, j2 in reversed(mine_ops):
        if tag == "equal":
            continue
        start = _map_pos(theirs_ops, i1)
        end = _map_pos(theirs_ops, i2, at_end=True) if i2 > i1 else start
        if end < start:
            end = start
        removed_base = base[i1:i2]
        # Only delete what is still there unchanged; otherwise insert beside it.
        if removed_base and out[start:end] != removed_base:
            end = start
        out = out[:start] + mine[j1:j2] + out[end:]
    return out


# ---------------------------------------------------------------------------
# Saving
# ---------------------------------------------------------------------------

def save(doc: TeamDoc, *, base_version: int, text: str, user=None,
         kind: str = TeamDocVersion.KIND_EDIT, source_query: Query | None = None,
         inserted_text: str = "", requested_by=None) -> TeamDoc:
    """Save a participant's (or the AI's) text, merged with anything newer."""
    text = (text or "")[:MAX_DOC_CHARS]
    with transaction.atomic():
        doc = TeamDoc.objects.select_for_update().get(id=doc.id)
        if base_version == doc.version:
            merged = text
        else:
            base_row = doc.versions.filter(version=base_version).first()
            base = base_row.text if base_row else ""
            merged = merge3(base, text, doc.text)
        if merged == doc.text and kind == TeamDocVersion.KIND_EDIT:
            return doc
        doc.text = merged[:MAX_DOC_CHARS]
        doc.version += 1
        doc.save(update_fields=["text", "version", "updated_at"])
        TeamDocVersion.objects.create(doc=doc, version=doc.version, text=doc.text, user=user, kind=kind,
                                      source_query=source_query, inserted_text=inserted_text[:20000],
                                      requested_by=requested_by)
    return doc


# ---------------------------------------------------------------------------
# AI writes into the doc (Add to doc)
# ---------------------------------------------------------------------------

def _numbered(text: str) -> str:
    lines = text.split("\n")
    return "\n".join(f"{i + 1}: {line}" for i, line in enumerate(lines)) if text.strip() else "(empty)"


def _run_text(q: Query) -> str:
    tools = ", ".join(sorted({tc.tool_name for tc in q.tool_calls.all()})) or "no tools"
    parts = [f"Question: {q.user_query}", f"Tools used: {tools}"]
    if q.ai_reason:
        parts.append(f"Why it was run: {q.ai_reason}")
    parts.append("Results:\n" + (q.summary or "(no results text)")[:6000])
    return "\n".join(parts)


def fallback_note(q: Query) -> str:
    """Used if the model can't be reached: a plain note with the finding."""
    first = (q.summary or "").strip().split("\n")
    finding = next((l.strip(" #*-") for l in first if l.strip(" #*-")), "(no results)")
    tools = ", ".join(sorted({tc.tool_name for tc in q.tool_calls.all()})) or "no tools"
    return f"- {q.user_query}: {finding[:300]} (source: {tools})"


def insert_after_line(text: str, after_line: int, passage: str) -> str:
    lines = text.split("\n") if text else []
    passage = passage.strip("\n")
    if after_line is None or after_line < 0 or after_line >= len(lines):
        if not text.strip():
            return passage
        sep = "\n" if text.endswith("\n") else "\n\n"
        return text + sep + passage
    return "\n".join(lines[:after_line] + passage.split("\n") + lines[after_line:])


SAME_LINE_RATIO = 0.75


def _still_there(passage: str, text: str) -> bool:
    """Is an added finding still in the doc, allowing for small edits?

    Compares line by line. The export's _find is too loose for this: in a short
    doc it can match a deleted finding to letters scattered over other lines.
    """
    if not passage.strip():
        return False
    if passage in text:
        return True
    line = max((l.strip() for l in passage.split("\n")), key=len)
    return any(line in other or difflib.SequenceMatcher(None, line, other.strip(), autojunk=False).ratio()
               >= SAME_LINE_RATIO for other in text.split("\n"))


def _ai_inserts(doc: TeamDoc):
    """The AI's Add-to-doc inserts, newest first (without each version's full text)."""
    return (doc.versions.filter(kind=TeamDocVersion.KIND_AI_INSERT, source_query__isnull=False)
            .select_related("requested_by").defer("text").order_by("-version"))


def runs_in_doc(doc: TeamDoc) -> dict[int, TeamDocVersion]:
    """Runs whose finding is in the doc right now, each with the insert that put it
    there. A finding the team deleted is not listed, so it can be added again
    (Micah, Dec 31)."""
    out = {}
    for v in _ai_inserts(doc):
        if v.source_query_id not in out and _still_there(v.inserted_text, doc.text):
            out[v.source_query_id] = v
    return out


def add_run_to_doc(team, run: Query, user, llm=None) -> tuple[TeamDoc, str, TeamDocVersion | None]:
    """The AI writes a run's finding into the team's doc (Dec 3 spec).

    If the doc has a structure, the model places it where it fits; otherwise
    it adds a short note (finding, evidence, result).

    A run whose finding is already in the doc is not added twice (#110).
    Returns (doc, passage, existing): existing is the earlier insert if there
    was one, and None if this call added the finding.
    """
    doc = doc_for_team(team)
    existing = runs_in_doc(doc).get(run.id)
    if existing is not None:
        return _already_added(doc, run, user, existing)
    passage, after = "", -1
    if llm is None:
        from researcher.services.llm_provider import get_provider
        llm = get_provider()
    try:
        resp = llm.create(
            tier=config.LLM_TIER, max_tokens=300, system=prompts.DOC_INSERT_SYSTEM_PROMPT,
            messages=[{"role": "user", "content":
                       "=== DOCUMENT (line numbers added) ===\n" + _numbered(doc.text)
                       + "\n\n=== AI RUN TO ADD ===\n" + _run_text(run)}],
        )
        raw = "".join(b.text for b in resp.content if getattr(b, "type", "") == "text").strip()
        m = re.search(r"\{.*\}", raw, re.S)
        data = json.loads(m.group(0)) if m else {}
        passage = str(data.get("text", "")).strip()
        try:
            after = int(data.get("after_line", -1))
        except (TypeError, ValueError):
            after = -1
    except Exception as exc:
        logger.warning("add to doc: model failed (%s); adding a plain note", exc)
    if not passage:
        passage, after = fallback_note(run), -1
    with transaction.atomic():
        # Write first: this takes the lock on SQLite too, where select_for_update
        # does nothing. Two teammates may have clicked while the model was writing.
        TeamDoc.objects.filter(id=doc.id).update(updated_at=timezone.now())
        # Re-read the latest text right before inserting (someone may have typed).
        fresh = TeamDoc.objects.get(id=doc.id)
        existing = runs_in_doc(fresh).get(run.id)
        if existing is None:
            new_text = insert_after_line(fresh.text, after, passage)
            doc = save(fresh, base_version=fresh.version, text=new_text, user=None,
                       kind=TeamDocVersion.KIND_AI_INSERT, source_query=run, inserted_text=passage,
                       requested_by=user)
    if existing is not None:
        return _already_added(fresh, run, user, existing)
    if doc.session_id:
        memory.add(doc.session, TeammateLogEntry.KIND_DOC,
                   f"{user.username if user else 'someone'} had the AI add run #{run.id} to the doc: {passage}",
                   {"query_id": run.id, "user": user.username if user else None,
                    "after_line": after, "passage": passage, "doc_version": doc.version})
    return doc, passage, None


def _already_added(doc: TeamDoc, run: Query, user, existing: TeamDocVersion):
    """Someone clicked Add to doc on a finding that is already there: log the click, change nothing."""
    if doc.session_id:
        who = user.username if user else "someone"
        by = existing.requested_by.username if existing.requested_by_id else None
        memory.add(doc.session, TeammateLogEntry.KIND_DOC,
                   f"{who} tried to add run #{run.id} to the doc; it was already there"
                   f"{f' (added by {by})' if by else ''}",
                   {"query_id": run.id, "user": user.username if user else None, "already_added": True,
                    "added_by": by, "doc_version": existing.version})
    return doc, existing.inserted_text, existing


# ---------------------------------------------------------------------------
# The middle agent writes into the doc when asked (Micah, Dec 7; Context ON
# and no-session only)
# ---------------------------------------------------------------------------

DOC_TOOL = {
    "name": "add_to_team_doc",
    "description": (
        "Write into the team's shared Team workspace doc. Use ONLY when the user asks you to add, write "
        "or put something in the doc. Keep it short: 1-3 plain lines, at most about 40 words, facts only. "
        "To place it under an existing line (e.g. a 'Part 1' heading), give that line's exact text in "
        "after_line; otherwise leave after_line empty to add it at the end."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "text": {"type": "string", "description": "The lines to add."},
            "after_line": {"type": "string", "description": "Exact text of the existing doc line to put it under, or empty."},
        },
        "required": ["text"],
    },
}


def insert_after_text(text: str, after: str, passage: str) -> str:
    after = (after or "").strip()
    if after:
        lines = text.split("\n")
        for i, line in enumerate(lines):
            if line.strip() == after or (len(after) > 3 and after in line):
                return "\n".join(lines[: i + 1] + passage.strip("\n").split("\n") + lines[i + 1:])
    return insert_after_line(text, -1, passage)


def agent_write(team, user, query, args: dict) -> dict:
    """The add_to_team_doc tool: insert the agent's text, tagged as AI text from this answer."""
    passage = str(args.get("text", "")).strip()
    if not passage:
        return {"ok": False, "error": "nothing to add"}
    doc = doc_for_team(team)
    fresh = TeamDoc.objects.get(id=doc.id)
    new_text = insert_after_text(fresh.text, str(args.get("after_line", "") or ""), passage)
    doc = save(fresh, base_version=fresh.version, text=new_text, user=None,
               kind=TeamDocVersion.KIND_AI_INSERT, source_query=query, inserted_text=passage)
    if doc.session_id:
        memory.add(doc.session, TeammateLogEntry.KIND_DOC,
                   f"{user.username if user else 'someone'} asked the agent to write to the doc: {passage}",
                   {"query_id": query.id if query else None, "passage": passage, "doc_version": doc.version})
    return {"ok": True, "added": passage, "note": "Added to the team doc. Tell the user in one short sentence."}


# ---------------------------------------------------------------------------
# Researcher export: tag AI passages in the final text by source run
# ---------------------------------------------------------------------------

MIN_MATCH_RATIO = 0.6


def _find(passage: str, text: str) -> tuple[int, int, float] | None:
    if not passage.strip():
        return None
    i = text.find(passage)
    if i >= 0:
        return i, i + len(passage), 1.0
    # Edited since: best fuzzy match of similar length.
    sm = difflib.SequenceMatcher(None, text, passage, autojunk=False)
    blocks = [b for b in sm.get_matching_blocks() if b.size]
    if not blocks:
        return None
    start = min(b.a for b in blocks)
    end = max(b.a + b.size for b in blocks)
    if end - start > 3 * len(passage):
        big = max(blocks, key=lambda b: b.size)
        start, end = big.a, big.a + big.size
    matched = sum(b.size for b in blocks if start <= b.a < end)
    ratio = matched / max(1, len(passage))
    if ratio < MIN_MATCH_RATIO:
        return None
    return start, end, round(ratio, 2)


def tagged_spans(doc: TeamDoc) -> list[dict]:
    """Where AI-written or AI-copied passages sit in the doc now."""
    out = []
    rows = (doc.versions.filter(kind__in=[TeamDocVersion.KIND_AI_INSERT, TeamDocVersion.KIND_PASTE_AI])
            .select_related("user", "requested_by").order_by("version"))
    for v in rows:
        hit = _find(v.inserted_text, doc.text)
        out.append({
            "source_run": v.source_query_id,
            "how": "ai_insert" if v.kind == TeamDocVersion.KIND_AI_INSERT else "pasted_from_ai_run",
            "by": v.user.username if v.user_id else "AI",
            "requested_by": v.requested_by.username if v.requested_by_id else None,
            "at": v.created_at.isoformat(),
            "doc_version": v.version,
            "passage": v.inserted_text,
            "still_in_final": hit is not None,
            "start": hit[0] if hit else None,
            "end": hit[1] if hit else None,
            "match": hit[2] if hit else None,
        })
    return out


def export(doc: TeamDoc) -> dict:
    return {
        "doc_id": doc.id,
        "final_text": doc.text,
        "version": doc.version,
        "updated_at": doc.updated_at.isoformat(),
        "ai_tagged_passages": tagged_spans(doc),
        "versions": [{"version": v.version, "at": v.created_at.isoformat(),
                      "by": v.user.username if v.user_id else "AI", "kind": v.kind,
                      "source_run": v.source_query_id, "chars": len(v.text)}
                     for v in doc.versions.select_related("user").order_by("version")],
    }
