"""One AI-teammate turn, its firing rules, banners and lookups.

Design: research/taaf-agent-design.md (#80), reworked to Anirban's Dec 3
changes (#81, Dec 7). The event gate (events.gate) decides when the agent may
start a run; the agent decides what to look up and whether its result is
worth a banner; the code enforces the threshold and the safety limits (every
banner reports a finished run, one banner per 2 minutes, never repeat a
dismissed one, at most MAX_LOOKUPS_PER_SESSION runs).
"""

import difflib
import json
import logging
import re
import time
from dataclasses import dataclass
from datetime import datetime, timedelta

from django.utils import timezone

from researcher.models import (
    Query,
    Session as OsintSession,
    TeammateBanner,
    TeammateBannerReaction,
    TeammateLogEntry,
    TeammateSession,
)

from . import config, memory, prompts

logger = logging.getLogger(__name__)


class ModelUnavailable(Exception):
    """The LLM call failed; the loop goes silent and logs the gap."""


@dataclass
class TurnResult:
    output: dict
    banner: TeammateBanner | None = None
    blocked_reason: str | None = None
    lookup_request: str | None = None
    lookup_why: str = ""


# ---------------------------------------------------------------------------
# LLM helpers
# ---------------------------------------------------------------------------

EMPTY_REPLY_RETRIES = 1  # VT ARC sometimes returns an empty reply (~1 in 20 calls, Nov 24-25)


def _call(llm, *, system: str, user: str, max_tokens: int) -> str:
    for attempt in range(EMPTY_REPLY_RETRIES + 1):
        try:
            resp = llm.create(
                tier=config.LLM_TIER,
                max_tokens=max_tokens,
                system=system,
                messages=[{"role": "user", "content": user}],
            )
        except Exception as exc:
            if "returned no text" in str(exc) and attempt < EMPTY_REPLY_RETRIES:
                logger.warning("teammate: empty model reply, retrying once")
                continue
            raise ModelUnavailable(str(exc)) from exc
        text = "".join(b.text for b in resp.content if getattr(b, "type", "") == "text").strip()
        if text or attempt == EMPTY_REPLY_RETRIES:
            return text
    return ""


def parse_output(raw: str) -> dict:
    """Pull the JSON object out of the model's reply (fences and all)."""
    text = raw.strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", text, re.S)
    if fence:
        text = fence.group(1).strip()
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        raise ValueError("no JSON object in reply")
    data = json.loads(text[start:end + 1])
    if not isinstance(data, dict):
        raise ValueError("reply is not a JSON object")
    return data


def _confidence(value) -> int:
    try:
        return max(0, min(100, int(float(value))))
    except (TypeError, ValueError):
        return 0


_SENTENCE_END = re.compile(r"(?<=[.!?])\s+")


def limit_sentences(text: str, n: int = config.MAX_BANNER_SENTENCES) -> tuple[str, bool]:
    parts = [p for p in _SENTENCE_END.split(" ".join(text.split())) if p]
    if len(parts) <= n:
        return " ".join(parts), False
    return " ".join(parts[:n]), True


# ---------------------------------------------------------------------------
# Firing rules
# ---------------------------------------------------------------------------

def block_reason(session: TeammateSession, banner: dict | None, confidence: int,
                 now: datetime | None = None, repeat_of=None, run: Query | None = None) -> str | None:
    """Why a 'send' decision is held back, or None if the banner may go out."""
    now = now or timezone.now()
    if not banner or not str(banner.get("text", "")).strip():
        return "no banner text"
    btype = banner.get("type") or TeammateBanner.TYPE_TECHNICAL
    if btype == TeammateBanner.TYPE_LEADERSHIP and not config.LEADERSHIP_ENABLED:
        return "leadership banners are off (future work)"
    if btype not in (TeammateBanner.TYPE_TECHNICAL, TeammateBanner.TYPE_LEADERSHIP):
        return f"unknown banner type {btype!r}"
    if btype == TeammateBanner.TYPE_LEADERSHIP and banner.get("leadership_kind") not in config.LEADERSHIP_KINDS:
        return f"unknown leadership kind {banner.get('leadership_kind')!r}"
    if btype == TeammateBanner.TYPE_TECHNICAL:
        if run is None:
            return "no finished run to report (every banner comes from a run)"
        if not run.success:
            return f"its run #{run.id} failed"
        if run.teammate_banners.exists():
            return f"run #{run.id} already has a banner"
    if confidence < session.threshold:
        return f"confidence {confidence} below threshold {session.threshold}"
    words = len(str(banner["text"]).split())
    if words > config.MAX_BANNER_WORDS:
        return f"{words} words (limit {config.MAX_BANNER_WORDS})"
    _, too_long = limit_sentences(str(banner["text"]))
    if too_long:
        return f"longer than {config.MAX_BANNER_SENTENCES} sentence(s)"
    if repeat_of not in (None, "", 0, False):
        return f"agent flagged it as a repeat of dismissed banner #{repeat_of}"
    last = session.banners.order_by("-created_at").first()
    if last and (now - last.created_at).total_seconds() < config.MIN_SECONDS_BETWEEN_BANNERS:
        return f"last banner was {int((now - last.created_at).total_seconds())} s ago (limit {config.MIN_SECONDS_BETWEEN_BANNERS} s)"
    text = _norm(banner["text"])
    dismissed = TeammateBanner.objects.filter(
        session=session, reactions__action=TeammateBannerReaction.ACTION_DISMISS
    ).distinct()
    for d in dismissed:
        ratio = difflib.SequenceMatcher(None, text, _norm(d.text)).ratio()
        if ratio >= config.REPEAT_SIMILARITY:
            return f"repeats dismissed banner #{d.id} (similarity {ratio:.2f})"
    return None


def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9 ]", "", " ".join(text.lower().split()))


def show_banner(session: TeammateSession, banner: dict, confidence: int,
                run: Query | None = None) -> TeammateBanner:
    """Put a banner on both teammates' screens, replacing any current one.

    The banner's run now shows in the team's Recent searches (runs without a
    shown banner stay hidden: Micah, Dec 7)."""
    now = timezone.now()
    text = " ".join(str(banner["text"]).split())
    for old in session.banners.filter(replaced_at__isnull=True):
        old.replaced_at = now
        old.save(update_fields=["replaced_at"])
        reacted = set(old.reactions.values_list("user__username", flat=True))
        members = set(session.team.members.values_list("username", flat=True))
        not_reacted = sorted(members - reacted)
        if not_reacted:
            memory.add(session, TeammateLogEntry.KIND_REACTION,
                       f"banner #{old.id} replaced before anyone clicked it: {', '.join(not_reacted)}",
                       {"banner_id": old.id, "replaced_before_click": not_reacted})
    btype = banner.get("type") or TeammateBanner.TYPE_TECHNICAL
    new = TeammateBanner.objects.create(
        session=session,
        banner_type=btype,
        leadership_kind=banner.get("leadership_kind", "") if btype == TeammateBanner.TYPE_LEADERSHIP else "",
        concerns="team",
        text=text,
        confidence=confidence,
        query=run,
    )
    data = {"banner_id": new.id, "type": btype, "leadership_kind": new.leadership_kind,
            "text": text, "confidence": confidence, "run_query_id": run.id if run else None}
    memory.add(session, TeammateLogEntry.KIND_BANNER,
               f"#{new.id} [{btype}{'/' + new.leadership_kind if new.leadership_kind else ''}]"
               f"{f' about run #{run.id}' if run else ''}: {text}", data)
    return new


# ---------------------------------------------------------------------------
# Lookups (technical auto-run)
# ---------------------------------------------------------------------------

def _osint_session(session: TeammateSession) -> OsintSession:
    sid = (session.cursor_state or {}).get("osint_session_id")
    if sid:
        found = OsintSession.objects.filter(id=sid).first()
        if found:
            return found
    s = OsintSession.objects.create()
    session.cursor_state = {**(session.cursor_state or {}), "osint_session_id": str(s.id)}
    session.save(update_fields=["cursor_state"])
    return s


def excluded_tools() -> frozenset:
    """Tools the AI's own runs may not use: passive lookups only (Dec 3)."""
    if not config.AI_RUNS_PASSIVE_ONLY:
        return frozenset()
    from researcher.services.mcp_client import LIVE_CONTACT_TOOLS
    return frozenset(LIVE_CONTACT_TOOLS)


def default_lookup_runner(request_text: str):
    """Run a request through the shared MCP runtime (same tools as the query
    agent, minus the ones that contact the target)."""
    from researcher.services.mcp_runtime import get_runtime
    return get_runtime().process_query_sync(
        user_query=request_text, timeout=config.LOOKUP_TIMEOUT_SECONDS, history=[],
        exclude_tools=excluded_tools(),
    )


def lookups_left(session: TeammateSession) -> int:
    return max(0, config.MAX_LOOKUPS_PER_SESSION - session.lookups.count())


def run_lookup(session: TeammateSession, request_text: str, runner=None, why: str = "") -> Query:
    from researcher.views import _persist_runtime_result  # shared with the query agent

    runner = runner or default_lookup_runner
    q = Query.objects.create(
        session=_osint_session(session), user=None, team=session.team,
        teammate_session=session, user_query=request_text, ai_reason=why[:2000],
    )
    started = time.time()
    try:
        result = runner(request_text)
        _persist_runtime_result(q, result, int((time.time() - started) * 1000))
    except Exception as exc:
        logger.exception("teammate lookup failed")
        Query.objects.filter(id=q.id).update(success=False, error=str(exc),
                                             duration_ms=int((time.time() - started) * 1000))
    q.refresh_from_db()
    tools = ", ".join(sorted({tc.tool_name for tc in q.tool_calls.all()})) or "no tools"
    if q.success:
        text = f'lookup "{request_text}" ({tools}): {q.summary or "(no answer text)"}'
    else:
        text = f'lookup "{request_text}" failed: {q.error}'
    memory.add(session, TeammateLogEntry.KIND_LOOKUP, f"run #{q.id}: {text}",
               {"query_id": q.id, "success": q.success, "tools": tools})
    return q


# ---------------------------------------------------------------------------
# A turn
# ---------------------------------------------------------------------------

def _turn_summary(out: dict, confidence: int) -> str:
    parts = [f"reasoning: {out.get('reasoning', '')}"]
    if out.get("lookup"):
        parts.append(f"lookup: {(out['lookup'] or {}).get('request', '')}")
    parts.append(f"decision: {out.get('decision', 'quiet')}, confidence {confidence}")
    b = out.get("banner")
    if isinstance(b, dict) and b.get("text"):
        parts.append(f"proposed banner: {b.get('text')}")
    return " | ".join(parts)


def run_turn(session: TeammateSession, llm, *, tool_list: str, now_text: str,
             run: Query | None = None) -> TurnResult:
    """Ask the model what to do, then apply it. Raises ModelUnavailable.

    `run` is the agent's own lookup that just finished (a follow-up turn); a
    technical banner can only report that run.
    """
    system = prompts.build_turn_system(tool_list, session.goal_text)
    context = memory.build_context(session, now_text)
    if memory.needs_compaction(system, context):
        if memory.compact(session, llm):
            context = memory.build_context(session, now_text)

    raw = _call(llm, system=system, user=context, max_tokens=config.TURN_MAX_TOKENS)
    try:
        out = parse_output(raw)
    except (ValueError, json.JSONDecodeError) as exc:
        memory.add(session, TeammateLogEntry.KIND_TURN,
                   f"unreadable reply ({exc}); stayed quiet", {"raw": raw, "error": str(exc)})
        return TurnResult(output={})

    confidence = _confidence(out.get("confidence"))
    memory.add(session, TeammateLogEntry.KIND_TURN, _turn_summary(out, confidence),
               {"output": out, "raw": raw, "confidence": confidence,
                "run_query_id": run.id if run else None})

    result = TurnResult(output=out)
    ended = TeammateSession.objects.filter(id=session.id, ended_at__isnull=False).exists()

    if out.get("decision") == "send" and ended:
        result.blocked_reason = "session ended during the turn"
        memory.add(session, TeammateLogEntry.KIND_BLOCKED, "banner held back: session ended during the turn",
                   {"banner": out.get("banner"), "confidence": confidence})
    elif out.get("decision") == "send":
        reason = block_reason(session, out.get("banner"), confidence,
                              repeat_of=out.get("repeat_of_dismissed"), run=run)
        if reason:
            result.blocked_reason = reason
            memory.add(session, TeammateLogEntry.KIND_BLOCKED, f"banner held back: {reason}",
                       {"banner": out.get("banner"), "confidence": confidence, "reason": reason,
                        "run_query_id": run.id if run else None})
        else:
            btype = (out["banner"].get("type") or TeammateBanner.TYPE_TECHNICAL)
            result.banner = show_banner(session, out["banner"], confidence,
                                        run=run if btype == TeammateBanner.TYPE_TECHNICAL else None)

    lookup = out.get("lookup")
    if not ended and isinstance(lookup, dict) and str(lookup.get("request", "")).strip():
        if lookups_left(session) <= 0:
            memory.add(session, TeammateLogEntry.KIND_BLOCKED,
                       f"lookup held back: session cap of {config.MAX_LOOKUPS_PER_SESSION} runs reached",
                       {"lookup": lookup})
        else:
            # The loop runs it (in the background).
            result.lookup_request = str(lookup["request"]).strip()
            result.lookup_why = str(lookup.get("why", "") or "").strip()
    return result


# ---------------------------------------------------------------------------
# End-of-session impact review (Micah, Nov 25)
# ---------------------------------------------------------------------------

REVIEW_ENTRY_CHARS = 600
IMPACT_LEVELS = {"none", "some", "big"}


def _review_log_text(session: TeammateSession) -> str:
    """The whole session log for the reviewer, shrunk to fit if needed."""
    kinds = [TeammateLogEntry.KIND_EVENTS, TeammateLogEntry.KIND_CHAT, TeammateLogEntry.KIND_BANNER,
             TeammateLogEntry.KIND_REACTION, TeammateLogEntry.KIND_LOOKUP, TeammateLogEntry.KIND_HEARTBEAT,
             TeammateLogEntry.KIND_DOC, TeammateLogEntry.KIND_OPEN]
    entries = list(session.log.filter(kind__in=kinds).order_by("id"))
    budget = int(config.CONTEXT_WINDOW_TOKENS * config.COMPACT_AT_FRACTION * config.CHARS_PER_TOKEN)
    for per_entry, skip_heartbeats in ((REVIEW_ENTRY_CHARS, False), (250, True), (120, True)):
        lines = []
        for e in entries:
            if skip_heartbeats and e.kind == TeammateLogEntry.KIND_HEARTBEAT:
                continue
            text = " ".join(e.text.split())
            if len(text) > per_entry:
                text = text[: per_entry - 1] + "…"
            lines.append(f"[{timezone.localtime(e.created_at):%H:%M:%S}] {e.kind.upper()}: {text}")
        out = "\n".join(lines)
        if len(out) <= budget:
            return out
    return out[-budget:]


def review_impact(session: TeammateSession, llm) -> int:
    """Rate every banner of an ended session. Returns how many were rated.

    Raises ModelUnavailable if the model can't be reached (the loop retries).
    """
    banners = list(session.banners.order_by("id").prefetch_related("reactions__user"))
    if not banners:
        return 0
    listing = []
    for b in banners:
        reacts = ", ".join(f"{r.user.username} {r.get_action_display()} at "
                           f"{timezone.localtime(r.created_at):%H:%M:%S}" for r in b.reactions.all()) or "no clicks"
        listing.append(f"- #{b.id} at {timezone.localtime(b.created_at):%H:%M:%S} "
                       f"[{b.banner_type}{'/' + b.leadership_kind if b.leadership_kind else ''}]"
                       f"{f' (run #{b.query_id})' if b.query_id else ''}: \"{b.text}\" ({reacts})")
    from researcher.models import TeamDoc
    doc = TeamDoc.objects.filter(session=session).first()
    doc_text = (doc.text.strip() if doc else "") or "(empty)"
    user = ("=== TEAM GOAL ===\n" + (session.goal_text.strip() or "(none)")
            + "\n\n=== BANNERS ===\n" + "\n".join(listing)
            + "\n\n=== TEAM FINAL RESULTS DOC (at the end) ===\n" + doc_text[:6000]
            + "\n\n=== SESSION LOG ===\n" + _review_log_text(session))
    raw = _call(llm, system=prompts.REVIEW_SYSTEM_PROMPT, user=user, max_tokens=config.TURN_MAX_TOKENS)
    try:
        data = parse_output(raw)
    except (ValueError, json.JSONDecodeError) as exc:
        memory.add(session, TeammateLogEntry.KIND_REVIEW, f"impact review unreadable ({exc})", {"raw": raw})
        raise ModelUnavailable(f"unreadable review: {exc}")
    by_id = {b.id: b for b in banners}
    rated = 0
    now = timezone.now()
    for item in data.get("banners") or []:
        if not isinstance(item, dict):
            continue
        try:
            b = by_id.get(int(item.get("banner_id")))
        except (TypeError, ValueError):
            continue
        if b is None:
            continue
        impact = str(item.get("impact", "")).strip().lower()
        b.llm_acted_on = item.get("acted_on") if isinstance(item.get("acted_on"), bool) else None
        b.llm_impact = impact if impact in IMPACT_LEVELS else ""
        b.llm_acted_on_reason = str(item.get("why", ""))[:2000]
        b.llm_judged_at = now
        b.save(update_fields=["llm_acted_on", "llm_impact", "llm_acted_on_reason", "llm_judged_at"])
        rated += 1
    memory.add(session, TeammateLogEntry.KIND_REVIEW,
               f"impact review rated {rated} of {len(banners)} banners", {"output": data, "raw": raw})
    return rated
