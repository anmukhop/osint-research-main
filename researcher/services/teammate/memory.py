"""The AI teammate's context log, Claude Code style (taaf-agent-design.md).

1. Fixed top: frozen instructions + Team Goal (prompts.py). Never summarized.
2. Running log: TeammateLogEntry rows after `summary_through_id`.
3. Compaction at ~70% of the context window: the older half of the running
   log becomes a summary (kept on the session); recent turns stay verbatim.

The full log is never deleted, only folded out of the prompt.
"""

import json
import logging

from django.utils import timezone

from researcher.models import TeammateBanner, TeammateLogEntry, TeammateSession

from . import config, prompts

logger = logging.getLogger(__name__)

# Entry kinds the agent reads back. GAP/CONTROL entries are for researchers.
PROMPT_KINDS = {
    TeammateLogEntry.KIND_EVENTS, TeammateLogEntry.KIND_HEARTBEAT,
    TeammateLogEntry.KIND_TURN, TeammateLogEntry.KIND_LOOKUP,
    TeammateLogEntry.KIND_BANNER, TeammateLogEntry.KIND_BLOCKED,
    TeammateLogEntry.KIND_REACTION, TeammateLogEntry.KIND_CHAT,
}


def add(session: TeammateSession, kind: str, text: str = "", data: dict | None = None) -> TeammateLogEntry:
    return TeammateLogEntry.objects.create(session=session, kind=kind, text=text, data=data or {})


def _render_entry(e: TeammateLogEntry) -> str:
    text = e.text
    if e.kind == TeammateLogEntry.KIND_BLOCKED:
        # Never tell the agent why (threshold, 2-minute limit...), or it learns
        # to aim for the cutoff (Nov 24 test: every banner at exactly 90).
        text = "your proposed banner was not shown"
    return f"[{timezone.localtime(e.created_at):%H:%M:%S}] {e.kind.upper()}: {text}"


def recent_entries(session: TeammateSession) -> list[TeammateLogEntry]:
    return list(session.log.filter(id__gt=session.summary_through_id, kind__in=PROMPT_KINDS).order_by("id"))


def banners_text(session: TeammateSession) -> str:
    rows = []
    for b in session.banners.order_by("id").prefetch_related("reactions__user"):
        reacts = ", ".join(f"{r.user.username} {r.get_action_display()}" for r in b.reactions.all()) or "no reactions yet"
        state = "replaced" if b.replaced_at else "on screen"
        rows.append(f"- #{b.id}{f' (run #{b.query_id})' if b.query_id else ''}: "
                    f"\"{b.text}\" ({state}; {reacts})")
    return "\n".join(rows) or "(none yet)"


def build_context(session: TeammateSession, current: str) -> str:
    """The user message for a turn: summary + running log + current input."""
    parts = []
    if session.summary:
        parts.append("=== SUMMARY OF EARLIER LOG ===\n" + session.summary)
    log_lines = [_render_entry(e) for e in recent_entries(session)]
    parts.append("=== RUNNING LOG ===\n" + ("\n".join(log_lines) or "(nothing yet)"))
    parts.append(f"=== YOUR RUNS ===\n{session.lookups.count()} of {config.MAX_LOOKUPS_PER_SESSION} "
                 "lookups used this session.")
    parts.append("=== YOUR BANNERS SO FAR ===\n" + banners_text(session))
    parts.append("=== NOW ===\n" + current)
    return "\n\n".join(parts)


def write_rolling_summary(session_id: int, llm) -> bool:
    """Summarize the whole session so far for the query agent (background thread).

    Writes only the rolling_summary fields (queryset update), so it can't
    overwrite anything the loop saves meanwhile.
    """
    session = TeammateSession.objects.get(id=session_id)
    body = []
    if session.summary:
        body.append("EARLIER SUMMARY:\n" + session.summary)
    body.append("BANNERS:\n" + banners_text(session))
    body.append("LOG:\n" + "\n".join(_render_entry(e) for e in recent_entries(session)))
    try:
        resp = llm.create(
            tier=config.LLM_TIER,
            max_tokens=config.COMPACTION_MAX_TOKENS,
            system=prompts.COMPACTION_SYSTEM_PROMPT,
            messages=[{"role": "user", "content": "\n\n".join(body)}],
        )
    except Exception as exc:
        logger.warning("rolling summary failed: %s", exc)
        return False
    text = "".join(b.text for b in resp.content if getattr(b, "type", "") == "text").strip()
    if not text:
        return False
    TeammateSession.objects.filter(id=session_id).update(rolling_summary=text, rolling_summary_at=timezone.now())
    return True


def estimate_tokens(*texts: str) -> int:
    return sum(len(t) for t in texts) // config.CHARS_PER_TOKEN


def needs_compaction(system: str, context: str) -> bool:
    limit = config.CONTEXT_WINDOW_TOKENS * config.COMPACT_AT_FRACTION
    return estimate_tokens(system, context) >= limit


def compact(session: TeammateSession, llm) -> bool:
    """Fold the older half of the running log into the summary.

    Returns True if it compacted. On model failure, leaves the log as is.
    """
    entries = recent_entries(session)
    if len(entries) < 4:
        return False
    older = entries[: len(entries) // 2]
    body = []
    if session.summary:
        body.append("PREVIOUS SUMMARY:\n" + session.summary)
    body.append("BANNERS:\n" + banners_text(session))
    body.append("OLDER LOG TO SUMMARIZE:\n" + "\n".join(_render_entry(e) for e in older))
    try:
        resp = llm.create(
            tier=config.LLM_TIER,
            max_tokens=config.COMPACTION_MAX_TOKENS,
            system=prompts.COMPACTION_SYSTEM_PROMPT,
            messages=[{"role": "user", "content": "\n\n".join(body)}],
        )
    except Exception as exc:
        logger.warning("teammate compaction failed: %s", exc)
        add(session, TeammateLogEntry.KIND_GAP, f"compaction failed: {exc}")
        return False
    summary = "".join(b.text for b in resp.content if getattr(b, "type", "") == "text").strip()
    if not summary:
        return False
    session.summary = summary
    session.summary_through_id = older[-1].id
    session.save(update_fields=["summary", "summary_through_id"])
    add(session, TeammateLogEntry.KIND_COMPACTION,
        f"summarized log entries {older[0].id}-{older[-1].id}",
        {"from_id": older[0].id, "to_id": older[-1].id, "summary": summary})
    return True


SKILL_PROMPTS = (
    "What are my teammates doing?",
    "Where should I work next?",
    "Summarize what the team has found so far.",
    "Add my findings to the doc",
)
# The "Add to doc" skill button (Anirban, Dec 10; Micah, Dec 11): shows people
# the agent can write findings into the Team workspace for them.
ADD_MY_FINDINGS_PROMPT = SKILL_PROMPTS[3]


def shared_context_for_team(team, user=None) -> str | None:
    """What the middle agent reads before answering (Dec 3: one merged agent).

    Context ON (or no study session running, Micah Dec 7): the Team Goal, the
    AI teammate's rolling summary, the team's latest activity, and what is in
    the Team workspace doc, so it can answer the skill buttons ("What are
    my teammates doing?") and help write the report.
    Context OFF: None. The agent answers each question without team context.
    """
    from researcher.models import TeamDoc
    from . import events

    session = TeammateSession.objects.filter(team=team, ended_at__isnull=True).order_by("-started_at").first()
    if session is not None and not session.context_on:
        return None
    goal = (session.goal_text if session else team.goal_text).strip() or "(no Team Goal entered)"
    if session is not None:
        since = session.started_at
        summary = (session.rolling_summary.strip() or session.summary.strip()
                   or "(no summary yet: the AI teammate writes one every few minutes)")
        doc = TeamDoc.objects.filter(session=session).first()
    else:
        since = timezone.now() - timezone.timedelta(hours=3)
        summary = "(no study session running: no summary)"
        doc = TeamDoc.objects.filter(team=team, session__isnull=True).first()
    activity = events.recent_activity_lines(team, since, include_browsing=session is not None)
    who = f"You are answering {user.username}. " if user is not None else ""
    doc_text = (doc.text.strip() if doc else "") or "(empty)"
    if len(doc_text) > 4000:
        doc_text = doc_text[:4000] + "\n…(cut)"
    return (
        "You are also the team's AI teammate: you know what the whole two-person team is doing. "
        f"{who}Use this context when it helps (e.g. 'what are my teammates doing', 'where should I work next', "
        "'summarize what the team has found', or writing up findings); otherwise just answer the question. "
        "Talk about teammates by name only to describe what they did; never tell one person what to do. "
        "If asked to add or write something to the team doc, use the add_to_team_doc tool (short: 1-3 lines).\n"
        f"If the question is exactly '{ADD_MY_FINDINGS_PROMPT}', call add_to_team_doc once with 1-3 lines of what "
        "the person you are answering found (this conversation, and their own searches, agent answers and pages in "
        "the activity below) "
        "that is not already in the doc; put it under a matching heading if there is one. If they have found "
        "nothing new, add nothing and say so in one sentence. Then reply in one sentence saying what you added.\n"
        f"=== TEAM GOAL (the CTF document the team is working on) ===\n{goal}\n"
        f"=== AI TEAMMATE'S SUMMARY OF THE SESSION SO FAR ===\n{summary}\n"
        "=== TEAM'S LATEST ACTIVITY (oldest first) ===\n" + ("\n".join(activity) or "(nothing yet)") + "\n"
        f"=== TEAM WORKSPACE DOC (as it is now) ===\n{doc_text}"
    )


def dumps(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, default=str)
