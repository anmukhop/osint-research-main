"""The AI teammate's event loop (taaf-agent-design.md, "Loop"; Dec 3 rework).

`tick()` is called about once a second by `manage.py run_teammate`. For each
active Context ON session it:
  1. right after the agent's own lookup finishes, runs a follow-up turn that
     may banner the result (no gate: the gate only starts runs; Micah, Dec 7);
  2. otherwise, every BATCH_SECONDS (30 s), logs the new activity and checks
     the event gate (events.gate); only if it passes does the agent get a
     turn, in which it may ask for a lookup.
Context OFF sessions get no loop at all. There are no idle heartbeat turns
and no side chat any more.

If the model is down the agent goes silent, the platform keeps working, and
the gap is logged once when it starts and once when it ends.

Lookups the agent asks for run in a background thread, one at a time per
session, so the loop keeps answering chat meanwhile (in the Nov 24 test a
chat reply waited ~35 s behind a lookup). When one finishes, a follow-up
turn is owed so the agent can decide whether the result helps.
"""

import logging
import threading
from datetime import datetime

from django.db import close_old_connections, connection
from django.utils import timezone

from researcher.models import TeammateLogEntry, TeammateSession

from . import agent, config, events, memory

logger = logging.getLogger(__name__)

_TOOL_LIST: str | None = None

# session id -> running lookup thread (this process only).
_LOOKUPS: dict[int, threading.Thread] = {}
# session id -> query id of the lookup that just finished (set by the worker).
_DONE: dict[int, int] = {}
# session id -> running rolling-summary thread.
_SUMMARIES: dict[int, threading.Thread] = {}


def _summary_worker(session_id: int, llm) -> None:
    close_old_connections()
    try:
        memory.write_rolling_summary(session_id, llm)
    except Exception:
        logger.exception("rolling summary thread failed")
    finally:
        connection.close()


def _maybe_start_summary(session: TeammateSession, llm, now: datetime, inline: bool = False) -> None:
    """Every SUMMARY_EVERY_SECONDS (once there's activity), refresh the rolling summary."""
    t = _SUMMARIES.get(session.id)
    if t is not None and t.is_alive():
        return
    _SUMMARIES.pop(session.id, None)
    last = session.rolling_summary_at or session.started_at
    if (now - last).total_seconds() < config.SUMMARY_EVERY_SECONDS:
        return
    if not session.log.filter(kind=TeammateLogEntry.KIND_EVENTS).exists():
        return
    if inline:
        memory.write_rolling_summary(session.id, llm)
        return
    t = threading.Thread(target=_summary_worker, args=(session.id, llm),
                         name=f"teammate-summary-{session.id}", daemon=True)
    _SUMMARIES[session.id] = t
    t.start()


def tool_list() -> str:
    """The tools the AI's own runs may use: the live allowlisted tools minus
    the ones that contact the target (passive only). Read from the running
    MCP runtime (the registry file lists tools nobody can call, e.g. Domain
    Research Suite, and older Shodan names), falling back to the registry."""
    global _TOOL_LIST
    if _TOOL_LIST is None:
        from researcher.services.mcp_client import AGENT_ALLOWED_TOOLS
        blocked = agent.excluded_tools()
        lines = []
        try:
            from researcher.services.mcp_runtime import get_runtime
            rt = get_runtime()
            if rt.wait_ready(timeout=60.0) and rt._client is not None:
                for t in rt._client.get_tools_for_claude():
                    if t["name"] not in blocked:
                        desc = " ".join(str(t.get("description", "")).split())[:200]
                        lines.append(f"  - {t['name']}: {desc}")
        except Exception:
            logger.exception("teammate: could not read live tools; using the registry")
        if not lines:
            from researcher.services.tool_registry import TOOLS
            lines = [f"  - {n}: {TOOLS[n]['description']}" for n in sorted(AGENT_ALLOWED_TOOLS)
                     if n in TOOLS and n not in blocked]
        _TOOL_LIST = "\n".join(lines)
    return _TOOL_LIST


def _since(dt: datetime | None, now: datetime) -> float:
    return float("inf") if dt is None else (now - dt).total_seconds()


def _model_down(session: TeammateSession, exc: Exception, now: datetime) -> None:
    if session.model_down_since is None:
        session.model_down_since = now
        session.save(update_fields=["model_down_since"])
        memory.add(session, TeammateLogEntry.KIND_GAP, f"model unavailable, agent silent: {exc}",
                   {"error": str(exc)})
    logger.warning("teammate session %s: model unavailable: %s", session.id, exc)


def _model_back(session: TeammateSession, now: datetime) -> None:
    if session.model_down_since is not None:
        secs = int((now - session.model_down_since).total_seconds())
        memory.add(session, TeammateLogEntry.KIND_GAP, f"model back after {secs} s",
                   {"gap_seconds": secs, "since": session.model_down_since.isoformat()})
        session.model_down_since = None
        session.save(update_fields=["model_down_since"])


def _lookup_worker(session_id: int, request_text: str, why: str, runner) -> None:
    close_old_connections()
    try:
        session = TeammateSession.objects.get(id=session_id)
        q = agent.run_lookup(session, request_text, runner, why=why)
        _DONE[session_id] = q.id
    except Exception:
        logger.exception("teammate lookup thread failed")
    finally:
        connection.close()


def _service_lookups(session: TeammateSession, lookup_runner=None, inline: bool = False) -> None:
    """Collect a finished lookup (owe a follow-up turn about it) and start the
    next queued one. Queue entries are {"request", "why"}."""
    state = dict(session.cursor_state or {})
    queue = list(state.get("lookup_queue", []))
    changed = False
    thread = _LOOKUPS.get(session.id)
    if thread is not None and not thread.is_alive():
        _LOOKUPS.pop(session.id, None)
        done = _DONE.pop(session.id, None)
        if done:
            state["followup_run"] = done
        changed = True
    while queue and (inline or session.id not in _LOOKUPS):
        item = queue.pop(0)
        if isinstance(item, str):
            item = {"request": item, "why": ""}
        changed = True
        if inline:
            q = agent.run_lookup(session, item["request"], lookup_runner, why=item.get("why", ""))
            state["followup_run"] = q.id
        else:
            # Create the lookup's query session here, in the loop's thread, so
            # the worker never writes to this session row (no lost updates).
            agent._osint_session(session)
            state["osint_session_id"] = session.cursor_state.get("osint_session_id")
            t = threading.Thread(target=_lookup_worker,
                                 args=(session.id, item["request"], item.get("why", ""), lookup_runner),
                                 name=f"teammate-lookup-{session.id}", daemon=True)
            _LOOKUPS[session.id] = t
            t.start()
    if changed:
        state["lookup_queue"] = queue
        session.cursor_state = state
        session.save(update_fields=["cursor_state"])


def _lookup_busy(session: TeammateSession) -> bool:
    t = _LOOKUPS.get(session.id)
    return bool((t is not None and t.is_alive()) or (session.cursor_state or {}).get("lookup_queue"))


def tick_session(session: TeammateSession, llm, now: datetime | None = None,
                 lookup_runner=None, inline_lookups: bool = False) -> str:
    """One check for one Context ON session. Returns what it did (for tests and logs).

    inline_lookups runs lookups in this thread (tests); otherwise they run in
    the background.
    """
    from researcher.models import Query

    now = now or timezone.now()
    if not session.context_on:
        return "off"
    _service_lookups(session, lookup_runner, inline_lookups)
    _maybe_start_summary(session, llm, now, inline=inline_lookups)

    state = dict(session.cursor_state or {})

    # 1. Follow-up turn about the agent's own run that just finished.
    run_id = state.pop("followup_run", None)
    if run_id:
        session.cursor_state = state
        session.save(update_fields=["cursor_state"])
        run = Query.objects.filter(id=run_id).first()
        now_text = (f"It is now {timezone.localtime(now):%H:%M:%S}. Your lookup (run #{run_id}) is at the end "
                    "of the running log. Decide whether it helps the team enough to tell them.")
        try:
            agent.run_turn(session, llm, tool_list=tool_list(), now_text=now_text, run=run)
            _model_back(session, now)
        except agent.ModelUnavailable as exc:
            _model_down(session, exc, now)
            return "model_down"
        return "followup"

    # 2. Every BATCH_SECONDS: log new activity, check the gate.
    if _since(session.last_turn_at, now) < config.BATCH_SECONDS:
        return "waiting"
    activity = events.collect(session)
    cursor = dict(activity.new_cursor)
    cursor["lookup_queue"] = list(state.get("lookup_queue", []))
    session.cursor_state = cursor
    session.last_turn_at = now
    session.save(update_fields=["cursor_state", "last_turn_at"])
    if not activity.empty:
        memory.add(session, TeammateLogEntry.KIND_EVENTS, "\n".join(activity.lines),
                   {"items": activity.items})

    g = events.gate(session, now)
    if activity.empty and not g.passed:
        return "idle"
    memory.add(session, TeammateLogEntry.KIND_GATE, g.describe(),
               {"passed": g.passed, "events": g.events, "per_member": g.per_member,
                "team_queries": g.team_queries, "reasons": g.reasons})
    if not g.passed:
        return "gate_closed"
    if _lookup_busy(session):
        return "lookup_running"
    if agent.lookups_left(session) <= 0 and not config.LEADERSHIP_ENABLED:
        return "lookup_cap"
    if config.DEFER_WHILE_PARTICIPANT_QUERY_RUNS and events.participant_query_running(session, now):
        return "deferred"

    now_text = (f"It is now {timezone.localtime(now):%H:%M:%S}. The team is active (the EVENTS entry at the "
                "end of the running log is new). Decide whether to run a lookup that would help them.")
    try:
        result = agent.run_turn(session, llm, tool_list=tool_list(), now_text=now_text)
        _model_back(session, now)
    except agent.ModelUnavailable as exc:
        _model_down(session, exc, now)
        return "model_down"
    if result.lookup_request:
        state = dict(session.cursor_state or {})
        state["lookup_queue"] = list(state.get("lookup_queue", [])) + [
            {"request": result.lookup_request, "why": result.lookup_why}]
        session.cursor_state = state
        session.save(update_fields=["cursor_state"])
        _service_lookups(session, lookup_runner, inline_lookups)
    return "batch"


REVIEW_MAX_ATTEMPTS = 5


def review_ended(session: TeammateSession, llm) -> str:
    """Run the end-of-session impact review once (retrying a few times)."""
    now = timezone.now()
    try:
        agent.review_impact(session, llm)
    except agent.ModelUnavailable as exc:
        state = dict(session.cursor_state or {})
        state["review_attempts"] = state.get("review_attempts", 0) + 1
        session.cursor_state = state
        if state["review_attempts"] < REVIEW_MAX_ATTEMPTS:
            session.save(update_fields=["cursor_state"])
            return "review_retry"
        memory.add(session, TeammateLogEntry.KIND_REVIEW,
                   f"impact review gave up after {REVIEW_MAX_ATTEMPTS} tries: {exc}")
    session.impact_reviewed_at = now
    session.save(update_fields=["cursor_state", "impact_reviewed_at"])
    return "reviewed"


def tick(llm, lookup_runner=None) -> dict[int, str]:
    """One pass over all active sessions (one team at a time), then any
    ended session still waiting for its impact review."""
    results = {}
    for session in TeammateSession.objects.filter(ended_at__isnull=True,
                                                  condition=TeammateSession.CONDITION_ON).select_related("team"):
        try:
            results[session.id] = tick_session(session, llm, lookup_runner=lookup_runner)
        except Exception:
            logger.exception("teammate tick failed for session %s", session.id)
            results[session.id] = "error"
    for session in TeammateSession.objects.filter(ended_at__isnull=False, impact_reviewed_at__isnull=True,
                                                  condition=TeammateSession.CONDITION_ON):
        if session.id in _LOOKUPS and _LOOKUPS[session.id].is_alive():
            continue  # let its last lookup finish first
        try:
            results[session.id] = review_ended(session, llm)
        except Exception:
            logger.exception("impact review failed for session %s", session.id)
            results[session.id] = "error"
    return results
