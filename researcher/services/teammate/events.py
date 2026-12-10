"""Collect new participant activity, and the event gate (Dec 3 changes, #81).

Two event types only (Anirban, Dec 3): browser-extension events, and "chat":
each teammate's questions to the middle agent (Micah, Dec 7). The agent also
reads short summaries of those answers and the banner clicks, but those are
not events for the gate. Sources are read by id cursors stored on the
session, so a turn that runs long simply folds everything that arrived
meanwhile into the next batch (no queue).
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from django.utils import timezone

from researcher.models import (
    BrowsingEvent,
    Query,
    TeammateBannerReaction,
    TeammateChatMessage,
    TeammateSession,
    TeamMembership,
)

from . import config

RESULT_SUMMARY_CHARS = 400


@dataclass
class Activity:
    lines: list[str] = field(default_factory=list)   # what the agent reads
    items: list[dict] = field(default_factory=list)  # structured copy for the log
    new_cursor: dict = field(default_factory=dict)

    @property
    def empty(self) -> bool:
        return not self.lines


def _ts(dt: datetime) -> str:
    return timezone.localtime(dt).strftime("%H:%M:%S")


def _short(text: str | None, n: int) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= n else text[: n - 1] + "…"


def _name(user) -> str:
    return user.username if user else "anonymous"


def collect(session: TeammateSession) -> Activity:
    """Everything new since the session's cursors. Does not save the cursor."""
    cur = dict(session.cursor_state or {})
    team = session.team
    since = session.started_at
    act = Activity()
    rows: list[tuple[datetime, str, dict]] = []

    # Browser visits and searches.
    last = cur.get("browsing", 0)
    for e in (BrowsingEvent.objects
              .filter(team=team, id__gt=last, created_at__gte=since)
              .select_related("user").order_by("id")):
        who = _name(e.user)
        if e.event_type == BrowsingEvent.EVENT_SEARCH and e.search_query:
            line = f'{who} searched "{_short(e.search_query, 200)}" on {e.site_name}'
        else:
            parts = [p for p in (e.page_title, e.top_heading) if p]
            title = " | ".join(_short(p, 150) for p in parts)
            line = f"{who} visited {_short(e.url, 300)}" + (f' ("{title}")' if title else "")
        rows.append((e.created_at, line, {"source": "browsing", "id": e.id}))
        last = e.id
    cur["browsing"] = last

    # Participant queries to the query agent (not the teammate's own lookups).
    last = cur.get("query", 0)
    pending = list(cur.get("pending_queries", []))
    for q in (Query.objects
              .filter(team=team, id__gt=last, created_at__gte=since,
                      teammate_session__isnull=True, user__isnull=False)
              .select_related("user").order_by("id")):
        rows.append((q.created_at,
                     f'{_name(q.user)} asked the query agent: "{_short(q.user_query, 300)}"',
                     {"source": "query", "id": q.id}))
        pending.append(q.id)
        last = q.id
    cur["query"] = last

    # Results for queries asked earlier (a query is done once duration_ms is set).
    still_pending = []
    if pending:
        done = {q.id: q for q in Query.objects.filter(id__in=pending).select_related("user")}
        for qid in pending:
            q = done.get(qid)
            if q is None:
                continue
            if q.duration_ms is None:
                still_pending.append(qid)
                continue
            if q.success:
                summary = _short(q.summary, RESULT_SUMMARY_CHARS) or "(no answer text)"
                tools = ", ".join(sorted({tc.tool_name for tc in q.tool_calls.all()})) or "no tools"
                line = f'Query agent answered {_name(q.user)} ({tools}): {summary}'
            else:
                line = f'Query agent failed for {_name(q.user)}: {_short(q.error, 200)}'
            done_at = q.created_at + timedelta(milliseconds=q.duration_ms or 0)
            rows.append((done_at, line, {"source": "query_result", "id": q.id}))
    cur["pending_queries"] = still_pending

    # Clicks on banners (Open / Add to doc / Dismiss).
    last = cur.get("reaction", 0)
    for r in (TeammateBannerReaction.objects
              .filter(banner__session=session, id__gt=last)
              .select_related("user").order_by("id")):
        verb = {TeammateBannerReaction.ACTION_DISMISS: "dismissed",
                TeammateBannerReaction.ACTION_OPEN: "opened the run of",
                TeammateBannerReaction.ACTION_ADD_TO_DOC: "added to the team doc the run of",
                }.get(r.action, "accepted")
        rows.append((r.created_at, f"{_name(r.user)} {verb} banner #{r.banner_id}",
                     {"source": "reaction", "id": r.id}))
        last = r.id
    cur["reaction"] = last

    rows.sort(key=lambda r: r[0])
    act.lines = [f"[{_ts(t)}] {line}" for t, line, _ in rows]
    act.items = [item for _, _, item in rows]
    act.new_cursor = cur
    return act


@dataclass
class Gate:
    passed: bool
    events: int
    per_member: dict
    team_queries: int
    reasons: list[str]

    def describe(self) -> str:
        who = ", ".join(f"{u} {n}" for u, n in self.per_member.items()) or "no members"
        state = "passed" if self.passed else "not met (" + "; ".join(self.reasons) + ")"
        return (f"gate {state}: {self.events} events this session; in the last "
                f"{config.GATE_WINDOW_SECONDS} s: {who}; {self.team_queries} team queries this session")


def gate(session: TeammateSession, now: datetime | None = None) -> Gate:
    """Anirban's event-count gate (Dec 3), as Micah worded it (Dec 7, #91).

    Events = browser-extension events + teammates' questions to the middle
    agent. All must hold: at least GATE_MIN_EVENTS events since the session
    started; at least one event from each teammate in the last
    GATE_WINDOW_SECONDS; and at least GATE_MIN_TEAM_QUERIES team questions
    since the session started.
    """
    now = now or timezone.now()
    team = session.team
    since = max(session.started_at, now - timedelta(seconds=config.GATE_WINDOW_SECONDS))
    members = list(TeamMembership.objects.filter(team=team).select_related("user").order_by("user__username"))

    def _events(start):
        browse = BrowsingEvent.objects.filter(team=team, created_at__gte=start, created_at__lte=now)
        asked = Query.objects.filter(team=team, created_at__gte=start, created_at__lte=now,
                                     teammate_session__isnull=True, user__isnull=False)
        return browse, asked

    browse_all, asked_all = _events(session.started_at)
    events_total = browse_all.count() + asked_all.count()
    browse, asked = _events(since)
    per_member = {}
    for m in members:
        per_member[m.user.username] = (browse.filter(user=m.user).count() + asked.filter(user=m.user).count())
    team_queries = Query.objects.filter(team=team, created_at__gte=session.started_at, created_at__lte=now,
                                        teammate_session__isnull=True, user__isnull=False).count()
    reasons = []
    if events_total < config.GATE_MIN_EVENTS:
        reasons.append(f"fewer than {config.GATE_MIN_EVENTS} events")
    if config.GATE_EACH_MEMBER and (not per_member or min(per_member.values()) < 1):
        quiet = [u for u, n in per_member.items() if n < 1]
        reasons.append("no events in the last %d s from " % config.GATE_WINDOW_SECONDS
                       + (", ".join(quiet) or "anyone"))
    if team_queries < config.GATE_MIN_TEAM_QUERIES:
        reasons.append(f"fewer than {config.GATE_MIN_TEAM_QUERIES} team queries")
    return Gate(passed=not reasons, events=events_total, per_member=per_member,
                team_queries=team_queries, reasons=reasons)


def recent_activity_lines(team, since: datetime, limit: int = 40, include_browsing: bool = True) -> list[str]:
    """The team's latest activity as plain lines, for the middle agent's
    context in Context ON (so 'What are my teammates doing?' can be answered
    from what just happened, not only the 5-minute summary)."""
    rows: list[tuple[datetime, str]] = []
    if include_browsing:
        for e in (BrowsingEvent.objects.filter(team=team, created_at__gte=since)
                  .select_related("user").order_by("-id")[:limit]):
            who = _name(e.user)
            if e.event_type == BrowsingEvent.EVENT_SEARCH and e.search_query:
                rows.append((e.created_at, f'{who} searched "{_short(e.search_query, 150)}" on {e.site_name}'))
            else:
                title = _short(e.page_title or e.top_heading, 100)
                rows.append((e.created_at, f"{who} visited {_short(e.url, 200)}" + (f' ("{title}")' if title else "")))
    for q in (Query.objects.filter(team=team, created_at__gte=since, user__isnull=False)
              .select_related("user").order_by("-id")[:limit]):
        line = f'{_name(q.user)} asked the agent: "{_short(q.user_query, 200)}"'
        if q.summary:
            line += f" -> {_short(q.summary, 200)}"
        rows.append((q.created_at, line))
    for q in (Query.objects.filter(team=team, created_at__gte=since, teammate_session__isnull=False,
                                   teammate_banners__isnull=False)
              .distinct().order_by("-id")[:limit]):
        rows.append((q.created_at, f'AI teammate ran "{_short(q.user_query, 150)}" -> {_short(q.summary, 200)}'))
    rows.sort(key=lambda r: r[0])
    return [f"[{_ts(t)}] {line}" for t, line in rows[-limit:]]


def idle_report(session: TeammateSession, now: datetime | None = None) -> str:
    """'no activity from X for N min' per team member, for heartbeat turns."""
    now = now or timezone.now()
    team = session.team
    lines = []
    for m in TeamMembership.objects.filter(team=team).select_related("user"):
        u = m.user
        stamps = [
            BrowsingEvent.objects.filter(team=team, user=u, created_at__gte=session.started_at)
            .order_by("-created_at").values_list("created_at", flat=True).first(),
            Query.objects.filter(team=team, user=u, created_at__gte=session.started_at)
            .order_by("-created_at").values_list("created_at", flat=True).first(),
            TeammateChatMessage.objects.filter(session=session, user=u)
            .order_by("-created_at").values_list("created_at", flat=True).first(),
            TeammateBannerReaction.objects.filter(banner__session=session, user=u)
            .order_by("-created_at").values_list("created_at", flat=True).first(),
        ]
        stamps = [s for s in stamps if s]
        if not stamps:
            lines.append(f"no activity from {u.username} since the session started "
                         f"({_minutes(now - session.started_at)})")
        else:
            lines.append(f"no activity from {u.username} for {_minutes(now - max(stamps))}")
    return "; ".join(lines) if lines else "(no team members)"


def _minutes(delta: timedelta) -> str:
    secs = int(delta.total_seconds())
    if secs < 60:
        return f"{secs} s"
    return f"{secs // 60} min {secs % 60:02d} s"


def participant_query_running(session: TeammateSession, now: datetime | None = None) -> bool:
    """True while a participant's own query is still being answered."""
    now = now or timezone.now()
    return Query.objects.filter(
        team=session.team,
        teammate_session__isnull=True,
        user__isnull=False,
        duration_ms__isnull=True,
        created_at__gte=now - timedelta(seconds=config.RUNNING_QUERY_MAX_AGE_SECONDS),
    ).exists()
