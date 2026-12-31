"""Views for the AI teammate and study sessions (#81; Dec 3 rework).

Two groups:
- Researcher page (localhost only, always, like /admin/ after the lockdown):
  paste the Team Goal, start a Context ON or Context OFF session, stop it,
  read a session's full log and export it.
- Participant endpoints used by the workspace page: state poll (banner, new
  searches, doc version), Open / Add to doc / Dismiss, AI-run opens, the
  Team workspace doc.
"""

import json
from functools import wraps

from django.contrib.auth.decorators import login_required
from django.http import Http404, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_http_methods

from .models import (
    AiRunOpen,
    Query,
    Team,
    TeamDoc,
    TeamDocVersion,
    TeammateBanner,
    TeammateBannerReaction,
    TeammateLogEntry,
    TeammateSession,
    TeamMembership,
)
from .services.teammate import config, docs, memory, sessions

LOCAL_HOSTS = {"localhost", "127.0.0.1"}


def localhost_only(view):
    """404 unless the request came in via localhost (not the ngrok name)."""
    @wraps(view)
    def wrapper(request, *args, **kwargs):
        if request.get_host().rsplit(":", 1)[0] not in LOCAL_HOSTS:
            raise Http404()
        return view(request, *args, **kwargs)
    return wrapper


# ---------------------------------------------------------------------------
# Researcher page
# ---------------------------------------------------------------------------

@localhost_only
def researcher_console(request):
    teams = []
    for team in Team.objects.order_by("-created_at"):
        teams.append({
            "team": team,
            "members": list(team.members.values_list("username", flat=True)),
            "active": sessions.active_session(team),
            "past": list(team.teammate_sessions.filter(ended_at__isnull=False).order_by("-started_at")[:5]),
        })
    return render(request, "researcher/teammate_console.html", {
        "teams": teams,
        "threshold": config.CONFIDENCE_THRESHOLD,
        "git_commit": sessions.git_commit(),
        "poll_seconds": config.POLL_SECONDS,
    })


@localhost_only
@require_http_methods(["POST"])
def researcher_team_goal(request, team_id: int):
    team = get_object_or_404(Team, id=team_id)
    team.goal_text = request.POST.get("goal_text", "")
    team.save(update_fields=["goal_text"])
    return redirect("researcher_console")


@localhost_only
@require_http_methods(["POST"])
def researcher_start(request, team_id: int):
    condition = request.POST.get("condition", TeammateSession.CONDITION_ON)
    if condition not in (TeammateSession.CONDITION_ON, TeammateSession.CONDITION_OFF):
        condition = TeammateSession.CONDITION_ON
    sessions.start(get_object_or_404(Team, id=team_id), condition)
    return redirect("researcher_console")


@localhost_only
@require_http_methods(["POST"])
def researcher_stop(request, team_id: int):
    sessions.stop(get_object_or_404(Team, id=team_id))
    return redirect("researcher_console")


@localhost_only
def researcher_session_log(request, session_id: int):
    session = get_object_or_404(TeammateSession.objects.select_related("team"), id=session_id)
    entries = list(session.log.order_by("id"))
    doc = TeamDoc.objects.filter(session=session).first()
    if request.GET.get("format") == "json":
        return JsonResponse({
            "session": {
                "id": session.id, "team": session.team.name, "condition": session.condition,
                "members": list(session.team.members.values_list("username", flat=True)),
                "started_at": session.started_at.isoformat(),
                "ended_at": session.ended_at.isoformat() if session.ended_at else None,
                "threshold": session.threshold, "git_commit": session.git_commit,
                "model": session.model_name, "settings": session.settings,
                "goal_text": session.goal_text,
                "summary": session.summary,
                "impact_reviewed_at": session.impact_reviewed_at.isoformat() if session.impact_reviewed_at else None,
            },
            "log": [{"id": e.id, "at": e.created_at.isoformat(), "kind": e.kind,
                     "text": e.text, "data": e.data} for e in entries],
            "banners": [{
                "id": b.id, "at": b.created_at.isoformat(), "type": b.banner_type,
                "leadership_kind": b.leadership_kind, "text": b.text,
                "confidence": b.confidence, "run_query_id": b.query_id,
                "replaced_at": b.replaced_at.isoformat() if b.replaced_at else None,
                "review_acted_on": b.llm_acted_on, "review_impact": b.llm_impact,
                "review_why": b.llm_acted_on_reason,
                "reactions": [{"user": r.user.username, "action": r.action, "at": r.created_at.isoformat()}
                              for r in b.reactions.select_related("user")],
            } for b in session.banners.order_by("id")],
            "ai_runs": [{
                "query_id": q.id, "at": q.created_at.isoformat(), "request": q.user_query,
                "why": q.ai_reason, "success": q.success, "summary": q.summary,
                "tools": sorted({tc.tool_name for tc in q.tool_calls.all()}),
                "shown_to_team": q.teammate_banners.exists(),
            } for q in session.lookups.order_by("id").prefetch_related("tool_calls")],
            "ai_run_opens": [{"query_id": o.query_id, "user": o.user.username, "source": o.source,
                              "banner_id": o.banner_id, "at": o.created_at.isoformat()}
                             for o in session.run_opens.select_related("user").order_by("id")],
            "team_queries": [{"id": q.id, "user": q.user.username, "at": q.created_at.isoformat(),
                              "question": q.user_query, "success": q.success,
                              "parent_query_id": q.parent_query_id}
                             for q in Query.objects.filter(team=session.team, user__isnull=False,
                                                           created_at__gte=session.started_at,
                                                           **({"created_at__lte": session.ended_at}
                                                              if session.ended_at else {}))
                             .select_related("user").order_by("id")],
            "team_final_results": docs.export(doc) if doc else None,
        }, json_dumps_params={"indent": 2})
    return render(request, "researcher/teammate_log.html", {
        "session": session, "entries": entries,
        "banners": session.banners.order_by("id").prefetch_related("reactions__user"),
        "doc": doc,
        "doc_spans": docs.tagged_spans(doc) if doc else [],
    })


# ---------------------------------------------------------------------------
# Participant endpoints (workspace page)
# ---------------------------------------------------------------------------

def _member_team(request):
    from .views import _get_active_team
    team = _get_active_team(request)
    if team is None or not TeamMembership.objects.filter(team=team, user=request.user).exists():
        return None
    return team


def _banner_for(session, user) -> dict | None:
    """The banner on screen for this user: the newest one, unless they clicked it
    (any click closes it for that person: Micah, Dec 7)."""
    b = session.banners.filter(replaced_at__isnull=True).order_by("-created_at").first()
    if b is None or b.reactions.filter(user=user).exists():
        return None
    return {"id": b.id, "text": b.text, "query_id": b.query_id, "added_by": _banner_added_by(b, user)}


def _name_for(who, viewer) -> str:
    if who is None:
        return "Someone"
    return "You" if who.id == viewer.id else who.username


def _banner_added_by(banner, viewer) -> str | None:
    """Who already added this banner's finding to the doc, or None. Once added it is
    not offered on the banner again, even if the team deletes the text (Micah,
    Dec 31). Teammates' Open and Dismiss clicks are never shown."""
    click = (banner.reactions.filter(action=TeammateBannerReaction.ACTION_ADD_TO_DOC)
             .select_related("user").order_by("id").first())
    if click is not None:
        return _name_for(click.user, viewer)
    if banner.query_id is None:
        return None
    # Added from inside the opened run instead of from the banner.
    row = (TeamDocVersion.objects.filter(doc__session_id=banner.session_id, source_query_id=banner.query_id,
                                         kind=TeamDocVersion.KIND_AI_INSERT)
           .select_related("requested_by").defer("text").order_by("id").first())
    return _name_for(row.requested_by, viewer) if row else None


def _json_body(request) -> dict:
    try:
        data = json.loads(request.body or b"{}")
        return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, UnicodeDecodeError):
        return {}


@login_required
def teammate_state(request):
    """One poll for the workspace page: condition, banner, new searches to add
    to Recent searches, and the doc's version (the page fetches the doc only
    when it changed)."""
    from .views import _serialize_workspace_query, visible_queries
    team = _member_team(request)
    if team is None:
        return JsonResponse({"error": "No active team"}, status=400)
    session = sessions.active_session(team)
    try:
        after = int(request.GET.get("after", 0))
    except ValueError:
        after = 0
    # Also re-send rows the page still shows as running, so they update.
    running = [int(x) for x in request.GET.get("running", "").split(",") if x.strip().isdigit()][:50]
    from django.db.models import Q
    visible = visible_queries(team, request.user, session)
    rows = [_serialize_workspace_query(q) for q in
            visible.filter(Q(id__gt=after) | Q(id__in=running)).order_by("id")[:60]]
    doc = docs.doc_for_team(team)
    return JsonResponse({
        "session_id": session.id if session else None,
        "condition": session.condition if session else None,
        "context_on": session is None or session.context_on,
        "banner": _banner_for(session, request.user) if session and session.context_on else None,
        "queries": rows,
        "doc_id": doc.id,
        "doc_version": doc.version,
        # Findings in the doc now, and who added each: greys out the opened run's button.
        "runs_in_doc": {str(run_id): _name_for(v.requested_by, request.user)
                        for run_id, v in docs.runs_in_doc(doc).items()},
    })


@login_required
@require_http_methods(["POST"])
def teammate_react(request, banner_id: int):
    """Open / Add to doc / Dismiss on a banner. Any click closes it for that person."""
    team = _member_team(request)
    if team is None:
        return JsonResponse({"error": "No active team"}, status=400)
    banner = get_object_or_404(TeammateBanner.objects.select_related("session", "query"),
                               id=banner_id, session__team=team)
    action = _json_body(request).get("action")
    allowed = (TeammateBannerReaction.ACTION_DISMISS, TeammateBannerReaction.ACTION_OPEN,
               TeammateBannerReaction.ACTION_ADD_TO_DOC)
    if action not in allowed:
        return JsonResponse({"error": "action must be open, add_doc or dismiss"}, status=400)
    _, created = TeammateBannerReaction.objects.get_or_create(
        banner=banner, user=request.user, defaults={"action": action})
    out = {"ok": True, "recorded": created, "query_id": banner.query_id}
    if not created:
        return JsonResponse(out)
    if action == TeammateBannerReaction.ACTION_OPEN and banner.query_id:
        _log_open(request.user, banner.query, AiRunOpen.SOURCE_BANNER, banner=banner)
    if action == TeammateBannerReaction.ACTION_ADD_TO_DOC and banner.query_id:
        out.update(_add_run(team, banner.query, request.user))
    return JsonResponse(out)


def _add_run(team, query, user) -> dict:
    doc, passage, existing = docs.add_run_to_doc(team, query, user)
    return {"doc_version": doc.version, "passage": passage, "already_added": existing is not None,
            "added_by": _name_for(existing.requested_by if existing else user, user)}


def _log_open(user, query, source: str, banner=None) -> AiRunOpen | None:
    """Log every opening of an AI run (Dec 3 spec): who, when, which banner."""
    if query.teammate_session_id is None:
        return None
    if banner is None:
        banner = query.teammate_banners.order_by("id").first()
    row = AiRunOpen.objects.create(query=query, user=user, banner=banner,
                                   session_id=query.teammate_session_id, source=source)
    memory.add(query.teammate_session, TeammateLogEntry.KIND_OPEN,
               f"{user.username} opened AI run #{query.id} from "
               f"{dict(AiRunOpen.SOURCE_CHOICES)[source]}"
               f"{f' (banner #{banner.id})' if banner else ''}",
               {"query_id": query.id, "user": user.username, "source": source,
                "banner_id": banner.id if banner else None})
    return row


@login_required
@require_http_methods(["POST"])
def teammate_run_open(request):
    """The page reports that someone opened an AI run from Recent searches or a link."""
    team = _member_team(request)
    if team is None:
        return JsonResponse({"error": "No active team"}, status=400)
    data = _json_body(request)
    source = data.get("source") if data.get("source") in (AiRunOpen.SOURCE_RECENT, AiRunOpen.SOURCE_LINK) \
        else AiRunOpen.SOURCE_RECENT
    q = Query.objects.filter(id=data.get("query_id"), team=team, teammate_session__isnull=False).first()
    if q is None:
        return JsonResponse({"ok": True, "logged": False})
    _log_open(request.user, q, source)
    return JsonResponse({"ok": True, "logged": True})


@login_required
@require_http_methods(["GET", "POST"])
def teammate_doc(request):
    """GET the Team workspace doc; POST {base_version, text} to save
    (merged with the teammate's edits). A paste of text copied from an AI run
    adds {paste_from_run, pasted_text}, so the export can tag it."""
    team = _member_team(request)
    if team is None:
        return JsonResponse({"error": "No active team"}, status=400)
    doc = docs.doc_for_team(team)
    if request.method == "GET":
        return JsonResponse({"doc_id": doc.id, "version": doc.version, "text": doc.text})
    data = _json_body(request)
    try:
        base_version = int(data.get("base_version", doc.version))
    except (TypeError, ValueError):
        base_version = doc.version
    kind, source, pasted = TeamDocVersion.KIND_EDIT, None, ""
    run_id = data.get("paste_from_run")
    if run_id:
        source = Query.objects.filter(id=run_id, team=team, teammate_session__isnull=False).first()
        if source is not None:
            kind, pasted = TeamDocVersion.KIND_PASTE_AI, str(data.get("pasted_text", ""))
    doc = docs.save(doc, base_version=base_version, text=str(data.get("text", "")), user=request.user,
                    kind=kind, source_query=source, inserted_text=pasted)
    return JsonResponse({"doc_id": doc.id, "version": doc.version, "text": doc.text})


@login_required
@require_http_methods(["POST"])
def teammate_doc_add_run(request):
    """'Add to team doc' from inside an opened AI run."""
    team = _member_team(request)
    if team is None:
        return JsonResponse({"error": "No active team"}, status=400)
    q = Query.objects.filter(id=_json_body(request).get("query_id"), team=team).first()
    if q is None or q.teammate_session_id is None:
        return JsonResponse({"error": "Only the AI teammate's runs can be added this way"}, status=400)
    return JsonResponse({"ok": True, **_add_run(team, q, request.user)})
