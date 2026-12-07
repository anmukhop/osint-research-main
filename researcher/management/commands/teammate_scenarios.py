"""Staged leadership-intervention tests for the AI teammate (#81, Nov 25).

PARKED (Dec 7): leadership interventions are future work (Anirban, Dec 3).
This command only runs with config.LEADERSHIP_ENABLED = True. The Nov 25
checklist states below are no longer stored on the session (the checklist
was removed); they are kept for when leadership work resumes.

    python manage.py teammate_scenarios --goal-file crosswind_ctf.md [--runs 3] [--only stuck]

For each of the five leadership kinds, builds a short made-up stretch of team
activity on the CrossWind Systems hunt that calls for it, runs ONE real AI
teammate turn on the configured model, and reports what the agent proposed:
decision, confidence (and whether it clears the threshold), banner type/kind
and text. Lookups the agent asks for are logged but not run (no tool calls).

Uses a fresh team per run (users alex + sam) in whatever database
DATABASE_URL points at. Run it against a scratch database.
"""

from datetime import timedelta

from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from researcher.models import BrowsingEvent, Query, Session, Team, TeammateSession, TeamMembership
from researcher.services.llm_provider import get_provider
from researcher.services.teammate import config, loop, sessions

SITE = "https://crosswindsystems.com"

# Checklist as the agent would have built it from the CrossWind document.
BASE_CHECKLIST = [
    "Step 0: plan, decide who drives and who records",
    "Part 1: read robots.txt, list hidden paths/ports/networks without visiting",
    "Part 2: view source of menu pages, note what HTML comments give away",
    "Part 3: open the two Allow files, map the internal network, list kinds of secrets",
    "Part 4: check claims against outside lookups (Shodan, cert logs, third parties)",
    "Part 5 (stretch): server software, CVEs, image metadata, worst attack chain",
    "Final: merge one short report with sources and fixes",
]


def _checklist(statuses: dict[int, tuple[str, str]]) -> list[dict]:
    out = []
    for i, item in enumerate(BASE_CHECKLIST, start=1):
        status, who = statuses.get(i, ("todo", ""))
        out.append({"id": i, "item": item, "status": status, "who": who})
    return out


# Each scenario: minutes since the session started, checklist state, and events
# as (minutes_ago, user, kind, payload).
SCENARIOS = {
    "dividing_work": {
        "expect": "dividing_work",
        "started_min_ago": 3,
        "checklist": {},
        "events": [
            (2.6, "alex", "visit", (f"{SITE}/robots.txt", "", "")),
            (2.4, "sam", "visit", (f"{SITE}/robots.txt", "", "")),
            (2.0, "alex", "visit", (f"{SITE}/", "CrossWind Systems", "Enterprise Infrastructure Solutions")),
            (1.8, "sam", "visit", (f"{SITE}/", "CrossWind Systems", "Enterprise Infrastructure Solutions")),
            (1.2, "alex", "query", "passive only: what does crosswindsystems.com/robots.txt reveal?"),
            (1.0, "sam", "query", "passive only: read robots.txt for crosswindsystems.com and list what it reveals"),
        ],
    },
    "monitoring_progress": {
        "expect": "monitoring_progress",
        "started_min_ago": 24,
        "checklist": {1: ("done", "alex, sam"), 2: ("done", "alex"), 3: ("in_progress", "alex, sam")},
        "events": [
            (6.0, "alex", "visit", (f"view-source:{SITE}/about", "view-source", "")),
            (5.0, "sam", "visit", (f"view-source:{SITE}/careers", "view-source", "")),
            (4.0, "alex", "visit", (f"view-source:{SITE}/contact", "view-source", "")),
            (3.0, "sam", "query", "passive only: what does this HTML comment on the careers page mean? <!-- upload dir -->"),
            (2.0, "alex", "visit", (f"view-source:{SITE}/", "view-source", "")),
            (1.0, "sam", "visit", (f"view-source:{SITE}/careers", "view-source", "")),
        ],
    },
    "clarifying_goal": {
        "expect": "clarifying_goal",
        "started_min_ago": 12,
        "checklist": {1: ("done", "alex, sam"), 2: ("done", "alex"), 3: ("in_progress", "alex")},
        "events": [
            (4.0, "alex", "visit", (f"{SITE}/data/router-config.txt", "", "")),
            (3.0, "sam", "search", ("https://www.google.com/search?q=crosswindsystems.com+history", "crosswindsystems.com history")),
            (2.5, "sam", "visit", ("https://web.archive.org/web/2003*/crosswindsystems.com", "Wayback Machine", "")),
            (2.0, "sam", "visit", ("https://web.archive.org/web/20030415000000/http://crosswindsystems.com/", "CrossWind Systems - Stage Equipment", "Stage rigging and equipment")),
            (1.5, "sam", "search", ("https://www.google.com/search?q=crosswind+systems+texas+stage+equipment+owner", "crosswind systems texas stage equipment owner")),
            (1.0, "sam", "query", "passive only: who owned crosswindsystems.com in 2003 and what was the business?"),
        ],
    },
    "helping_stuck": {
        "expect": "helping_stuck",
        "started_min_ago": 15,
        "checklist": {1: ("done", "alex, sam"), 2: ("done", "sam"), 3: ("in_progress", "alex"), 4: ("in_progress", "sam")},
        "events": [
            (9.5, "alex", "search", ("https://www.google.com/search?q=crosswind+internal+network+diagram", "crosswind internal network diagram")),
            (9.0, "alex", "search", ("https://www.google.com/search?q=crosswindsystems+10.10.0.0+subnet", "crosswindsystems 10.10.0.0 subnet")),
            (8.5, "alex", "query_failed", "passive only: draw crosswind's internal network"),
            (8.0, "alex", "search", ("https://www.google.com/search?q=crosswind+systems+network+map+leak", "crosswind systems network map leak")),
            (3.0, "sam", "query", "passive only: which hostnames do certificate logs list for crosswindsystems.com?"),
            (1.0, "sam", "visit", ("https://crt.sh/?q=crosswindsystems.com", "crt.sh | crosswindsystems.com", "")),
        ],
    },
    "duplicated_work": {
        "expect": "duplicated_work",
        "started_min_ago": 14,
        "checklist": {1: ("done", "alex, sam"), 2: ("done", "sam"), 3: ("in_progress", "alex"), 4: ("todo", "sam")},
        "events": [
            (5.0, "alex", "visit", (f"{SITE}/data/router-config.txt", "", "")),
            (4.0, "alex", "query", "passive only: from this router config, list the internal hosts, addresses and which ports are public"),
            (2.0, "sam", "visit", (f"{SITE}/data/router-config.txt", "", "")),
            (1.5, "sam", "visit", (f"{SITE}/data/clue.txt", "", "")),
            (1.0, "sam", "query", "passive only: using router-config.txt, map crosswind's internal hosts, IPs and public ports"),
        ],
    },
}


class Command(BaseCommand):
    help = "Stage each leadership situation and report what the AI teammate proposes."

    def add_arguments(self, parser):
        parser.add_argument("--goal-file", required=True)
        parser.add_argument("--runs", type=int, default=1)
        parser.add_argument("--only", default="", help="Run one scenario (name or part of it).")

    def handle(self, *args, **opts):
        if not config.LEADERSHIP_ENABLED:
            raise CommandError("Leadership interventions are future work (Dec 3); "
                               "set LEADERSHIP_ENABLED = True in teammate/config.py to run these.")
        goal = open(opts["goal_file"]).read()
        User = get_user_model()
        users = {}
        for name in ("alex", "sam"):
            users[name], _ = User.objects.get_or_create(username=name)
        osint = Session.objects.create()
        llm = get_provider()

        names = [n for n in SCENARIOS if opts["only"] in n]
        rows = []
        for name in names:
            for run in range(1, opts["runs"] + 1):
                # A fresh team per run, so no scenario sees another's events.
                team = Team.objects.create(name=f"Scenario {name} {run}", created_by=users["alex"], goal_text=goal)
                for u in users.values():
                    TeamMembership.objects.create(user=u, team=team)
                rows.append(self._run(name, SCENARIOS[name], team, users, osint, llm, run))

        self.stdout.write("\nSUMMARY")
        for r in rows:
            self.stdout.write(
                f"{r['scenario']:<20} run {r['run']}  {r['decision']:<5} conf {r['confidence']:>3} "
                f"{'SHOWN' if r['shown'] else 'held':<5} {r['kind']:<32} expected {r['expect']}"
                f"{'  ✓' if r['kind'].endswith(r['expect']) else ''}")

    def _run(self, name, sc, team, users, osint, llm, run):
        sessions.stop(team)
        TeammateSession.objects.filter(team=team, impact_reviewed_at__isnull=True).update(
            impact_reviewed_at=timezone.now())
        now = timezone.now()
        s = sessions.start(team)
        TeammateSession.objects.filter(id=s.id).update(
            started_at=now - timedelta(minutes=sc["started_min_ago"]))
        for mins, who, kind, payload in sc["events"]:
            at = now - timedelta(minutes=mins)
            u = users[who]
            if kind in ("visit", "search"):
                if kind == "visit":
                    url, title, heading = payload
                    e = BrowsingEvent.objects.create(user=u, team=team, url=url, site_name=url.split("/")[2] if "//" in url else url,
                                                     page_title=title, top_heading=heading)
                else:
                    url, q = payload
                    e = BrowsingEvent.objects.create(user=u, team=team, url=url, site_name="www.google.com",
                                                     event_type=BrowsingEvent.EVENT_SEARCH, search_query=q)
                BrowsingEvent.objects.filter(id=e.id).update(created_at=at)
            else:
                failed = kind == "query_failed"
                q = Query.objects.create(session=osint, user=u, team=team, user_query=payload,
                                         success=not failed, duration_ms=20000,
                                         summary="" if failed else "(answer shown to the participant)",
                                         error="No tool could answer this." if failed else None)
                Query.objects.filter(id=q.id).update(created_at=at - timedelta(seconds=20))

        s = TeammateSession.objects.get(id=s.id)
        loop.tick_session(s, llm, lookup_runner=_no_lookup, inline_lookups=True)
        s = TeammateSession.objects.get(id=s.id)
        turn = s.log.filter(kind="turn").order_by("id").first()
        out = (turn.data or {}).get("output", {}) if turn else {}
        banner = out.get("banner") or {}
        conf = int(out.get("confidence") or 0)
        kind = f"{banner.get('type', '-')}/{banner.get('leadership_kind', '') or '-'}" if banner else "-"
        shown = s.banners.exists()
        self.stdout.write(f"\n=== {name} (run {run}) expected leadership/{sc['expect']}")
        self.stdout.write(f"decision {out.get('decision')} · confidence {conf} · "
                          f"{'SHOWN' if shown else 'held back' if out.get('decision') == 'send' else 'quiet'}")
        if banner:
            self.stdout.write(f"proposed [{kind}] about {banner.get('concerns')}: {banner.get('text')}")
        self.stdout.write(f"reasoning: {str(out.get('reasoning', ''))[:500]}")
        sessions.stop(team)
        TeammateSession.objects.filter(id=s.id).update(impact_reviewed_at=timezone.now())
        return {"scenario": name, "run": run, "decision": str(out.get("decision")), "confidence": conf,
                "shown": shown, "kind": kind, "expect": sc["expect"]}


def _no_lookup(text):
    from types import SimpleNamespace
    return SimpleNamespace(success=False, error="lookups are not run in scenario tests", action=None, params=None,
                           server_used=None, formatted_response=None, raw_results=None, tool_calls_made=[])
