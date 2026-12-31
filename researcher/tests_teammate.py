"""Tests for the AI teammate and study sessions (#81).

Design: research/taaf-agent-design.md, reworked to Anirban's Dec 3 changes
(Dec 7): one merged agent, Context ON/OFF per session, event gate, technical
runs only, banners with Open / Add to doc / Dismiss, Team workspace doc.
"""

import json
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase, TransactionTestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from researcher import views
from researcher.models import (
    AiRunOpen,
    BrowsingEvent,
    Query,
    Session,
    Team,
    TeamDoc,
    TeamDocVersion,
    TeammateBanner,
    TeammateBannerReaction,
    TeammateLogEntry,
    TeammateSession,
    TeamMembership,
    ToolCall,
)
from researcher.services.teammate import agent, config, docs, events, loop, memory, prompts, sessions


class FakeLLM:
    """Returns scripted replies in order; an Exception reply is raised."""

    def __init__(self, *replies):
        self.replies = list(replies)
        self.calls = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        reply = self.replies.pop(0) if self.replies else _out()
        if isinstance(reply, Exception):
            raise reply
        if not isinstance(reply, str):
            reply = json.dumps(reply)
        return SimpleNamespace(content=[SimpleNamespace(type="text", text=reply)])


def _out(decision="quiet", confidence=10, banner=None, **extra):
    d = {"reasoning": "r", "lookup": None, "repeat_of_dismissed": None,
         "decision": decision, "confidence": confidence, "banner": banner}
    d.update(extra)
    return d


TECH = {"text": "I checked the certificates for megacorpone.com and found two more subdomains."}
LOOKUP = {"request": "ssl certs megacorpone.com", "why": "They are mapping hosts; certificates list more."}


def _result(text="Found mail.megacorpone.com and vpn.megacorpone.com."):
    return SimpleNamespace(success=True, error=None, action="dns_lookup", params={}, server_used="whoisxml",
                           formatted_response=text, raw_results={},
                           tool_calls_made=[{"tool": "dns_lookup", "server": "whoisxml", "args": {}, "success": True}])


class TeammateSetup:
    condition = TeammateSession.CONDITION_ON

    def setUp(self):
        User = get_user_model()
        self.alice = User.objects.create_user(username="alice", password="pass12345")
        self.bob = User.objects.create_user(username="bob", password="pass12345")
        self.team = Team.objects.create(name="T", created_by=self.alice, goal_text="Find the CEO's email.")
        TeamMembership.objects.create(user=self.alice, team=self.team)
        TeamMembership.objects.create(user=self.bob, team=self.team)
        self.session = sessions.start(self.team, self.condition)
        self.osint = Session.objects.create()
        tl = patch.object(loop, "tool_list", return_value="- dns_lookup: DNS records")
        tl.start()
        self.addCleanup(tl.stop)

    def visit(self, user, url="https://megacorpone.com/about"):
        return BrowsingEvent.objects.create(user=user, team=self.team, url=url,
                                            site_name="megacorpone.com", page_title="About")

    def ask(self, user, text="whois megacorpone.com", **kw):
        return Query.objects.create(session=self.osint, user=user, team=self.team, user_query=text, **kw)

    def activate(self):
        """Enough activity to pass the gate: 2 team queries + 3 visits, both people."""
        self.ask(self.alice, duration_ms=10, success=True, summary="Registrar GoDaddy.")
        self.ask(self.bob, "who is the CEO", duration_ms=10, success=True, summary="Joe Sheer.")
        self.visit(self.alice)
        self.visit(self.bob)
        self.visit(self.alice, "https://megacorpone.com/contact")

    def fresh(self):
        return TeammateSession.objects.get(id=self.session.id)

    def tick(self, llm, **kw):
        return loop.tick_session(self.fresh(), llm, **kw)

    def age_last_turn(self, seconds=None):
        TeammateSession.objects.filter(id=self.session.id).update(
            last_turn_at=timezone.now() - timedelta(seconds=seconds or config.BATCH_SECONDS))

    def run_with_banner(self, confidence=80, banner=TECH):
        """Gate passes -> lookup -> follow-up turn sends a banner about the run."""
        self.activate()
        llm = FakeLLM(_out(lookup=LOOKUP), _out("send", confidence, banner))
        self.assertEqual(self.tick(llm, lookup_runner=lambda t: _result(), inline_lookups=True), "batch")
        self.assertEqual(self.tick(llm), "followup")
        return llm


class TeammateBase(TeammateSetup, TestCase):
    pass


# ---------------------------------------------------------------------------
# Sessions
# ---------------------------------------------------------------------------

class SessionTests(TeammateBase):
    def test_start_records_condition_settings_and_doc(self):
        s = self.session
        self.assertEqual(s.condition, "on")
        self.assertEqual(s.threshold, config.CONFIDENCE_THRESHOLD)
        self.assertEqual(s.settings["GATE_WINDOW_SECONDS"], 120)
        self.assertEqual(s.settings["MAX_LOOKUPS_PER_SESSION"], 10)
        self.assertFalse(s.settings["LEADERSHIP_ENABLED"])
        self.assertIn("prompt_hash", s.settings)
        self.assertTrue(TeamDoc.objects.filter(session=s).exists())
        self.assertEqual(sessions.start(self.team).id, s.id)  # idempotent
        self.assertIn("Context ON", s.log.get(kind=TeammateLogEntry.KIND_CONTROL).text)

    def test_within_team_one_session_per_condition(self):
        sessions.stop(self.team)
        off = sessions.start(self.team, TeammateSession.CONDITION_OFF)
        self.assertNotEqual(off.id, self.session.id)
        self.assertFalse(off.context_on)
        self.assertNotEqual(TeamDoc.objects.get(session=off).id, TeamDoc.objects.get(session=self.session).id)
        with self.assertRaises(ValueError):
            sessions.stop(self.team)
            sessions.start(self.team, "maybe")


# ---------------------------------------------------------------------------
# Event gate
# ---------------------------------------------------------------------------

class GateTests(TeammateBase):
    def test_passes_with_enough_events_both_people_and_two_queries(self):
        self.activate()
        g = events.gate(self.fresh())
        self.assertTrue(g.passed, g.describe())
        self.assertEqual(g.events, 5)
        self.assertEqual(g.per_member, {"alice": 3, "bob": 2})

    def test_fewer_than_five_events(self):
        self.ask(self.alice)
        self.ask(self.bob)
        self.visit(self.alice)
        g = events.gate(self.fresh())
        self.assertFalse(g.passed)
        self.assertIn("fewer than 5 events", g.describe())

    def test_one_teammate_silent(self):
        self.ask(self.alice)
        self.ask(self.alice)
        for _ in range(3):
            self.visit(self.alice)
        g = events.gate(self.fresh())
        self.assertFalse(g.passed)
        self.assertIn("no events in the last 120 s from bob", g.describe())

    def test_needs_two_team_queries_this_session(self):
        self.ask(self.alice)
        for _ in range(3):
            self.visit(self.alice)
            self.visit(self.bob)
        g = events.gate(self.fresh())
        self.assertFalse(g.passed)
        self.assertIn("fewer than 2 team queries", g.describe())

    def test_events_count_since_session_start_not_only_last_two_minutes(self):
        # #91 (Micah, Dec 7): the 5 events count over the whole session.
        old = timezone.now() - timedelta(seconds=config.GATE_WINDOW_SECONDS + 600)
        TeammateSession.objects.filter(id=self.session.id).update(started_at=old - timedelta(minutes=1))
        for _ in range(3):
            BrowsingEvent.objects.filter(id=self.visit(self.alice).id).update(created_at=old)
        self.ask(self.alice)
        self.ask(self.bob)
        g = events.gate(self.fresh())
        self.assertTrue(g.passed, g.describe())
        self.assertEqual(g.events, 5)
        self.assertEqual(g.per_member, {"alice": 1, "bob": 1})   # last 2 minutes only

    def test_each_teammate_must_be_active_in_the_last_two_minutes(self):
        self.activate()
        old = timezone.now() - timedelta(seconds=config.GATE_WINDOW_SECONDS + 10)
        TeammateSession.objects.filter(id=self.session.id).update(started_at=old - timedelta(minutes=1))
        BrowsingEvent.objects.filter(user=self.bob).update(created_at=old)
        Query.objects.filter(user=self.bob).update(created_at=old)
        g = events.gate(self.fresh())
        self.assertFalse(g.passed)
        self.assertEqual(g.events, 5)
        self.assertIn("no events in the last 120 s from bob", g.describe())

    def test_events_before_the_session_started_do_not_count(self):
        self.activate()
        later = timezone.now() + timedelta(seconds=1)
        TeammateSession.objects.filter(id=self.session.id).update(started_at=later)
        g = events.gate(self.fresh(), now=later + timedelta(seconds=5))
        self.assertFalse(g.passed)
        self.assertEqual(g.events, 0)

    def test_ai_runs_are_not_team_events(self):
        for _ in range(5):
            Query.objects.create(session=self.osint, user=None, team=self.team,
                                 teammate_session=self.session, user_query="own")
        self.assertEqual(events.gate(self.fresh()).events, 0)


# ---------------------------------------------------------------------------
# The loop
# ---------------------------------------------------------------------------

class LoopTests(TeammateBase):
    def test_gate_closed_means_no_model_call_and_gate_is_logged(self):
        self.visit(self.alice)
        llm = FakeLLM()
        self.assertEqual(self.tick(llm), "gate_closed")
        self.assertEqual(llm.calls, [])
        self.assertIn("gate not met", self.fresh().log.get(kind="gate").text)
        self.assertTrue(self.fresh().log.filter(kind="events").exists())

    def test_waits_for_the_30_second_batch(self):
        self.activate()
        self.tick(FakeLLM())
        self.visit(self.bob)
        self.assertEqual(self.tick(FakeLLM()), "waiting")
        self.age_last_turn()
        self.assertEqual(self.tick(FakeLLM()), "batch")

    def test_no_activity_no_heartbeat(self):
        llm = FakeLLM()
        self.age_last_turn(600)
        self.assertEqual(self.tick(llm), "idle")
        self.assertEqual(llm.calls, [])

    def test_run_then_banner_about_it_and_run_becomes_visible(self):
        llm = self.run_with_banner()
        q = Query.objects.get(teammate_session=self.session)
        self.assertEqual(q.ai_reason, LOOKUP["why"])
        b = TeammateBanner.objects.get()
        self.assertEqual(b.query_id, q.id)
        self.assertEqual(b.banner_type, "technical")
        self.assertEqual(b.concerns, "team")
        self.assertIn(f"run #{q.id}", llm.calls[1]["messages"][0]["content"])
        self.assertIn(q, views.visible_queries(self.team, self.alice))

    def test_follow_up_turn_does_not_need_the_gate(self):
        self.activate()
        llm = FakeLLM(_out(lookup=LOOKUP), _out("send", 80, TECH))
        self.tick(llm, lookup_runner=lambda t: _result(), inline_lookups=True)
        BrowsingEvent.objects.all().delete()  # team went quiet
        self.assertEqual(self.tick(llm), "followup")
        self.assertTrue(TeammateBanner.objects.exists())

    def test_run_without_banner_stays_hidden(self):
        self.activate()
        llm = FakeLLM(_out(lookup=LOOKUP), _out("send", config.CONFIDENCE_THRESHOLD - 1, TECH))
        self.tick(llm, lookup_runner=lambda t: _result(), inline_lookups=True)
        self.tick(llm)
        self.assertFalse(TeammateBanner.objects.exists())
        self.assertIn(f"below threshold {config.CONFIDENCE_THRESHOLD}", self.fresh().log.get(kind="blocked").text)
        q = Query.objects.get(teammate_session=self.session)
        self.assertNotIn(q, views.visible_queries(self.team, self.alice))

    def test_banner_without_a_run_is_held_back(self):
        self.activate()
        self.tick(FakeLLM(_out("send", 95, TECH)))
        self.assertFalse(TeammateBanner.objects.exists())
        self.assertIn("no finished run", self.fresh().log.get(kind="blocked").text)

    def test_failed_run_is_not_bannered(self):
        self.activate()
        failed = SimpleNamespace(success=False, error="502", action=None, params={}, server_used=None,
                                 formatted_response="", raw_results={}, tool_calls_made=[])
        llm = FakeLLM(_out(lookup=LOOKUP), _out("send", 95, TECH))
        self.tick(llm, lookup_runner=lambda t: failed, inline_lookups=True)
        self.tick(llm)
        self.assertFalse(TeammateBanner.objects.exists())

    def test_leadership_banners_are_off(self):
        self.run_with_banner(95, {"type": "leadership", "leadership_kind": "dividing_work", "text": "Split up."})
        self.assertFalse(TeammateBanner.objects.exists())
        self.assertIn("leadership banners are off", self.fresh().log.get(kind="blocked").text)

    def test_two_minute_limit(self):
        self.run_with_banner()
        self.age_last_turn()
        llm = FakeLLM(_out(lookup=LOOKUP), _out("send", 95, {"text": "I looked up the CEO's name in WHOIS: Joe Sheer."}))
        self.tick(llm, lookup_runner=lambda t: _result("Joe Sheer"), inline_lookups=True)
        self.tick(llm)
        self.assertEqual(TeammateBanner.objects.count(), 1)
        self.assertIn("limit 120 s", self.fresh().log.filter(kind="blocked").last().text)

    def test_never_repeats_dismissed_banner(self):
        self.run_with_banner()
        b = TeammateBanner.objects.get()
        TeammateBannerReaction.objects.create(banner=b, user=self.alice, action="dismiss")
        TeammateBanner.objects.filter(id=b.id).update(created_at=timezone.now() - timedelta(minutes=5))
        self.age_last_turn()
        llm = FakeLLM(_out(lookup=LOOKUP), _out("send", 95, TECH))
        self.tick(llm, lookup_runner=lambda t: _result(), inline_lookups=True)
        self.tick(llm)
        self.assertEqual(TeammateBanner.objects.count(), 1)
        self.assertIn("repeats dismissed banner", self.fresh().log.filter(kind="blocked").last().text)

    def test_agent_flagged_repeat_is_held_back(self):
        self.activate()
        llm = FakeLLM(_out(lookup=LOOKUP), _out("send", 95, TECH, repeat_of_dismissed=7))
        self.tick(llm, lookup_runner=lambda t: _result(), inline_lookups=True)
        self.tick(llm)
        self.assertIn("repeat of dismissed banner #7", self.fresh().log.get(kind="blocked").text)

    def test_banner_over_25_words_is_held_back(self):
        self.run_with_banner(95, {"text": " ".join(["word"] * 26) + "."})
        self.assertIn("26 words", self.fresh().log.get(kind="blocked").text)

    def test_lookup_cap_per_session(self):
        for _ in range(config.MAX_LOOKUPS_PER_SESSION):
            Query.objects.create(session=self.osint, user=None, team=self.team,
                                 teammate_session=self.session, user_query="old run")
        self.activate()
        llm = FakeLLM()
        self.assertEqual(self.tick(llm), "lookup_cap")
        self.assertEqual(llm.calls, [])

    def test_lookup_over_cap_from_a_turn_is_held_back(self):
        for _ in range(config.MAX_LOOKUPS_PER_SESSION - 1):
            Query.objects.create(session=self.osint, user=None, team=self.team,
                                 teammate_session=self.session, user_query="old run")
        self.activate()
        self.tick(FakeLLM(_out(lookup=LOOKUP)), lookup_runner=lambda t: _result(), inline_lookups=True)
        self.assertEqual(self.fresh().lookups.count(), config.MAX_LOOKUPS_PER_SESSION)
        self.assertEqual(self.tick(FakeLLM()), "followup")
        self.age_last_turn()
        self.visit(self.bob)
        self.assertEqual(self.tick(FakeLLM(_out(lookup=LOOKUP))), "lookup_cap")

    def test_ai_runs_are_passive_only(self):
        self.assertIn("ssl_certificates", agent.excluded_tools())
        self.assertIn("username_search", agent.excluded_tools())
        fake_rt = SimpleNamespace(process_query_sync=lambda **kw: kw)
        with patch("researcher.services.mcp_runtime.get_runtime", return_value=fake_rt):
            kw = agent.default_lookup_runner("check certs")
        self.assertEqual(kw["exclude_tools"], agent.excluded_tools())

    def test_context_off_session_has_no_loop(self):
        sessions.stop(self.team)
        TeammateSession.objects.filter(id=self.session.id).update(impact_reviewed_at=timezone.now())
        off = sessions.start(self.team, TeammateSession.CONDITION_OFF)
        self.activate()
        llm = FakeLLM()
        self.assertEqual(loop.tick_session(off, llm), "off")
        self.assertEqual(loop.tick(llm), {})
        self.assertEqual(llm.calls, [])

    def test_no_banner_or_lookup_if_session_ended_mid_turn(self):
        self.activate()

        class EndingLLM(FakeLLM):
            def create(inner, **kwargs):
                TeammateSession.objects.filter(id=self.session.id).update(ended_at=timezone.now())
                return super().create(**kwargs)

        result = agent.run_turn(self.fresh(), EndingLLM(_out("send", 95, TECH, lookup=LOOKUP)),
                                tool_list="", now_text="now")
        self.assertIsNone(result.banner)
        self.assertIsNone(result.lookup_request)

    def test_agent_never_sees_why_a_banner_was_held_back(self):
        self.activate()
        llm = FakeLLM(_out(lookup=LOOKUP), _out("send", config.CONFIDENCE_THRESHOLD - 15, TECH))
        self.tick(llm, lookup_runner=lambda t: _result(), inline_lookups=True)
        self.tick(llm)
        self.age_last_turn()
        self.visit(self.bob)
        llm2 = FakeLLM()
        self.tick(llm2)
        prompt = llm2.calls[0]["system"] + llm2.calls[0]["messages"][0]["content"]
        self.assertIn("your proposed banner was not shown", prompt)
        self.assertNotIn("threshold", prompt.lower())
        self.assertNotIn("120 s", prompt)

    def test_prompt_is_technical_only_without_checklist(self):
        self.activate()
        llm = FakeLLM()
        self.tick(llm)
        system = llm.calls[0]["system"]
        self.assertIn("TECHNICAL help only", system)
        self.assertIn("never address one person", system)
        self.assertNotIn("checklist", (system + llm.calls[0]["messages"][0]["content"]).lower())
        for key in config.LEADERSHIP_KINDS:
            self.assertNotIn(f'"{key}"', system)
        with patch.object(config, "LEADERSHIP_ENABLED", True):
            self.assertIn('"dividing_work"', prompts.build_turn_system("", "goal"))

    def test_impact_review_after_session_ends(self):
        self.run_with_banner()
        b = TeammateBanner.objects.get()
        TeammateBannerReaction.objects.create(banner=b, user=self.alice, action="open")
        sessions.stop(self.team)
        review = {"banners": [{"banner_id": b.id, "acted_on": True, "impact": "big",
                               "why": "Alice added the subdomains to the doc at 21:05."}]}
        llm = FakeLLM(review)
        self.assertEqual(loop.tick(llm), {self.session.id: "reviewed"})
        b.refresh_from_db()
        self.assertEqual(b.llm_impact, "big")
        content = llm.calls[0]["messages"][0]["content"]
        self.assertIn("alice Open", content)
        self.assertIn("TEAM WORKSPACE DOC", content)
        self.assertEqual(loop.tick(FakeLLM()), {})  # only once

    def test_impact_review_retries_then_gives_up(self):
        self.run_with_banner()
        sessions.stop(self.team)
        for _ in range(loop.REVIEW_MAX_ATTEMPTS - 1):
            self.assertEqual(loop.tick(FakeLLM(RuntimeError("502"))), {self.session.id: "review_retry"})
        self.assertEqual(loop.tick(FakeLLM(RuntimeError("502"))), {self.session.id: "reviewed"})
        self.assertIn("gave up", self.fresh().log.filter(kind="review").last().text)

    def test_model_down_goes_silent_and_logs_gap_once(self):
        self.activate()
        self.assertEqual(self.tick(FakeLLM(RuntimeError("502"))), "model_down")
        self.age_last_turn()
        self.visit(self.alice)
        self.tick(FakeLLM(RuntimeError("502")))
        self.assertEqual(self.fresh().log.filter(kind="gap").count(), 1)
        self.age_last_turn()
        self.visit(self.alice)
        self.assertEqual(self.tick(FakeLLM()), "batch")
        self.assertIn("model back after", self.fresh().log.filter(kind="gap").last().text)

    def test_unreadable_reply_stays_quiet(self):
        self.activate()
        self.tick(FakeLLM("I think we should wait."))
        self.assertFalse(TeammateBanner.objects.exists())
        self.assertIn("unreadable reply", self.fresh().log.filter(kind="turn").last().text)

    def test_fenced_json_reply_is_parsed(self):
        self.activate()
        llm = FakeLLM("```json\n" + json.dumps(_out(lookup=LOOKUP)) + "\n```")
        self.tick(llm, lookup_runner=lambda t: _result(), inline_lookups=True)
        self.assertTrue(Query.objects.filter(teammate_session=self.session).exists())

    def test_empty_model_reply_is_retried_once(self):
        self.activate()
        llm = FakeLLM(RuntimeError("LLM returned no text or tool calls (finish_reason=stop)"), _out())
        self.assertEqual(self.tick(llm), "batch")
        self.assertEqual(len(llm.calls), 2)
        self.assertFalse(self.fresh().log.filter(kind="gap").exists())

    def test_can_defer_while_participant_query_runs(self):
        self.activate()
        self.ask(self.bob, "running")
        llm = FakeLLM()
        with patch.object(config, "DEFER_WHILE_PARTICIPANT_QUERY_RUNS", True):
            self.assertEqual(self.tick(llm), "deferred")
        self.assertEqual(llm.calls, [])

    def test_compaction_folds_older_half(self):
        for i in range(6):
            memory.add(self.session, TeammateLogEntry.KIND_EVENTS, f"alice visited page {i} " + "x" * 200)
        self.activate()
        llm = FakeLLM("FOUND... RUNS... (summary)", _out())
        with patch.object(config, "CONTEXT_WINDOW_TOKENS", 300):
            self.tick(llm)
        s = self.fresh()
        self.assertEqual(s.summary, "FOUND... RUNS... (summary)")
        self.assertIn("SUMMARY OF EARLIER LOG", llm.calls[1]["messages"][0]["content"])
        self.assertNotIn("page 0 ", llm.calls[1]["messages"][0]["content"])
        self.assertTrue(s.log.filter(text__contains="page 0 ").exists())


class BackgroundLookupTests(TeammateSetup, TransactionTestCase):
    """Real threads need real commits (TestCase's open transaction locks SQLite)."""

    def test_lookup_runs_in_background_then_follow_up(self):
        import threading
        release = threading.Event()

        def slow_runner(text):
            release.wait(5)
            return _result()

        self.activate()
        llm = FakeLLM(_out(lookup=LOOKUP))
        self.assertEqual(self.tick(llm, lookup_runner=slow_runner), "batch")
        self.assertIn(self.session.id, loop._LOOKUPS)
        self.age_last_turn()
        self.visit(self.bob)
        self.assertEqual(self.tick(FakeLLM(), lookup_runner=slow_runner), "lookup_running")  # one at a time
        release.set()
        loop._LOOKUPS[self.session.id].join(5)
        self.assertEqual(self.tick(FakeLLM(_out("send", 80, TECH)), lookup_runner=slow_runner), "followup")
        self.assertEqual(TeammateBanner.objects.get().query.ai_reason, LOOKUP["why"])


# ---------------------------------------------------------------------------
# The merged agent's context
# ---------------------------------------------------------------------------

class MergedAgentContextTests(TeammateBase):
    def test_context_on_has_goal_activity_summary_and_doc(self):
        self.visit(self.bob, "https://megacorpone.com/staff")
        self.ask(self.bob, "who works here", summary="Joe Sheer is CEO.")
        doc = TeamDoc.objects.get(session=self.session)
        doc.text = "Part 1: GoDaddy"
        doc.save()
        ctx = memory.shared_context_for_team(self.team, self.alice)
        self.assertIn("Find the CEO's email.", ctx)
        self.assertIn("bob visited https://megacorpone.com/staff", ctx)
        self.assertIn('bob asked the agent: "who works here" -> Joe Sheer is CEO.', ctx)
        self.assertIn("Part 1: GoDaddy", ctx)
        self.assertIn("You are answering alice", ctx)
        self.assertIn("no summary yet", ctx)

    def test_context_off_has_no_team_context(self):
        sessions.stop(self.team)
        sessions.start(self.team, TeammateSession.CONDITION_OFF)
        self.assertIsNone(memory.shared_context_for_team(self.team, self.alice))

    def test_no_session_works_like_context_on(self):
        sessions.stop(self.team)
        self.ask(self.bob, "dns megacorpone.com", summary="A record 1.2.3.4")
        ctx = memory.shared_context_for_team(self.team, self.alice)
        self.assertIn("Find the CEO's email.", ctx)
        self.assertIn("dns megacorpone.com", ctx)

    def test_rolling_summary_every_five_minutes(self):
        self.activate()
        self.tick(FakeLLM(), inline_lookups=True)
        self.assertEqual(self.fresh().rolling_summary, "")  # too early
        TeammateSession.objects.filter(id=self.session.id).update(
            started_at=timezone.now() - timedelta(seconds=config.SUMMARY_EVERY_SECONDS + 5))
        self.age_last_turn()
        self.visit(self.bob)
        self.tick(FakeLLM("Alice is on the About page.", _out()), inline_lookups=True)
        self.assertEqual(self.fresh().rolling_summary, "Alice is on the About page.")
        self.assertIn("Alice is on the About page.", memory.shared_context_for_team(self.team))


# ---------------------------------------------------------------------------
# The Team workspace doc
# ---------------------------------------------------------------------------

class DocTests(TeammateBase):
    def run_query(self, summary="Found mail.megacorpone.com (MX record)."):
        q = Query.objects.create(session=self.osint, user=None, team=self.team, teammate_session=self.session,
                                 user_query="dns megacorpone.com", summary=summary, success=True, duration_ms=5,
                                 ai_reason="They need the mail server.")
        ToolCall.objects.create(query=q, tool_name="dns_lookup", server_name="whoisxml", success=True)
        return q

    def test_merge_keeps_both_peoples_edits(self):
        base = "Part 1:\nPart 2:\nPart 3:\n"
        mine = "Part 1: alpha\nPart 2:\nPart 3:\n"
        theirs = "Part 1:\nPart 2:\nPart 3: gamma\n"
        self.assertEqual(docs.merge3(base, mine, theirs), "Part 1: alpha\nPart 2:\nPart 3: gamma\n")
        self.assertEqual(docs.merge3("hello world", "hello brave world", "hello world!"), "hello brave world!")
        self.assertEqual(docs.merge3("x", "x", "y"), "y")

    def test_save_merges_a_stale_version(self):
        doc = docs.doc_for_team(self.team)
        doc = docs.save(doc, base_version=0, text="Part 1:\nPart 2:\n", user=self.alice)
        v1 = doc.version
        doc = docs.save(doc, base_version=v1, text="Part 1: GoDaddy\nPart 2:\n", user=self.alice)
        doc = docs.save(doc, base_version=v1, text="Part 1:\nPart 2: Joe Sheer\n", user=self.bob)  # stale
        self.assertEqual(doc.text, "Part 1: GoDaddy\nPart 2: Joe Sheer\n")
        self.assertEqual(doc.versions.count(), 3)

    def test_add_to_doc_places_finding_in_structure(self):
        doc = docs.doc_for_team(self.team)
        docs.save(doc, base_version=0, text="Part 1: hosts\n- www\nPart 2: people\n", user=self.alice)
        q = self.run_query()
        llm = FakeLLM({"after_line": 2, "text": "- mail (MX record, dns_lookup)"})
        doc, passage, _ = docs.add_run_to_doc(self.team, q, self.bob, llm)
        self.assertEqual(doc.text, "Part 1: hosts\n- www\n- mail (MX record, dns_lookup)\nPart 2: people\n")
        self.assertIn("1: Part 1: hosts", llm.calls[0]["messages"][0]["content"])
        self.assertIn("They need the mail server.", llm.calls[0]["messages"][0]["content"])
        v = doc.versions.last()
        self.assertEqual((v.kind, v.source_query_id, v.user), ("ai", q.id, None))
        self.assertTrue(self.fresh().log.filter(kind="doc").exists())

    def test_add_to_doc_falls_back_to_a_note_if_model_down(self):
        q = self.run_query()
        doc, passage, _ = docs.add_run_to_doc(self.team, q, self.bob, FakeLLM(RuntimeError("502")))
        self.assertIn("dns megacorpone.com", doc.text)
        self.assertIn("source: dns_lookup", doc.text)

    def test_same_run_is_added_only_once(self):
        q = self.run_query()
        doc, first, existing = docs.add_run_to_doc(self.team, q, self.alice, FakeLLM({"after_line": -1, "text": "- mail (MX)"}))
        self.assertIsNone(existing)
        llm = FakeLLM({"after_line": -1, "text": "- the mail server, worded differently"})
        doc, passage, existing = docs.add_run_to_doc(self.team, q, self.bob, llm)
        self.assertEqual((doc.text, passage, existing.requested_by), ("- mail (MX)", first, self.alice))
        self.assertEqual(llm.calls, [])
        self.assertEqual(doc.versions.filter(kind="ai").count(), 1)
        entry = self.fresh().log.filter(kind="doc").last()
        self.assertEqual((entry.data["user"], entry.data["added_by"], entry.data["already_added"]), ("bob", "alice", True))

    def test_two_clicks_at_the_same_moment_add_one_line(self):
        q, test = self.run_query(), self

        class SlowLLM(FakeLLM):
            def create(self, **kwargs):  # alice's insert lands while bob's is being written
                docs.add_run_to_doc(test.team, q, test.alice, FakeLLM({"after_line": -1, "text": "- alice's line"}))
                return super().create(**kwargs)

        doc, passage, existing = docs.add_run_to_doc(self.team, q, self.bob, SlowLLM({"after_line": -1, "text": "- bob's line"}))
        self.assertEqual((doc.text, existing.requested_by), ("- alice's line", self.alice))

    def test_deleted_finding_can_be_added_again(self):
        q = self.run_query()
        text = "- Mail server is mail.megacorpone.com (MX record, dns_lookup)"
        doc, _, _ = docs.add_run_to_doc(self.team, q, self.alice, FakeLLM({"after_line": -1, "text": text}))
        doc = docs.save(doc, base_version=doc.version, user=self.bob,
                        text="Hosts\n- www.megacorpone.com (A record)\n- Registrar is Gandi (whois_lookup)\n" + text + " checked")
        self.assertIn(q.id, docs.runs_in_doc(doc))   # edited around, still there
        doc = docs.save(doc, base_version=doc.version, user=self.bob,
                        text="Hosts\n- www.megacorpone.com (A record)\n- Registrar is Gandi (whois_lookup)\n")
        self.assertEqual(docs.runs_in_doc(doc), {})
        doc, _, existing = docs.add_run_to_doc(self.team, q, self.bob, FakeLLM({"after_line": -1, "text": text}))
        self.assertIsNone(existing)
        self.assertEqual(docs.runs_in_doc(doc)[q.id].requested_by, self.bob)

    def test_tagged_spans_follow_ai_text_after_edits(self):
        q = self.run_query()
        doc, passage, _ = docs.add_run_to_doc(self.team, q, self.bob, FakeLLM({"after_line": -1, "text": "- mail server: mail.megacorpone.com"}))
        doc = docs.save(doc, base_version=doc.version, text="Results\n" + doc.text + "\nmore notes", user=self.alice)
        spans = docs.tagged_spans(doc)
        self.assertEqual(len(spans), 1)
        self.assertTrue(spans[0]["still_in_final"])
        self.assertEqual(spans[0]["source_run"], q.id)
        self.assertEqual(doc.text[spans[0]["start"]:spans[0]["end"]], "- mail server: mail.megacorpone.com")
        doc = docs.save(doc, base_version=doc.version, text="Results\nnothing", user=self.alice)
        self.assertFalse(docs.tagged_spans(doc)[0]["still_in_final"])

    def test_open_doc_when_no_session(self):
        sessions.stop(self.team)
        d1 = docs.doc_for_team(self.team)
        self.assertIsNone(d1.session_id)
        self.assertEqual(docs.doc_for_team(self.team).id, d1.id)


# ---------------------------------------------------------------------------
# Views
# ---------------------------------------------------------------------------

@override_settings(ALLOWED_HOSTS=["testserver", "localhost", "abc.ngrok-free.app"])
class ViewTests(TeammateBase):
    def login(self, user):
        self.client.force_login(user)
        s = self.client.session
        s[views.ACTIVE_TEAM_SESSION_KEY] = self.team.id
        s.save()

    def post(self, url, data):
        return self.client.post(url, json.dumps(data), content_type="application/json")

    def banner(self):
        q = Query.objects.create(session=self.osint, user=None, team=self.team, teammate_session=self.session,
                                 user_query="dns megacorpone.com", summary="mail.megacorpone.com", success=True,
                                 duration_ms=5)
        return TeammateBanner.objects.create(session=self.session, banner_type="technical", concerns="team",
                                             text="I found a mail server.", confidence=80, query=q)

    def test_researcher_page_is_localhost_only(self):
        self.assertEqual(self.client.get("/researcher/", HTTP_HOST="abc.ngrok-free.app").status_code, 404)
        r = self.client.get("/researcher/", HTTP_HOST="localhost")
        self.assertContains(r, "Start Context ON session", count=0)  # a session is running
        self.assertContains(r, "Context ON session since")
        self.assertEqual(self.client.post(f"/researcher/teams/{self.team.id}/stop/",
                                          HTTP_HOST="abc.ngrok-free.app").status_code, 404)

    def test_researcher_starts_on_or_off_and_exports(self):
        sessions.stop(self.team)
        r = self.client.get("/researcher/", HTTP_HOST="localhost")
        self.assertContains(r, "Start Context ON session")
        self.assertContains(r, "Start Context OFF session")
        self.client.post(f"/researcher/teams/{self.team.id}/start/", {"condition": "off"}, HTTP_HOST="localhost")
        s = sessions.active_session(self.team)
        self.assertEqual(s.condition, "off")
        data = self.client.get(f"/researcher/sessions/{s.id}/log/?format=json", HTTP_HOST="localhost").json()
        self.assertEqual(data["session"]["condition"], "off")
        self.assertIn("team_final_results", data)
        self.assertIn("ai_run_opens", data)
        self.assertEqual(self.client.get(f"/researcher/sessions/{s.id}/log/", HTTP_HOST="localhost").status_code, 200)

    def test_export_has_runs_opens_doc_tags(self):
        b = self.banner()
        self.login(self.alice)
        self.post(f"/teammate/banners/{b.id}/react/", {"action": "open"})
        with patch("researcher.services.llm_provider.get_provider",
                   return_value=FakeLLM({"after_line": -1, "text": "- mail.megacorpone.com"})):
            self.login(self.bob)
            self.post(f"/teammate/banners/{b.id}/react/", {"action": "add_doc"})
        data = self.client.get(f"/researcher/sessions/{self.session.id}/log/?format=json", HTTP_HOST="localhost").json()
        self.assertEqual(data["ai_runs"][0]["shown_to_team"], True)
        self.assertEqual(data["ai_run_opens"][0]["source"], "banner")
        tags = data["team_final_results"]["ai_tagged_passages"]
        self.assertEqual(tags[0]["source_run"], b.query_id)
        self.assertTrue(tags[0]["still_in_final"])
        html = self.client.get(f"/researcher/sessions/{self.session.id}/log/", HTTP_HOST="localhost")
        self.assertContains(html, "AI-sourced passages")

    def test_banner_any_click_closes_it_for_that_person_only(self):
        b = self.banner()
        self.login(self.alice)
        self.assertEqual(self.client.get("/teammate/state/").json()["banner"]["id"], b.id)
        r = self.post(f"/teammate/banners/{b.id}/react/", {"action": "open"})
        self.assertEqual(r.json()["query_id"], b.query_id)
        self.assertIsNone(self.client.get("/teammate/state/").json()["banner"])
        self.assertEqual(AiRunOpen.objects.get().source, "banner")
        self.assertEqual(AiRunOpen.objects.get().banner_id, b.id)
        self.login(self.bob)
        self.assertEqual(self.client.get("/teammate/state/").json()["banner"]["id"], b.id)
        self.post(f"/teammate/banners/{b.id}/react/", {"action": "dismiss"})
        self.assertIsNone(self.client.get("/teammate/state/").json()["banner"])

    def test_banner_add_to_doc(self):
        b = self.banner()
        self.login(self.alice)
        with patch("researcher.services.llm_provider.get_provider",
                   return_value=FakeLLM({"after_line": -1, "text": "- mail.megacorpone.com (DNS)"})):
            r = self.post(f"/teammate/banners/{b.id}/react/", {"action": "add_doc"}).json()
        self.assertEqual(r["passage"], "- mail.megacorpone.com (DNS)")
        self.assertEqual(self.client.get("/teammate/doc/").json()["text"], "- mail.megacorpone.com (DNS)")

    def add(self, url, data=None, text="- mail.megacorpone.com (DNS)"):
        with patch("researcher.services.llm_provider.get_provider",
                   return_value=FakeLLM({"after_line": -1, "text": text})):
            return self.post(url, data or {"action": "add_doc"}).json()

    def test_teammate_sees_who_added_the_banner(self):
        b = self.banner()
        self.login(self.bob)
        self.assertIsNone(self.client.get("/teammate/state/").json()["banner"]["added_by"])
        self.login(self.alice)
        r = self.add(f"/teammate/banners/{b.id}/react/")
        self.assertEqual((r["already_added"], r["added_by"]), (False, "You"))
        self.login(self.bob)
        state = self.client.get("/teammate/state/").json()
        self.assertEqual(state["banner"]["added_by"], "alice")
        self.assertEqual(state["runs_in_doc"], {str(b.query_id): "alice"})
        # A click sent before the page updated adds nothing and says so.
        r = self.add(f"/teammate/banners/{b.id}/react/", text="- again")
        self.assertEqual((r["already_added"], r["added_by"]), (True, "alice"))
        self.assertEqual(self.client.get("/teammate/doc/").json()["text"], "- mail.megacorpone.com (DNS)")

    def test_teammates_open_and_dismiss_are_not_shown(self):
        b = self.banner()
        for action in ("open", "dismiss"):
            TeammateBannerReaction.objects.all().delete()
            self.login(self.alice)
            self.post(f"/teammate/banners/{b.id}/react/", {"action": action})
            self.login(self.bob)
            self.assertEqual(self.client.get("/teammate/state/").json()["banner"],
                             {"id": b.id, "text": b.text, "query_id": b.query_id, "added_by": None})

    def test_adding_from_the_opened_run_marks_the_banner_even_after_deleting(self):
        b = self.banner()
        self.login(self.alice)
        self.assertFalse(self.add("/teammate/doc/add-run/", {"query_id": b.query_id})["already_added"])
        self.assertTrue(self.add("/teammate/doc/add-run/", {"query_id": b.query_id})["already_added"])
        self.login(self.bob)
        self.assertEqual(self.client.get("/teammate/state/").json()["banner"]["added_by"], "alice")
        self.post("/teammate/doc/", {"base_version": 1, "text": ""})
        state = self.client.get("/teammate/state/").json()
        self.assertEqual((state["runs_in_doc"], state["banner"]["added_by"]), ({}, "alice"))

    def test_react_rejects_old_and_bad_actions_and_other_teams(self):
        b = self.banner()
        self.login(self.alice)
        self.assertEqual(self.post(f"/teammate/banners/{b.id}/react/", {"action": "accept"}).status_code, 400)
        outsider = get_user_model().objects.create_user(username="eve", password="pass12345")
        other = Team.objects.create(name="Other", created_by=outsider)
        TeamMembership.objects.create(user=outsider, team=other)
        self.client.force_login(outsider)
        s = self.client.session
        s[views.ACTIVE_TEAM_SESSION_KEY] = other.id
        s.save()
        self.assertEqual(self.post(f"/teammate/banners/{b.id}/react/", {"action": "dismiss"}).status_code, 404)

    def test_no_banners_in_context_off(self):
        sessions.stop(self.team)
        off = sessions.start(self.team, TeammateSession.CONDITION_OFF)
        TeammateBanner.objects.create(session=off, banner_type="technical", text="x", confidence=90)
        self.login(self.alice)
        state = self.client.get("/teammate/state/").json()
        self.assertEqual(state["condition"], "off")
        self.assertFalse(state["context_on"])
        self.assertIsNone(state["banner"])

    def test_recent_searches_show_relative_time(self):
        # #69: Recent searches carry a timestamp the page turns into "3 min ago".
        q = self.ask(self.alice, "alice-timed-search", duration_ms=1)
        self.login(self.alice)
        r = self.client.get(reverse("workspace"))
        self.assertContains(r, 'class="reltime"')
        self.assertContains(r, f'data-ts="{q.created_at.astimezone(timezone.get_current_timezone()).isoformat()}"')
        self.assertContains(r, "function relativeTime(")

    def test_new_search_stays_on_the_team_page(self):
        # Micah, Dec 7: "+ New search" clears the middle column instead of going home.
        self.login(self.alice)
        r = self.client.get(reverse("workspace") + "?new=1")
        self.assertEqual(r.status_code, 200)
        self.assertContains(r, '<a href="?new=1" class="primary" id="newWorkspaceQuery">')
        self.assertContains(r, "function startNewSearch(")

    def test_recent_searches_on_off_and_no_session(self):
        mine = self.ask(self.alice, "alice-own-search", duration_ms=1)
        theirs = self.ask(self.bob, "bob-partner-search", duration_ms=1)
        hidden = Query.objects.create(session=self.osint, user=None, team=self.team, teammate_session=self.session,
                                      user_query="hidden run", duration_ms=1)
        shown = self.banner().query
        self.assertEqual(set(views.visible_queries(self.team, self.alice)), {mine, theirs, shown})
        sessions.stop(self.team)
        self.assertEqual(set(views.visible_queries(self.team, self.alice)), {mine, theirs, shown})  # like ON
        Query.objects.filter(id__in=[mine.id, theirs.id, hidden.id, shown.id]).update(
            created_at=timezone.now() - timedelta(minutes=5))
        sessions.start(self.team, TeammateSession.CONDITION_OFF)
        # Dec 10: teammates share Recent searches in OFF too; AI teammate runs stay out.
        # #114: only this session's searches, so ask them again in the OFF session.
        mine = self.ask(self.alice, "alice-own-search", duration_ms=1)
        theirs = self.ask(self.bob, "bob-partner-search", duration_ms=1)
        Query.objects.create(session=self.osint, user=None, team=self.team, teammate_session=self.session,
                             user_query="hidden run", duration_ms=1)
        self.assertEqual(set(views.visible_queries(self.team, self.alice)), {mine, theirs})
        self.login(self.alice)
        r = self.client.get(reverse("workspace"))
        self.assertContains(r, "alice-own-search")
        self.assertContains(r, "bob-partner-search")
        self.assertNotContains(r, shown.user_query)
        self.assertNotContains(r, hidden.user_query)
        self.assertNotContains(r, memory.SKILL_PROMPTS[0])
        self.assertNotContains(r, "data-skill=")

    def test_recent_searches_only_this_sessions(self):
        # #114 (Pilot 2, Dec 16): practice and Round 1 searches showed during Round 2.
        practice = self.ask(self.alice, "crosswind-practice", duration_ms=1)
        round1_run = self.banner().query
        Query.objects.filter(id__in=[practice.id, round1_run.id]).update(
            created_at=timezone.now() - timedelta(minutes=30))
        sessions.stop(self.team)
        self.assertEqual(set(views.visible_queries(self.team, self.alice)), {practice, round1_run})  # no session: all
        sessions.start(self.team, TeammateSession.CONDITION_ON)
        round2 = self.ask(self.bob, "round-2-search", duration_ms=1)
        self.assertEqual(set(views.visible_queries(self.team, self.alice)), {round2})
        self.login(self.alice)
        r = self.client.get(reverse("workspace"))
        self.assertContains(r, "round-2-search")
        self.assertNotContains(r, "crosswind-practice")
        self.assertNotContains(r, round1_run.user_query)
        rows = self.client.get(f"/teammate/state/?after=0&running={practice.id}").json()["queries"]
        self.assertEqual([q["id"] for q in rows], [round2.id])
        r = self.client.get(reverse("workspace") + f"?query_id={practice.id}")
        self.assertNotContains(r, "crosswind-practice")

    def test_state_returns_new_searches_after_id(self):
        first = self.ask(self.alice, "first", duration_ms=1)
        self.login(self.alice)
        rows = self.client.get(f"/teammate/state/?after={first.id}").json()["queries"]
        self.assertEqual(rows, [])
        new = self.ask(self.bob, "bob's new one", duration_ms=1)
        rows = self.client.get(f"/teammate/state/?after={first.id}").json()["queries"]
        self.assertEqual([r["id"] for r in rows], [new.id])
        self.assertEqual(rows[0]["author"], "bob")
        running = self.ask(self.bob, "still running")
        Query.objects.filter(id=running.id).update(success=True, duration_ms=5, summary="done")
        rows = self.client.get(f"/teammate/state/?after={running.id}&running={running.id}").json()["queries"]
        self.assertEqual([(r["id"], r["is_running"]) for r in rows], [(running.id, False)])

    def test_opening_ai_run_from_recent_is_logged(self):
        b = self.banner()
        self.login(self.bob)
        self.post("/teammate/runs/open/", {"query_id": b.query_id, "source": "recent"})
        o = AiRunOpen.objects.get()
        self.assertEqual((o.user, o.source, o.banner_id), (self.bob, "recent", b.id))
        self.assertTrue(self.fresh().log.filter(kind="open", text__contains="Recent searches").exists())
        human = self.ask(self.alice, "human")
        self.assertFalse(self.post("/teammate/runs/open/", {"query_id": human.id}).json()["logged"])

    def test_doc_get_save_merge_and_ai_paste_tag(self):
        self.login(self.alice)
        d = self.client.get("/teammate/doc/").json()
        self.assertEqual((d["version"], d["text"]), (0, ""))
        d = self.post("/teammate/doc/", {"base_version": 0, "text": "Part 1:\nPart 2:\n"}).json()
        v = d["version"]
        self.post("/teammate/doc/", {"base_version": v, "text": "Part 1: GoDaddy\nPart 2:\n"})
        self.login(self.bob)
        run = self.banner().query
        d = self.post("/teammate/doc/", {"base_version": v, "text": "Part 1:\nPart 2: mail.megacorpone.com\n",
                                         "paste_from_run": run.id, "pasted_text": "mail.megacorpone.com"}).json()
        self.assertEqual(d["text"], "Part 1: GoDaddy\nPart 2: mail.megacorpone.com\n")
        last = TeamDocVersion.objects.last()
        self.assertEqual((last.kind, last.source_query_id), ("paste_ai", run.id))

    def test_add_run_endpoint_only_for_ai_runs(self):
        self.login(self.alice)
        human = self.ask(self.alice, "human", summary="x", success=True)
        self.assertEqual(self.post("/teammate/doc/add-run/", {"query_id": human.id}).status_code, 400)
        run = self.banner().query
        with patch("researcher.services.llm_provider.get_provider",
                   return_value=FakeLLM({"after_line": -1, "text": "- mail"})):
            self.assertTrue(self.post("/teammate/doc/add-run/", {"query_id": run.id}).json()["ok"])

    def test_workspace_layout_context_on(self):
        self.login(self.alice)
        r = self.client.get(reverse("workspace"))
        self.assertContains(r, 'id="aiBanner"')
        self.assertContains(r, 'id="aiOpen"')
        self.assertContains(r, 'id="aiAddDoc"')
        self.assertContains(r, "Team workspace")
        self.assertContains(r, 'id="docText"')
        for p in memory.SKILL_PROMPTS:
            self.assertContains(r, p)
        self.assertNotContains(r, 'id="aiCol"')
        self.assertNotContains(r, 'id="aiChat"')
        self.assertNotContains(r, 'id="bellBtn"')
        self.assertNotContains(r, 'id="contextCol"')

    def test_workspace_no_session_has_skills_and_doc(self):
        sessions.stop(self.team)
        self.login(self.alice)
        r = self.client.get(reverse("workspace"))
        self.assertContains(r, memory.SKILL_PROMPTS[0])
        self.assertContains(r, 'id="docText"')
        self.assertIsNone(self.client.get("/teammate/state/").json()["banner"])


@override_settings(ALLOWED_HOSTS=["testserver"])
class CaptureTests(TeammateBase):
    """Browsing capture runs during every session, ON or OFF (Micah, Dec 7)."""

    def _login(self, user):
        self.client.force_login(user)
        s = self.client.session
        s[views.ACTIVE_TEAM_SESSION_KEY] = self.team.id
        s.save()

    def _capture(self, url):
        r = self.client.post("/api/extension/events/", json.dumps({"url": url, "site_name": "a"}),
                             content_type="application/json")
        return r.json()["created"]

    def test_capture_on_in_both_conditions_off_without_session(self):
        self._login(self.alice)
        self.assertTrue(self.client.get("/api/extension/status/").json()["context_aware_enabled"])
        self.assertTrue(self._capture("https://a.example"))
        sessions.stop(self.team)
        self.assertFalse(self._capture("https://b.example"))
        sessions.start(self.team, TeammateSession.CONDITION_OFF)
        self.assertTrue(self.client.get("/api/extension/status/").json()["context_aware_enabled"])
        self.assertTrue(self._capture("https://c.example"))
        self.assertEqual(BrowsingEvent.objects.count(), 2)

    def test_participant_toggle_no_longer_changes_capture(self):
        sessions.stop(self.team)
        self._login(self.alice)
        r = self.client.post("/api/extension/toggle/")
        self.assertFalse(r.json()["context_aware_enabled"])

    def test_no_participant_switch_on_pages(self):
        self._login(self.alice)
        self.assertNotContains(self.client.get(reverse("workspace")), 'id="contextToggle"')
        self.assertNotContains(self.client.get("/"), 'id="contextToggle"')


class HelperTests(TestCase):
    def test_limit_sentences(self):
        self.assertEqual(agent.limit_sentences("A. B.", 2), ("A. B.", False))
        self.assertEqual(agent.limit_sentences("A. B. C.", 2), ("A. B.", True))

    def test_parse_output_rejects_non_json(self):
        with self.assertRaises(ValueError):
            agent.parse_output("no json here")

    def test_insert_after_line(self):
        self.assertEqual(docs.insert_after_line("", -1, "x"), "x")
        self.assertEqual(docs.insert_after_line("a\nb", 1, "x"), "a\nx\nb")
        self.assertEqual(docs.insert_after_line("a\nb", 0, "x"), "x\na\nb")
        self.assertEqual(docs.insert_after_line("a", 9, "x"), "a\n\nx")


@override_settings(ALLOWED_HOSTS=["testserver"])
class MergedAgentToolTests(TeammateSetup, TransactionTestCase):
    """Dec 7 follow-ups: skill buttons run no lookups; the agent can write to the doc (ON only)."""

    def login(self, user):
        self.client.force_login(user)
        s = self.client.session
        s[views.ACTIVE_TEAM_SESSION_KEY] = self.team.id
        s.save()

    def stream(self, text):
        seen = {}

        def fake_run(**kw):
            seen.update(kw)
            return SimpleNamespace(success=True, error=None, action=None, params=None, server_used=None,
                                   formatted_response="ok", raw_results={}, tool_calls_made=[],
                                   answer_source="agent_only")

        with patch.object(views, "get_runtime", return_value=SimpleNamespace(process_query_sync=fake_run)), \
                patch("researcher.services.followups.generate_followups", return_value=[]):
            r = self.client.get("/search/stream/", {"query": text})
            b"".join(r.streaming_content)
        return seen

    def test_skill_button_skips_parser_and_lookups(self):
        self.login(self.alice)
        r = self.client.post("/parse/", json.dumps({"query": memory.SKILL_PROMPTS[1]}), content_type="application/json")
        self.assertTrue(r.json()["no_tool"])
        kw = self.stream(memory.SKILL_PROMPTS[1])
        from researcher.services.mcp_client import AGENT_ALLOWED_TOOLS
        self.assertEqual(kw["exclude_tools"], frozenset(AGENT_ALLOWED_TOOLS))
        self.assertIsNone(self.stream("whois megacorpone.com")["exclude_tools"])

    def test_doc_tool_on_in_context_on_off_in_context_off(self):
        self.login(self.alice)
        kw = self.stream("add that to the doc")
        self.assertEqual([t["name"] for t in kw["extra_tools"]], ["add_to_team_doc"])
        q = Query.objects.filter(user_query="add that to the doc").last()
        out = kw["extra_tool_handler"]("add_to_team_doc", {"text": "- MX: gandi + mail"})
        self.assertTrue(out["ok"])
        v = TeamDoc.objects.get(session=self.session).versions.last()
        self.assertEqual((v.kind, v.source_query_id, v.inserted_text), ("ai", q.id, "- MX: gandi + mail"))
        sessions.stop(self.team)
        sessions.start(self.team, TeammateSession.CONDITION_OFF)
        self.assertIsNone(self.stream("add that to the doc")["extra_tools"])

    def test_add_my_findings_button(self):
        """Dec 11 (#81): the 'Add my findings to the doc' skill button, Context ON only."""
        self.login(self.alice)
        r = self.client.get(reverse("workspace"))
        self.assertContains(r, f'data-skill="{memory.ADD_MY_FINDINGS_PROMPT}"')
        self.assertContains(r, 'id="skillPromptsData"')  # follow-up skill buttons (Dec 11)
        r = self.client.post("/parse/", json.dumps({"query": memory.ADD_MY_FINDINGS_PROMPT}),
                             content_type="application/json")
        self.assertTrue(r.json()["no_tool"])
        kw = self.stream(memory.ADD_MY_FINDINGS_PROMPT)
        from researcher.services.mcp_client import AGENT_ALLOWED_TOOLS
        self.assertEqual(kw["exclude_tools"], frozenset(AGENT_ALLOWED_TOOLS))
        self.assertEqual([t["name"] for t in kw["extra_tools"]], ["add_to_team_doc"])
        self.assertIn(memory.ADD_MY_FINDINGS_PROMPT, kw["extra_system"])
        self.assertIn("You are answering alice", kw["extra_system"])
        sessions.stop(self.team)
        sessions.start(self.team, TeammateSession.CONDITION_OFF)
        self.assertNotContains(self.client.get(reverse("workspace")), "data-skill=")

    def test_agent_write_places_under_a_heading(self):
        doc = docs.doc_for_team(self.team)
        docs.save(doc, base_version=0, text="Part 1:\nPart 2:\n", user=self.alice)
        docs.agent_write(self.team, self.alice, None, {"text": "- robots.txt leaks ports 8080, 9000", "after_line": "Part 1:"})
        self.assertEqual(docs.doc_for_team(self.team).text, "Part 1:\n- robots.txt leaks ports 8080, 9000\nPart 2:\n")
        docs.agent_write(self.team, self.alice, None, {"text": "- end note", "after_line": "nope"})
        self.assertTrue(docs.doc_for_team(self.team).text.endswith("- end note"))

    def test_planner_asks_for_short_answers(self):
        from researcher.services.mcp_client import OSINTMCPClient
        self.assertIn("at most about 150 words", OSINTMCPClient._PLANNER_SYSTEM_PROMPT)
