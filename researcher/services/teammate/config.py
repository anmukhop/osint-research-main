"""AI teammate settings.

Plain code constants, on purpose (research/taaf-agent-design.md, "On/off and
settings"): each session records these values and the git commit it ran
with, so the paper can say which session used which settings. Change them
here, commit, then start a new session.
"""

import os

# The TAAF proactivity level. A banner is sent only when the agent's own
# confidence (0-100) is at least this. The agent is never told this number.
# Nov 24 (#80): 90. Nov 25 (Micah, after calibration: honest confidence ran
# 42-72 once the agent could no longer see the cutoff): 65.
# Nov 25 (Micah): 55 for the recorded MegaCorp One demo only.
# Dec 3/7 (Anirban's changes, Micah): 55, applied after the event gate below.
CONFIDENCE_THRESHOLD = 55

# Loop timing. Dec 3 (Anirban): look at the team's events every 30 s.
BATCH_SECONDS = 30        # the gate is checked (and events logged) this often
TICK_SECONDS = 1          # how often the run_teammate process checks
# Heartbeat (idle) turns are gone (Dec 7): with the gate, an idle team gets
# nothing. Kept at 0 so old code paths stay off.
HEARTBEAT_SECONDS = 0

# Event gate (Anirban, Dec 3; Micah, Dec 7 + #91). The agent may start a run only
# when ALL of these hold; otherwise nothing fires. Events = browser-extension
# events + each teammate's questions to the middle agent ("chat").
GATE_MIN_EVENTS = 5                # at least 5 events since the session started (Micah, #91)
GATE_WINDOW_SECONDS = 120          # the "each teammate" check looks at the last 2 minutes
GATE_EACH_MEMBER = True            # at least 1 event from each teammate in that window
GATE_MIN_TEAM_QUERIES = 2          # the team has asked the platform >= 2 times this session

# Code safety limits (#80). The LLM decides; these only catch runaways.
MIN_SECONDS_BETWEEN_BANNERS = 120
# "Never repeat a suggestion someone dismissed" (Micah, Nov 24): the agent
# checks every banner against the dismissed ones itself (same idea = repeat)
# and says so in its output; this wording check (0-1, difflib ratio) is only
# a backstop.
REPEAT_SIMILARITY = 0.8

# Banner length (Micah, Nov 24, after the first test: "more concise, simpler
# terms"): one sentence, at most 25 words. Longer ones are held back and
# logged as blocked, not cut. Chat replies: at most 3 short sentences (prompt).
MAX_BANNER_SENTENCES = 1
MAX_BANNER_WORDS = 25

# Context log compaction (#80): summarize the older half at ~70% full.
COMPACT_AT_FRACTION = 0.70
# The model's context window, in tokens. VT ARC was down when this was
# written (Nov 24), so this is a placeholder until it can be checked.
# OPEN QUESTION for Micah (end of build).
CONTEXT_WINDOW_TOKENS = int(os.getenv("TEAMMATE_CONTEXT_TOKENS", "32000"))
CHARS_PER_TOKEN = 4       # rough estimate used to measure the log

# Output budget per turn (VT ARC caps non-streaming replies near 8000
# tokens including the provider's reasoning headroom).
TURN_MAX_TOKENS = 1500
CHAT_MAX_TOKENS = 400
COMPACTION_MAX_TOKENS = 2000
LLM_TIER = "main"

# "Participants' own queries go first" (#80). VT ARC gives no capacity
# signal; Micah (Nov 24): never wait. Set True to make batch/heartbeat turns
# wait while a participant's query is still running.
DEFER_WHILE_PARTICIPANT_QUERY_RUNS = False
RUNNING_QUERY_MAX_AGE_SECONDS = 300  # older unfinished queries count as dead

# Rolling session summary for the query agent (Micah, Nov 25): written every
# 5 minutes in the background, so the query agent can draft the team's report
# even before the log is long enough to be compacted.
SUMMARY_EVERY_SECONDS = 300

# Lookups the agent runs itself (technical auto-run).
LOOKUP_TIMEOUT_SECONDS = 300
# Micah, Dec 7: at most 10 per session (the Nov 24 test ran 15 unprompted).
MAX_LOOKUPS_PER_SESSION = 10
# "Passive lookups" only (Dec 3): the AI's own runs never use the tools that
# contact the target or other live sites (mcp_client.LIVE_CONTACT_TOOLS).
# Domain Research Suite tools are already off for everyone (AGENT_ALLOWED_TOOLS).
AI_RUNS_PASSIVE_ONLY = True

# Leadership interventions are future work (Anirban, Dec 3). The kinds and
# definitions below stay for that work but are not in the live prompt.
LEADERSHIP_ENABLED = False

# The doc and the workspace sync: how often the page checks for the
# teammate's edits while the Team workspace tab is open.
DOC_POLL_SECONDS = 3

# How often the workspace page asks for new banners and searches, in seconds, and
# only while the tab is visible. 3 s for the spring study (Micah, Dec 31; was 10).
# On ngrok's free plan (20k requests/month), 3 s is about 1,200 requests per person per hour.
POLL_SECONDS = 3

LEADERSHIP_KINDS = {
    "monitoring_progress": "monitoring progress/coverage",
    "clarifying_goal": "clarifying the goal or task",
    "dividing_work": "suggesting how to divide work",
    "helping_stuck": "helping someone stuck",
    "duplicated_work": "flagging duplicated work or silos",
}

# One-line definitions shown to the agent so it can tell neighboring kinds
# apart (Nov 25 staged tests mixed up dividing vs. duplicated work, and
# monitoring never mentioned time). The five kinds themselves are #80's.
LEADERSHIP_DEFINITIONS = {
    "monitoring_progress": "time vs. plan: the team is behind the document's time budget, or parts of the "
                           "checklist nobody has touched are running out of time; say what's left and how long",
    "clarifying_goal": "someone is doing something outside the goal or against the rules (e.g. a forbidden path, "
                       "the domain's earlier owner, an off-limits site); point back to what the task asks",
    "dividing_work": "there is no split yet (early on, or a new part starts) and both are about to do the same "
                     "next step; suggest who could take what",
    "helping_stuck": "one person has stalled: idle for minutes, or repeating failing searches/queries; give "
                     "them a concrete next step",
    "duplicated_work": "after a split exists, two people are working on the same thing (same page, same "
                       "question) or one person's findings aren't reaching the other; point out the overlap",
}


def snapshot() -> dict:
    """Every setting above, for the session record."""
    return {
        "CONFIDENCE_THRESHOLD": CONFIDENCE_THRESHOLD,
        "BATCH_SECONDS": BATCH_SECONDS,
        "GATE_WINDOW_SECONDS": GATE_WINDOW_SECONDS,
        "GATE_MIN_EVENTS": GATE_MIN_EVENTS,
        "GATE_EACH_MEMBER": GATE_EACH_MEMBER,
        "GATE_MIN_TEAM_QUERIES": GATE_MIN_TEAM_QUERIES,
        "MAX_LOOKUPS_PER_SESSION": MAX_LOOKUPS_PER_SESSION,
        "AI_RUNS_PASSIVE_ONLY": AI_RUNS_PASSIVE_ONLY,
        "LEADERSHIP_ENABLED": LEADERSHIP_ENABLED,
        "MIN_SECONDS_BETWEEN_BANNERS": MIN_SECONDS_BETWEEN_BANNERS,
        "REPEAT_SIMILARITY": REPEAT_SIMILARITY,
        "MAX_BANNER_SENTENCES": MAX_BANNER_SENTENCES,
        "MAX_BANNER_WORDS": MAX_BANNER_WORDS,
        "COMPACT_AT_FRACTION": COMPACT_AT_FRACTION,
        "CONTEXT_WINDOW_TOKENS": CONTEXT_WINDOW_TOKENS,
        "TURN_MAX_TOKENS": TURN_MAX_TOKENS,
        "DEFER_WHILE_PARTICIPANT_QUERY_RUNS": DEFER_WHILE_PARTICIPANT_QUERY_RUNS,
        "POLL_SECONDS": POLL_SECONDS,
        "DOC_POLL_SECONDS": DOC_POLL_SECONDS,
        "SUMMARY_EVERY_SECONDS": SUMMARY_EVERY_SECONDS,
    }
