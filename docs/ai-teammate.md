# AI teammate and study sessions

The platform runs a study session per team in one of two conditions. In **Context ON**, the agent knows what the whole team is doing: it watches the team's activity, runs passive lookups on its own and tells the team about useful results in a one-sentence banner. In **Context OFF**, the agent answers each question with no team context. This version follows Anirban's Dec 3, 2026 changes. The Nov 2026 version (right-hand AI teammate chat, checklist, leadership banners) is in git history and the PhD repo's #81 notes.

## What participants see

- **Left pane**, two tabs:
  - **Recent searches.** In Context ON, the whole team's searches, plus the AI teammate's runs that were shown as a banner (labeled *AI teammate*). In Context OFF, the whole team's searches too, but no AI teammate runs (Dec 10: only the agent loses context). New searches from your partner appear within a poll (10 s).
  - **Team workspace.** One shared plain-text doc per session. Both teammates (and the AI) write in it, it saves automatically, and two people can type at once: the server merges their edits. This is the team's graded output.
- **Middle:** one general-purpose agent, the query agent (the separate AI teammate chat is gone). In Context ON, it also knows the Team Goal, the team's latest activity, the AI teammate's 5-minute summary and the doc. **Skill buttons** under the question box fill in a prompt: *What are my teammates doing?*, *Where should I work next?*, *Summarize what the team has found so far.* They answer from team context only, with no lookups. There are no skill buttons in Context OFF.
  - In Context ON (and with no session running), people can ask the agent to **write into the doc** ("add that to the doc"). It adds 1–3 short lines, under the matching heading if there is one, and the text is tagged as AI-written from that answer. This doesn't work in Context OFF (Micah, Dec 7).
  - Answers are short by default (about 150 words) unless someone asks for a full write-up. This applies in both conditions.
  - A thread reads like a chat: each question is a bubble on the right, and each answer a card on the left labeled *Agent* (or *AI teammate run*), with the tools used and the time taken.
- **Banner** (Context ON only), under the top bar, seen by both teammates. It says in one sentence what the AI teammate did and found. Buttons:
  - **Open** shows the full run in the middle pane: why the AI ran it, its steps and tool calls, and the results. At the bottom is an **Add this to our team doc** button.
  - **Add to doc** has the AI write the finding into the doc. If the doc has a structure (headings, parts, lists), the agent places it where it fits. Otherwise it adds a short note with the finding, evidence and result.
  - **Dismiss.**
  Any click closes the banner for that person only. A newer banner replaces it.

  A finding is added **only once** (Micah, Dec 31). After one teammate adds it, the other teammate's Add to doc button is greyed out and reads "alice added this to the team doc"; Open and Dismiss still work. The button inside the opened run does the same. If the team deletes the text, the opened run's button works again, but the banner doesn't offer it again. Teammates never see each other's Open or Dismiss. A second click that still gets through adds nothing and is logged.
- **No session running** (normal lab use): the page works like Context ON (whole team's searches, doc, skill buttons) but has no banners and no browsing capture.

## Running a session (researcher)

1. `python manage.py migrate`
2. Start the site and the loop. `scripts/share_with_ngrok.sh` starts both. By hand:
   - `python manage.py runserver`
   - `python manage.py run_teammate` (a separate process; restart it on its own at any time)
3. Open **http://localhost:8000/researcher/**. This page works only at localhost, never through the ngrok link.
   - Paste the CTF document, exactly as participants get it, into **Team Goal** and save.
   - Click **Start Context ON session** or **Start Context OFF session**. The condition is set per session, so one team can do one session in each condition (within-team design; counterbalance the order across teams).
   - Click **Stop session** at the end. Each start–stop is one session with its own log, doc and export.
   - Browsing capture (the extension) is on during every session, ON or OFF, and off otherwise.
4. Each session has a **log** page and a **JSON export**. Both include the condition, settings and git commit, the full log, every AI run (shown or not), the banners with every click, every opening of an AI run (who, when, which banner, from the banner or from Recent searches), every team query, and the final doc. In the doc, passages the AI wrote, or that were pasted from an AI run, are **tagged with their source run** (researchers only), along with whether each is still in the final text.

## How the AI teammate decides (Context ON)

- **Events** are browser-extension events plus each teammate's questions to the middle agent (skill-button questions count too). The agent also reads short summaries of the answers and the banner clicks.
- Every **30 s** the loop logs new activity and checks the **gate**. All of these must hold, or nothing happens:
  - at least **5 events since the session started** (Micah, #91);
  - at least **1 event from each teammate in the last 2 minutes**;
  - the team has asked the platform at least **2 questions this session**.
- When the gate passes, the agent may ask for a **passive lookup**. It uses the same tools as the query agent, minus those that contact the target (`LIVE_CONTACT_TOOLS`), and the Domain Research Suite tools are off for everyone. Lookups are capped at **10 per session**.
- When the lookup returns, a follow-up turn (no gate needed) decides whether the result is worth a banner. A banner is shown only if:
  - the agent's honest confidence is **≥ 55** (the agent never sees the number);
  - it reports a run that succeeded;
  - it is one sentence of at most 25 words;
  - the last banner was at least **2 minutes** ago;
  - it doesn't repeat a dismissed banner.

  Runs without a shown banner stay out of Recent searches; they are in the researcher log only.
- **Technical only.** There are no leadership banners, no banners addressed to one person, and no checklist. Leadership interventions are future work. Their definitions are kept in `config.py` behind `LEADERSHIP_ENABLED = False`, and `manage.py teammate_scenarios` (the Nov 25 staged tests) only runs when that flag is on.
- When the researcher stops an ON session, an **end-of-session impact review** rates each banner: acted on, impact none/some/big, and one sentence of evidence. It reads the log and the final doc.
- When the log reaches ~70% of the context window, the older half is summarized. The full log is never deleted. If the model is down, the agent goes silent and the gap is logged.

## Settings

All in `researcher/services/teammate/config.py`. Change a value, commit, then start a new session; each session records the settings and commit it ran with.

- `CONFIDENCE_THRESHOLD = 55`
- `BATCH_SECONDS = 30`, `GATE_WINDOW_SECONDS = 120`, `GATE_MIN_EVENTS = 5`, `GATE_EACH_MEMBER = True`, `GATE_MIN_TEAM_QUERIES = 2`
- `MIN_SECONDS_BETWEEN_BANNERS = 120`, `MAX_LOOKUPS_PER_SESSION = 10`, `AI_RUNS_PASSIVE_ONLY = True`
- `LEADERSHIP_ENABLED = False`
- `POLL_SECONDS = 3` (banners and new searches), `DOC_POLL_SECONDS = 3` (while the doc tab is open)
- `CONTEXT_WINDOW_TOKENS`: placeholder (32000, or env `TEAMMATE_CONTEXT_TOKENS`) until the VT ARC model's real window is checked.

Design: `research/taaf-agent-design.md` in the PhD repo (#80); build ticket #81 (Dec 7 rework spec in its comments).
