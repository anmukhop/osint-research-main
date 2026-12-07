"""Start and stop study sessions (researcher controls only).

One session = the researcher starts it in Context ON or Context OFF,
participants work, the researcher stops it (Micah, Nov 24 and Dec 7, #81).
The condition is per session, so a team can do one session in each
(within-team design). Each session starts with a fresh log, memory and Team
final results doc, and records the settings it ran with. Browsing capture is
on during every session, ON or OFF (Micah, Dec 7), so both conditions have
the same activity data; only ON sessions have the AI loop.
"""

import os
import subprocess
from pathlib import Path

from django.utils import timezone

from researcher.models import TeamDoc, TeammateLogEntry, TeammateSession

from . import config, memory, prompts

REPO_DIR = Path(__file__).resolve().parents[3]


def git_commit() -> str:
    """HEAD commit, with '-dirty' if there are uncommitted changes."""
    try:
        sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO_DIR, capture_output=True,
                             text=True, timeout=5).stdout.strip()
        dirty = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"], cwd=REPO_DIR,
                               capture_output=True, text=True, timeout=5).stdout.strip()
        return (sha + "-dirty") if (sha and dirty) else (sha or "unknown")
    except Exception:
        return "unknown"


def _model_name() -> str:
    provider = os.getenv("LLM_PROVIDER", "openai_compat")
    try:
        from researcher.services.llm_provider import get_provider
        return f"{provider}:{get_provider().model_for(config.LLM_TIER)}"
    except Exception:
        return provider


def active_session(team) -> TeammateSession | None:
    return TeammateSession.objects.filter(team=team, ended_at__isnull=True).order_by("-started_at").first()


def start(team, condition: str = TeammateSession.CONDITION_ON) -> TeammateSession:
    existing = active_session(team)
    if existing:
        return existing
    if condition not in (TeammateSession.CONDITION_ON, TeammateSession.CONDITION_OFF):
        raise ValueError(f"unknown condition {condition!r}")
    settings = config.snapshot()
    settings["prompt_hash"] = prompts.prompt_hash()
    s = TeammateSession.objects.create(
        team=team,
        condition=condition,
        threshold=config.CONFIDENCE_THRESHOLD,
        git_commit=git_commit(),
        model_name=_model_name(),
        goal_text=team.goal_text,
        settings=settings,
    )
    TeamDoc.objects.create(team=team, session=s)
    memory.add(s, TeammateLogEntry.KIND_CONTROL,
               f"researcher started a Context {'ON' if s.context_on else 'OFF'} session",
               {"condition": s.condition, "threshold": s.threshold, "git_commit": s.git_commit,
                "model": s.model_name, "settings": settings})
    return s


def stop(team) -> TeammateSession | None:
    s = active_session(team)
    if s is None:
        return None
    now = timezone.now()
    s.banners.filter(replaced_at__isnull=True).update(replaced_at=now)
    s.ended_at = now
    s.save(update_fields=["ended_at"])
    memory.add(s, TeammateLogEntry.KIND_CONTROL, "researcher stopped the session")
    return s
