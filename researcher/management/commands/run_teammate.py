"""Run the AI teammate loop: `python manage.py run_teammate`.

A separate process from the web server (Micah, Nov 24, #81), so it can be
restarted on its own and a crash doesn't take the site down.
scripts/share_with_ngrok.sh starts it next to the server.
"""

import logging
import time

from django.core.management.base import BaseCommand
from django.db import close_old_connections

from researcher.services.llm_provider import get_provider
from researcher.services.teammate import config, loop

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    help = "Run the event-driven AI teammate for every team with a Context ON session."

    def add_arguments(self, parser):
        parser.add_argument("--once", action="store_true", help="Run one pass and exit (for testing).")

    def handle(self, *args, **opts):
        llm = get_provider()
        self.stdout.write(
            f"AI teammate running: threshold {config.CONFIDENCE_THRESHOLD}, "
            f"gate every {config.BATCH_SECONDS} s (>= {config.GATE_MIN_EVENTS} events this session, "
            f"each teammate in the last {config.GATE_WINDOW_SECONDS} s, >= {config.GATE_MIN_TEAM_QUERIES} team queries), "
            f"max {config.MAX_LOOKUPS_PER_SESSION} runs/session. Context ON sessions only. Ctrl+C to stop."
        )
        while True:
            close_old_connections()
            results = loop.tick(llm)
            for sid, what in results.items():
                if what not in ("waiting", "idle"):
                    self.stdout.write(f"session {sid}: {what}")
            if opts["once"]:
                return
            time.sleep(config.TICK_SECONDS)
