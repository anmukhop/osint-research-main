import uuid
from django.db import models
import secrets
import string
from django.contrib.auth import get_user_model

User = get_user_model()


class Session(models.Model):
    """Anonymous user session, identified by a UUID cookie."""
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    created_at = models.DateTimeField(auto_now_add=True)
    last_seen_at = models.DateTimeField(auto_now=True)

    class Meta:
        indexes = [models.Index(fields=['last_seen_at'])]

    def __str__(self):
        return f"Session({self.id})"


class Query(models.Model):
    """One row per user query submitted via the search UI."""
    id = models.BigAutoField(primary_key=True)
    session = models.ForeignKey(
        Session, on_delete=models.CASCADE, related_name='queries'
    )
    created_at = models.DateTimeField(auto_now_add=True)

    user = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True, blank=True,
        related_name='queries',
    )
    team = models.ForeignKey(
        'Team',
        on_delete=models.SET_NULL,
        null=True, blank=True,
        related_name='queries',
    )

    user_query = models.TextField()
    interpreted_action = models.CharField(max_length=128, null=True, blank=True)
    interpreted_params = models.JSONField(null=True, blank=True)
    server_used = models.CharField(max_length=64, null=True, blank=True)

    success = models.BooleanField(default=False)
    error = models.TextField(null=True, blank=True)
    summary = models.TextField(null=True, blank=True)
    raw_results = models.JSONField(null=True, blank=True)

    duration_ms = models.IntegerField(null=True, blank=True)

    suggested_queries = models.JSONField(null=True, blank=True)
    # Set when the AI teammate ran this query itself (technical auto-run),
    # so its own lookups aren't fed back to it as participant activity.
    teammate_session = models.ForeignKey(
        'TeammateSession',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='lookups',
    )
    # Why the AI teammate ran this lookup (its own words), shown with the run
    # when a participant opens it (Dec 3 spec: steps, tool calls, reasoning).
    ai_reason = models.TextField(blank=True, default='')
    parent_query = models.ForeignKey(
        'self',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='child_queries',
    )

    class Meta:
        indexes = [
            models.Index(fields=['session', '-created_at']),
            models.Index(fields=['team', '-created_at']),
            models.Index(fields=['user', '-created_at']),
            models.Index(fields=['-created_at']),
            models.Index(fields=['interpreted_action']),
            models.Index(fields=['parent_query']),
        ]

    def __str__(self):
        return f"Query({self.id}: {self.user_query[:50]})"


class ToolCall(models.Model):
    """One row per individual tool invocation within a query.

    Currently each Query produces exactly one ToolCall. Once we add
    multi-tool orchestration in step 2, a single Query may produce many.
    """
    id = models.BigAutoField(primary_key=True)
    query = models.ForeignKey(
        Query, on_delete=models.CASCADE, related_name='tool_calls'
    )
    created_at = models.DateTimeField(auto_now_add=True)

    tool_name = models.CharField(max_length=128)
    server_name = models.CharField(max_length=64)
    arguments = models.JSONField(null=True, blank=True)
    result = models.JSONField(null=True, blank=True)

    success = models.BooleanField(default=False)
    error = models.TextField(null=True, blank=True)
    duration_ms = models.IntegerField(null=True, blank=True)

    class Meta:
        indexes = [
            models.Index(fields=['query', 'created_at']),
            models.Index(fields=['tool_name']),
        ]

    def __str__(self):
        return f"ToolCall({self.tool_name})"
    
def _generate_invite_code() -> str:
    """Generate a short, human-friendly invite code.

    Uses uppercase A–Z and digits 0–9 minus visually ambiguous chars (O/0, I/1).
    10 characters gives ~10^15 possibilities — collision risk is effectively nil
    for our scale, but we still check for uniqueness at save time.
    """
    alphabet = "".join(c for c in string.ascii_uppercase + string.digits if c not in "O0I1")
    return "".join(secrets.choice(alphabet) for _ in range(10))


class Team(models.Model):
    """A collaborative workspace. Users join via invite code and share queries.

    For the MVP, teams are additive only — no leave / no delete / no rename.
    Each team has a unique invite code; the owner is the user who created it.
    """
    id = models.BigAutoField(primary_key=True)
    name = models.CharField(max_length=120)
    invite_code = models.CharField(max_length=12, unique=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)
    created_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='teams_created',
    )
    members = models.ManyToManyField(
        User,
        through='TeamMembership',
        related_name='teams',
    )
    # "Team Goal": the CTF document exactly as participants get it, pasted by
    # the researcher on the localhost-only researcher page. The AI teammate
    # reads it at the top of every turn (research/taaf-agent-design.md).
    goal_text = models.TextField(blank=True, default='')

    class Meta:
        indexes = [models.Index(fields=['-created_at'])]

    def save(self, *args, **kwargs):
        """Assign a unique invite_code on first save if one isn't set."""
        if not self.invite_code:
            for _ in range(5):
                code = _generate_invite_code()
                if not Team.objects.filter(invite_code=code).exists():
                    self.invite_code = code
                    break
            else:
                # Vanishingly unlikely. Bail loudly rather than silently save bad data.
                raise RuntimeError("Could not generate a unique invite code after 5 tries")
        super().save(*args, **kwargs)

    def __str__(self):
        return f"Team({self.name}, {self.invite_code})"


class TeamMembership(models.Model):
    """Through-table for the User<->Team M2M with join metadata and role."""
    ROLE_OWNER = "owner"
    ROLE_MEMBER = "member"
    ROLE_CHOICES = [
        (ROLE_OWNER, "Owner"),
        (ROLE_MEMBER, "Member"),
    ]

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='memberships')
    team = models.ForeignKey(Team, on_delete=models.CASCADE, related_name='memberships')
    joined_at = models.DateTimeField(auto_now_add=True)
    last_active_at = models.DateTimeField(null=True, blank=True)
    role = models.CharField(max_length=20, choices=ROLE_CHOICES, default=ROLE_MEMBER)

    class Meta:
        unique_together = [('user', 'team')]
        indexes = [
            models.Index(fields=['user', 'team']),
            models.Index(fields=['team', 'role']),
        ]

    def __str__(self):
        return f"TeamMembership({self.user} in {self.team}, {self.role})"


class BrowsingEvent(models.Model):
    """Browsing event captured by the browser extension for context-aware research."""
    EVENT_VISIT = 'visit'
    EVENT_SEARCH = 'search'
    EVENT_TYPES = [
        (EVENT_VISIT, 'Visit'),
        (EVENT_SEARCH, 'Search'),
    ]

    id = models.BigAutoField(primary_key=True)
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='browsing_events')
    team = models.ForeignKey(
        'Team', on_delete=models.SET_NULL, null=True, blank=True,
        related_name='browsing_events',
    )
    event_type = models.CharField(max_length=20, choices=EVENT_TYPES, default=EVENT_VISIT)
    url = models.TextField()
    site_name = models.CharField(max_length=255)
    page_title = models.CharField(max_length=500, blank=True)
    top_heading = models.CharField(max_length=500, blank=True)
    search_query = models.CharField(max_length=1000, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(fields=['user', '-created_at'], name='browsing_user_created_idx'),
            models.Index(fields=['team', '-created_at'], name='browsing_team_created_idx'),
        ]

    def __str__(self):
        return f"BrowsingEvent({self.event_type}: {self.site_name})"


class Notification(models.Model):
    """In-app notification for team members when a teammate runs a query,
    or when the AI generates a browsing-context research suggestion.

    For query notifications: query is set, suggestion_text is blank.
    For suggestion notifications: query is None, suggestion_text carries the content.
    """
    id = models.BigAutoField(primary_key=True)
    recipient = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name='notifications',
    )
    query = models.ForeignKey(
        Query,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='notifications',
    )
    suggestion_text = models.TextField(blank=True)
    is_read = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(fields=['recipient', 'is_read', '-created_at']),
        ]

    def __str__(self):
        return f"Notification(to={self.recipient_id}, query={self.query_id}, read={self.is_read})"


class BrowsingTeamSummary(models.Model):
    """Cached Claude Haiku analysis of team browsing activity.

    One row per team. Regenerated when stale (>30 min) and browsing
    events are present. The data JSON holds the full structured summary
    plus generated OSINT query suggestions.
    """
    team = models.OneToOneField(
        Team,
        on_delete=models.CASCADE,
        related_name='browsing_summary',
        primary_key=True,
    )
    data = models.JSONField(default=dict)
    generated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"BrowsingTeamSummary(team={self.team_id})"

# ---------------------------------------------------------------------------
# AI teammate (ticket #81; design in research/taaf-agent-design.md)
# ---------------------------------------------------------------------------

class TeammateSession(models.Model):
    """One study session for one team, in one condition.

    The researcher starts a session in Context ON or Context OFF (on the
    localhost-only researcher page) and stops it at the end (Dec 7: the
    condition is set per session, so one team can do one session in each:
    within-team design). Each session has its own log, memory and Team final
    results doc, and records the settings it ran with.
    """
    CONDITION_ON = 'on'
    CONDITION_OFF = 'off'
    CONDITION_CHOICES = [(CONDITION_ON, 'Context ON'), (CONDITION_OFF, 'Context OFF')]

    id = models.BigAutoField(primary_key=True)
    team = models.ForeignKey(Team, on_delete=models.CASCADE, related_name='teammate_sessions')
    condition = models.CharField(max_length=3, choices=CONDITION_CHOICES, default=CONDITION_ON)
    started_at = models.DateTimeField(auto_now_add=True)
    ended_at = models.DateTimeField(null=True, blank=True)

    # Settings snapshot, fixed at start.
    threshold = models.IntegerField()
    git_commit = models.CharField(max_length=64, blank=True)
    model_name = models.CharField(max_length=128, blank=True)
    goal_text = models.TextField(blank=True)
    settings = models.JSONField(default=dict)

    # Working memory (the full log lives in TeammateLogEntry). The Nov 24
    # checklist was removed for good (Anirban, Dec 3).
    summary = models.TextField(blank=True)  # compacted older half of the log
    summary_through_id = models.BigIntegerField(default=0)  # last log id folded into summary
    # Rolling summary of the whole session so far, rewritten every 5 minutes
    # for the query agent (separate from compaction).
    rolling_summary = models.TextField(blank=True)
    rolling_summary_at = models.DateTimeField(null=True, blank=True)

    # Loop bookkeeping.
    last_turn_at = models.DateTimeField(null=True, blank=True)
    event_cursor_at = models.DateTimeField(null=True, blank=True)
    model_down_since = models.DateTimeField(null=True, blank=True)
    # Set once the end-of-session impact review has run (or given up).
    impact_reviewed_at = models.DateTimeField(null=True, blank=True)
    # Last-seen ids per input source, queries still waiting on a result,
    # and whether a turn is owed (e.g. right after the agent's own lookup).
    cursor_state = models.JSONField(default=dict)

    class Meta:
        indexes = [models.Index(fields=['team', '-started_at'])]

    @property
    def is_active(self) -> bool:
        return self.ended_at is None

    @property
    def context_on(self) -> bool:
        return self.condition == self.CONDITION_ON

    def __str__(self):
        return f"TeammateSession({self.team_id}, {self.started_at:%Y-%m-%d %H:%M})"


class TeammateLogEntry(models.Model):
    """The full, never-summarized log of a session. Researchers only."""
    KIND_EVENTS = 'events'          # a 10 s batch of participant activity
    KIND_HEARTBEAT = 'heartbeat'    # 60 s idle turn input
    KIND_TURN = 'turn'              # the agent's structured output
    KIND_LOOKUP = 'lookup'          # a lookup the agent ran itself
    KIND_BANNER = 'banner'          # a banner shown
    KIND_BLOCKED = 'blocked'        # a banner the code limits held back
    KIND_REACTION = 'reaction'      # Dismiss / Accept / replaced
    KIND_CHAT = 'chat'              # chat message (participant or agent)
    KIND_COMPACTION = 'compaction'  # older half summarized
    KIND_GAP = 'gap'                # model down / errors
    KIND_CONTROL = 'control'        # researcher on/off, settings
    KIND_REVIEW = 'review'          # end-of-session impact review of banners
    KIND_GATE = 'gate'              # event-count gate checks (researchers only)
    KIND_DOC = 'doc'                # AI writes into the Team workspace doc
    KIND_OPEN = 'open'              # someone opened an AI run
    KIND_CHOICES = [(k, k) for k in (
        KIND_EVENTS, KIND_HEARTBEAT, KIND_TURN, KIND_LOOKUP, KIND_BANNER,
        KIND_BLOCKED, KIND_REACTION, KIND_CHAT, KIND_COMPACTION, KIND_GAP,
        KIND_CONTROL, KIND_REVIEW, KIND_GATE, KIND_DOC, KIND_OPEN,
    )]

    id = models.BigAutoField(primary_key=True)
    session = models.ForeignKey(TeammateSession, on_delete=models.CASCADE, related_name='log')
    created_at = models.DateTimeField(auto_now_add=True)
    kind = models.CharField(max_length=16, choices=KIND_CHOICES)
    text = models.TextField(blank=True)   # what the agent sees in its prompt
    data = models.JSONField(default=dict)  # structured copy for analysis

    class Meta:
        ordering = ['id']
        indexes = [models.Index(fields=['session', 'id'])]


class TeammateBanner(models.Model):
    """A banner the AI teammate showed to the whole team."""
    TYPE_TECHNICAL = 'technical'
    TYPE_LEADERSHIP = 'leadership'
    TYPE_CHOICES = [(TYPE_TECHNICAL, 'technical'), (TYPE_LEADERSHIP, 'leadership')]

    id = models.BigAutoField(primary_key=True)
    session = models.ForeignKey(TeammateSession, on_delete=models.CASCADE, related_name='banners')
    created_at = models.DateTimeField(auto_now_add=True)
    banner_type = models.CharField(max_length=16, choices=TYPE_CHOICES)
    leadership_kind = models.CharField(max_length=32, blank=True)
    concerns = models.CharField(max_length=255, blank=True)
    text = models.TextField()
    confidence = models.IntegerField()
    replaced_at = models.DateTimeField(null=True, blank=True)
    # The AI run this banner reports (Dec 3 spec: every banner comes from a run;
    # Open shows it). Null only for Nov 2026 banners.
    query = models.ForeignKey(Query, on_delete=models.SET_NULL, null=True, blank=True,
                              related_name='teammate_banners')
    # End-of-session impact review (Micah, Nov 25): one model pass over the
    # whole log once the researcher turns the AI teammate off. Separate from
    # the Accept/Dismiss clicks, which are the in-session measure.
    llm_acted_on = models.BooleanField(null=True, blank=True)
    llm_impact = models.CharField(max_length=8, blank=True)  # none / some / big
    llm_acted_on_reason = models.TextField(blank=True)       # one sentence of evidence
    llm_judged_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ['-created_at']


class TeammateBannerReaction(models.Model):
    """One participant's click on a banner: Open, Add to doc or Dismiss.

    Any click closes the banner for that person (Micah, Dec 7), so there is at
    most one per person per banner. Accept is the Nov 2026 button (old data).
    """
    ACTION_DISMISS = 'dismiss'
    ACTION_OPEN = 'open'
    ACTION_ADD_TO_DOC = 'add_doc'
    ACTION_ACCEPT = 'accept'
    ACTION_CHOICES = [(ACTION_DISMISS, 'Dismiss'), (ACTION_OPEN, 'Open'),
                      (ACTION_ADD_TO_DOC, 'Add to doc'), (ACTION_ACCEPT, 'Accept')]

    id = models.BigAutoField(primary_key=True)
    banner = models.ForeignKey(TeammateBanner, on_delete=models.CASCADE, related_name='reactions')
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='teammate_reactions')
    action = models.CharField(max_length=8, choices=ACTION_CHOICES)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=['banner', 'user'], name='one_reaction_per_user_per_banner'),
        ]


class TeammateChatMessage(models.Model):
    """The Nov 2026 right-hand AI teammate chat (removed Dec 7: the agent
    merged into the query agent). The table stays so old sessions keep their data."""
    id = models.BigAutoField(primary_key=True)
    session = models.ForeignKey(TeammateSession, on_delete=models.CASCADE, related_name='chat')
    created_at = models.DateTimeField(auto_now_add=True)
    user = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True)  # null = AI teammate
    text = models.TextField()
    answered = models.BooleanField(default=False)  # participant messages: has the agent replied?

    class Meta:
        ordering = ['id']


class AiRunOpen(models.Model):
    """Someone opened an AI run (Dec 3 spec: log every opening, who, when,
    which banner), from the banner's Open button or from Recent searches."""
    SOURCE_BANNER = 'banner'
    SOURCE_RECENT = 'recent'
    SOURCE_LINK = 'link'  # page loaded with ?query_id= (e.g. reload)
    SOURCE_CHOICES = [(SOURCE_BANNER, 'Banner Open'), (SOURCE_RECENT, 'Recent searches'),
                      (SOURCE_LINK, 'Direct link')]

    id = models.BigAutoField(primary_key=True)
    query = models.ForeignKey(Query, on_delete=models.CASCADE, related_name='ai_opens')
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='ai_run_opens')
    banner = models.ForeignKey(TeammateBanner, on_delete=models.SET_NULL, null=True, blank=True,
                               related_name='opens')
    session = models.ForeignKey(TeammateSession, on_delete=models.SET_NULL, null=True, blank=True,
                                related_name='run_opens')
    source = models.CharField(max_length=8, choices=SOURCE_CHOICES)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['id']


class TeamDoc(models.Model):
    """The Team workspace doc: one shared, live, autosaved plain-text doc,
    written by both teammates and the AI; the team's graded output (Dec 3).

    One per study session; a team with no session running has one open doc
    (session null) for normal use.
    """
    id = models.BigAutoField(primary_key=True)
    team = models.ForeignKey(Team, on_delete=models.CASCADE, related_name='docs')
    session = models.OneToOneField(TeammateSession, on_delete=models.CASCADE, null=True, blank=True,
                                   related_name='doc')
    text = models.TextField(blank=True, default='')
    version = models.IntegerField(default=0)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=['team'], condition=models.Q(session__isnull=True),
                                    name='one_open_doc_per_team'),
        ]


class TeamDocVersion(models.Model):
    """Every saved version of a doc, with who made it and how.

    The full text of each version is kept: it is what the server merges
    against, and the researcher export replays it. AI-written text and text
    pasted from an AI run carry the run (source_query), so the export can tag
    those passages by source run (researchers only)."""
    KIND_EDIT = 'edit'          # a participant's typing
    KIND_PASTE_AI = 'paste_ai'  # a participant pasted text copied from an AI run
    KIND_AI_INSERT = 'ai'       # the AI wrote it (Add to doc)
    KIND_CHOICES = [(KIND_EDIT, 'edit'), (KIND_PASTE_AI, 'paste from AI run'), (KIND_AI_INSERT, 'AI insert')]

    id = models.BigAutoField(primary_key=True)
    doc = models.ForeignKey(TeamDoc, on_delete=models.CASCADE, related_name='versions')
    version = models.IntegerField()
    text = models.TextField(blank=True)
    user = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True)  # null = AI
    kind = models.CharField(max_length=8, choices=KIND_CHOICES, default=KIND_EDIT)
    source_query = models.ForeignKey(Query, on_delete=models.SET_NULL, null=True, blank=True,
                                     related_name='doc_versions')
    inserted_text = models.TextField(blank=True)  # for AI inserts and AI pastes: the passage
    # For AI inserts: who clicked Add to doc (null on rows from before Dec 31, 2026).
    requested_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True,
                                     related_name='requested_doc_versions')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['id']
        constraints = [models.UniqueConstraint(fields=['doc', 'version'], name='one_row_per_doc_version')]
