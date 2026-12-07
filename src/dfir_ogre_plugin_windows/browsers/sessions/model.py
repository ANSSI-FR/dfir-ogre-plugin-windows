"""Fields shared by browser session readers."""

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class Navigation:
    index: int
    url: str | None = None
    title: str | None = None
    timestamp: datetime | None = None
    source_index: int | None = None


@dataclass
class BrowserTab:
    window_id: int | str | None = None
    tab_id: int | None = None
    window_index: int | None = None
    tab_index: int | None = None
    selected_navigation_index: int | None = None
    selected: bool | None = None
    state: str | None = None
    pinned: bool | None = None
    last_accessed: datetime | None = None
    closed_at: datetime | None = None
    navigations: dict[int, Navigation] = field(default_factory=dict)
