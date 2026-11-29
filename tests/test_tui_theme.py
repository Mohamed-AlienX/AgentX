"""Tests for the compact reference-inspired TUI theme and layout."""

from __future__ import annotations

from agentx.tui.app import AgentXTui
from agentx.tui.theme import (
    ACCENT,
    BORDER,
    FOOTER_HEIGHT,
    HEADER_HEIGHT,
    NARROW_WIDTH,
    SIDEBAR_WIDTH,
    TEXT,
)


def test_reference_palette() -> None:
    assert ACCENT == "#FF2D2D"
    assert BORDER == "#9A9A9A"
    assert TEXT == "#F2F2F2"


def test_compact_layout_constants() -> None:
    assert HEADER_HEIGHT <= 2
    assert FOOTER_HEIGHT <= 2
    assert SIDEBAR_WIDTH <= 32
    assert NARROW_WIDTH > SIDEBAR_WIDTH * 2


async def test_chat_stays_dominant() -> None:
    app = AgentXTui()
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause()
        chat = app.query_one("#chat")
        sidebar = app.query_one("#sidebar")
        assert app.query_one("#skills")
        assert app.query_one("#tools")
        assert chat.size.width >= sidebar.size.width * 2
        assert chat.size.width * chat.size.height > sidebar.size.width * sidebar.size.height * 2
        assert len(app.query_one("#chat").lines[0].text) < 100


async def test_sidebar_hides_on_narrow_terminals() -> None:
    app = AgentXTui()
    async with app.run_test(size=(NARROW_WIDTH - 10, 30)) as pilot:
        await pilot.pause()
        sidebar = app.query_one("#sidebar")
        assert sidebar.display is False
        assert app.query_one("#chat").size.width > 40
