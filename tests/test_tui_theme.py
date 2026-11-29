"""Tests for the compact reference-inspired TUI theme and layout."""

from __future__ import annotations

from agentx.tui.app import AgentXTui
from agentx.tui.theme import (
    ACCENT,
    BORDER,
    FOOTER_HEIGHT,
    HEADER_HEIGHT,
    HERO_HEIGHT,
    NARROW_WIDTH,
    PROMPT_HEIGHT,
    SIDEBAR_WIDTH,
    TEXT,
    TINY_WIDTH,
)


def test_reference_palette() -> None:
    assert ACCENT == "#FF2D2D"
    assert BORDER == "#9A9A9A"
    assert TEXT == "#F2F2F2"


def test_compact_layout_constants() -> None:
    assert HEADER_HEIGHT <= 2
    assert FOOTER_HEIGHT <= 2
    assert HERO_HEIGHT <= 8
    assert PROMPT_HEIGHT == 2
    assert SIDEBAR_WIDTH <= 32
    assert NARROW_WIDTH > SIDEBAR_WIDTH * 2
    assert TINY_WIDTH > NARROW_WIDTH


async def test_chat_stays_dominant() -> None:
    app = AgentXTui()
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause()
        chat = app.query_one("#chat")
        sidebar = app.query_one("#sidebar")
        assert app.query_one("#status")
        assert app.query_one("#findings")
        assert len(app.query("#sidebar > Static")) == 1
        assert len(app.query("#sidebar > DataTable")) == 1
        assert app.query_one("#promptrow").outer_size.height == PROMPT_HEIGHT
        assert chat.size.width >= sidebar.size.width * 2
        assert chat.size.width * chat.size.height > sidebar.size.width * sidebar.size.height * 1.3
        assert len(app.query_one("#chat").lines[0].text) < 100


async def test_hero_box_is_compact_and_titled() -> None:
    app = AgentXTui()
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause()
        hero = app.query_one("#hero")
        assert hero.display is True
        assert hero.border_title == "AgentX"
        assert hero.size.height == HERO_HEIGHT - 2
        assert hero.size.height < app.query_one("#chat").size.height


async def test_sidebar_hides_on_narrow_terminals() -> None:
    app = AgentXTui()
    async with app.run_test(size=(NARROW_WIDTH - 10, 30)) as pilot:
        await pilot.pause()
        sidebar = app.query_one("#sidebar")
        assert sidebar.display is False
        assert app.query_one("#chat").size.width > 40


async def test_hero_hides_on_tiny_terminals() -> None:
    app = AgentXTui()
    async with app.run_test(size=(TINY_WIDTH - 10, 24)) as pilot:
        await pilot.pause()
        assert app.query_one("#hero").display is False
