"""Hiding archived chats from list_chats and cross-chat list_messages.

whatsmeow already persists each chat's archive flag in whatsapp.db
(whatsmeow_chat_settings.archived), so the MCP server can leave archived
chats out without any bridge change. The filter is opt-in via
WHATSAPP_EXCLUDE_ARCHIVED_CHATS and can be overridden per call.
"""

import sqlite3

import pytest

import main
import whatsapp

ALICE = "1111111111@s.whatsapp.net"
MUTED_GROUP = "120363000000000001@g.us"
ARCHIVED_GROUP = "120363000000000002@g.us"
ARCHIVED_DM_PN = "5551234567@s.whatsapp.net"
ARCHIVED_DM_LID = "999888777666555@lid"

ENV = "WHATSAPP_EXCLUDE_ARCHIVED_CHATS"


def _make_messages_db(path):
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE chats (jid TEXT PRIMARY KEY, name TEXT, last_message_time TIMESTAMP);
        CREATE TABLE messages (
            id TEXT, chat_jid TEXT, sender TEXT, content TEXT, timestamp TIMESTAMP,
            is_from_me BOOLEAN, media_type TEXT, filename TEXT, url TEXT, media_key BLOB,
            file_sha256 BLOB, file_enc_sha256 BLOB, file_length INTEGER, quoted_message_id TEXT,
            PRIMARY KEY (id, chat_jid)
        );
        """
    )
    # The archived chats are the most recent ones, so a filter applied after
    # LIMIT would return short pages.
    chats = [
        (ARCHIVED_GROUP, "Archived group", "2024-01-15 10:40:00+00:00"),
        (ARCHIVED_DM_PN, "Archived DM", "2024-01-15 10:35:00+00:00"),
        (MUTED_GROUP, "Muted group", "2024-01-15 10:30:00+00:00"),
        (ALICE, "Alice", "2024-01-15 10:25:00+00:00"),
    ]
    for jid, name, ts in chats:
        conn.execute("INSERT INTO chats VALUES (?, ?, ?)", (jid, name, ts))
        conn.execute(
            "INSERT INTO messages (id, chat_jid, sender, content, timestamp, is_from_me) VALUES (?, ?, ?, ?, ?, 0)",
            (f"m-{name}", jid, "1111111111", f"hello from {name}", ts),
        )
    conn.commit()
    conn.close()


def _make_whatsmeow_db(path):
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE whatsmeow_chat_settings (
            our_jid TEXT, chat_jid TEXT,
            muted_until BIGINT NOT NULL DEFAULT 0,
            pinned BOOLEAN NOT NULL DEFAULT false,
            archived BOOLEAN NOT NULL DEFAULT false,
            PRIMARY KEY (our_jid, chat_jid)
        );
        CREATE TABLE whatsmeow_lid_map (lid TEXT PRIMARY KEY, pn TEXT UNIQUE NOT NULL);
        """
    )
    me = "14150000000:1@s.whatsapp.net"
    conn.executemany(
        "INSERT INTO whatsmeow_chat_settings (our_jid, chat_jid, muted_until, archived) VALUES (?, ?, ?, ?)",
        [
            (me, MUTED_GROUP, -1, 0),
            (me, ARCHIVED_GROUP, -1, 1),
            # Settings keyed by LID while messages.db stores the phone JID.
            (me, ARCHIVED_DM_LID, 0, 1),
        ],
    )
    conn.execute("INSERT INTO whatsmeow_lid_map (lid, pn) VALUES ('999888777666555', '5551234567')")
    conn.commit()
    conn.close()


@pytest.fixture
def stores(tmp_path, monkeypatch):
    messages = tmp_path / "messages.db"
    whatsmeow = tmp_path / "whatsapp.db"
    _make_messages_db(str(messages))
    _make_whatsmeow_db(str(whatsmeow))
    monkeypatch.setattr(whatsapp, "MESSAGES_DB_PATH", str(messages))
    monkeypatch.setattr(whatsapp, "WHATSMEOW_DB_PATH", str(whatsmeow))
    monkeypatch.delenv(ENV, raising=False)
    return messages, whatsmeow


def _chat_jids(**kwargs):
    return [chat["jid"] for chat in whatsapp.list_chats(limit=50, **kwargs)]


def _message_chats(**kwargs):
    return {msg["chat_jid"] for msg in whatsapp.list_messages(include_context=False, **kwargs)}


def test_archived_chats_listed_when_setting_is_off(stores):
    assert _chat_jids() == [ARCHIVED_GROUP, ARCHIVED_DM_PN, MUTED_GROUP, ALICE]


@pytest.mark.parametrize("value", ["true", "1", "yes", "ON"])
def test_setting_hides_archived_chats_but_keeps_muted_ones(stores, monkeypatch, value):
    monkeypatch.setenv(ENV, value)
    assert _chat_jids() == [MUTED_GROUP, ALICE]


@pytest.mark.parametrize("value", ["false", "0", "", "no"])
def test_falsy_setting_keeps_archived_chats(stores, monkeypatch, value):
    monkeypatch.setenv(ENV, value)
    assert ARCHIVED_GROUP in _chat_jids()


def test_include_archived_overrides_the_setting(stores, monkeypatch):
    monkeypatch.setenv(ENV, "true")
    assert _chat_jids(include_archived=True) == [ARCHIVED_GROUP, ARCHIVED_DM_PN, MUTED_GROUP, ALICE]


def test_include_archived_false_hides_them_without_the_setting(stores):
    assert _chat_jids(include_archived=False) == [MUTED_GROUP, ALICE]


def test_archived_filter_runs_before_pagination(stores, monkeypatch):
    monkeypatch.setenv(ENV, "true")
    first = [chat["jid"] for chat in whatsapp.list_chats(limit=1, page=0)]
    second = [chat["jid"] for chat in whatsapp.list_chats(limit=1, page=1)]
    assert first == [MUTED_GROUP]
    assert second == [ALICE]


def test_archived_filter_composes_with_name_query(stores, monkeypatch):
    monkeypatch.setenv(ENV, "true")
    assert _chat_jids(query="group") == [MUTED_GROUP]


def test_message_search_skips_archived_chats(stores, monkeypatch):
    monkeypatch.setenv(ENV, "true")
    assert _message_chats(query="hello") == {MUTED_GROUP, ALICE}


def test_message_search_include_archived_override(stores, monkeypatch):
    monkeypatch.setenv(ENV, "true")
    assert _message_chats(query="hello", include_archived=True) == {
        ARCHIVED_GROUP,
        ARCHIVED_DM_PN,
        MUTED_GROUP,
        ALICE,
    }


def test_explicit_chat_jid_still_reads_an_archived_chat(stores, monkeypatch):
    monkeypatch.setenv(ENV, "true")
    assert _message_chats(chat_jid=ARCHIVED_GROUP) == {ARCHIVED_GROUP}


def test_missing_whatsmeow_db_fails_open(stores, monkeypatch, tmp_path):
    monkeypatch.setenv(ENV, "true")
    monkeypatch.setattr(whatsapp, "WHATSMEOW_DB_PATH", str(tmp_path / "missing" / "whatsapp.db"))
    assert len(_chat_jids()) == 4
    assert not (tmp_path / "missing").exists()


def test_missing_chat_settings_table_fails_open(stores, monkeypatch):
    _, whatsmeow = stores
    with sqlite3.connect(whatsmeow) as conn:
        conn.execute("DROP TABLE whatsmeow_chat_settings")
    monkeypatch.setenv(ENV, "true")
    assert len(_chat_jids()) == 4


def test_list_chats_tool_passes_include_archived(monkeypatch):
    seen = {}
    monkeypatch.setattr(main, "whatsapp_list_chats", lambda **kwargs: seen.update(kwargs) or [])
    main.list_chats(include_archived=True)
    assert seen["include_archived"] is True
    main.list_chats()
    assert seen["include_archived"] is None


def test_list_messages_tool_passes_include_archived(monkeypatch):
    seen = {}
    monkeypatch.setattr(main, "whatsapp_list_messages", lambda **kwargs: seen.update(kwargs) or [])
    main.list_messages(query="x", include_archived=False)
    assert seen["include_archived"] is False
    main.list_messages(query="x")
    assert seen["include_archived"] is None
