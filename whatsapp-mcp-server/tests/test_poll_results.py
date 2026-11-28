"""Reading a poll's tally.

The bridge stores a poll's question and options in `polls` and each voter's
current selection in `poll_votes`, as the SHA-256 hashes WhatsApp sends.
get_poll_results joins the two: who picked what, and how many.
"""

import hashlib
import json
import sqlite3

import pytest

import main
import whatsapp

GROUP = "16505550100-1599168555@g.us"

SCHEMA = """
    CREATE TABLE chats (
        jid TEXT PRIMARY KEY,
        name TEXT,
        last_message_time TIMESTAMP
    );
    CREATE TABLE polls (
        message_id TEXT,
        chat_jid TEXT,
        question TEXT,
        options TEXT,
        selectable_count INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (message_id, chat_jid)
    );
    CREATE TABLE poll_votes (
        poll_message_id TEXT,
        chat_jid TEXT,
        voter TEXT,
        selected_hashes TEXT,
        voted_at_ms INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (poll_message_id, chat_jid, voter)
    );
"""


def option_hash(name: str) -> str:
    return hashlib.sha256(name.encode("utf-8")).hexdigest()


@pytest.fixture
def store(tmp_path, monkeypatch):
    """A messages.db with poll tables; returns a helper to fill it."""
    db_path = tmp_path / "messages.db"
    conn = sqlite3.connect(db_path)
    conn.executescript(SCHEMA)
    conn.executemany(
        "INSERT INTO chats (jid, name) VALUES (?, ?)",
        [
            (GROUP, "Tenis"),
            ("14085550111@s.whatsapp.net", "Eduardo"),
            ("14155550122@s.whatsapp.net", "Ricardo"),
        ],
    )
    conn.commit()
    monkeypatch.setattr(whatsapp, "MESSAGES_DB_PATH", str(db_path))
    monkeypatch.setattr(whatsapp, "WHATSMEOW_DB_PATH", str(tmp_path / "missing-whatsapp.db"))

    class Store:
        def add_poll(self, message_id, question, options, selectable=1, chat_jid=GROUP):
            conn.execute(
                "INSERT INTO polls VALUES (?, ?, ?, ?, ?)",
                (message_id, chat_jid, question, json.dumps(options), selectable),
            )
            conn.commit()

        def add_vote(self, message_id, voter, selected, voted_at_ms=1, chat_jid=GROUP):
            conn.execute(
                "INSERT INTO poll_votes VALUES (?, ?, ?, ?, ?)",
                (message_id, chat_jid, voter, json.dumps([option_hash(name) for name in selected]), voted_at_ms),
            )
            conn.commit()

    yield Store()
    conn.close()


def test_counts_votes_per_option_and_names_the_voters(store):
    store.add_poll("POLL1", "Tenis hoy?", ["Voy", "No voy"])
    store.add_vote("POLL1", "14085550111", ["Voy"], voted_at_ms=10)
    store.add_vote("POLL1", "14155550122", ["Voy"], voted_at_ms=20)
    store.add_vote("POLL1", "12245550133", ["No voy"], voted_at_ms=30)

    result = whatsapp.get_poll_results("POLL1", GROUP)

    assert result["found"] is True
    assert result["question"] == "Tenis hoy?"
    assert result["allow_multiple"] is False
    assert result["total_voters"] == 3
    yes, no = result["options"]
    assert (yes["name"], yes["votes"]) == ("Voy", 2)
    assert [voter["name"] for voter in yes["voters"]] == ["Eduardo", "Ricardo"]
    assert [voter["phone"] for voter in yes["voters"]] == ["14085550111", "14155550122"]
    assert (no["name"], no["votes"]) == ("No voy", 1)
    # No chat or contact row for this number: the number itself is the name.
    assert no["voters"] == [{"phone": "12245550133", "name": "12245550133"}]


def test_option_nobody_picked_is_listed_with_zero_votes(store):
    store.add_poll("POLL1", "Tenis hoy?", ["Voy", "No voy"])
    store.add_vote("POLL1", "14085550111", ["Voy"])

    result = whatsapp.get_poll_results("POLL1", GROUP)

    assert result["options"][1] == {"name": "No voy", "votes": 0, "voters": []}


def test_withdrawn_vote_is_not_counted(store):
    store.add_poll("POLL1", "Tenis hoy?", ["Voy", "No voy"])
    store.add_vote("POLL1", "14085550111", ["Voy"])
    store.add_vote("POLL1", "14155550122", [])  # voted, then unticked everything

    result = whatsapp.get_poll_results("POLL1", GROUP)

    assert result["total_voters"] == 1
    assert [option["votes"] for option in result["options"]] == [1, 0]


def test_multiple_answer_poll_counts_a_voter_under_each_pick(store):
    store.add_poll("POLL1", "Which days?", ["Mon", "Tue", "Wed"], selectable=0)
    store.add_vote("POLL1", "14085550111", ["Mon", "Wed"])

    result = whatsapp.get_poll_results("POLL1", GROUP)

    assert result["allow_multiple"] is True
    assert result["total_voters"] == 1
    assert [option["votes"] for option in result["options"]] == [1, 0, 1]


def test_chat_jid_is_optional(store):
    store.add_poll("POLL1", "Tenis hoy?", ["Voy", "No voy"])
    store.add_vote("POLL1", "14085550111", ["Voy"])

    result = whatsapp.get_poll_results("POLL1")

    assert result["found"] is True
    assert result["chat_jid"] == GROUP
    assert result["options"][0]["votes"] == 1


def test_vote_for_an_option_the_poll_does_not_list_is_reported(store):
    store.add_poll("POLL1", "Tenis hoy?", ["Voy", "No voy"])
    store.add_vote("POLL1", "14085550111", ["Capaz"])  # option added after the poll was stored

    result = whatsapp.get_poll_results("POLL1", GROUP)

    assert [option["votes"] for option in result["options"]] == [0, 0]
    assert result["unmatched_votes"] == 1


def test_unknown_poll_says_so(store):
    result = whatsapp.get_poll_results("NOPE", GROUP)

    assert result["found"] is False
    assert "NOPE" in result["message"]


def test_votes_without_the_poll_explain_why_they_cannot_be_named(store):
    store.add_vote("POLL1", "14085550111", ["Voy"])
    store.add_vote("POLL1", "14155550122", ["Voy"])

    result = whatsapp.get_poll_results("POLL1", GROUP)

    assert result["found"] is False
    assert result["votes_seen"] == 2


def test_store_from_a_bridge_without_poll_tables_is_not_an_empty_poll(tmp_path, monkeypatch):
    db_path = tmp_path / "messages.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE chats (jid TEXT PRIMARY KEY, name TEXT)")
    conn.commit()
    conn.close()
    monkeypatch.setattr(whatsapp, "MESSAGES_DB_PATH", str(db_path))

    result = whatsapp.get_poll_results("POLL1", GROUP)

    assert result["found"] is False
    assert "bridge" in result["message"].lower()


def test_mcp_tool_returns_the_tally(store):
    store.add_poll("POLL1", "Tenis hoy?", ["Voy", "No voy"])
    store.add_vote("POLL1", "14085550111", ["Voy"])

    result = main.get_poll_results("POLL1", GROUP)

    assert result["question"] == "Tenis hoy?"
    assert result["options"][0]["votes"] == 1
