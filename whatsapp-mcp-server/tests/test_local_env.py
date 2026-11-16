"""Tests for the optional .env settings file loaded at server startup.

Some MCP clients (Claude Desktop) rewrite their own config file and pass only a
short allowlist of environment variables to servers, so a setting can be lost
before it reaches the process. A .env file next to main.py is a place no client
manages.
"""

import os

import pytest

from local_env import load_env_file

KEY = "WHATSAPP_LOCAL_ENV_TEST_KEY"
OTHER = "WHATSAPP_LOCAL_ENV_TEST_OTHER"


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    monkeypatch.delenv(KEY, raising=False)
    monkeypatch.delenv(OTHER, raising=False)


def test_missing_file_is_a_no_op(tmp_path):
    assert load_env_file(tmp_path / "absent.env") == []
    assert KEY not in os.environ


def test_sets_keys_that_are_not_already_set(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text(f"{KEY}=true\n{OTHER}=two words\n", encoding="utf-8")

    assert load_env_file(env_file) == [KEY, OTHER]
    assert os.environ[KEY] == "true"
    assert os.environ[OTHER] == "two words"


def test_process_environment_wins_over_the_file(tmp_path, monkeypatch):
    monkeypatch.setenv(KEY, "from-client")
    env_file = tmp_path / ".env"
    env_file.write_text(f"{KEY}=from-file\n", encoding="utf-8")

    assert load_env_file(env_file) == []
    assert os.environ[KEY] == "from-client"


def test_skips_comments_blank_and_malformed_lines(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text(
        f"# a comment\n\n   \nnot a setting\n=no-key\nexport {KEY} = 'quoted value'\n{OTHER}=\"double\"  \n",
        encoding="utf-8",
    )

    assert load_env_file(env_file) == [KEY, OTHER]
    assert os.environ[KEY] == "quoted value"
    assert os.environ[OTHER] == "double"


def test_unreadable_file_is_ignored(tmp_path):
    directory = tmp_path / "is-a-directory.env"
    directory.mkdir()

    assert load_env_file(directory) == []
