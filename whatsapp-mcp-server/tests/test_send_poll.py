"""send_poll: the client that posts to the bridge's /api/poll, and the MCP tool."""

import main
import whatsapp

GROUP = "123456789@g.us"


class DummyResponse:
    def __init__(self, status_code=200, payload=None, text="OK"):
        self.status_code = status_code
        self._payload = payload if payload is not None else {"success": True, "message": f"Poll sent to {GROUP}"}
        self.text = text

    def json(self):
        return self._payload


def _capture_posts(monkeypatch, response=None):
    calls = []

    def fake_post(url, json, headers=None):
        calls.append({"url": url, "json": json, "headers": headers})
        return response or DummyResponse()

    monkeypatch.setattr(whatsapp.requests, "post", fake_post)
    return calls


def test_send_poll_posts_question_and_options_to_poll_endpoint(monkeypatch):
    monkeypatch.setenv("WHATSAPP_BRIDGE_TOKEN", "test-token")
    calls = _capture_posts(monkeypatch)

    success, message = whatsapp.send_poll(GROUP, "Who is in?", ["Yes", "No"])

    assert success is True
    assert message == f"Poll sent to {GROUP}"
    assert len(calls) == 1
    assert calls[0]["url"].endswith("/poll")
    assert calls[0]["json"] == {
        "recipient": GROUP,
        "question": "Who is in?",
        "options": ["Yes", "No"],
        "allow_multiple": False,
    }
    assert calls[0]["headers"] == {"Authorization": "Bearer test-token"}


def test_send_poll_forwards_allow_multiple(monkeypatch):
    calls = _capture_posts(monkeypatch)

    whatsapp.send_poll(GROUP, "Which days?", ["Sat", "Sun"], allow_multiple=True)

    assert calls[0]["json"]["allow_multiple"] is True


def test_send_poll_missing_recipient_does_not_call_bridge(monkeypatch):
    calls = _capture_posts(monkeypatch)

    success, message = whatsapp.send_poll("", "Who is in?", ["Yes", "No"])

    assert success is False
    assert "Recipient" in message
    assert calls == []


def test_send_poll_blank_question_does_not_call_bridge(monkeypatch):
    calls = _capture_posts(monkeypatch)

    success, message = whatsapp.send_poll(GROUP, "   ", ["Yes", "No"])

    assert success is False
    assert "Question" in message
    assert calls == []


def test_send_poll_with_one_option_does_not_call_bridge(monkeypatch):
    calls = _capture_posts(monkeypatch)

    success, message = whatsapp.send_poll(GROUP, "Who is in?", ["Yes"])

    assert success is False
    assert "at least 2" in message
    assert calls == []


def test_send_poll_surfaces_the_bridge_rejection_reason(monkeypatch):
    rejected = DummyResponse(
        status_code=400,
        payload={"success": False, "message": 'duplicate poll option "Yes"'},
        text='{"success":false,"message":"duplicate poll option \\"Yes\\""}',
    )
    _capture_posts(monkeypatch, rejected)

    success, message = whatsapp.send_poll(GROUP, "Who is in?", ["Yes", "Yes"])

    assert success is False
    assert 'duplicate poll option "Yes"' in message


def test_send_poll_tool_returns_success_dict(monkeypatch):
    seen = {}

    def fake_send_poll(recipient, question, options, allow_multiple):
        seen.update(recipient=recipient, question=question, options=options, allow_multiple=allow_multiple)
        return True, "Poll sent to " + recipient

    monkeypatch.setattr(main, "whatsapp_send_poll", fake_send_poll)

    result = main.send_poll(GROUP, "Who is in?", ["Yes", "No"])

    assert result == {"success": True, "message": f"Poll sent to {GROUP}"}
    assert seen == {
        "recipient": GROUP,
        "question": "Who is in?",
        "options": ["Yes", "No"],
        "allow_multiple": False,
    }
