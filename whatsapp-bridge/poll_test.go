package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.mau.fi/whatsmeow/types"
)

func TestNormalizePollRequest_TrimsQuestionAndOptions(t *testing.T) {
	got, err := normalizePollRequest(PollRequest{
		Recipient: "123456@g.us",
		Question:  "  Who is in?  ",
		Options:   []string{" Yes ", "No\t"},
	})
	if err != nil {
		t.Fatalf("expected a valid poll, got error: %v", err)
	}
	if got.Question != "Who is in?" {
		t.Errorf("question not trimmed: %q", got.Question)
	}
	if len(got.Options) != 2 || got.Options[0] != "Yes" || got.Options[1] != "No" {
		t.Errorf("options not trimmed: %q", got.Options)
	}
}

func TestNormalizePollRequest_RejectsInvalidPolls(t *testing.T) {
	thirteen := make([]string, 13)
	for i := range thirteen {
		thirteen[i] = string(rune('a' + i))
	}
	cases := []struct {
		name    string
		req     PollRequest
		wantErr string
	}{
		{"missing recipient", PollRequest{Question: "Q", Options: []string{"a", "b"}}, "recipient"},
		{"blank question", PollRequest{Recipient: "1@g.us", Question: "   ", Options: []string{"a", "b"}}, "question"},
		{"one option", PollRequest{Recipient: "1@g.us", Question: "Q", Options: []string{"a"}}, "at least 2"},
		{"too many options", PollRequest{Recipient: "1@g.us", Question: "Q", Options: thirteen}, "at most 12"},
		{"blank option", PollRequest{Recipient: "1@g.us", Question: "Q", Options: []string{"a", "  "}}, "empty"},
		{"duplicate option", PollRequest{Recipient: "1@g.us", Question: "Q", Options: []string{"a", " a "}}, "duplicate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := normalizePollRequest(tc.req)
			if err == nil {
				t.Fatalf("expected an error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("expected error containing %q, got %q", tc.wantErr, err.Error())
			}
		})
	}
}

func TestBuildPollMessage_SingleAnswerByDefault(t *testing.T) {
	client := newTestClient(&mockLIDStore{})

	msg := buildPollMessage(client, PollRequest{
		Recipient: "123456@g.us",
		Question:  "Who is in?",
		Options:   []string{"Yes", "No", "Maybe"},
	})

	poll := msg.GetPollCreationMessage()
	if poll == nil {
		t.Fatalf("expected a PollCreationMessage, got %v", msg)
	}
	if poll.GetName() != "Who is in?" {
		t.Errorf("poll name = %q", poll.GetName())
	}
	if len(poll.GetOptions()) != 3 || poll.GetOptions()[2].GetOptionName() != "Maybe" {
		t.Errorf("poll options = %v", poll.GetOptions())
	}
	if poll.GetSelectableOptionsCount() != 1 {
		t.Errorf("single-answer poll must allow exactly 1 selection, got %d", poll.GetSelectableOptionsCount())
	}
	// Votes are encrypted with this secret; without it nobody can vote.
	if len(msg.GetMessageContextInfo().GetMessageSecret()) != 32 {
		t.Errorf("poll must carry a 32-byte message secret")
	}
}

func TestBuildPollMessage_AllowMultipleLiftsSelectionLimit(t *testing.T) {
	client := newTestClient(&mockLIDStore{})

	msg := buildPollMessage(client, PollRequest{
		Recipient:     "123456@g.us",
		Question:      "Which days?",
		Options:       []string{"Sat", "Sun"},
		AllowMultiple: true,
	})

	// WhatsApp encodes "any number of answers" as 0.
	if got := msg.GetPollCreationMessage().GetSelectableOptionsCount(); got != 0 {
		t.Errorf("multi-answer poll must have selectable count 0, got %d", got)
	}
}

func TestApplyPollEphemeralSettings_StampsDisappearingTimer(t *testing.T) {
	client := newTestClient(&mockLIDStore{})
	msg := buildPollMessage(client, PollRequest{Question: "Q", Options: []string{"a", "b"}})

	applyPollEphemeralSettings(msg, ChatEphemeralSettings{Expiration: 86400, SettingTimestamp: 1700000000})

	ctx := msg.GetPollCreationMessage().GetContextInfo()
	if ctx.GetExpiration() != 86400 || ctx.GetEphemeralSettingTimestamp() != 1700000000 {
		t.Errorf("poll in a disappearing chat must carry the chat timer, got %v", ctx)
	}
}

func TestApplyPollEphemeralSettings_LeavesPermanentChatsAlone(t *testing.T) {
	client := newTestClient(&mockLIDStore{})
	msg := buildPollMessage(client, PollRequest{Question: "Q", Options: []string{"a", "b"}})

	applyPollEphemeralSettings(msg, ChatEphemeralSettings{})

	if ctx := msg.GetPollCreationMessage().GetContextInfo(); ctx != nil {
		t.Errorf("poll in a permanent chat must not get a ContextInfo, got %v", ctx)
	}
}

func TestPollStoredContent_ListsQuestionAndOptions(t *testing.T) {
	got := pollStoredContent(PollRequest{Question: "Who is in?", Options: []string{"Yes", "No"}})
	want := "📊 Who is in?\n- Yes\n- No"
	if got != want {
		t.Errorf("stored content = %q, want %q", got, want)
	}
}

func newPollTestRequest(method, body, token string) *http.Request {
	req := httptest.NewRequest(method, "http://127.0.0.1:8080/api/poll", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	return req
}

func TestPollHandler_RejectsNonPost(t *testing.T) {
	const token = "supersecrettoken1234567890abcdef"
	handler := newRESTMux(newTestClient(&mockLIDStore{}), newTestMessageStore(t), 8080, token, nil)

	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, newPollTestRequest(http.MethodGet, "", token))

	if resp.Code != http.StatusMethodNotAllowed {
		t.Errorf("expected 405 for GET /api/poll, got %d", resp.Code)
	}
}

func TestPollHandler_RequiresAuth(t *testing.T) {
	const token = "supersecrettoken1234567890abcdef"
	handler := newRESTMux(newTestClient(&mockLIDStore{}), newTestMessageStore(t), 8080, token, nil)

	body := `{"recipient":"123456@g.us","question":"Q","options":["a","b"]}`
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/poll", strings.NewReader(body))
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)

	if resp.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 without a bearer token, got %d", resp.Code)
	}
}

func TestPollHandler_InvalidPoll_Returns400WithReason(t *testing.T) {
	const token = "supersecrettoken1234567890abcdef"
	handler := newRESTMux(newTestClient(&mockLIDStore{}), newTestMessageStore(t), 8080, token, nil)

	body := `{"recipient":"123456@g.us","question":"Q","options":["only one"]}`
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, newPollTestRequest(http.MethodPost, body, token))

	if resp.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for a one-option poll, got %d", resp.Code)
	}
	var out SendMessageResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &out); err != nil {
		t.Fatalf("response is not JSON: %v (%s)", err, resp.Body.String())
	}
	if out.Success || !strings.Contains(out.Message, "at least 2") {
		t.Errorf("expected failure mentioning the option minimum, got %+v", out)
	}
}

func TestPollHandler_NotConnected_Returns500WithoutSending(t *testing.T) {
	const token = "supersecrettoken1234567890abcdef"
	ms := newTestMessageStore(t)
	self := types.NewJID("15550001111", types.DefaultUserServer)
	handler := newRESTMux(newTestClientWithSelf(&mockLIDStore{}, self), ms, 8080, token, nil)

	body := `{"recipient":"123456@g.us","question":"Q","options":["a","b"]}`
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, newPollTestRequest(http.MethodPost, body, token))

	if resp.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when WhatsApp is disconnected, got %d", resp.Code)
	}
	var out SendMessageResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &out); err != nil {
		t.Fatalf("response is not JSON: %v (%s)", err, resp.Body.String())
	}
	if out.Success || !strings.Contains(out.Message, "Not connected") {
		t.Errorf("expected a not-connected failure, got %+v", out)
	}
	var rows int
	if err := ms.db.QueryRow("SELECT COUNT(*) FROM messages").Scan(&rows); err != nil {
		t.Fatalf("count messages: %v", err)
	}
	if rows != 0 {
		t.Errorf("a poll that was never sent must not be stored, found %d rows", rows)
	}
}
