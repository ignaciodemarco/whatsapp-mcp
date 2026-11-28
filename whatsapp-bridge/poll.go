package main

// Poll sending.
//
// /api/send can only carry text and media, so a native WhatsApp poll (the
// tappable kind with a live tally) was unreachable from the bridge. whatsmeow
// already builds the message (Client.BuildPollCreation, which also generates
// the message secret votes are encrypted with); this file wires it to
// POST /api/poll.
//
// This file covers creating a poll. Reading polls and their votes (ours and
// other people's) lives in poll_read.go.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"go.mau.fi/whatsmeow"
	waProto "go.mau.fi/whatsmeow/binary/proto"
	"go.mau.fi/whatsmeow/types"
)

// WhatsApp's own clients refuse to create a poll outside these bounds.
const (
	minPollOptions = 2
	maxPollOptions = 12
)

// PollRequest is the request body for the /api/poll endpoint.
type PollRequest struct {
	Recipient string   `json:"recipient"` // phone number or JID; group JID for groups
	Question  string   `json:"question"`
	Options   []string `json:"options"`
	// AllowMultiple lets voters pick more than one option. The default is a
	// single-answer poll.
	AllowMultiple bool `json:"allow_multiple,omitempty"`
}

// normalizePollRequest trims the question and options and rejects polls
// WhatsApp would not render. Options must be unique because a vote identifies
// its option by the hash of the option's text.
func normalizePollRequest(req PollRequest) (PollRequest, error) {
	if strings.TrimSpace(req.Recipient) == "" {
		return PollRequest{}, errors.New("recipient is required")
	}
	question := strings.TrimSpace(req.Question)
	if question == "" {
		return PollRequest{}, errors.New("question is required")
	}
	if len(req.Options) < minPollOptions {
		return PollRequest{}, fmt.Errorf("a poll needs at least %d options", minPollOptions)
	}
	if len(req.Options) > maxPollOptions {
		return PollRequest{}, fmt.Errorf("a poll can have at most %d options", maxPollOptions)
	}
	options := make([]string, 0, len(req.Options))
	seen := make(map[string]struct{}, len(req.Options))
	for _, raw := range req.Options {
		option := strings.TrimSpace(raw)
		if option == "" {
			return PollRequest{}, errors.New("poll options cannot be empty")
		}
		if _, dup := seen[option]; dup {
			return PollRequest{}, fmt.Errorf("duplicate poll option %q", option)
		}
		seen[option] = struct{}{}
		options = append(options, option)
	}
	return PollRequest{
		Recipient:     strings.TrimSpace(req.Recipient),
		Question:      question,
		Options:       options,
		AllowMultiple: req.AllowMultiple,
	}, nil
}

// buildPollMessage builds the poll proto. WhatsApp encodes "pick any number"
// as a selectable count of 0 and a single-answer poll as 1.
func buildPollMessage(client *whatsmeow.Client, req PollRequest) *waProto.Message {
	selectable := 1
	if req.AllowMultiple {
		selectable = 0
	}
	return client.BuildPollCreation(req.Question, req.Options, selectable)
}

// applyPollEphemeralSettings stamps the chat's disappearing-message timer on a
// poll. applyChatEphemeralSettings only knows the text and media message
// types, and a poll sent without the timer into a disappearing chat would
// never expire.
func applyPollEphemeralSettings(msg *waProto.Message, settings ChatEphemeralSettings) {
	poll := msg.GetPollCreationMessage()
	if poll == nil || settings.Expiration == 0 || settings.SettingTimestamp == 0 {
		return
	}
	poll.ContextInfo = mergeEphemeralContextInfo(poll.GetContextInfo(), settings)
}

// pollStoredContent is the text persisted to messages.db for an outbound poll,
// so list_messages shows what was asked rather than an empty row.
func pollStoredContent(req PollRequest) string {
	return pollContent(req.Question, req.Options)
}

// sendWhatsAppPoll sends an already-normalized poll and records it in
// messages.db. It mirrors the JID handling of sendWhatsAppMessage: send to the
// LID-resolved JID, persist under the phone JID.
func sendWhatsAppPoll(client *whatsmeow.Client, messageStore *MessageStore, req PollRequest) (bool, string) {
	if !client.IsConnected() {
		return false, "Not connected to WhatsApp"
	}

	var storageJID types.JID
	var err error
	if strings.Contains(req.Recipient, "@") {
		storageJID, err = types.ParseJID(req.Recipient)
		if err != nil {
			return false, fmt.Sprintf("Error parsing JID: %v", err)
		}
	} else {
		storageJID = types.JID{User: req.Recipient, Server: types.DefaultUserServer}
	}

	recipientJID, err := resolveRecipientJID(client, req.Recipient)
	if err != nil {
		return false, err.Error()
	}

	msg := buildPollMessage(client, req)

	chatJID := resolveUserJID(client, storageJID, types.EmptyJID).String()
	if messageStore != nil {
		settings, settingsErr := messageStore.GetChatEphemeralSettings(chatJID)
		if settingsErr != nil && settingsErr != sql.ErrNoRows {
			return false, fmt.Sprintf("Error loading chat settings: %v", settingsErr)
		}
		if settingsErr == nil {
			applyPollEphemeralSettings(msg, settings)
		}
	}

	resp, err := client.SendMessage(context.Background(), recipientJID, msg)
	if err != nil {
		return false, fmt.Sprintf("Error sending poll: %v", err)
	}

	// whatsmeow does not re-emit events.Message for our own sends; store the
	// poll explicitly, as sendWhatsAppMessage does for text and media.
	if messageStore != nil && client.Store != nil && client.Store.ID != nil {
		timestamp := resp.Timestamp
		if timestamp.IsZero() {
			timestamp = time.Now()
		}
		if chatErr := messageStore.StoreChat(chatJID, "", timestamp); chatErr != nil {
			fmt.Printf("Warning: failed to store outbound chat metadata: %v\n", chatErr)
		}
		if storeErr := messageStore.StoreMessage(
			resp.ID, chatJID, client.Store.ID.User, pollStoredContent(req), timestamp, true,
			"", "", "", nil, nil, nil, 0, "",
		); storeErr != nil {
			fmt.Printf("Warning: failed to persist outbound poll: %v\n", storeErr)
		}
		// Record the options too, so the votes that come back can be tallied.
		selectable := msg.GetPollCreationMessage().GetSelectableOptionsCount()
		if pollErr := messageStore.StorePoll(resp.ID, chatJID, req.Question, req.Options, selectable); pollErr != nil {
			fmt.Printf("Warning: failed to record outbound poll options: %v\n", pollErr)
		}
	}

	return true, fmt.Sprintf("Poll sent to %s", req.Recipient)
}

// registerPollEndpoint wires POST /api/poll.
func registerPollEndpoint(mux *http.ServeMux, auth func(http.HandlerFunc) http.HandlerFunc, client *whatsmeow.Client, messageStore *MessageStore) {
	mux.HandleFunc("/api/poll", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		fmt.Printf("→ /api/poll from=%q user_agent=%q\n", r.RemoteAddr, r.UserAgent())

		var raw PollRequest
		if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
			http.Error(w, "Invalid request format", http.StatusBadRequest)
			return
		}

		w.Header().Set("Content-Type", "application/json")

		req, err := normalizePollRequest(raw)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(SendMessageResponse{Success: false, Message: err.Error()})
			return
		}

		// The question and options are user content; log their shape only.
		fmt.Printf("→ /api/poll recipient=%q options=%d allow_multiple=%v\n",
			req.Recipient, len(req.Options), req.AllowMultiple)

		success, message := sendWhatsAppPoll(client, messageStore, req)
		fmt.Printf("← /api/poll success=%v status=%q\n", success, message)
		if !success {
			w.WriteHeader(http.StatusInternalServerError)
		}
		_ = json.NewEncoder(w).Encode(SendMessageResponse{Success: success, Message: message})
	}))
}
