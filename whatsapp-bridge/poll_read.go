package main

// Poll reading.
//
// poll.go sends polls; this file is the other direction. A poll somebody else
// creates arrives as a PollCreationMessage and each vote as a later
// PollUpdateMessage, encrypted with the poll's message secret (whatsmeow keeps
// those secrets for every message it sees, sent or received). Both used to
// fall through the "no content and no media" gate in handleMessage, so a poll
// left a hole in the chat and its tally was unreachable.
//
// Storage:
//   - the poll itself is a normal messages row whose content is the question
//     and options (pollContent), so list_messages shows it;
//   - polls keeps the question and option names in a form that can be tallied;
//   - poll_votes keeps each voter's current selection as the SHA-256 hashes
//     WhatsApp sends. Hashes are stored rather than names because a vote can
//     arrive for a poll the bridge never saw; the reader matches them to
//     option names when it has both.

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"go.mau.fi/whatsmeow"
	waProto "go.mau.fi/whatsmeow/binary/proto"
	"go.mau.fi/whatsmeow/proto/waCommon"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	waLog "go.mau.fi/whatsmeow/util/log"
)

func ensurePollSchema(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS polls (
			message_id TEXT,
			chat_jid TEXT,
			question TEXT,
			options TEXT,
			selectable_count INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (message_id, chat_jid)
		);
		CREATE TABLE IF NOT EXISTS poll_votes (
			poll_message_id TEXT,
			chat_jid TEXT,
			voter TEXT,
			selected_hashes TEXT,
			voted_at_ms INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (poll_message_id, chat_jid, voter)
		);
	`)
	return err
}

// extractPollCreation returns the poll carried by msg, or nil. WhatsApp has
// shipped the same payload under several field numbers over time; V4 wraps it
// in a FutureProofMessage.
func extractPollCreation(msg *waProto.Message) *waProto.PollCreationMessage {
	msg = unwrapMessageContent(msg)
	if msg == nil {
		return nil
	}
	for _, poll := range []*waProto.PollCreationMessage{
		msg.GetPollCreationMessage(),
		msg.GetPollCreationMessageV2(),
		msg.GetPollCreationMessageV3(),
		msg.GetPollCreationMessageV5(),
		msg.GetPollCreationMessageV6(),
	} {
		if poll != nil {
			return poll
		}
	}
	if inner := msg.GetPollCreationMessageV4().GetMessage(); inner != nil {
		return extractPollCreation(inner)
	}
	return nil
}

func pollOptionNames(poll *waProto.PollCreationMessage) []string {
	names := make([]string, 0, len(poll.GetOptions()))
	for _, option := range poll.GetOptions() {
		names = append(names, option.GetOptionName())
	}
	return names
}

// pollContent is the text persisted to messages.db for a poll, sent or
// received, so list_messages shows what was asked rather than an empty row.
func pollContent(question string, options []string) string {
	var b strings.Builder
	b.WriteString("📊 ")
	b.WriteString(question)
	for _, option := range options {
		b.WriteString("\n- ")
		b.WriteString(option)
	}
	return b.String()
}

// StorePoll records a poll's question and options. Replays (history sync after
// a live event) rewrite the same row.
func (store *MessageStore) StorePoll(messageID, chatJID, question string, options []string, selectableCount uint32) error {
	if options == nil {
		options = []string{}
	}
	encoded, err := json.Marshal(options)
	if err != nil {
		return err
	}
	_, err = store.db.Exec(
		`INSERT INTO polls (message_id, chat_jid, question, options, selectable_count)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(message_id, chat_jid) DO UPDATE SET
			question = excluded.question,
			options = excluded.options,
			selectable_count = excluded.selectable_count`,
		messageID, chatJID, question, string(encoded), selectableCount,
	)
	return err
}

// StorePollVote records a voter's current selection for a poll. Every vote
// message carries the voter's whole selection, so the newest one replaces the
// previous and an empty selection means the vote was withdrawn. An older vote
// arriving late (history sync replays them) never overwrites a newer one.
func (store *MessageStore) StorePollVote(pollMessageID, chatJID, voter string, selectedHashes [][]byte, votedAt time.Time) error {
	hashes := make([]string, 0, len(selectedHashes))
	for _, hash := range selectedHashes {
		hashes = append(hashes, hex.EncodeToString(hash))
	}
	encoded, err := json.Marshal(hashes)
	if err != nil {
		return err
	}
	_, err = store.db.Exec(
		`INSERT INTO poll_votes (poll_message_id, chat_jid, voter, selected_hashes, voted_at_ms)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(poll_message_id, chat_jid, voter) DO UPDATE SET
			selected_hashes = excluded.selected_hashes,
			voted_at_ms = excluded.voted_at_ms
		 WHERE excluded.voted_at_ms >= poll_votes.voted_at_ms`,
		pollMessageID, chatJID, voter, string(encoded), votedAt.UnixMilli(),
	)
	return err
}

// storePollFromMessage records the poll carried by msg, if it carries one.
func storePollFromMessage(messageStore *MessageStore, msg *waProto.Message, messageID, chatJID string, logger waLog.Logger) {
	poll := extractPollCreation(msg)
	if poll == nil || messageID == "" {
		return
	}
	if err := messageStore.StorePoll(messageID, chatJID, poll.GetName(), pollOptionNames(poll), poll.GetSelectableOptionsCount()); err != nil {
		logger.Warnf("Failed to store poll %s in %s: %v", messageID, chatJID, err)
	}
}

// handlePollVote decrypts a live vote and records it. A vote for a poll whose
// secret the bridge does not hold (the poll predates this device's pairing)
// cannot be read and is skipped.
func handlePollVote(client *whatsmeow.Client, messageStore *MessageStore, msg *events.Message, chatJID, voter string, logger waLog.Logger) {
	update := msg.Message.GetPollUpdateMessage()
	pollID := update.GetPollCreationMessageKey().GetID()
	if pollID == "" {
		return
	}
	vote, err := client.DecryptPollVote(context.Background(), msg)
	if err != nil {
		logger.Warnf("Failed to decrypt vote %s on poll %s in %s: %v", msg.Info.ID, pollID, chatJID, err)
		return
	}
	votedAt := msg.Info.Timestamp
	if ms := update.GetSenderTimestampMS(); ms > 0 {
		votedAt = time.UnixMilli(ms)
	}
	if err := messageStore.StorePollVote(pollID, chatJID, voter, vote.GetSelectedOptions(), votedAt); err != nil {
		logger.Warnf("Failed to store vote on poll %s in %s: %v", pollID, chatJID, err)
		return
	}
	// The selection is user content; log its shape only.
	logger.Infof("Stored vote on poll %s in %s from %s (%d option(s))", pollID, chatJID, voter, len(vote.GetSelectedOptions()))
}

// historyKeySender resolves who sent the message a history-sync key points at,
// with the same rules the store loop in handleHistorySync applies to messages.
func historyKeySender(client *whatsmeow.Client, chat types.JID, key *waCommon.MessageKey) string {
	if key.GetFromMe() && client.Store.ID != nil {
		self := client.Store.ID.ToNonAD()
		return resolveUserJID(client, self, self).User
	}
	raw := chat
	if chat.Server != types.DefaultUserServer && chat.Server != types.HiddenUserServer && chat.Server != types.NewsletterServer {
		if participant := key.GetParticipant(); participant != "" {
			if parsed, err := types.ParseJID(participant); err == nil {
				raw = parsed
			} else {
				raw = types.JID{User: participant}
			}
		}
	}
	return resolveUserJID(client, raw, types.EmptyJID).User
}

// storeHistoryPollVotes records the votes a history-sync message carries.
// Unlike live votes these arrive already decrypted by the phone.
func storeHistoryPollVotes(client *whatsmeow.Client, messageStore *MessageStore, chat types.JID, chatJID string, msg *waProto.WebMessageInfo, logger waLog.Logger) {
	pollID := msg.GetKey().GetID()
	if pollID == "" {
		return
	}
	for _, update := range msg.GetPollUpdates() {
		if update.GetVote() == nil || update.GetPollUpdateMessageKey() == nil {
			continue
		}
		voter := historyKeySender(client, chat, update.GetPollUpdateMessageKey())
		if voter == "" {
			continue
		}
		votedAt := time.UnixMilli(update.GetSenderTimestampMS())
		if err := messageStore.StorePollVote(pollID, chatJID, voter, update.GetVote().GetSelectedOptions(), votedAt); err != nil {
			logger.Warnf("Failed to store history vote on poll %s in %s: %v", pollID, chatJID, err)
		}
	}
}
