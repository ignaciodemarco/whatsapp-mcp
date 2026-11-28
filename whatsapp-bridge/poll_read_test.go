package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"go.mau.fi/whatsmeow"
	waProto "go.mau.fi/whatsmeow/binary/proto"
	"go.mau.fi/whatsmeow/proto/waCommon"
	"go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	"google.golang.org/protobuf/proto"
)

// --- Reading polls and their votes ---
//
// A poll somebody else creates arrives as a PollCreationMessage; each vote
// arrives later as a PollUpdateMessage whose payload is encrypted with the
// poll's message secret. Both used to be dropped at the "no content and no
// media" gate, so list_messages showed a hole where the poll was and nobody
// could ask how the vote stood.

var (
	pollGroup   = types.NewJID("16505550100-1599168555", types.GroupServer)
	pollCreator = types.NewJID("14085550111", types.DefaultUserServer)
	pollVoter   = types.NewJID("14155550122", types.DefaultUserServer)
)

// memSecretStore is the one piece of whatsmeow's device store vote crypto
// touches. Sharing it between a "voter" client and the bridge's client lets a
// test encrypt a vote exactly as a phone would and have handleMessage decrypt
// it with the real code path.
type memSecretStore struct {
	secrets map[string][]byte
	senders map[string]types.JID
}

func newMemSecretStore() *memSecretStore {
	return &memSecretStore{secrets: map[string][]byte{}, senders: map[string]types.JID{}}
}

func (s *memSecretStore) PutMessageSecrets(ctx context.Context, inserts []store.MessageSecretInsert) error {
	for _, in := range inserts {
		_ = s.PutMessageSecret(ctx, in.Chat, in.Sender, in.ID, in.Secret)
	}
	return nil
}

func (s *memSecretStore) PutMessageSecret(_ context.Context, chat, sender types.JID, id types.MessageID, secret []byte) error {
	key := chat.String() + "|" + id
	s.secrets[key] = secret
	s.senders[key] = sender
	return nil
}

func (s *memSecretStore) GetMessageSecret(_ context.Context, chat, _ types.JID, id types.MessageID) ([]byte, types.JID, error) {
	key := chat.String() + "|" + id
	return s.secrets[key], s.senders[key], nil
}

func pollTestClient(self types.JID, secrets store.MsgSecretStore) *whatsmeow.Client {
	client := newTestClientWithSelf(&mockLIDStore{}, self)
	client.Store.MsgSecrets = secrets
	return client
}

func optionHash(name string) string {
	sum := sha256.Sum256([]byte(name))
	return hex.EncodeToString(sum[:])
}

func pollCreation(question string, selectable uint32, options ...string) *waProto.PollCreationMessage {
	opts := make([]*waProto.PollCreationMessage_Option, len(options))
	for i, name := range options {
		opts[i] = &waProto.PollCreationMessage_Option{OptionName: proto.String(name)}
	}
	return &waProto.PollCreationMessage{
		Name:                   proto.String(question),
		Options:                opts,
		SelectableOptionsCount: proto.Uint32(selectable),
	}
}

func groupEvent(id string, sender types.JID, ts time.Time, msg *waProto.Message) *events.Message {
	return &events.Message{
		Info: types.MessageInfo{
			MessageSource: types.MessageSource{Chat: pollGroup, Sender: sender, IsGroup: true},
			ID:            id,
			Timestamp:     ts,
		},
		Message: msg,
	}
}

// seedPollGroup gives the group a real name so handleMessage does not go to
// the network for one.
func seedPollGroup(t *testing.T, ms *MessageStore) {
	t.Helper()
	if err := ms.StoreChatName(pollGroup.String(), "Tenis"); err != nil {
		t.Fatalf("seed group chat: %v", err)
	}
}

type storedPoll struct {
	Question   string
	Options    []string
	Selectable int
}

func readPoll(t *testing.T, ms *MessageStore, messageID, chatJID string) (storedPoll, bool) {
	t.Helper()
	var p storedPoll
	var rawOptions string
	err := ms.db.QueryRow(
		"SELECT question, options, selectable_count FROM polls WHERE message_id = ? AND chat_jid = ?",
		messageID, chatJID,
	).Scan(&p.Question, &rawOptions, &p.Selectable)
	if err != nil {
		return storedPoll{}, false
	}
	if err := json.Unmarshal([]byte(rawOptions), &p.Options); err != nil {
		t.Fatalf("polls.options is not a JSON array: %v (%q)", err, rawOptions)
	}
	return p, true
}

// readVotes returns voter -> selected option hashes for one poll.
func readVotes(t *testing.T, ms *MessageStore, pollID, chatJID string) map[string][]string {
	t.Helper()
	rows, err := ms.db.Query(
		"SELECT voter, selected_hashes FROM poll_votes WHERE poll_message_id = ? AND chat_jid = ?",
		pollID, chatJID,
	)
	if err != nil {
		t.Fatalf("read poll_votes: %v", err)
	}
	defer func() { _ = rows.Close() }()
	votes := map[string][]string{}
	for rows.Next() {
		var voter, raw string
		if err := rows.Scan(&voter, &raw); err != nil {
			t.Fatalf("scan poll_votes: %v", err)
		}
		var hashes []string
		if err := json.Unmarshal([]byte(raw), &hashes); err != nil {
			t.Fatalf("poll_votes.selected_hashes is not a JSON array: %v (%q)", err, raw)
		}
		votes[voter] = hashes
	}
	return votes
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestExtractTextContent_ReceivedPollListsQuestionAndOptions(t *testing.T) {
	got := extractTextContent(&waProto.Message{PollCreationMessage: pollCreation("Tenis hoy?", 1, "Voy", "No voy")})
	want := "📊 Tenis hoy?\n- Voy\n- No voy"
	if got != want {
		t.Errorf("poll content = %q, want %q", got, want)
	}
}

func TestExtractPollCreation_ReadsEveryPollMessageVersion(t *testing.T) {
	poll := pollCreation("Q", 1, "a", "b")
	cases := map[string]*waProto.Message{
		"v1": {PollCreationMessage: poll},
		"v2": {PollCreationMessageV2: poll},
		"v3": {PollCreationMessageV3: poll},
		"v4": {PollCreationMessageV4: &waProto.FutureProofMessage{Message: &waProto.Message{PollCreationMessage: poll}}},
		"v5": {PollCreationMessageV5: poll},
		"v6": {PollCreationMessageV6: poll},
	}
	for name, msg := range cases {
		t.Run(name, func(t *testing.T) {
			got := extractPollCreation(msg)
			if got.GetName() != "Q" || len(got.GetOptions()) != 2 {
				t.Errorf("extractPollCreation did not find the %s poll, got %v", name, got)
			}
		})
	}
	if got := extractPollCreation(&waProto.Message{Conversation: proto.String("hi")}); got != nil {
		t.Errorf("a text message is not a poll, got %v", got)
	}
}

func TestHandleMessage_ReceivedPollStoresMessageAndPoll(t *testing.T) {
	client := pollTestClient(selfPhone, newMemSecretStore())
	ms := newTestMessageStore(t)
	seedPollGroup(t, ms)
	chatJID := pollGroup.String()

	handleMessage(client, ms, groupEvent("POLL1", pollCreator, time.Unix(1710000000, 0),
		&waProto.Message{PollCreationMessageV3: pollCreation("Tenis hoy?", 1, "Voy", "No voy")}), testLogger())

	var content, sender string
	if err := ms.db.QueryRow("SELECT content, sender FROM messages WHERE id = ? AND chat_jid = ?",
		"POLL1", chatJID).Scan(&content, &sender); err != nil {
		t.Fatalf("a received poll must be stored as a message: %v", err)
	}
	if content != "📊 Tenis hoy?\n- Voy\n- No voy" || sender != pollCreator.User {
		t.Errorf("stored poll message = %q from %q", content, sender)
	}
	poll, ok := readPoll(t, ms, "POLL1", chatJID)
	if !ok {
		t.Fatalf("a received poll must be recorded in polls")
	}
	if poll.Question != "Tenis hoy?" || !sameStrings(poll.Options, []string{"Voy", "No voy"}) || poll.Selectable != 1 {
		t.Errorf("stored poll = %+v", poll)
	}
}

// encryptedVote builds the PollUpdateMessage a voter's phone would send.
func encryptedVote(t *testing.T, secrets store.MsgSecretStore, voter types.JID, pollID string, options ...string) *waProto.Message {
	t.Helper()
	pollInfo := &types.MessageInfo{
		MessageSource: types.MessageSource{Chat: pollGroup, Sender: pollCreator, IsGroup: true},
		ID:            pollID,
	}
	update, err := pollTestClient(voter, secrets).EncryptPollVote(context.Background(), pollInfo,
		&waProto.PollVoteMessage{SelectedOptions: whatsmeow.HashPollOptions(options)})
	if err != nil {
		t.Fatalf("encrypt vote: %v", err)
	}
	return &waProto.Message{PollUpdateMessage: update}
}

func TestHandleMessage_PollVoteIsDecryptedAndStored(t *testing.T) {
	secrets := newMemSecretStore()
	_ = secrets.PutMessageSecret(context.Background(), pollGroup, pollCreator, "POLL1", []byte("0123456789abcdef0123456789abcdef"))
	client := pollTestClient(selfPhone, secrets)
	ms := newTestMessageStore(t)
	seedPollGroup(t, ms)
	chatJID := pollGroup.String()

	handleMessage(client, ms, groupEvent("VOTE1", pollVoter, time.Unix(1710000060, 0),
		encryptedVote(t, secrets, pollVoter, "POLL1", "Voy")), testLogger())

	votes := readVotes(t, ms, "POLL1", chatJID)
	if got := votes[pollVoter.User]; !sameStrings(got, []string{optionHash("Voy")}) {
		t.Fatalf("vote for %q must be stored under the voter; got %v", "Voy", votes)
	}
	// A vote is not a chat message: no row, and no bump to the chat's recency.
	if n := queryMessageCount(ms, chatJID); n != 0 {
		t.Errorf("a vote must not create a message row, found %d", n)
	}
	if _, valid, _ := readLastMessageTime(t, ms, chatJID); valid {
		t.Errorf("a vote must not set last_message_time")
	}
}

func TestHandleMessage_PollVoteWithoutSecretStoresNothing(t *testing.T) {
	voterSecrets := newMemSecretStore()
	_ = voterSecrets.PutMessageSecret(context.Background(), pollGroup, pollCreator, "POLL1", []byte("0123456789abcdef0123456789abcdef"))
	client := pollTestClient(selfPhone, newMemSecretStore()) // the bridge never saw the poll
	ms := newTestMessageStore(t)
	seedPollGroup(t, ms)

	handleMessage(client, ms, groupEvent("VOTE1", pollVoter, time.Unix(1710000060, 0),
		encryptedVote(t, voterSecrets, pollVoter, "POLL1", "Voy")), testLogger())

	if votes := readVotes(t, ms, "POLL1", pollGroup.String()); len(votes) != 0 {
		t.Errorf("an undecryptable vote must not be stored, got %v", votes)
	}
}

func TestStorePollVote_LatestVoteReplacesEarlierOne(t *testing.T) {
	ms := newTestMessageStore(t)
	chatJID := pollGroup.String()
	t0 := time.Unix(1710000000, 0)
	yes, no := whatsmeow.HashPollOptions([]string{"Voy"}), whatsmeow.HashPollOptions([]string{"No voy"})

	if err := ms.StorePollVote("POLL1", chatJID, pollVoter.User, yes, t0); err != nil {
		t.Fatalf("store vote: %v", err)
	}
	if err := ms.StorePollVote("POLL1", chatJID, pollVoter.User, no, t0.Add(time.Minute)); err != nil {
		t.Fatalf("store changed vote: %v", err)
	}
	// History sync can replay the first vote after the change has landed.
	if err := ms.StorePollVote("POLL1", chatJID, pollVoter.User, yes, t0); err != nil {
		t.Fatalf("store replayed vote: %v", err)
	}

	votes := readVotes(t, ms, "POLL1", chatJID)
	if len(votes) != 1 || !sameStrings(votes[pollVoter.User], []string{optionHash("No voy")}) {
		t.Errorf("the newest vote must win, got %v", votes)
	}
}

func TestStorePollVote_EmptySelectionRecordsRetraction(t *testing.T) {
	ms := newTestMessageStore(t)
	chatJID := pollGroup.String()
	t0 := time.Unix(1710000000, 0)

	if err := ms.StorePollVote("POLL1", chatJID, pollVoter.User, whatsmeow.HashPollOptions([]string{"Voy"}), t0); err != nil {
		t.Fatalf("store vote: %v", err)
	}
	if err := ms.StorePollVote("POLL1", chatJID, pollVoter.User, nil, t0.Add(time.Minute)); err != nil {
		t.Fatalf("store retraction: %v", err)
	}

	votes := readVotes(t, ms, "POLL1", chatJID)
	got, ok := votes[pollVoter.User]
	if !ok || len(got) != 0 {
		t.Errorf("a retracted vote must leave an empty selection, got %v", votes)
	}
}

func TestHandleHistorySync_PollStoredWithItsVotes(t *testing.T) {
	client := pollTestClient(selfPhone, newMemSecretStore())
	ms := newTestMessageStore(t)
	chatJID := pollGroup.String()
	t0 := time.Unix(1710000000, 0)

	pollMsg := &waProto.HistorySyncMsg{Message: &waProto.WebMessageInfo{
		Key: &waCommon.MessageKey{
			RemoteJID: proto.String(chatJID), ID: proto.String("POLL1"), FromMe: proto.Bool(false),
			Participant: proto.String(pollCreator.String()),
		},
		Participant:      proto.String(pollCreator.String()),
		MessageTimestamp: proto.Uint64(uint64(t0.Unix())),
		Message:          &waProto.Message{PollCreationMessageV3: pollCreation("Tenis hoy?", 1, "Voy", "No voy")},
		PollUpdates: []*waProto.PollUpdate{
			{
				PollUpdateMessageKey: &waCommon.MessageKey{
					RemoteJID: proto.String(chatJID), ID: proto.String("VOTE1"), FromMe: proto.Bool(false),
					Participant: proto.String(pollVoter.String()),
				},
				Vote:              &waProto.PollVoteMessage{SelectedOptions: whatsmeow.HashPollOptions([]string{"Voy"})},
				SenderTimestampMS: proto.Int64(t0.Add(time.Minute).UnixMilli()),
			},
			{
				PollUpdateMessageKey: &waCommon.MessageKey{
					RemoteJID: proto.String(chatJID), ID: proto.String("VOTE2"), FromMe: proto.Bool(true),
				},
				Vote:              &waProto.PollVoteMessage{SelectedOptions: whatsmeow.HashPollOptions([]string{"No voy"})},
				SenderTimestampMS: proto.Int64(t0.Add(2 * time.Minute).UnixMilli()),
			},
		},
	}}
	sync := &events.HistorySync{Data: &waProto.HistorySync{
		SyncType: waProto.HistorySync_ON_DEMAND.Enum(),
		Conversations: []*waProto.Conversation{{
			ID: proto.String(chatJID), Name: proto.String("Tenis"), Messages: []*waProto.HistorySyncMsg{pollMsg},
		}},
	}}

	handleHistorySync(client, ms, sync, testLogger())

	poll, ok := readPoll(t, ms, "POLL1", chatJID)
	if !ok || poll.Question != "Tenis hoy?" || !sameStrings(poll.Options, []string{"Voy", "No voy"}) {
		t.Fatalf("history sync must record the poll, got %+v (found=%v)", poll, ok)
	}
	votes := readVotes(t, ms, "POLL1", chatJID)
	if !sameStrings(votes[pollVoter.User], []string{optionHash("Voy")}) {
		t.Errorf("history sync must record the other member's vote, got %v", votes)
	}
	if !sameStrings(votes[selfPhone.User], []string{optionHash("No voy")}) {
		t.Errorf("history sync must record my own vote under my number, got %v", votes)
	}
}

func TestStorePoll_OutboundPollIsRecordedForTallying(t *testing.T) {
	ms := newTestMessageStore(t)
	chatJID := pollGroup.String()

	if err := ms.StorePoll("SENT1", chatJID, "Who is in?", []string{"Yes", "No"}, 0); err != nil {
		t.Fatalf("store poll: %v", err)
	}
	// A history-sync replay of the same poll must not duplicate or fail.
	if err := ms.StorePoll("SENT1", chatJID, "Who is in?", []string{"Yes", "No"}, 0); err != nil {
		t.Fatalf("store poll again: %v", err)
	}

	poll, ok := readPoll(t, ms, "SENT1", chatJID)
	if !ok || poll.Question != "Who is in?" || !sameStrings(poll.Options, []string{"Yes", "No"}) || poll.Selectable != 0 {
		t.Errorf("stored poll = %+v (found=%v)", poll, ok)
	}
}
