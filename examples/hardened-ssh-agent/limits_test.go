//go:build unix

package main

import (
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh/agent"
)

// TestAdd_KeepsTheListWithinOneMessage: an add that would make the list reply
// longer than one agent message is refused, so a client cannot fill the agent's
// heap with comments, or leave it with a list no client can read. What was
// there before keeps working.
func TestAdd_KeepsTheListWithinOneMessage(t *testing.T) {
	needBuffers(t, 4)
	sock, keyring, _ := startServer(t, false)
	listLen := func() int {
		t.Helper()
		reply, err := rawRequest(t, dialAgent(t, sock), requestIdentities, 5*time.Second)
		if err != nil {
			t.Fatalf("list request: %v", err)
		}
		return len(reply)
	}

	first := ed25519Request(t, strings.Repeat("a", 100<<10), 0)
	if err := keyring.Add(first); err != nil {
		t.Fatalf("first Add: %v", err)
	}
	if err := keyring.Add(ed25519Request(t, strings.Repeat("b", 100<<10), 0)); err != nil {
		t.Fatalf("second Add: %v", err)
	}
	if err := keyring.Add(ed25519Request(t, strings.Repeat("c", 100<<10), 0)); !errors.Is(err, errFull) {
		t.Fatalf("an add that makes the list about 300 KiB long = %v, want errFull", err)
	}

	// The limit is the message limit exactly. An Ed25519 blob is 51 bytes.
	room := maxAgentMessage - listLen() - identityLen(make([]byte, 51), "")
	if err := keyring.Add(ed25519Request(t, strings.Repeat("d", room+1), 0)); !errors.Is(err, errFull) {
		t.Errorf("an add one byte over the limit = %v, want errFull", err)
	}
	if err := keyring.Add(ed25519Request(t, strings.Repeat("d", room), 0)); err != nil {
		t.Errorf("an add that just fits: %v", err)
	}
	if n := listLen(); n != maxAgentMessage {
		t.Errorf("the full list is %d bytes, want %d", n, maxAgentMessage)
	}

	// Adding a key again replaces it, so its old entry does not count.
	first.comment = strings.Repeat("e", 100<<10)
	if err := keyring.Add(first); err != nil {
		t.Errorf("replacing an identity of the same size: %v", err)
	}
	ids, err := agent.NewClient(dialAgent(t, sock)).List()
	if err != nil || len(ids) != 3 {
		t.Errorf("the reference client lists %d identities, err %v; want 3", len(ids), err)
	}
}
