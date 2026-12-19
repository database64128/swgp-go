package service

import "testing"

func TestClientHandshakeDeadline(t *testing.T) {
	var h clientHandshake
	for round := range 2 {
		if !h.initiate() {
			t.Fatalf("round %d: first initiation did not refresh the deadline", round)
		}
		// Five-second retries span more than the 180-second session lifetime.
		for retry := range 39 {
			if h.initiate() {
				t.Fatalf("round %d: unanswered retry %d refreshed the deadline", round, retry+1)
			}
		}
		h.received()
	}
}
