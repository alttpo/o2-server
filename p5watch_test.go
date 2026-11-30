package main

import (
	"encoding/binary"
	"testing"
	"time"
)

func (h *p5Harness) joinWatchable(from int, seq uint8, session uint64, group, name string) {
	b, err := AppendP5Join(nil, &P5Join{JoinSeq: seq, SessionID: session, Group: group, Name: name, Info: []byte{2, 0},
		Flags: P5JoinWatchable})
	if err != nil {
		h.t.Fatal(err)
	}
	h.recv(from, P5JoinGroup, b)
}

func (h *p5Harness) setWatching(n int, seq uint8, indexes ...uint16) {
	b := []byte{seq, uint8(len(indexes))}
	for _, i := range indexes {
		b = binary.LittleEndian.AppendUint16(b, i)
	}
	h.recv(n, P5SetWatching, b)
}

// watched takes the watched packets sent to n and returns the last count, or -1 if none.
func (h *p5Harness) watched(n int) int {
	w := -1
	for _, b := range h.take(n, P5Watched) {
		w = int(binary.LittleEndian.Uint16(b))
	}
	return w
}

// A watchable player is told how many others watch it, as watchers come and go; its broadcast-watchers reach them
// alone, as relay-all; its echo-replies carry the count.
func TestP5Watching(t *testing.T) {
	h := newP5Harness(t)
	h.joinWatchable(1, 1, 100, "g", "a") // index 0
	h.joinWatchable(2, 1, 200, "g", "b") // index 1
	h.join(3, 1, 300, "g", "old")        // index 2, an older client
	h.joinSpectator(9, 1, 900, "g", nil)
	if _, flags := h.ack(1); flags != P5AckMultiSector|P5AckWatch {
		t.Fatalf("player ack flags %x", flags)
	}
	h.clear()

	h.setWatching(9, 1, 0, 2)
	if acks := h.take(9, P5WatchAck); len(acks) != 1 || acks[0][0] != 1 {
		t.Fatalf("watch-ack % x", acks)
	}
	if n := h.watched(1); n != 1 {
		t.Fatalf("player 0 told %d", n)
	}
	if n := h.watched(3); n != -1 {
		t.Fatalf("an older client told %d", n)
	}
	// watching oneself doesn't count:
	h.setWatching(2, 1, 0, 1)
	if n := h.watched(1); n != 2 {
		t.Fatalf("player 0 told %d", n)
	}
	if n := h.watched(2); n != -1 {
		t.Fatalf("player 1 told %d", n)
	}
	// no change, nothing told; an older seq is ignored:
	h.setWatching(9, 1, 0, 2)
	h.setWatching(9, 0)
	if n := h.watched(1); n != -1 {
		t.Fatalf("player 0 told %d again", n)
	}

	// the echo carries the count for a watchable player only:
	h.recv(1, P5Echo, make([]byte, 8))
	if r := h.take(1, P5EchoReply); len(r) != 1 || len(r[0]) != 18 || binary.LittleEndian.Uint16(r[0][16:]) != 2 {
		t.Fatalf("echo-reply % x", r)
	}
	h.recv(3, P5Echo, make([]byte, 8))
	if r := h.take(3, P5EchoReply); len(r) != 1 || len(r[0]) != 16 {
		t.Fatalf("older client's echo-reply % x", r)
	}

	// broadcast-watchers:
	h.recv(1, P5BroadcastWatchers, []byte{7, 8})
	for _, n := range []int{9, 2} {
		r := h.take(n, P5RelayAll)
		if len(r) != 1 || binary.LittleEndian.Uint16(r[0]) != 0 || r[0][4] != 7 || r[0][5] != 8 {
			t.Fatalf("client %d got % x", n, r)
		}
	}
	if r := h.take(3, P5RelayAll); len(r) != 0 {
		t.Fatalf("a client not watching got % x", r)
	}
	h.clear()
	h.recv(2, P5BroadcastWatchers, []byte{7})
	if len(h.sent) != 0 {
		t.Fatalf("an unwatched player's broadcast-watchers went out: %d packets", len(h.sent))
	}
	// a spectator can watch but not broadcast:
	h.recv(9, P5BroadcastWatchers, []byte{7})
	if len(h.sent) != 0 {
		t.Fatalf("a spectator's broadcast-watchers went out: %d packets", len(h.sent))
	}

	// watchers leaving, or timing out:
	h.recv(9, P5LeaveGroup, nil)
	if n := h.watched(1); n != 1 {
		t.Fatalf("player 0 told %d after the spectator left", n)
	}
	h.now = h.now.Add(h.s.disconnectTimeout + time.Second)
	h.recv(1, P5Echo, make([]byte, 8))
	h.s.expire()
	if n := h.watched(1); n != 0 {
		t.Fatalf("player 0 told %d after player 1 timed out", n)
	}

	// a new player is told when someone watches it:
	h.clear()
	h.joinWatchable(2, 2, 201, "g", "c")
	idx := h.joinAckIndex(2)
	h.setWatching(1, 1, uint16(idx))
	if n := h.watched(2); n != 1 {
		t.Fatalf("player %d told %d", idx, n)
	}
}
