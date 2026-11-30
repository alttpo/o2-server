package main

import (
	"encoding/binary"
)

// Watching (protocol 0x05).
//
// A client (a player or a spectator) says which players it watches with set-watching, `seq u8, n u8, n × index u16`
// (at most p5MaxWatching; acked with watch-ack, `seq u8`, the newest seq wins as for sectors). A player that joined
// with P5JoinWatchable is told how many other clients watch it with watched, `watchers u16`, whenever that changes,
// and its echo-replies carry the count after the times, so a lost watched is made up for. A watched player can send
// what only its watchers want with broadcast-watchers (`data`), which each client watching it gets as a relay-all:
// o2 sends its whole OAM table that way, and only while it's watched, so that nobody pays for it otherwise. The
// join-ack's P5AckWatch says the server supports all this.

// p5WatchSet is the players a client watches.
type p5WatchSet struct {
	Indexes [p5MaxWatching]uint16
	N       uint8
	Seq     uint8
	SeqSet  bool
}

func (ws *p5WatchSet) has(index uint16) bool {
	for _, i := range ws.Indexes[:ws.N] {
		if i == index {
			return true
		}
	}
	return false
}

// apply replaces the set with indexes (duplicates collapsed) if seq is newer than the last one applied.
func (ws *p5WatchSet) apply(seq uint8, indexes []uint16) {
	if ws.SeqSet && int8(seq-ws.Seq) <= 0 {
		return
	}
	ws.Seq, ws.SeqSet = seq, true
	ws.N = 0
	for _, i := range indexes {
		if !ws.has(i) && int(ws.N) < len(ws.Indexes) {
			ws.Indexes[ws.N] = i
			ws.N++
		}
	}
}

// watchers returns how many clients of g other than the player at index watch it.
func (g *p5Group) watchers(index uint16) (n uint16) {
	for i := range g.Slots {
		c := &g.Slots[i]
		if c.State == p5SlotLive && i != int(index) && c.Watching.has(index) {
			n++
		}
	}
	for _, sp := range g.Spectators {
		if sp.Watching.has(index) {
			n++
		}
	}
	return
}

// notifyWatched sends watched to each watchable player of g whose watcher count changed since it was last told.
func (s *p5Server) notifyWatched(g *p5Group) {
	for i := range g.Slots {
		c := &g.Slots[i]
		if c.State != p5SlotLive || !c.Watchable {
			continue
		}
		if n := g.watchers(uint16(i)); n != c.WatchersSent {
			c.WatchersSent = n
			s.sendTo(&c.Addr, binary.LittleEndian.AppendUint16(p5Packet(P5Watched, 2), n))
		}
	}
}

// setWatching applies a set-watching body from a client with watch set ws, acks it to from and tells the players
// whose watchers changed.
func (s *p5Server) setWatching(g *p5Group, from *p5WatchSet, to func([]byte), r *p5Reader) {
	seq := r.u8()
	n := int(r.u8())
	if n > p5MaxWatching {
		return
	}
	indexes := make([]uint16, 0, n)
	for i := 0; i < n; i++ {
		indexes = append(indexes, r.u16())
	}
	if r.err != nil {
		return
	}
	from.apply(seq, indexes)
	to(append(p5Packet(P5WatchAck, 1), seq))
	s.notifyWatched(g)
}

// relayWatchers sends data from the player at index from to every client watching it, as relay-all.
func (s *p5Server) relayWatchers(g *p5Group, from uint16, data []byte) {
	var pkt []byte
	packet := func() []byte {
		if pkt == nil {
			pkt = p5Packet(P5RelayAll, 4+len(data))
			pkt = binary.LittleEndian.AppendUint16(pkt, from)
			pkt = binary.LittleEndian.AppendUint16(pkt, uint16(s.now().UnixMilli()))
			pkt = append(pkt, data...)
		}
		return pkt
	}
	for i := range g.Slots {
		c := &g.Slots[i]
		if c.State == p5SlotLive && i != int(from) && c.Watching.has(from) {
			s.sendTo(&c.Addr, packet())
		}
	}
	for _, sp := range g.Spectators {
		if sp.Watching.has(from) {
			s.sendTo(&sp.Addr, packet())
		}
	}
}
