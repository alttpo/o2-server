package main

import (
	"log"
	"net"
	"time"
)

// Spectators (protocol 0x05).
//
// A client joins as a spectator with the P5JoinSpectator flag of join-group. A spectator takes no slot and has no
// player index: it never appears in player-info, player-left or fact-list for anyone, and it can't send anything the
// others would see. It receives relay-all, the relay-sector of every sector it's in, player-info, player-left and
// fact-list like a player, and can fetch facts. It can't create a group (join-nak P5NakNoGroup) and must present the
// group's password token when there is one. A group has at most p5MaxSpectators of them on top of its players, and
// a group whose players are all gone is dropped even if spectators remain.

// p5Spectator is a client in a group as a spectator.
type p5Spectator struct {
	Addr      net.UDPAddr
	Key       ClientKey
	SessionID uint64
	JoinSeq   uint8

	Sectors  p5SectorSet
	Watching p5WatchSet

	LastSeen time.Time
}

// p5SectorSet is the set of sectors a client is in (set-sectors, join-sector and leave-sector share its seq).
type p5SectorSet struct {
	Sectors [p5MaxSectors]uint32
	N       uint8
	Seq     uint8
	// SeqSet is false until the first join-sector, leave-sector or set-sectors:
	SeqSet bool
}

func (ss *p5SectorSet) has(sector uint32) bool {
	for _, s := range ss.Sectors[:ss.N] {
		if s == sector {
			return true
		}
	}
	return false
}

// apply replaces the set with sectors (at most p5MaxSectors; duplicates are collapsed) if seq is newer than the last
// one applied.
func (ss *p5SectorSet) apply(seq uint8, sectors []uint32) {
	if ss.SeqSet && int8(seq-ss.Seq) <= 0 {
		return
	}
	ss.Seq, ss.SeqSet = seq, true
	ss.N = 0
	for _, s := range sectors {
		if !ss.has(s) {
			ss.Sectors[ss.N] = s
			ss.N++
		}
	}
}

// p5SpectatorAllowed reports whether the server acts on a packet of kind from a spectator; everything else is dropped.
func p5SpectatorAllowed(kind P5Kind) bool {
	switch kind {
	case P5JoinSector, P5LeaveSector, P5SetSectors, P5SetWatching, P5Echo, P5WhoIs, P5FactGet:
		return true
	}
	return false
}

// spectatorDrop counts a packet dropped from a spectator.
func (s *p5Server) spectatorDrop(g *p5Group, kind P5Kind, n int) {
	s.spectatorDropped[kind]++
	networkMetrics.ReceivedBytes(n, kind.String()+":spectatorDropped", g.metrics, nil)
}

// joinSpectator adds the client at key to the existing group g as a spectator, or moves its session's spectator entry
// to this address.
func (s *p5Server) joinSpectator(addr *net.UDPAddr, key ClientKey, j *P5Join, g *p5Group, now time.Time) {
	var sp *p5Spectator
	migrated := false
	for k, c := range g.Spectators {
		if c.SessionID == j.SessionID {
			// NAT rebinding or a changed local port; keep its sectors:
			delete(g.Spectators, k)
			delete(s.byAddr, k)
			sp, migrated = c, true
			break
		}
	}
	if sp == nil {
		if len(g.Spectators) >= p5MaxSpectators {
			log.Printf("p5: [group %s] (%v) spectator join refused: group has %d spectators\n", g.Key, addr, len(g.Spectators))
			s.sendTo(addr, append(p5Packet(P5JoinNak, 1), P5NakGroupFull))
			return
		}
		sp = &p5Spectator{}
	}
	sp.Addr, sp.Key, sp.SessionID, sp.JoinSeq, sp.LastSeen = *addr, key, j.SessionID, j.JoinSeq, now
	g.Spectators[key] = sp
	s.byAddr[key] = p5Ref{groupKey: g.Key, index: p5SpectatorIndex, spectator: true}

	log.Printf("p5: [group %s] (%v) join as spectator (migrated=%v)\n", g.Key, addr, migrated)

	s.sendJoinAck(&sp.Addr, sp.JoinSeq, p5SpectatorIndex, p5AckSpectator, now)
	s.sendRoster(g, addr, nil)
}
