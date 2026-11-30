package main

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

func (h *p5Harness) joinSpectator(from int, seq uint8, session uint64, group string, auth []byte) {
	b, err := AppendP5Join(nil, &P5Join{JoinSeq: seq, SessionID: session, Group: group, Name: "spec", Info: []byte{2, 0}, Auth: auth, Flags: P5JoinSpectator})
	if err != nil {
		h.t.Fatal(err)
	}
	h.recv(from, P5JoinGroup, b)
}

// ack takes the one join-ack sent to n and returns its index and flags.
func (h *p5Harness) ack(n int) (index uint16, flags uint8) {
	acks := h.take(n, P5JoinAck)
	if len(acks) != 1 || len(acks[0]) != 12 {
		h.t.Fatalf("client %d: want 1 12-byte join-ack, got % x", n, acks)
	}
	return binary.LittleEndian.Uint16(acks[0][1:]), acks[0][11]
}

func (h *p5Harness) setSectors(n int, seq uint8, sectors ...uint32) {
	b := []byte{seq, uint8(len(sectors))}
	for _, s := range sectors {
		b = binary.LittleEndian.AppendUint32(b, s)
	}
	h.recv(n, P5SetSectors, b)
}

func (h *p5Harness) broadcastSectors(n int, data []byte, sectors ...uint32) {
	b := []byte{uint8(len(sectors))}
	for _, s := range sectors {
		b = binary.LittleEndian.AppendUint32(b, s)
	}
	h.recv(n, P5BroadcastSectors, append(b, data...))
}

// relaySectors takes the relay-sectors sent to n and returns the sector of each.
func (h *p5Harness) relaySectors(n int) (sectors []uint32) {
	for _, b := range h.take(n, P5RelaySector) {
		sectors = append(sectors, binary.LittleEndian.Uint32(b[4:]))
	}
	return
}

func TestP5JoinFlagsEncoding(t *testing.T) {
	// flags without auth write a zero-length auth first:
	b, _ := AppendP5Join(nil, &P5Join{JoinSeq: 1, Group: "g", Flags: P5JoinSpectator})
	if !bytes.Equal(b[len(b)-2:], []byte{0, P5JoinSpectator}) {
		t.Fatalf("encoded % x", b)
	}
	j, err := p5DecodeJoin(b)
	if err != nil || j.Flags != P5JoinSpectator || len(j.Auth) != 0 {
		t.Fatalf("decoded %+v %v", j, err)
	}
	// no flags, no auth: nothing after info, as before:
	b, _ = AppendP5Join(nil, &P5Join{JoinSeq: 1, Group: "g", Info: []byte{2}})
	if b[len(b)-2] != 1 || b[len(b)-1] != 2 {
		t.Fatalf("encoded % x", b)
	}
}

func TestP5SpectatorHidden(t *testing.T) {
	h := newP5Harness(t)
	h.join(1, 1, 100, "g", "a")
	h.upload(1, 0, []byte{1, 2, 3})
	h.clear()

	h.joinSpectator(9, 1, 900, "g", nil)
	if idx, flags := h.ack(9); idx != p5SpectatorIndex || flags != P5AckSpectator|P5AckMultiSector|P5AckWatch {
		t.Fatalf("spectator ack %x %x", idx, flags)
	}
	// it gets the roster and fact lists:
	if es := p5ParsePlayerInfo(h.take(9, P5PlayerInfo)); len(es) != 1 || es[0].name != "a" {
		t.Fatalf("spectator roster %+v", es)
	}
	if n := len(h.take(9, P5FactList)); n != 1 {
		t.Fatalf("spectator fact-lists %d", n)
	}
	// and the players hear nothing about it:
	if len(h.sent) != 0 {
		t.Fatalf("spectator join sent %d other packets", len(h.sent))
	}

	// a player's ack has the multi-sector flag:
	h.join(2, 1, 200, "g", "b")
	if idx, flags := h.ack(2); idx != 1 || flags != P5AckMultiSector|P5AckWatch {
		t.Fatalf("player ack %x %x", idx, flags)
	}
	// the new player's roster leaves the spectator out, and the spectator is told about b:
	if es := p5ParsePlayerInfo(h.take(2, P5PlayerInfo)); len(es) != 2 {
		t.Fatalf("b roster %+v", es)
	}
	if es := p5ParsePlayerInfo(h.take(9, P5PlayerInfo)); len(es) != 1 || es[0].name != "b" {
		t.Fatalf("spectator told %+v", es)
	}
	// who-is of the spectator's index finds nothing:
	h.recv(2, P5WhoIs, []byte{0xFF, 0xFF})
	if n := len(h.take(2, P5PlayerInfo)); n != 0 {
		t.Fatalf("who-is spectator answered")
	}
	// an idempotent spectator join is acked again, and nobody else hears of it:
	h.clear()
	h.joinSpectator(9, 1, 900, "g", nil)
	if idx, _ := h.ack(9); idx != p5SpectatorIndex {
		t.Fatalf("idempotent ack %x", idx)
	}
	if len(h.sent) != 0 {
		t.Fatalf("idempotent join sent %d other packets", len(h.sent))
	}
	// leaving as a spectator tells nobody:
	h.recv(9, P5LeaveGroup, nil)
	if len(h.sent) != 0 {
		t.Fatalf("spectator leave sent %d packets", len(h.sent))
	}
	// and the spectator gets player-left when a player leaves:
	h.joinSpectator(9, 2, 900, "g", nil)
	h.clear()
	h.recv(2, P5LeaveGroup, nil)
	if n := len(h.take(9, P5PlayerLeft)); n != 1 {
		t.Fatalf("spectator player-left %d", n)
	}
}

func TestP5SpectatorReceiveOnly(t *testing.T) {
	h := newP5Harness(t)
	h.join(1, 1, 100, "g", "a")
	h.joinSpectator(9, 1, 900, "g", nil)
	h.recv(1, P5JoinSector, []byte{1, 7, 0, 0, 0})
	h.clear()

	h.recv(9, P5BroadcastAll, []byte{1})
	h.recv(9, P5BroadcastSector, []byte{7, 0, 0, 0, 1})
	h.broadcastSectors(9, []byte{1}, 7)
	h.recv(9, P5FactPut, p5FactPutBody(4, 3, 0, []byte{1, 2, 3}))
	if len(h.take(1, P5RelayAll))+len(h.take(1, P5RelaySector))+len(h.take(1, P5FactList)) != 0 {
		t.Fatalf("spectator's packets reached a player")
	}
	st := h.take(9, P5FactStatus)
	if len(st) != 1 || st[0][0] != 4 || st[0][1] != P5FactRejected {
		t.Fatalf("fact-put status % x", st)
	}
	if len(h.sent) != 0 {
		t.Fatalf("dropped packets answered: %d", len(h.sent))
	}
	for _, k := range []P5Kind{P5BroadcastAll, P5BroadcastSector, P5BroadcastSectors, P5FactPut} {
		if h.s.spectatorDropped[k] != 1 {
			t.Fatalf("dropped %v: %d", k, h.s.spectatorDropped[k])
		}
	}
	if sess := h.s.groups["g"].Sessions[900]; sess != nil {
		t.Fatalf("spectator has a fact session")
	}

	// it receives relay-all and the relay-sector of each sector it's in, and can echo and fetch facts:
	h.setSectors(9, 1, 7, 8)
	if acks := h.take(9, P5SectorAck); len(acks) != 1 || acks[0][0] != 1 {
		t.Fatalf("set-sectors ack % x", acks)
	}
	h.recv(1, P5BroadcastAll, []byte{5})
	h.recv(1, P5BroadcastSector, []byte{7, 0, 0, 0, 5})
	h.recv(1, P5BroadcastSector, []byte{8, 0, 0, 0, 5})
	h.recv(1, P5BroadcastSector, []byte{9, 0, 0, 0, 5})
	if n := len(h.take(9, P5RelayAll)); n != 1 {
		t.Fatalf("relay-all %d", n)
	}
	if ss := h.relaySectors(9); len(ss) != 2 || ss[0] != 7 || ss[1] != 8 {
		t.Fatalf("relay-sectors %v", ss)
	}
	h.recv(9, P5Echo, make([]byte, 8))
	if n := len(h.take(9, P5EchoReply)); n != 1 {
		t.Fatalf("echo %d", n)
	}
	h.upload(1, 3, []byte{1, 2, 3})
	h.clear()
	get := binary.LittleEndian.AppendUint16(nil, 0)
	get = append(get, 3)
	get = binary.LittleEndian.AppendUint64(get, 1)
	h.recv(9, P5FactGet, get)
	if fd := h.take(9, P5FactData); len(fd) != 1 || !bytes.Equal(fd[0][4:], []byte{1, 2, 3}) {
		t.Fatalf("fact-data % x", fd)
	}
}

func TestP5SpectatorJoinRules(t *testing.T) {
	h := newP5Harness(t)
	pw := P5AuthToken("pw")

	// no group:
	h.joinSpectator(9, 1, 900, "g", pw)
	if r := h.nak(9); r != P5NakNoGroup {
		t.Fatalf("no group nak %d", r)
	}
	if len(h.s.groups) != 0 {
		t.Fatalf("spectator created a group")
	}

	// the password is required and checked:
	h.joinAuth(1, 1, 100, "g", pw)
	h.clear()
	h.joinSpectator(9, 1, 900, "g", nil)
	if r := h.nak(9); r != P5NakAuthRequired {
		t.Fatalf("no token nak %d", r)
	}
	h.joinSpectator(9, 1, 900, "g", P5AuthToken("no"))
	if r := h.nak(9); r != P5NakAuthFailed {
		t.Fatalf("bad token nak %d", r)
	}
	h.joinSpectator(9, 1, 900, "g", pw)
	if idx, _ := h.ack(9); idx != p5SpectatorIndex {
		t.Fatalf("spectator index %x", idx)
	}

	// at most p5MaxSpectators, not counted against the slots:
	h.s.maxSlots = 1
	for i := 1; i < p5MaxSpectators; i++ {
		h.joinSpectator(10+i, 1, uint64(1000+i), "g", pw)
		h.ack(10 + i)
	}
	h.joinSpectator(50, 1, 5000, "g", pw)
	if r := h.nak(50); r != P5NakGroupFull {
		t.Fatalf("spectator cap nak %d", r)
	}

	// a spectator's session moving to a new address keeps its entry and sectors:
	h.setSectors(9, 1, 0x42)
	h.joinSpectator(51, 2, 900, "g", pw)
	h.ack(51)
	if len(h.s.groups["g"].Spectators) != p5MaxSpectators {
		t.Fatalf("migrated spectator count %d", len(h.s.groups["g"].Spectators))
	}
	h.clear()
	h.recv(1, P5BroadcastSector, []byte{0x42, 0, 0, 0})
	if n := len(h.take(51, P5RelaySector)); n != 1 {
		t.Fatalf("migrated spectator relays %d", n)
	}
	h.recv(9, P5Echo, make([]byte, 8))
	if r := h.nak(9); r != P5NakNotJoined {
		t.Fatalf("old spectator address nak %d", r)
	}
}

func TestP5SpectatorSwitch(t *testing.T) {
	h := newP5Harness(t)
	h.join(1, 1, 100, "g", "a")
	h.join(2, 1, 200, "g", "b")
	h.clear()
	// b rejoins as a spectator: a sees b leave, and b is no longer a player:
	h.joinSpectator(2, 2, 200, "g", nil)
	if idx, _ := h.ack(2); idx != p5SpectatorIndex {
		t.Fatalf("index %x", idx)
	}
	if left := h.take(1, P5PlayerLeft); len(left) != 1 || binary.LittleEndian.Uint16(left[0]) != 1 {
		t.Fatalf("left % x", left)
	}
	// and back as a player:
	h.clear()
	h.join(2, 3, 200, "g", "b")
	if idx, _ := h.ack(2); idx != 1 {
		t.Fatalf("player again index %d", idx)
	}
	if len(h.s.groups["g"].Spectators) != 0 {
		t.Fatalf("spectator entry left behind")
	}
}

func TestP5SpectatorExpiry(t *testing.T) {
	h := newP5Harness(t)
	h.join(1, 1, 100, "g", "a")
	h.joinSpectator(9, 1, 900, "g", nil)
	h.joinSpectator(8, 1, 800, "g", nil)

	// a silent spectator times out:
	h.now = h.now.Add(10 * time.Second)
	h.recv(1, P5Echo, make([]byte, 8))
	h.recv(9, P5Echo, make([]byte, 8))
	h.now = h.now.Add(6 * time.Second)
	h.s.expire()
	if _, ok := h.s.groups["g"].Spectators[p5ClientKey(p5Addr(8))]; ok {
		t.Fatalf("silent spectator kept")
	}

	// the group is dropped once its players are gone, even with a spectator left:
	h.clear()
	h.recv(1, P5LeaveGroup, nil)
	if n := len(h.take(9, P5PlayerLeft)); n != 1 {
		t.Fatalf("spectator player-left %d", n)
	}
	h.now = h.now.Add(h.s.slotGrace)
	h.recv(9, P5Echo, make([]byte, 8))
	h.s.expire()
	if len(h.s.groups) != 0 || len(h.s.byAddr) != 0 {
		t.Fatalf("groups %d clients %d", len(h.s.groups), len(h.s.byAddr))
	}
	h.clear()
	h.recv(9, P5Echo, make([]byte, 8))
	if r := h.nak(9); r != P5NakNotJoined {
		t.Fatalf("after drop nak %d", r)
	}
}

func TestP5SetSectors(t *testing.T) {
	h := newP5Harness(t)
	h.join(1, 1, 100, "g", "a")
	h.join(2, 1, 200, "g", "b")
	h.clear()

	h.setSectors(2, 1, 5, 6, 5)
	if ss := h.s.groups["g"].Slots[1].Sectors; ss.N != 2 {
		t.Fatalf("duplicates kept: %+v", ss)
	}
	h.take(2, P5SectorAck)
	for _, sec := range []uint32{5, 6, 7} {
		h.recv(1, P5BroadcastSector, binary.LittleEndian.AppendUint32(nil, sec))
	}
	if ss := h.relaySectors(2); len(ss) != 2 || ss[0] != 5 || ss[1] != 6 {
		t.Fatalf("relays %v", ss)
	}

	// join-sector shares the seq: an older one is acked but not applied, a newer one replaces the set:
	h.recv(2, P5JoinSector, []byte{1, 9, 0, 0, 0})
	if acks := h.take(2, P5SectorAck); len(acks) != 1 || acks[0][0] != 1 {
		t.Fatalf("ack % x", acks)
	}
	if h.s.groups["g"].Slots[1].Sectors.N != 2 {
		t.Fatalf("stale join-sector applied")
	}
	h.recv(2, P5JoinSector, []byte{2, 9, 0, 0, 0})
	if ss := h.s.groups["g"].Slots[1].Sectors; ss.N != 1 || ss.Sectors[0] != 9 {
		t.Fatalf("join-sector set %+v", ss)
	}
	h.setSectors(2, 2, 1, 2)
	if ss := h.s.groups["g"].Slots[1].Sectors; ss.N != 1 || ss.Sectors[0] != 9 {
		t.Fatalf("same-seq set-sectors applied")
	}
	h.recv(2, P5LeaveSector, []byte{3})
	if ss := h.s.groups["g"].Slots[1].Sectors; ss.N != 0 {
		t.Fatalf("leave-sector set %+v", ss)
	}
	h.setSectors(2, 4, 1, 2, 3)
	h.setSectors(2, 5)
	if ss := h.s.groups["g"].Slots[1].Sectors; ss.N != 0 {
		t.Fatalf("empty set-sectors %+v", ss)
	}

	// more than p5MaxSectors is ignored and not acked:
	h.clear()
	h.setSectors(2, 6, 1, 2, 3, 4, 5, 6, 7, 8, 9)
	if len(h.take(2, P5SectorAck)) != 0 || h.s.groups["g"].Slots[1].Sectors.N != 0 {
		t.Fatalf("9 sectors applied")
	}
	h.setSectors(2, 6, 1, 2, 3, 4, 5, 6, 7, 8)
	if len(h.take(2, P5SectorAck)) != 1 || h.s.groups["g"].Slots[1].Sectors.N != 8 {
		t.Fatalf("8 sectors not applied")
	}
}

func TestP5BroadcastSectors(t *testing.T) {
	h := newP5Harness(t)
	h.join(1, 1, 100, "g", "a")
	h.join(2, 1, 200, "g", "b")
	h.join(3, 1, 300, "g", "c")
	h.join(4, 1, 400, "g", "d")
	h.joinSpectator(9, 1, 900, "g", nil)
	h.setSectors(1, 1, 10, 20)
	h.setSectors(2, 1, 20)
	h.setSectors(3, 1, 30, 10, 20)
	h.setSectors(4, 1, 40)
	h.setSectors(9, 1, 40, 20)
	h.clear()

	h.now = time.UnixMilli(0x10002)
	h.broadcastSectors(1, []byte{0xAB}, 10, 20, 30)
	// one copy each, carrying the first listed sector the recipient is in; the sender and d get none:
	if ss := h.relaySectors(2); len(ss) != 1 || ss[0] != 20 {
		t.Fatalf("b %v", ss)
	}
	if ss := h.relaySectors(3); len(ss) != 1 || ss[0] != 10 {
		t.Fatalf("c %v", ss)
	}
	if ss := h.relaySectors(9); len(ss) != 1 || ss[0] != 20 {
		t.Fatalf("spectator %v", ss)
	}
	if len(h.sent) != 0 {
		t.Fatalf("%d other packets", len(h.sent))
	}
	// the relay is an ordinary relay-sector:
	h.broadcastSectors(1, []byte{0xAB}, 20)
	rs := h.take(2, P5RelaySector)
	if len(rs) != 1 || !bytes.Equal(rs[0], []byte{0, 0, 0x02, 0x00, 20, 0, 0, 0, 0xAB}) {
		t.Fatalf("relay % x", rs)
	}

	// 0 or more than p5MaxSectors listed is dropped:
	h.clear()
	h.broadcastSectors(1, []byte{1})
	h.broadcastSectors(1, []byte{1}, 1, 2, 3, 4, 5, 6, 7, 8, 20)
	if len(h.sent) != 0 {
		t.Fatalf("bad broadcast-sectors relayed %d", len(h.sent))
	}
	h.broadcastSectors(1, []byte{1}, 1, 2, 3, 4, 5, 6, 7, 20)
	if n := len(h.relaySectors(2)); n != 1 {
		t.Fatalf("8-sector broadcast %d", n)
	}
}
