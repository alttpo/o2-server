# Protocol 0x05 plan

Goal: cut the per-packet envelope cost of protocol 0x04 without losing anything o2 or alttpo use. This is step 7 of
o2's BANDWIDTH.md. p5 clients talk only to p5 clients: the server does not translate between p4 and p5, so every
player in a group must upgrade. Because that breaks compatibility anyway, the game protocol changes (game protocol v2,
below) ship in the same release.

## What p4 costs and what each field is used for

p4 envelope (after the 2-byte magic 0x651F and the protocol byte): `u8 groupLen, group, i64 playerTime, i64
serverTime, u32 playerIndex, u64 playerInSector, u8 kind, [u64 targetSector], u16 dataLength`. o2 pads the group to
20 bytes, so a broadcastAll packet's envelope is 55 bytes and a broadcastSector packet's is 63, both ways.

| Field | Client → server | Server → client |
|---|---|---|
| group | needed only to place the client; the server keys clients on address anyway | ignored by o2 and alttpo |
| playerTime | read back only in the echo reply (clock sync) | alttpo stores it per remote player, never reads it; o2 ignores it |
| serverTime | always 0 | used: echo replies drive the clock sync; o2 stamps every relayed message with it (`lastServerStamp`: run timing start/finish "seen at", run timing verify) and both clients fall back to it for "server now" before the first echo |
| playerIndex | overwritten by the server | used: the sender's index |
| playerInSector | the sender's sector; the server's only source for it | skipped by both |
| targetSector | needed for broadcastSector | skipped by both |
| dataLength | the UDP datagram's length already says this | the same |

Sectors fit in 32 bits: o2 and alttpo use the 24-bit ALTTP location (light/dark bit cleared in the underworld), and
alttpo's SM sector is `area<<24 | y<<16 | x`.

## Packet format

All integers little-endian. Every packet starts with `u16 0x651F, u8 0x05, u8 kind`. The data of a broadcast runs to
the end of the datagram, so there is no length field.

### Client → server

| Kind | Name | Body |
|---|---|---|
| 0x01 | join-group | `u8 joinSeq, u64 sessionID, u8 groupLen, group, u8 nameLen, name, u8 infoLen, info` |
| 0x02 | leave-group | (empty) |
| 0x03 | join-sector | `u8 sectorSeq, u32 sector` |
| 0x04 | leave-sector | `u8 sectorSeq` |
| 0x05 | echo | `i64 clientTime` (ns since the Unix epoch) |
| 0x06 | who-is | one or more `u16 playerIndex`, to the end of the datagram |
| 0x07 | broadcast-all | `data...` |
| 0x08 | broadcast-sector | `u32 targetSector, data...` |

The group and name are sent as they are, with no padding: o2 stops padding the group to 20 bytes
(`client.SetGroup`), and alttpo sends `settings.GroupTrimmed` as it does now (its `groupPadded` goes away if nothing
else uses it). The name is no longer padded to 20 bytes either.

### Server → client

| Kind | Name | Body |
|---|---|---|
| 0x81 | join-ack | `u8 joinSeq, u16 playerIndex, i64 serverTime` (ns) |
| 0x82 | join-nak | `u8 reason` (0 = not in a group, 1 = group full: 65536 slots live or reserved) |
| 0x83 | sector-ack | `u8 sectorSeq` |
| 0x84 | echo-reply | `i64 clientTime, i64 serverTime` |
| 0x85 | player-info | one or more `u16 playerIndex, u8 nameLen, name, u8 infoLen, info`, to the end of the datagram |
| 0x86 | player-left | `u16 playerIndex, u8 reason` (0 = left, 1 = timed out, 2 = moved to another group) |
| 0x87 | relay-all | `u16 playerIndex, u16 serverTimeMs, data...` |
| 0x88 | relay-sector | `u16 playerIndex, u16 serverTimeMs, u32 sector, data...` |

The server drops server → client kinds when a client sends them, and unknown kinds, without a nak.

**Why relay-sector carries the sector.** The server routes a sector broadcast by the sector it last heard the
recipient join. That can be stale: the recipient may have changed rooms with its join-sector still in flight, or the
relay may have been delayed in the network until after the recipient moved. With the sector in the relay, the
recipient drops any relay-sector whose sector isn't the one it is in now, so room state never gets applied to the
wrong room. It costs 4 bytes per sector relay.

### Sizes (bytes before the payload, magic and protocol included)

| Packet | p4 | p5 | Saved |
|---|---|---|---|
| broadcast-all, client → server | 55 | 4 | 51 |
| broadcast-sector, client → server | 63 | 8 | 55 |
| relay-all, server → client | 55 | 8 | 47 |
| relay-sector, server → client | 63 | 12 | 51 |

For example, at 2 packets per frame (60 Hz) a client sends ~6 KiB/s less and receives ~6 KiB/s × (N-1) less. The 28
bytes of IPv4 and UDP headers per packet are not affected; fewer packets is the only fix for those (G1).

## Server behavior

**State.** Add `clientsByAddr map[ClientKey]clientRef{groupKey, index}`, the only way to find a client now that
packets carry no group. Store the group key and index there, not a `*Client`: `ClientGroup.Clients` is a slice that
`append` reallocates. A `Client` adds `SessionID uint64`, `Name`, `Info []byte`, `InSector bool`, `Sector uint32`,
`SectorSeq`, `JoinSeq`, and `GraceUntil time.Time` for a slot whose player left.

**Group size.** Indexes are u16 and a group is full only at 65536 slots (live plus reserved). The server has no
smaller cap. o2 keeps `MaxPlayers` at 256 for now and ignores players with a higher index (see client behavior); its
fixed-size players array can be changed later without touching the server.

**join-group.** The group key is computed the same way as now (`calcGroupKey`).
- Address not known: find the group (create it if needed) and take a slot:
  - If a client in that group has the same session ID under another address (a NAT rebinding or a changed local
    port), move that slot to the new address and keep its index, so other players see no leave and join.
  - Otherwise, if a slot in its grace period (see below) was left by the same session ID, take that slot back, so a
    player who quickly leaves and rejoins keeps its index.
  - Otherwise take the lowest free slot that is not in a grace period, or append one.
  - If the group already has 65536 slots, all live or reserved, reply join-nak reason 1 (group full).
- Address known, same group: the join is idempotent. Keep the index and update the name and info, sending
  player-info to the group if either changed. Reply join-ack again; clients resend joins until acked, so this case is
  common.
- Address known, another group: remove the client from the old group as for leave-group, with player-left reason 2
  to the players there, then join the new one.
- A session ID that differs from the one stored for this address is a new player (the client restarted): free the
  old slot as for leave-group first.
- After a new join: reply join-ack, send player-info for the new player to the rest of the group, and send the new
  player player-info for every existing player, packing entries up to 1200 bytes per packet. Clients start in no
  sector.
- Ignore a join-group whose `joinSeq` is older than the last applied one from that address (serial-number comparison
  `int8(seq-last) < 0`), because a delayed join must not move a client back to a group it left.

**leave-group.** Remove the client's address mapping, put its slot into its grace period, and send player-left
reason 0 to the rest of the group. A leave-group from an unknown address is dropped silently, not naked, because
clients send it two or three times.

**Grace period.** A slot whose player left (leave-group, timeout or group change) is reserved for 10 s
(`slotGrace`) before another player can take it. Packets the old player sent before leaving can still be in flight
to other clients. If a new player got that index at once, those late packets would be applied to the new player.
Only the same session ID can take the slot back during the grace period (see join-group). The grace period also
means a group is "empty" only when it has no live and no reserved slots; expiry keeps the group until then.

**join-sector / leave-sector.** Apply them only if `sectorSeq` is newer than the last applied (same serial
comparison), so a reordered packet can't move a player back to a sector it left. Always reply sector-ack with the
received `sectorSeq`, even for a stale one, so the client stops resending.

**echo.** Reply echo-reply with the client's time and the server's time in ns. Like every packet, it also counts as
a keepalive.

**who-is.** Reply with player-info for each requested index that is a live player in the sender's group, packed up
to 1200 bytes per packet. Indexes that aren't live players are left out.

**broadcast-all / broadcast-sector.** Relay to the other live clients in the sender's group as relay-all /
relay-sector, stamped with the sender's index and `serverTimeMs = uint16(now in ms)`. relay-sector carries the
target sector, and goes only to clients with `InSector && Sector == targetSector`. The target stays explicit and is
not taken to be the sender's joined sector. A sector packet sent right after a lost or reordered join-sector would
otherwise go to the room the sender just left. A lost join-sector then only affects what the sender receives, and the
client fixes that by resending.

**Unknown address.** Any packet other than join-group and leave-group from an address in no group is dropped, and the
server replies join-nak reason 0. A nak (5 bytes) is smaller than any packet that triggers it, so it can't amplify a
spoofed flood, and the server doesn't need to track the addresses it naked.

**Expiry.** Unchanged (15 s without a packet), except the server now sends player-left reason 1 to the group, removes
the address mapping and puts the slot into its grace period. Expiry also ends grace periods that have run out, and
removes a group once it has no live or reserved slots.

**Other protocols.** p1-p4 keep working as they do now, but their clients are in separate client lists from p5
clients and never see each other, even in a group with the same name.

**Metrics.** Same labels per kind as p4 (`p5:broadcastAll` and so on).

## Client behavior (o2 and alttpo)

- **Joining:** while not acked, send join-group about every 100 ms (o2's fastbeat already does this for p4; alttpo
  every `send()`). Pick a random `sessionID` once per process start, and increment `joinSeq` on each new group, name
  or info. Ignore a join-ack whose `joinSeq` is not the current one. On join-ack, record the index and seed the server
  clock with `serverTime`. A name or team change is a new join-group to the same group; the client stays joined while
  it waits for the ack.
- **join-nak:** go back to "not joined" (the server lost us, e.g. it restarted or we were away longer than 15 s).
  Resend join-group as above, at most once per 100 ms however many naks arrive. This replaces o2's
  `noteServerBack` detection by join responses.
- **Sector:** on a sector change, increment `sectorSeq` and send join-sector, or leave-sector when there is no
  sector: o2 on the title and file select screens and during a group reset. Resend about every 100 ms until a
  sector-ack carries the current `sectorSeq`. After a join-ack the client is in no sector, so send join-sector at
  once.
- **relay-sector:** drop it unless the client is in a sector and the relay's sector is that sector. The client's
  sector here is the one it last sent join-sector for, acked or not.
- **Names and info:** take a player's name and info from player-info. When relays arrive from indexes with no
  player-info yet, send one who-is listing all of them, at most once per 500 ms per index. Lost player-info packets
  recover this way. Relays from a player with no player-info yet are dropped, since its game protocol version (in
  info) isn't known yet.
- **player-left:** clear that player at once instead of waiting for the TTL. Then reserve the slot for the same
  10 s grace period as the server: drop relays from that index, and don't send who-is for it, until the grace period
  ends or a player-info for that index arrives. A player-info during the grace period can only be the same player
  rejoining, since the server gives the slot to no one else in that time. After the grace period, a player-info for
  that index is a new player, whose state starts empty.
- **Indexes o2 can't hold:** o2 drops relays and player-info from indexes ≥ `MaxPlayers` (256) and doesn't send
  who-is for them. It can still join a group whose own index for it is ≥ 256, but it would then have nowhere to keep
  itself; o2 shows an error ("group too large for this o2 version") instead of joining. alttpo already grows its
  players array to the index.
- **Server time on relays:** rebuild the full time from `serverTimeMs` as the latest time ≤ the estimated server now
  (+1 s slack) whose low 16 bits of ms match. The estimate comes from the echo clock, or from the join-ack's
  `serverTime` before the first echo. The window is about ±32 s, far more than the error of either estimate. Stamps
  become ms-resolution, which is more than the run timing needs.
- **Leaving:** on disconnect or quit, send leave-group two or three times (best effort; the 15 s expiry covers a lost
  one). A group change from the UI just sends join-group for the new group.

## Game protocol v2 (in the same release)

These change the game payload both clients send in broadcasts. `SerializationVersion` (alttpo's `script_protocol`)
becomes 0x02 and moves into the join's info.

### G1. Every message carries its length

Each game message is `u8 type, length, body`. The length is 1 byte below 0x80, or 2 bytes (`0x80 | low 7 bits`,
then the high 8 bits) up to 32767. Any client skips a type it doesn't know by its length, so:
- The rule that o2-only messages (≥ 0x80 that alttpo doesn't read) must stay in packets of their own goes away
  (`makeO2BroadcastMessage` and its comment), as does the ordering care for new shared messages.
- A message parser that reads too few or too many bytes no longer breaks the rest of the packet: the reader moves to
  the next message by the length. A parser that reads past its own length is a bug to log.
- Each frame becomes at most one broadcast-all packet and one broadcast-sector packet to the player's own sector,
  plus one to a sector it left (`makeSectorMessageTo`) when there is one. Packets are split only when one would go
  over the 1452-byte `MaxPacketSize`. Every packet saved is 28 (IPv4+UDP) + 4 or 8 (p5) bytes, which is now more than
  the p5 envelope itself.

The length costs 1 byte per message (2 for the SRAM messages).

### G2. Per-player constants move into the join's info

The info blob in join-group, which the server keeps and hands out in player-info, is
`u8 serializationVersion, u8 team, u8 features` (features: the bits of the 0x87 message now, e.g. bit 0 = compact).
Clients ignore extra trailing info bytes, so later fields can be added without a version bump. Then:
- The game header shrinks from 3 bytes (version, team, frame) to 1 (frame).
- Message 0x0C (name, 21 bytes every 30 sends) and 0x87 (features) are no longer sent; the name comes from
  player-info.
- A team change in the settings is a new join-group with the new info, and the server sends player-info to the
  group.
- A player whose info carries another serialization version is shown as incompatible in the players list ("X runs an
  incompatible version") and its relays are dropped, instead of being misread.
- The game (ALTTP or SM) stays in the messages: in SMZ3 it changes during play, so it is not a per-player constant.

### G3. Echo less often once the clock has settled

Echo every 500 ms for the first 30 samples after a join, then every 2 s. A p5 echo is 40 bytes on the wire up and
48 down, so this is minor, but free.

### G4. Receivers check sector membership

Done at the envelope level by the relay-sector sector check above. A sector is a location, which includes the
underworld room, so a relay that passes the check is for the receiver's own room. Room messages that already carry
their room keep checking it; none needs to add one.

## Rollout

1. **o2-server:** `protocol05.go` with tests (encoding round trips; join, move, rejoin by session, grace periods,
   nak, sector seq ordering, sector routing, who-is, expiry), alongside p1-p4.
2. **o2:** `client/protocol05`, `games/alttp/net.go` and the game protocol v2 serializers and deserializers
   (`serde.go`, `send.go`, `compact.go` and each message's sync file). Stop padding the group in `client.SetGroup`.
3. **alttpo:** `receive.as`, `make_server_envelope`/`patch_envelope_data_length` and the packet coalescing in
   `LocalGameState.as`, `GameState::deserialize`, and the name and features messages in `SendState.as`.
4. Release o2-server first; then o2 and alttpo together, since neither talks to the other's old version.

## Not proposed

- **p4 ↔ p5 translation:** left out for simplicity; all players in a group must upgrade.
- **A session token on every packet** against spoofed source addresses (e.g. a spoofed leave-group kicking a player).
  p4 has the same exposure, and 4-8 bytes per packet would undo much of the saving. The session ID is checked only on
  join.
- **Dropping the 0x651F magic.** The server needs it to share the port with p1-p4, and it is only 2 bytes.
- **"Broadcast to my joined sector" without a target.** It would save 4 bytes per sector packet, but a lost or
  reordered join-sector would deliver room state to the wrong room.
