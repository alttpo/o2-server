# Protocol 0x05 plan

Goal: cut the per-packet envelope cost of protocol 0x04 without losing anything o2 or alttpo use. This is step 7 of
o2's BANDWIDTH.md.

## What p4 costs and what each field is used for

p4 envelope (after the 2-byte magic 0x651F and the protocol byte): `u8 groupLen, group, i64 playerTime, i64
serverTime, u32 playerIndex, u64 playerInSector, u8 kind, [u64 targetSector], u16 dataLength`. o2 pads the group to
20 bytes, so a broadcastAll packet's envelope is 55 bytes and a broadcastSector packet's is 63, both ways.

| Field | Client → server | Server → client |
|---|---|---|
| group | needed only to place the client; the server keys clients on address anyway | ignored by o2 and alttpo |
| playerTime | read back only in the echo reply (clock sync) | alttpo stores it per remote player, never reads it; o2 ignores it |
| serverTime | always 0 | used: echo replies drive the clock sync; o2 stamps every relayed message with it (`lastServerStamp`: run timing start/finish "seen at", run timing verify) and both clients fall back to it for "server now" before the first echo |
| playerIndex | overwritten by the server | used: the sender's index; < 256 in o2 (`MaxPlayers`), < 65536 in alttpo |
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
| 0x05 | broadcast-all | `data...` |
| 0x06 | broadcast-sector | `u32 targetSector, data...` |
| 0x07 | echo | `i64 clientTime` (ns since the Unix epoch) |
| 0x08 | who-is | `u16 playerIndex` |

### Server → client

| Kind | Name | Body |
|---|---|---|
| 0x81 | join-ack | `u8 joinSeq, u16 playerIndex, i64 serverTime` (ns) |
| 0x82 | join-nak | `u8 reason` (0 = not in a group, 1 = group full) |
| 0x83 | sector-ack | `u8 sectorSeq` |
| 0x84 | player-info | one or more `u16 playerIndex, u8 nameLen, name, u8 infoLen, info`, to the end of the datagram |
| 0x85 | player-left | `u16 playerIndex, u8 reason` (0 = left, 1 = timed out, 2 = moved to another group) |
| 0x86 | relay-all | `u16 playerIndex, u16 serverTimeMs, data...` |
| 0x87 | relay-sector | `u16 playerIndex, u16 serverTimeMs, data...` |
| 0x88 | echo-reply | `i64 clientTime, i64 serverTime` |

The server drops server → client kinds when a client sends them, and unknown kinds, without a nak.

### Sizes (bytes before the payload, magic and protocol included)

| Packet | p4 | p5 | Saved |
|---|---|---|---|
| broadcast-all, client → server | 55 | 4 | 51 |
| broadcast-sector, client → server | 63 | 8 | 55 |
| relay-all / relay-sector, server → client | 55 / 63 | 8 | 47 / 55 |

For example, at 2 packets per frame (60 Hz) a client sends ~6 KiB/s less and receives ~6 KiB/s × (N-1) less. The 28
bytes of IPv4 and UDP headers per packet are not affected; fewer packets is the only fix for those (see G1 below).

## Server behavior

**State.** Add `clientsByAddr map[ClientKey]clientRef{groupKey, index}`, the only way to find a client now that
packets carry no group. Store the group key and index there, not a `*Client`: `ClientGroup.Clients` is a slice that
`append` reallocates. A `Client` adds `SessionID uint64`, `Name`, `Info []byte`, `InSector bool`, `Sector uint32`,
`SectorSeq`, `JoinSeq`.

**join-group.** The group key is computed the same way as now (`calcGroupKey`).
- Address not known: find the group (create it if needed) and take a free index. If a client in that group has the
  same session ID under another address (a NAT rebinding or a changed local port), move that slot to the new address
  and keep its index, so other players see no leave and join. If the group is full (default cap 256, o2's
  `MaxPlayers`), reply join-nak reason 1.
- Address known, same group: the join is idempotent. Keep the index and update the name and info. Reply join-ack
  again; clients resend joins until acked, so this case is common.
- Address known, another group: remove the client from the old group, sending player-left reason 2 to the players
  there, then join the new one.
- A session ID that differs from the one stored for this address is a new player (the client restarted): free the
  old slot with player-left first.
- After a new join: reply join-ack, send player-info for the new player to the rest of the group, and send the new
  player player-info for every existing player, packing entries up to 1200 bytes per packet. Clients start in no
  sector.
- Ignore a join-group whose `joinSeq` is older than the last applied one from that address (serial-number comparison
  `int8(seq-last) < 0`), because a delayed join must not move a client back to a group it left.

**leave-group.** Remove the client and its address mapping, and send player-left reason 0 to the rest of the group. A
leave-group from an unknown address is dropped silently, not naked, because clients send it two or three times.

**join-sector / leave-sector.** Apply them only if `sectorSeq` is newer than the last applied (same serial
comparison), so a reordered packet can't move a player back to a sector it left. Always reply sector-ack with the
received `sectorSeq`, even for a stale one, so the client stops resending.

**broadcast-all / broadcast-sector.** Relay to the other clients in the sender's group as relay-all / relay-sector,
stamped with the sender's index and `serverTimeMs = uint16(now in ms)`. For sector broadcasts, send only to clients
with `InSector && Sector == targetSector`. The target stays explicit and is not taken to be the sender's joined
sector. A sector packet sent right after a lost or reordered join-sector would otherwise go to the room the sender
just left. A lost join-sector then only affects what the sender receives, and the client fixes that by resending.

**echo.** Reply echo-reply with the client's time and the server's time in ns. It also counts as a keepalive.

**who-is.** Reply player-info for that index if that player is in the sender's group. Otherwise do nothing.

**Unknown address.** Any packet other than join-group and leave-group from an address in no group is dropped, and the
server replies join-nak reason 0. A nak (5 bytes) is smaller than any packet that triggers it, so it can't amplify a
spoofed flood, and the server doesn't need to track the addresses it naked.

**Expiry.** Unchanged (15 s without a packet), except the server now sends player-left reason 1 to the group and
removes the address mapping.

**Metrics.** Same labels per kind as p4 (`p5:broadcastAll` and so on).

## Client behavior (o2 and alttpo)

- **Joining:** while not acked, send join-group about every 100 ms (o2's fastbeat already does this for p4; alttpo
  every `send()`). Pick a random `sessionID` once per process start, and increment `joinSeq` on each new group or
  name or info. Ignore a join-ack whose `joinSeq` is not the current one. On join-ack, record the index and seed the
  server clock with `serverTime`.
- **join-nak:** go back to "not joined" (the server lost us, e.g. it restarted or we were away longer than 15 s).
  Resend join-group as above, at most once per 100 ms however many naks arrive. This replaces o2's
  `noteServerBack` detection by join responses.
- **Sector:** on a sector change, increment `sectorSeq` and send join-sector, or leave-sector when there is no
  sector: o2 on the title and file select screens and during a group reset. Resend about every 100 ms until a
  sector-ack carries the current `sectorSeq`. After a join-ack the client is in no sector, so send join-sector at
  once.
- **Names:** take a player's name and info from player-info. When a relay arrives from an index with no player-info
  yet, send who-is for it, at most once per 500 ms per index. Lost player-info packets recover this way.
- **player-left:** clear that player at once instead of waiting for the TTL. The index can be reused by a different
  player, so a player-info for an index whose name or info changed after a player-left is a new player.
- **Server time on relays:** rebuild the full time from `serverTimeMs` as the latest time ≤ the estimated server now
  (+1 s slack) whose low 16 bits of ms match. The estimate comes from the echo clock, or from the join-ack's
  `serverTime` before the first echo. The window is ±32 s, far more than the error of either estimate. Stamps become
  ms-resolution, which is more than the run timing needs.
- **Leaving:** on disconnect, group change from the UI, or quit, send leave-group two or three times (best effort; the
  15 s expiry covers a lost one). A group change from the UI can instead just send join-group for the new group.

## Rollout

1. **o2-server:** `protocol05.go` with tests, alongside p1-p4. It also translates between p4 and p5 clients in the
   same group (see below), so a group keeps working while players upgrade at different times.
2. **o2:** `client/protocol05`, then switch `games/alttp/net.go`. The `send*`/`gameMessage` types keep their shape,
   only the envelope changes.
3. **alttpo:** `receive.as` and `make_server_envelope`/`patch_envelope_data_length` in `LocalGameState.as`.
4. The game payload (the 3-byte game header and the messages) is unchanged in this step, so p5 clients keep sending
   message 0x0C (name) every 30 sends for p4 peers. It costs ~0.7 B per frame. Drop it in the game protocol step
   (G2).

**p4 ↔ p5 translation.** The server knows every field either side needs:
- p5 sender → p4 recipient: build a p4 GroupMessage with the recipient's group string, `playerTime` 0 (nobody reads
  it on relays), `serverTime` in ns, the index, `playerInSector` = the sender's joined sector, and the target
  sector.
- p4 sender → p5 recipient: send relay-all or relay-sector. The p4 sender's `playerInSector` updates its sector the
  way it does now. Its player-info has an empty name, so p5 clients keep reading 0x0C for those players.
- Each `Client` records which protocol it last spoke, so the server knows which encoding to send it.

## Suggestions for the o2/alttpo game protocol

These need both clients to change and bump `SerializationVersion` (`script_protocol`) to 0x02, so they are a
separate step after p5.

- **G1. Length-prefix every message (type u8, length u8, or a varint length when ≥ 0x80).** alttpo stops at the first
  unknown type, which is why o2 keeps o2-only messages (0x80, run times) in separate packets and why new shared
  messages need care about ordering. With lengths, any client skips what it doesn't know, so each frame becomes at
  most one broadcast-all packet and one broadcast-sector packet. Every packet saved is 28 (IPv4+UDP) + 4-8 (p5) + 3
  (game header) bytes. That is now bigger than the p5 envelope itself, so this is the next largest saving. The length
  byte costs 1 byte per message, but no message parser can run past another message's end any more.
- **G2. Move per-player constants into the join's `info` blob,** which the server stores and hands out in player-info:
  the serialization version, team, features (0x87) and game (ALTTP/SM). The name already moves to the join. The game
  header shrinks from 3 bytes to 1 (the frame number), and 0x0C and 0x87 are no longer sent. A team change is a new
  join-group with new info, and the server answers it with player-info to the group. A version mismatch shows up at
  join time ("player X runs an incompatible version") instead of as garbled state.
- **G3. Echo less often once the clock has settled:** every 500 ms for the first 30 samples after a join, then every
  2 s. An echo is 40 bytes on the wire up and 48 down. Minor.
- **G4. Take sector membership from join-sector in the receivers too.** Messages sent with broadcast-sector to a
  player that left the room can still arrive (reordering). Receivers already check the room in most room messages;
  any that don't should, or they should drop sector relays from a player whose last location isn't theirs.

## Not proposed

- **A session token on every packet** against spoofed source addresses (e.g. a spoofed leave-group kicking a player).
  p4 has the same exposure, and 4-8 bytes per packet would undo much of the saving. The session ID is checked only on
  join.
- **Dropping the 0x651F magic.** The server needs it to share the port with p1-p4, and it is only 2 bytes.
- **"Broadcast to my joined sector" without a target.** It would save 4 bytes, but a lost or reordered join-sector
  would deliver room state to the wrong room (see above).

## Open questions

1. Keep p4 ↔ p5 translation (mixed groups during the upgrade) or cut over to p5 only? Translation is maybe 60 lines
   in the server; without it, an old client in a group silently sees only other old clients.
2. Is a 16-bit ms server time on relays OK, or should it be 32 bits (2 more bytes, but no reconstruction needed)?
3. Group cap of 256 (matches o2's `MaxPlayers`), even though the index is 16 bits on the wire?
