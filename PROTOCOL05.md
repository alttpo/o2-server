# Protocol 0x05 plan

Goal: cut the per-packet envelope cost of protocol 0x04 without losing anything o2 or alttpo use, and add facts:
immutable per-player data the server stores and hands out, so a client uploads it once. This is step 7 of o2's
BANDWIDTH.md.

p5 keeps no compatibility with p4 or with the current game protocol. p5 clients talk only to p5 clients, and o2 and
alttpo share one game message set (game protocol v2, below); o2-only, alttpo-only and deprecated messages are gone.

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

All integers little-endian. Every packet starts with `u16 0x651F, u8 0x05, u8 kind`. The data of a broadcast and of a
fact chunk runs to the end of the datagram, so there is no length field.

### Client → server

| Kind | Name | Body |
|---|---|---|
| 0x01 | join-group | `u8 joinSeq, u64 sessionID, u8 groupLen, group, u8 nameLen, name, u8 infoLen, info` |
| 0x02 | leave-group | (empty) |
| 0x03 | join-sector | `u8 sectorSeq, u32 sector` |
| 0x04 | leave-sector | `u8 sectorSeq` |
| 0x05 | echo | `i64 clientTime` (ns since the Unix epoch) |
| 0x06 | who-is | one or more `u16 playerIndex`, to the end of the datagram |
| 0x07 | fact-put | `u8 factNum, u32 size, u8 chunkIndex, data...` |
| 0x08 | fact-get | one or more `u16 playerIndex, u8 factNum, u64 chunks`, to the end of the datagram |
| 0x09 | broadcast-all | `data...` |
| 0x0A | broadcast-sector | `u32 targetSector, data...` |

The group and name are sent as they are, with no padding: o2 stops padding the group to 20 bytes
(`client.SetGroup`), and alttpo sends `settings.GroupTrimmed` as it does now (its `groupPadded` goes away if nothing
else uses it).

### Server → client

| Kind | Name | Body |
|---|---|---|
| 0x81 | join-ack | `u8 joinSeq, u16 playerIndex, i64 serverTime` (ns) |
| 0x82 | join-nak | `u8 reason` (0 = not in a group, 1 = group full: 65536 slots live or reserved) |
| 0x83 | sector-ack | `u8 sectorSeq` |
| 0x84 | echo-reply | `i64 clientTime, i64 serverTime` |
| 0x85 | player-info | one or more `u16 playerIndex, u8 nameLen, name, u8 infoLen, info`, to the end of the datagram |
| 0x86 | player-left | `u16 playerIndex, u8 reason` (0 = left, 1 = timed out, 2 = moved to another group) |
| 0x87 | fact-status | `u8 factNum, u8 state, u64 received` (state 0 = receiving, 1 = complete, 2 = rejected) |
| 0x88 | fact-list | `u16 playerIndex`, then one or more `u8 factNum, u32 size, [16]byte hash`, to the end of the datagram |
| 0x89 | fact-data | `u16 playerIndex, u8 factNum, u8 chunkIndex, data...` |
| 0x8A | relay-all | `u16 playerIndex, u16 serverTimeMs, data...` |
| 0x8B | relay-sector | `u16 playerIndex, u16 serverTimeMs, u32 sector, data...` |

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
`SectorSeq`, `JoinSeq`, and `GraceUntil time.Time` for a slot whose player left. A group adds the facts of each
session (see Facts).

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
- After a new join: reply join-ack, send player-info and fact-list for the new player to the rest of the group (the
  fact-list only if the session already has facts in this group), and send the new player player-info and fact-list
  for every existing player, packing entries up to 1200 bytes per packet. Clients start in no sector.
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

**who-is.** For each requested index that is a live player in the sender's group, reply with its player-info and its
fact-list, packed up to 1200 bytes per packet. Indexes that aren't live players are left out.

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
removes a group (with all of its facts) once it has no live or reserved slots.

**Other protocols.** p1-p4 keep working as they do now, but their clients are in separate client lists from p5
clients and never see each other, even in a group with the same name.

**Metrics.** Same labels per kind as p4 (`p5:broadcastAll` and so on), plus fact bytes stored per group.

## Facts

A fact is a chunk of immutable data a player uploads once. The server stores it and sends it to every other player in
the group that asks for it, so the uploader never sends it again, however many players join later. A player has up
to 256 facts, numbered 0-255, each 1 to 65536 bytes. What a fact number means is up to the game protocol (see
"Facts used by the game"); the server only stores bytes.

**Chunks.** A fact is sent in 1024-byte chunks, the last one shorter: chunk `i` holds bytes `[i*1024, i*1024+1024)`.
A 65536-byte fact has 64 chunks, so a u64 bitmap covers every chunk of any fact. A chunk packet is at most 1024 + 13
bytes (fact-put) or + 9 bytes (fact-data), under any datagram MTU in use.

**Lifetime.** Facts belong to the player's session ID in the group, and live as long as the group. A player who
leaves and later rejoins the group with the same session ID (after a timeout, say) has its facts already, and
uploads nothing. The server stores fact contents once per hash, reference counted, so 30 players with the vanilla
ROM's Link graphics cost one copy.

**Upload (client → server).** After join-ack, the client sends fact-put for every chunk of each fact it has, at most 4
chunks per 16 ms so the burst isn't dropped. The server answers every fact-put with fact-status for that fact. The
client resends the chunks that fact-status doesn't mark received, 250 ms after it last sent them, until state is
complete.
- The first chunk the server gets for an unknown fact number sets its size. Chunks are stored by index.
- When all chunks are in, the server hashes the fact (SHA-256, first 16 bytes) and marks it complete. Then it sends
  a fact-list entry for it to the rest of the group, and fact-status complete to the uploader.
- A fact-put for a complete fact (for instance after the player rejoined) is answered with fact-status complete at
  once, so a client whose facts the server kept stops after one chunk.
- A fact-put whose size differs from the size the server already has for that fact number, or that would take the
  session over its quota, is answered with state rejected and dropped. A complete fact can't be replaced.
- Quota: 1 MiB of facts per session and 16 MiB per group by default, both configurable. The Link graphics fact (below)
  is ~37 KiB.

**Facts are immutable for the session.** If the data behind a fact changes (the player loads another ROM into the
emulator), the client starts a new session: a new session ID and a new join-group. Other players then see a leave
and a join, and get the new facts.

**Download (server → client).** Clients learn a player's facts from fact-list: the fact number, size and hash of each
complete fact. Hashes are computed by the server, so clients never hash anything.
- A client keeps the facts it has by hash, its own included: when the fact-list for its own index arrives, it stores
  its own facts under those hashes. If a fact-list names a hash the client already has, it uses that copy and
  downloads nothing. With the same ROM, nobody downloads anyone's Link graphics.
- Otherwise it sends fact-get for the chunks it is missing. It asks first for the chunks that hold what it needs to
  draw now (e.g. the tiles a sprite binds), at most 16 chunks in flight per player, and asks again for chunks still
  missing after 250 ms. The server answers each requested chunk with fact-data, if the player is live in the
  sender's group and the fact is complete.
- When a message names a fact number that isn't in the client's fact-list for that player, the client sends who-is
  for the player. who-is replies carry the fact-list, so a lost fact-list is recovered the same way as a lost
  player-info.

**Why a fact-list instead of a bitfield in the info blob.** A 256-bit bitfield in player-info would tell clients which
facts a player has, but not whether they changed, nor whether the client already has the same bytes from someone
else. A fact-list with hashes and sizes covers both, keeps the info blob for the game's own use, and is sent only when
facts complete, not with every player-info. Clients find out they are missing a fact the same way as for a name:
something refers to a fact they don't know, and they ask.

## Client behavior (o2 and alttpo)

- **Joining:** while not acked, send join-group about every 100 ms (o2's fastbeat already does this for p4; alttpo
  every `send()`). Pick a random `sessionID` once per process start, and again when the ROM changes. Increment
  `joinSeq` on each new group, name or info. Ignore a join-ack whose `joinSeq` is not the current one. On join-ack,
  record the index, seed the server clock with `serverTime` and start the fact uploads. A name or team change is a
  new join-group to the same group; the client stays joined while it waits for the ack.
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
  that index is a new player, whose state starts empty. A player's downloaded facts stay in the client's hash store
  (they may be shared with other players), and are dropped once no player in the group uses them.
- **Indexes o2 can't hold:** o2 drops relays, player-info and fact-list from indexes ≥ `MaxPlayers` (256) and doesn't
  send who-is or fact-get for them. If the server gives o2 itself an index ≥ 256, o2 shows an error ("group too
  large for this o2 version") instead of joining. alttpo already grows its players array to the index.
- **Server time on relays:** rebuild the full time from `serverTimeMs` as the latest time ≤ the estimated server now
  (+1 s slack) whose low 16 bits of ms match. The estimate comes from the echo clock, or from the join-ack's
  `serverTime` before the first echo. The window is about ±32 s, far more than the error of either estimate. Stamps
  become ms-resolution, which is more than the run timing needs.
- **Leaving:** on disconnect or quit, send leave-group two or three times (best effort; the 15 s expiry covers a lost
  one). A group change from the UI just sends join-group for the new group.

## Game protocol v2

The game payload of every broadcast. o2 and alttpo implement the same message set; neither keeps messages the other
doesn't know about in packets of their own. The bodies of the messages not described below are unchanged from today.

### Header and framing (G1, G2)

- **Header:** `u8 frame` (the frame number that correlates packets of the same frame). The serialization version and
  team move to the join's info; the version byte is gone from every packet.
- **Framing:** each message is `u8 type, length, body`. The length is 1 byte below 0x80, or 2 bytes (`0x80 | low 7
  bits`, then the high 8 bits) up to 32767. A client skips a type it doesn't know, or doesn't implement (o2 and the
  SM messages), by its length. A deserializer that reads more than its length is a bug to log; the reader always
  moves to the next message by the length.
- **One packet per destination per frame:** at most one broadcast-all, one broadcast-sector to the player's own
  sector, and one to a sector it left (`makeSectorMessageTo`) when there is one. A packet is split only when it would
  go over the 1452-byte `MaxPacketSize`.

### Info blob (G2)

`u8 serializationVersion (0x02), u8 team`. Clients ignore extra trailing bytes, so later fields can be added without
a version bump.
- A team change in the settings is a new join-group with the new info.
- A player whose info carries another serialization version is shown as incompatible in the players list ("X runs an
  incompatible version") and its relays are dropped, instead of being misread.
- The game (ALTTP or SM) stays in the messages: in SMZ3 it changes during play, so it is not a per-player constant.

### Message types

| Type | Name | Send | Notes |
|---|---|---|---|
| 0x01 | Location | all | full location; every 60 frames or when 0x02 can't express the change |
| 0x02 | LocationChanges | all | changes since the last 0x01 (today's compact 0x89) |
| 0x03 | Sfx | sector | |
| 0x04 | Sprites | sector | new format, see below |
| 0x05 | SpriteChrs | sector | new, see below |
| 0x06 | SpritePalettes | sector | split out of today's sprite message, see below |
| 0x07 | WRAM | all | today's 0x05 (crystal switch) |
| 0x08 | SRAM | all | today's 0x06 |
| 0x09 | Ancillae | sector | |
| 0x0A | Torches | sector | |
| 0x0B | PvP | sector | |
| 0x0C | Map16 | sector | today's 0x17 |
| 0x0D | Manip | sector | today's 0x18 |
| 0x0E | StarSwitch | sector | today's 0x19 |
| 0x0F | RoomState | sector | today's 0x1A |
| 0x10 | RoomDoors | sector | today's 0x1B |
| 0x11 | OwEvents | sector | today's 0x1C |
| 0x12 | FlyingTiles | sector | today's 0x1D |
| 0x13 | RoomKills | sector | today's 0x1E |
| 0x14 | EnemiesKilled | sector | today's 0x1F |
| 0x15 | Rupees | sector | today's 0x20 |
| 0x16 | EnemyData | sector | today's 0x12; o2 skips |
| 0x17 | EnemySegmentData | sector | today's 0x13; o2 skips |
| 0x18 | OverlordData | sector | today's 0x14; o2 skips |
| 0x19 | SmallKeys | all | today's 0x82; full, every 32 frames or when 0x1A can't express the change |
| 0x1A | SmallKeysChanges | all | today's 0x88 |
| 0x1B | Hearts | all | today's 0x83 |
| 0x1C | Reset | all | today's 0x81 |
| 0x1D | RunTiming | all | today's 0x84 |
| 0x1E | RunRestore | all | today's 0x85 |
| 0x1F | RunGap | all | today's 0x86 |
| 0x20 | SMLocation | all | today's 0x0F; o2 skips |
| 0x21 | SMEvents | all | today's 0x0D; o2 skips |
| 0x22 | SMSRAM | all | today's 0x0E; o2 skips |
| 0x23 | SMEnemies | sector | today's 0x11; o2 skips |

Dropped: Sprites2 (0x04; the new sprite message always fits one packet), Tilemaps (0x07, retired), Objects (0x08,
never implemented), PlayerName (0x0C; the name is in player-info), SMSprite (0x10, never implemented), UniqTiles and
NakUniqTiles (0x15, 0x16; replaced by facts), O2RunTimes (0x80; superseded by RunTiming), Features (0x87; every v2
client reads the compact messages). The "all"/"sector" column is today's choice for each message and doesn't change.

### Sprites with facts

Today a sprite carries, for each of its 8x8 tiles, a "unique tile" index: an offset into Link's graphics in ROM, or
into the sword and shield buffer in WRAM. Tiles not covered (Link's items, and others below chr $80) are sent inline,
over and over, by alttpo; o2 can't read VRAM and doesn't send them. Receivers ask for tiles they lack with 0x16.

What decides those tiles is small. Every frame the NMI routine (`NMI_DoUpdates`, zelda3 `nmi.c`) DMAs Link's
graphics into fixed VRAM chrs from a dozen source addresses `NMI_PrepareSprites` picks from the pose:

| VRAM chrs (top row, bottom row) | Source | What |
|---|---|---|
| $00-$01, $10-$11 | bank $10, `$0ACC`/`$0ACE` | head |
| $02-$03, $12-$13 | bank $10, `$0AD0`/`$0AD2` | body |
| $04, $14 | bank $10, `$0AD4`/`$0AD6` | aux (hands) |
| $05-$06, $15-$16 | WRAM $7E9000+, `$0AC0`/`$0AC2` | sword (current level's tiles) |
| $07-$08, $17-$18 | WRAM $7E9300+, `$0AC4`/`$0AC6` | shield (current level's tiles) |
| $09-$0A, $19-$1A | WRAM $7E9480+ | item in use (rod, hammer, bow, hookshot, net, cane, book, shovel...) |
| $0E-$0F, $1E-$1F | WRAM $7EB540+ | the flute's bird, while `flag_travel_bird` is set (not synced) |

All of the sources are ROM data: bank $10 directly, and the WRAM buffers are built from ROM sprite sheets when the
game loads (`DecompressSwordGraphics`, `DecompressShieldGraphics`, `LoadItemGFXIntoWRAM4BPPBuffer`,
`LoadItemGFX_Auxiliary`; the last one builds the bird). So each player publishes them once as a fact, and its sprites refer to tiles in the fact by
pose:

- **Fact 0x00, ALTTP Link graphics** (4bpp tiles; $8D80 = 36,224 bytes, 36 chunks):

  | Fact offset | Size | Contents |
  |---|---|---|
  | $0000 | $7000 | bank $10 LinkGraphics, as in ROM (custom Link sprites included) |
  | $7000 | $C00 | swords, levels 1-4, $300 each, laid out as WRAM $7E9000 for that level |
  | $7C00 | $480 | shields, levels 1-3, $180 each, laid out as WRAM $7E9300 for that level |
  | $8080 | $D00 | item buffer, as WRAM $7E9480-$7EA17F |

  The flute's bird isn't in the fact and isn't synced in either direction: senders bind none of its chrs, and leave
  out the sprites that show them like any other of Link's chrs without a tile.

  o2 builds every part from the ROM it has in memory (it already rebuilds the sword and shield this way; the item
  buffer needs `LoadItemAnimationGfxOne` ported from zelda3). alttpo builds the same from the ROM over the bus,
  porting o2's sprite sheet decompressor and 3bpp → 4bpp expansion. Building from ROM rather than copying WRAM means
  every sword and shield level is in the fact from the start, and the fact is ready at join, before a save is loaded.
  The item buffer is what `LoadItemGFXIntoWRAM4BPPBuffer` builds: ten item animations, from sprite sheet 0 (stored
  uncompressed in ROM) and sheets $5F and $60, `Expand3To4High`.
  o2's `TestLinkFact_MatchesGame` runs the game's routines against the US and JP ROMs and compares every part.

- **0x05 SpriteChrs** binds the sender's VRAM chrs to fact tiles: `u8 count`, then per binding `u8 chr, u8 n, u8
  factNum, u16 factTile` (chrs `[chr, chr+n)` show tiles `[factTile, factTile+n)` of that fact, 32 bytes per tile;
  `factTile` 0xFFFF = blank). For Link it is one binding per row of the head, body, aux, sword, shield and item in
  the table above, at most 12 × 5 bytes. The sender computes `factTile` from the DMA source address: `(src - $8000) /
  32` for bank $10, or the fact offset of the current sword or shield level or the item buffer, divided by 32. Sent
  whenever a binding changes, and every 8 frames (the sprites' refresh), always whole, so a lost one costs at most 8
  frames.
- **0x04 Sprites:** `u8 count`, then per sprite `u8 x, u8 y, u8 chr, u8 attr, u8 ext` (bit 0 = x bit 8, bit 1 =
  large), in draw order. That is 5 bytes per sprite instead of 6 + 2 or 8 bytes of tile indexes, and no inline tile
  data ever. Receivers draw a chr through the sender's SpriteChrs bindings; chrs with no binding (the shadow,
  sparkles, dust, carried objects) are drawn from the receiver's own VRAM, as today.
- **0x06 SpritePalettes:** `u8 mask`, then 32 bytes for each sprite palette whose bit is set. Sent when a palette
  changes, when a player arrives in the sector, and every 32 frames, as now. Palettes stay runtime state rather than
  a fact, because the game changes them during play (mail, bunny, electrocution, flashes).

A receiver that doesn't have the fact chunks a binding needs yet asks for those chunks first (see Download), and
until they arrive draws that player as o2 draws players it can't show today. o2 draws remote players with their own
graphics from then on, custom sprites included, instead of with the local player's Link.

SM uses the same three messages for Samus, with facts 0x10 (banks $9C-$9D, 61,952 bytes) and 0x11 (banks $9E-$9F,
60,928 bytes), in the place of alttpo's SM unique tiles $1000-$1EFF. alttpo implements them; o2 has no SM support and
skips them.

- Each SM fact is the used part of its two banks from $8000, one after the other: $9C has $3D4 tiles, $9D $3BC, $9E
  $3B6 and $9F $3BA (the rest of each bank is $FF padding). A tile of the second bank is numbered after the first
  bank's tiles.
- Samus' body is chrs $00-$1F. Her pose's tile definitions (`$92:D94E` animation table, `$92:D91E` top half and
  `$92:D938` bottom half definition pointers, 7 bytes each: `u24 ROM address, u16 part 1 size, u16 part 2 size`)
  give one run of ROM tiles per part: the top half's part 1 to chrs $00-$07, part 2 to $10-$17; the bottom half's to
  $08-$0F and $18-$1F. That is at most 4 bindings. Samus' other chrs (up to $6F, except $20) are unbound and drawn
  from the receiver's VRAM.

### Echo rate (G3)

Echo every 500 ms for the first 30 samples after a join, then every 2 s. A p5 echo is 40 bytes on the wire up and
48 down, so this is minor, but free.

### Sector membership (G4)

Done at the envelope level by the relay-sector sector check. A sector is a location, which includes the underworld
room, so a relay that passes the check is for the receiver's own room. Room messages that already carry their room
keep checking it; none needs to add one.

## Other immutable data that could be facts

- **Follower graphics (recommended next).** Followers (Zelda, the old man, the blind maiden, the frog, the
  smithy, the purple chest...) use VRAM chrs $20-$23 and $30-$33, which `LoadFollowerGraphics` fills from ROM sheets
  chosen by the follower. Today a receiver draws someone else's follower with its own VRAM, which shows its own
  follower's tiles if it has a different one. A fact with every follower's tiles (built from ROM like fact 0x00), bound
  with SpriteChrs, fixes that with no new message.
- **ROM identity (recommended).** The ROM's title, checksum and, for randomizers, the seed hash and settings that sync
  depends on (VT's flute activation, keysanity, shuffled entrances). With it, the players list can say "X is on a
  different seed" instead of the group silently syncing nonsense, and o2's debug page can show which ROM each player
  runs.
- **Link's ROM palettes.** Mail, sword, shield, glove and bunny palettes, which custom sprites change. SpritePalettes
  could then name a palette from the fact instead of sending 32 bytes. The saving is small (palettes are sent on
  change), and runtime effects still need the inline form, so this is optional.
- **Custom sprite metadata.** The sprite's name and author from the .zspr, for the players list. Cosmetic.

Not good candidates: anything the game changes during play (SRAM, palettes as they are shown, room state), and data
every player has in its own ROM anyway (enemy and common sprite sheets, room layouts), unless ROM hacks differ in it.

## Rollout

1. **o2-server:** `protocol05.go` and `facts.go`, with tests: encoding round trips; join, move, rejoin by session,
   grace periods, nak, sector seq ordering, sector routing, who-is; fact upload with lost and duplicate chunks, size
   conflicts, quota, completion and hashing, rejoin with facts kept, dedupe by hash, fact-get, group expiry freeing
   facts.
2. **o2:** `client/protocol05`, `games/alttp/net.go`, the game protocol v2 framing and renumbering (`serde.go`,
   `send.go`, `compact.go` and each message's sync file), the Link graphics fact and the new sprite messages
   (`sprites.go`, `swordshield.go`, `remotesprites.go`), a fact store keyed by hash. Stop padding the group in
   `client.SetGroup`.
3. **alttpo:** `receive.as`, the envelope and packet building in `LocalGameState.as`, `GameState::deserialize`, the
   fact store, the Link graphics fact (sheet decompressor port) and the new sprite messages, which replace the unique
   tiles.
4. Release o2-server first; then o2 and alttpo together, since neither talks to the other's old version.

## Not proposed

- **A session token on every packet** against spoofed source addresses (e.g. a spoofed leave-group kicking a player).
  p4 has the same exposure, and 4-8 bytes per packet would undo much of the saving. The session ID is checked only on
  join.
- **Dropping the 0x651F magic.** The server needs it to share the port with p1-p4, and it is only 2 bytes.
- **"Broadcast to my joined sector" without a target.** It would save 4 bytes per sector packet, but a lost or
  reordered join-sector would deliver room state to the wrong room.
- **Clients hashing facts and offering the hash before uploading,** so the server could skip uploads it already has.
  It would save one ~37 KiB upload per player per group, but alttpo's script host has no hash function, and the
  server must hash the bytes anyway to trust the hash. Server-side hashes give receivers the same saving.
