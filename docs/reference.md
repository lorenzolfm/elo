# elo Reference

Complete CLI, protocol, logging, metrics, RPC, build, container, fuzzing, mutation testing, sync benchmarking, and reproducibility reference for [elo](../README.md).

## Protocol

A Bitcoin node daemon. Work in progress: by default, the binary runs 8 full
outbound and 2 block-relay-only connections concurrently (one owner task holding
the chain, UTXO set, and peer manager; one task per connection over bounded
channels). For each peer, elo tries the
BIP324 v2 transport first and falls back to v1 (unless `--v1` is set), does the
`version`/`verack` handshake (requiring `NODE_NETWORK` and `NODE_WITNESS`)
and logs the peer's `version`. Then it syncs
the header chain from genesis (or from the stored tip with `--datadir`) to the
peer's tip and logs the tip: its height,
its hash and its work. The work is the sum of the work of each header, in 64
hex digits. For each header, elo checks that it
is on the one before it, has proof of work, has the `bits` that the network
requires and has a time above the median of the 11 headers before it. On
testnet4, the first header of a period also has a time at most 10 min below the
header before it. Each time is also at most 2 h after the local clock. On
testnet4, signet and regtest, each header above genesis has a version of at
least 4. On mainnet, a header needs a version of at least 2 from height 227931,
3 from 363725 and 4 from 388381. When the sync ends, the work of the chain must
be at least the minimum of the network, or elo drops the peer. On regtest the
minimum is zero. Below the minimum, a peer can make cheap headers for as long
as it wants, so elo gets the chain twice. The first time, it keeps no header,
only a salted bit of one header in each run of about 600. The second time, each
of those headers must match its bit, and a header goes on the chain when about
15,000 headers are above it, or when the chain reaches the minimum. After the
sync, elo stays connected and answers each `ping` with a `pong`. It also sends
`sendheaders`, so the peer announces each new header with a `headers`, and downloads
unconnected blocks (from height 1 on an empty state) in parallel across synced peers with
`getdata` (`MSG_WITNESS_BLOCK`) across a 1024-block moving window above the connected tip,
with at most 16 blocks in flight per peer. On each `block` that it asked for, elo checks that its transactions match the
merkle root and witness commitment of its header, and checks the transaction,
size, coinbase, sigop, finality, BIP34 height and weight rules. On signet, it also
checks the BIP325 block solution of each block above genesis. It buffers
out-of-order blocks up to the 1024-block window and a 64 MiB byte cap and connects each block in order
to its in-memory UTXO set, checking BIP30, input availability, coinbase
maturity, value conservation, BIP68 relative lock-times, P2SH and witness
sigops, input scripts (legacy, P2SH, segwit v0 and taproot, with DERSIG, CLTV,
CSV and NULLDUMMY from their activation heights), and coinbase reward, while
keeping undo data so a reorg disconnects blocks back to the fork. It then logs
the `block`. When one peer holds the oldest block in the window while another peer
waits on the window or buffer, elo gives it a 2 s stall timeout (doubling at each stall up to 64 s),
then disconnects it and reassigns its blocks. Unsolicited blocks are skipped (up to 16 per minute), and a mutated,
invalid or unconnectable block or no block within 10 min ends the connection. elo puts
those headers on its tip, as a batch of a sync, and logs the `tip` when it
moves. When another peer announced the same headers first, they are already on
the chain of elo, and elo asks for nothing, unless they are a full batch.
After a reorg, the headers of an announcement are not on the tip of elo.
Then elo asks for the headers again, with the hashes of its tip and of the 11
headers below it, then of headers further down in steps that double, then of
genesis. The peer sends the headers after the highest of them on its chain.
When they are on a header below the tip of elo, elo skips the headers that it
has, and the rest is a branch. elo takes it only when it has more work than the
headers above the header that it is on. On the same work, the branch that elo
had first stays. After a full batch of a branch with no more work, elo asks for
the headers after the last header of the branch, and keeps the branch in memory
until it has more work or ends. elo keeps a branch only while its chain from
genesis has at least the minimum work, and at least the work of elo less the
work of 144 headers at the difficulty of the tip. For a full batch of a branch
below that, elo gets the branch twice in a low-work sync from the header that it
is on, as from genesis, and the minimum of that sync is the work of elo less the
144 headers. Then the branch goes on as one that elo kept. A connection has at
most one low-work sync, so a second one ends it, and the next connection gets a
new salt. Each `getheaders` of a low-work sync or of a branch has only the hash
of the last header that elo got. When a branch ends with no more work, elo keeps
the hash and the work of its last header, and the height and hash of its own
tip. It drops them when that tip leaves its chain, or when the connection ends.
For a branch below the margin, the work that elo keeps can be more than the true
work, but not less: the true work needs the work of each header of elo above the
fork. Headers that the peer announces on that header do not make elo ask. elo
adds the work of each one that has its proof of work. It asks when the branch
has more work, or when the announcement is a full batch.
A peer announces a block with an `inv` when its headers do not connect to the
last header it sent, so an `inv` of a block makes elo ask too. While a
`getheaders` of elo is out, a `headers` that does not start on one of its hashes
is an announcement. elo skips it, and the answer or the next `getheaders` gets
those headers again. After 10 consecutive nonempty headers messages with an
unknown parent, the next such message disconnects the peer and discourages its
IP. A parent on the active chain or at a tracked sync or branch tip resets
the count. A peer may send up to 16
unsolicited blocks in a 60-second interval starting at the first such block.
The next unsolicited block in that interval also triggers discouragement.
A reply to an earlier block request is still solicited after a reorganization.
If another request would leave more than 32 block replies outstanding on one
connection, elo disconnects the peer and keeps its IP eligible for dialing.

elo expects `version` first, then allows `wtxidrelay`, `sendaddrv2`, and
`sendpackages` until `verack`. An unexpected message during the handshake disconnects the peer and
discourages its IP. elo remembers up to 50,000 discouraged IPs in memory and
evicts the oldest when it adds a new one. Manual peers are exempt from IP
discouragement. The [`setban` and `clearbanned` RPCs](#peer-control) can end it.
From the handshake on, elo pings the peer every 2 min.
It drops a peer that does not answer a `ping` within 20 min, or a `getheaders`
within 2 min. It drops a peer whose header sync does not end within 15 min plus
1 ms for each 10 min from the tip of elo to the local clock, or gives fewer than
1000 headers in 3 min. A late `getheaders` answer or header sync also discourages
the IP of the peer, unless the answer came in time and waits for elo to finish
other work on the chain. Below the minimum work, one peer syncs the headers and
the others wait. When elo drops that peer, a waiting peer goes on from the
headers on the chain. When no peer waits, or when the chain of the dropped peer
ended below the minimum work or did not connect, elo first drops the headers that
have no block. After the header
sync, a peer shows elo a tip when a `headers` of the peer ends on that tip. When
the peer shows no tip with the work of the tip of elo for 20 min, elo sends a
`getheaders` from the parent of its tip. It drops the peer if the peer then
shows no such tip within 2 min. A tip at genesis never starts this timer. It
also drops a peer that sends `wtxidrelay`, `sendaddrv2`, or `sendpackages` after the handshake.
elo ignores a `sendtxrcncl` (BIP330) before the `verack` of a peer.
After receiving the peer's `version`, elo sends `wtxidrelay` and `sendaddrv2` before its `verack`
(and `sendpackages` version 1 before `verack` only on transaction-relay connections whose peer
`version` allows transaction relay), and `getaddr` after the `verack` of
the peer, but not to an anchor. It reads `addr` and `addrv2` and keeps IPv4,
IPv6, and Tor v3 addresses. It ignores the addresses from an anchor. It disconnects and
discourages a peer that sends more than 1000 addresses in one message. It accepts 1 address each 10 s
from a peer, up to 1000, plus 1000 for the reply to `getaddr`, and drops the
others. Accepted addresses go into the address manager's New and Tried tables
keyed by a random per-node secret key. With `--datadir`, elo persists the
secret key and both tables in a checksummed file at
`<path>/<network>/addrman.dat` every 15 min when modified and on a clean stop.
A missing, torn, corrupt or too large `addrman.dat` is non-fatal: elo logs a
`peer_cache` warning when a corrupt file is reset, starts with an empty table
and a new secret key, and falls back to seeds. A failed periodic save of
`addrman.dat` is also non-fatal: elo logs a `peer_cache` warning and retries on
the next 15 min interval. If a periodic save fails during shutdown, elo
still attempts the final write. When a connection ends, elo logs the reason,
waits and dials again. The first wait is 5 s. Each failed lookup, dial or
handshake doubles the next wait, up to 60 s. A connection that completes the
handshake sets the next wait back to 5 s. Each connection logs the `version` and the `tip` again. The
chain stays across connections (and on disk with `--datadir`), so the next
connection syncs from its tip. A chain below
the minimum work starts again from genesis.

Inbound P2P connections are off by default unless `--listen` or `--bind` is set (and `--no-listen`
is not set). When listening with available inbound slots within `--maxconnections` (default `135`),
elo accepts incoming connections and rejects banned, discouraged, or duplicate addresses.
When all inbound slots are full, elo protects peers with `noban` and selects others to keep by
network group, minimum ping time, transaction and block relay, and connection age. It reserves
some of the age-based protections for local and Tor peers. From the largest remaining network
group, elo disconnects the newest peer. If every peer is protected, elo refuses the newcomer.
This always happens with 20 or fewer inbound peers.

A listening node advertises `NODE_P2P_V2`
unless `--v1` is set, with unpruned persistent storage (`--datadir` without `--prune`) also
advertises `NODE_NETWORK` and `NODE_WITNESS`, and with `--blockfilterindex` also advertises
`NODE_COMPACT_FILTERS`. With `--utreexobridge` and `--listen`, elo advertises `NODE_UTREEXO`
(`1 << 12`) once the Utreexo bridge forest has caught up to a chain tip that meets the network's
minimum work, and also advertises `NODE_UTREEXO_ARCHIVE` (`1 << 13`) when proofs are stored from
genesis (`--utreexoproofsfrom` 0 or 1); neither Utreexo service bit is advertised while catching
up, when `--utreexobridge` is off, or when not listening. With `--serve-bspent` and `--listen`
(without `--prune`), elo also advertises `NODE_BSPENT` (`1 << 24`) to indicate that it serves
per-block spent coins for SwiftSync. Inbound peers appear with
`role="inbound"` in metrics and `role=inbound` in logs.

Because the current SwiftSync draft does not yet define a wire protocol for per-block spent coins,
elo defines its own versioned P2P messages `getbspent` and `bspent` (version `1`), served from the
node's undo records only when `--serve-bspent` and `--listen` are enabled (off by default):

- `getbspent` (33 bytes): `version` (`u8`, must be `1`) followed by `block_hash` (32 bytes, internal
  byte order).
- `bspent` (at most 4,000,000 bytes): `version` (`u8`, must be `1`), `block_hash` (32 bytes),
  `count` (canonical `CompactSize`, at most `TX_INPUTS_COUNT_MAX`), and `count` compressed spent
  coins in external-input order, each encoded as `code` (Bitcoin Core varint
  `(height << 1) | is_coinbase` with `1 <= height <= COIN_HEIGHT_MAX`), `amount` (varint via
  `compress_amount`), and `script` (canonical compressed scriptPubKey via `compress_script`).

Serving `getbspent` enforces the same per-peer in-flight limit as serving blocks (`16` requests in
flight per peer), a bounded concurrent disk read pool (`4` concurrent reads), and the shared
outbound budget described below. Requests for
pruned, unknown, unstored, genesis, over-limit, oversized (`> 4,000,000` bytes), busy, or disabled
blocks are refused immediately with `notfound` using inventory type `INV_TYPE_BSPENT`
(`0x02000002`) so peers can distinguish refusal from a stall. Malformed or unknown-version
`getbspent` or `bspent` messages disconnect and discourage the peer.

elo keeps at most 64 MiB of outbound payloads queued for all peers together, and at most 8 MiB for
one peer, except for Utreexo proofs. Each peer owns 160 KiB of the 64 MiB, which only its own
messages can use, so peers that stop reading cannot hold back smaller messages to other peers, such
as headers, announcements, and most transactions. The rest is shared by larger payloads, such as blocks, filters, spent
coins, and proofs, which wait until there is room. When the budget of a peer is full, elo skips
other replies and announcements to that peer. Small control messages, such as `ping`, `pong`, and
`getdata`, do not count.

With `--utreexobridge` and `--listen`, elo answers `getuproof` requests from inbound peers over v1
and BIP324 v2 on a bounded read pool (at most 4 concurrent disk reads, 16 requests in flight per
peer, and at most 16 MiB of queued proofs per peer in the shared outbound budget). Each
`getuproof` honours the request
mask (`0x01` targets, `0x02` all proof hashes, `0x04` all leaf data) and both bitmaps
(`proof_bitmap`, `leaf_bitmap`; an empty bitmap with the corresponding mask bit set requests the
full list). elo replies with `uproof` when the encoded reply fits within the peer's transport
payload limit (4,000,000 bytes on v1, 16,777,214 bytes on BIP324 v2), and replies immediately with
`notfound` (`MSG_UTREEXO_BLOCK`) without dropping the peer when the block is unknown, above the
bridge forest tip, below `--utreexoproofsfrom`, too large for the transport, when the bridge is
unavailable, or when the peer's in-flight request bound is full. Malformed or oversized `getuproof`
requests disconnect and discourage the peer under the standard misbehavior rules. While the bridge
is running, elo announces each newly connected block to inbound peers (`headers` for a 1-8 block
extension when the peer sent `sendheaders`, otherwise `inv`) only after the bridge commits that
block's proof.

For BIP152 compact blocks, elo sends low-bandwidth `sendcmpct` version 2 after an outbound
handshake and tracks whether a peer negotiates `sendcmpct` version 2 in low-bandwidth or
high-bandwidth mode.
When a peer requests a stored block with `getdata` (`MSG_CMPCT_BLOCK`), elo serves an on-demand
`cmpctblock` reply (or `notfound` if the block is unavailable). When a peer requests missing
transactions with `getblocktxn`, elo replies with `blocktxn`; malformed `getblocktxn` payloads or
invalid differential transaction indices disconnect the peer and discourage its IP.

When listening with `--blockfilterindex` enabled (`NODE_COMPACT_FILTERS`), elo serves BIP157 basic
block filters in response to `getcfilters`, `getcfheaders`, and `getcfcheckpt` (and ignores those
messages when `NODE_COMPACT_FILTERS` is not advertised). A `getcfilters` request may ask for at
most `1,000` filters, `getcfheaders` may ask for at most `2,000` filter headers, and `getcfcheckpt`
returns checkpoints every `1,000` blocks. Malformed filter requests, ranges where `start_height`
exceeds the stop height, or ranges over those bounds disconnect the peer and discourage its IP.

## CLI

```sh
elo [--conf <path> | --no-conf] [--datadir <path>] [--blockfilterindex | --no-blockfilterindex] [--txindex | --no-txindex] [--electrumindex | --no-electrumindex] [--utreexobridge | --no-utreexobridge] [--utreexoproofsfrom <height>] [--serve-bspent | --no-serve-bspent] [--swiftsync <hintsfile>] [--nursery-bytes <bytes>] [--prune <MiB>] [--mempool-bytes <bytes>] [--metrics [<ip>:]<port> | --no-metrics] [--rpc [<ip>:]<port> | --no-rpc] [--rpc-cookie <path> | --no-rpc-cookie] [--rpc-auth <user>:<salt>$<hash> | --no-rpc-auth] [--rpc-allowip <ip|cidr> | --no-rpc-allowip] [--rpc-whitelist <user>:<methods> | --no-rpc-whitelist] [--rpc-whitelist-default | --no-rpc-whitelist-default] [--rest | --no-rest] [--electrum [<ip>:]<port> | --no-electrum] [--electrum-tls [<ip>:]<port> | --no-electrum-tls] [--electrum-tls-cert <path>] [--electrum-tls-key <path>] [--electrum-ws [<ip>:]<port> | --no-electrum-ws] [--electrum-wss [<ip>:]<port> | --no-electrum-wss] [--electrum-wss-cert <path>] [--electrum-wss-key <path>] [--electrum-public-host <host> | --no-electrum-public-host] [--electrum-max-connections-per-ip <count>] [--electrum-max-subscriptions-per-ip <count>] [--electrum-limit-exclude <ip|cidr> | --no-electrum-limit-exclude] [--zmqpubrawblock <endpoint> | --no-zmqpubrawblock] [--zmqpubrawblockhwm <count>] [--zmqpubhashblock <endpoint> | --no-zmqpubhashblock] [--zmqpubhashblockhwm <count>] [--zmqpubrawtx <endpoint> | --no-zmqpubrawtx] [--zmqpubrawtxhwm <count>] [--zmqpubhashtx <endpoint> | --no-zmqpubhashtx] [--zmqpubhashtxhwm <count>] [--zmqpubsequence <endpoint> | --no-zmqpubsequence] [--zmqpubsequencehwm <count>] [--v1 | --no-v1] [--blocksonly | --no-blocksonly] [--listen | --no-listen] [--listenonion | --no-listenonion] [--torcontrol <ip:port|unix:path>] [--torpassword <pass>] [--externalip <addr[:port]> | --no-externalip] [--bind <ip>[:<port>][=onion]] [--port <port>] [--maxconnections <count>] [--maxuploadtarget <MiB>] [--whitelist [permissions@]<ip|cidr> | --no-whitelist] [--whitebind [permissions@]<ip>[:<port>] | --no-whitebind] [--script-threads <count>] [--asmap <path> | --no-asmap | --embedded-asmap] [--proxy <ip:port> | --no-proxy] [--onion <ip:port> | --no-onion] [--onlynet <ipv4|ipv6|onion> | --no-onlynet] [--peer <host[:port]> | --connect <host[:port]> | --no-peer | --no-connect] [--signetchallenge <hex> | --no-signetchallenge] [--signetseednode <host[:port]> | --no-signetseednode] <mainnet|testnet4|signet|regtest>    # IPv6 as [::1]:8333
```

With `--datadir <path>`, elo stores the header chain, raw blocks, undo data,
and per-height block metadata under `<path>/<network>/` in 4 KiB-aligned
sectors with a mirrored A/B superblock and atomic reorg staging, locked to one
process at a time. On start, elo checks every stored header, truncates any torn
tail, replays stored blocks into the UTXO set, and unwinds past any corrupted
block so a peer can resend it. Without `--datadir`, state stays only in memory.

The first start after an upgrade can move the datadir to a new storage format, in
place and without a new sync, and logs `migrate`. The current storage format is 7.
A datadir of format 5 keeps all its files: elo reads the undo records that are
there, writes smaller ones for new blocks, and does not make the old records
smaller. To make them all smaller, sync again into an empty datadir. An older elo
refuses a datadir of a newer format, so make a copy first if you may have to go
back.

For `--metrics`, `--rpc`, `--electrum`, `--electrum-tls`, `--electrum-ws`, `--electrum-wss`, `--zmqpubrawblock`, `--zmqpubhashblock`, `--zmqpubrawtx`,
`--zmqpubhashtx`, and `--zmqpubsequence`, a port alone or `localhost:<port>` binds `127.0.0.1:<port>` without a DNS lookup.
`--no-metrics` clears `metrics` set in configuration (mutually exclusive with `--metrics`).
With `--rpc [<ip>:]<port>`, elo serves JSON-RPC and requires `--datadir`,
`--rpc-cookie <path>` or `--rpc-auth`.
`--no-rpc` disables JSON-RPC when set in configuration (mutually exclusive with `--rpc`)
and suppresses inherited `rpc-cookie`, `rpc-auth`, `rpc-allowip`, `rpc-whitelist`,
`rpc-whitelist-default`, and `rest` keys from configuration.
`--rpc-cookie` requires `--rpc` and defaults to `<datadir>/.cookie` on `mainnet`
and `<datadir>/<network>/.cookie` on `testnet4`, `signet`, and `regtest`. On a
[custom signet](#custom-signet), `<network>` is `signet_<magic>`.
elo creates missing cookie directories with owner-only access and leaves
existing directory permissions unchanged.
`--no-rpc-cookie` clears `rpc-cookie` set in configuration (mutually exclusive with `--rpc-cookie`),
restoring the default cookie file when `--rpc` and `--datadir` are set without `--rpc-auth`,
and dropping inherited `rpc-whitelist` rules for `__cookie__` when `rpc-auth` is set unless
`rpc-whitelist` is overridden in the active section or on the CLI;
like `--no-rpc-auth`, it is also accepted when `--rpc` is not set.
`--rpc-auth <user>:<salt>$<hash>` adds an [RPC user with a password](#users-with-a-password)
and requires `--rpc`. With `--rpc-auth`, elo writes a cookie file only when `--rpc-cookie`
is also set. `--no-rpc-auth` clears `rpc-auth` set in configuration, restoring the default
cookie file when `--rpc` and `--datadir` are set without `--rpc-cookie` and dropping
inherited `rpc-whitelist` rules for non-`__cookie__` users unless `rpc-whitelist` is
overridden in the active section or on the CLI.
`--rpc-allowip <ip|cidr>` allows RPC and REST connections from the given IPv4/IPv6 address,
CIDR prefix, or netmask (repeatable up to 64 times; requires `--rpc`). It replaces the
default list, which has only loopback. `--no-rpc-allowip` clears `rpc-allowip` set in
configuration and restores the loopback-only default.
`--rpc-whitelist <user>:<methods>` restricts an RPC user (or `__cookie__`) to a
comma-separated list of known RPC methods (repeatable up to 64 times; requires `--rpc`).
`--no-rpc-whitelist` clears `rpc-whitelist` set in configuration. Like `--no-rpc-auth`,
`--no-rpc-allowip` and `--no-rpc-whitelist` are also accepted when `--rpc` is not set, so
they can clear global configuration on networks without RPC.
`--no-rpc-whitelist-default` denies all RPC methods to users without a whitelist rule,
while `--rpc-whitelist-default` restores the default of allowing all methods (overrides
configuration; both require `--rpc`). See [Access control](#access-control).
`--rest` serves the [REST interface](#rest) on the RPC address and requires `--rpc`, while
`--no-rest` turns it off when `rest = true` is set in configuration.
`--electrum [<ip>:]<port>` serves the [Electrum 1.4–1.7](#electrum) JSON-RPC protocol over plain TCP and requires
`--electrumindex` (which requires `--txindex` and `--datadir`). Keep `--electrum` on loopback or use `--electrum-tls` for encrypted remote wallet access.
`--no-electrum` clears `electrum` set in configuration (mutually exclusive with `--electrum`).
`--electrum-tls [<ip>:]<port>` serves the [Electrum](#electrum) JSON-RPC protocol over native TLS (TLS 1.2 and TLS 1.3) and requires
`--electrumindex`, `--electrum-tls-cert <path>`, and `--electrum-tls-key <path>`.
`--no-electrum-tls` clears `electrum-tls` set in configuration (mutually exclusive with `--electrum-tls`).
`--electrum-tls-cert <path>` and `--electrum-tls-key <path>` load and validate the PEM certificate chain and private key at startup; both require `--electrum-tls`.
`--electrum-ws [<ip>:]<port>` serves the [Electrum](#electrum) JSON-RPC protocol over cleartext WebSocket (RFC 6455) and requires `--electrumindex`.
`--no-electrum-ws` clears `electrum-ws` set in configuration (mutually exclusive with `--electrum-ws`).
`--electrum-wss [<ip>:]<port>` serves the [Electrum](#electrum) JSON-RPC protocol over encrypted WebSocket (RFC 6455 over TLS 1.2 and TLS 1.3) and requires `--electrumindex`, `--electrum-wss-cert <path>`, and `--electrum-wss-key <path>`.
`--no-electrum-wss` clears `electrum-wss` set in configuration (mutually exclusive with `--electrum-wss`).
`--electrum-wss-cert <path>` and `--electrum-wss-key <path>` load and validate the PEM certificate chain and private key at startup; both require `--electrum-wss`.
`--electrum-public-host <host>` advertises `<host>` with the bound `ssl_port`, `tcp_port`, `ws_port`, and/or `wss_port` in the Electrum server features `hosts` map and requires `--electrum`, `--electrum-tls`, `--electrum-ws`, or `--electrum-wss`. `<host>` is a host name or an IP address, without a scheme, brackets or a port.
`--no-electrum-public-host` clears `electrum-public-host` set in configuration (mutually exclusive with `--electrum-public-host`).
`--electrum-max-connections-per-ip <count>` caps concurrent Electrum connections from each non-excluded remote IP (`1..=64`, default `12`) and requires `--electrum`, `--electrum-tls`, `--electrum-ws`, or `--electrum-wss`.
`--electrum-max-subscriptions-per-ip <count>` caps active Electrum script hash, scriptPubKey and outpoint subscriptions across all connections from each non-excluded remote IP (`1..=262144`, default `16384`) and requires `--electrum`, `--electrum-tls`, `--electrum-ws`, or `--electrum-wss`.
`--electrum-limit-exclude <ip|cidr>` excludes an IPv4/IPv6 address, CIDR prefix, or IP/netmask from Electrum per-IP connection and subscription limits. The flag may be repeated up to 64 times, replaces the loopback-only default (`127.0.0.0/8` and `::1/128`), and requires `--electrum`, `--electrum-tls`, `--electrum-ws`, or `--electrum-wss`.
`--no-electrum-limit-exclude` clears `electrum-limit-exclude` set in configuration and restores the loopback-only default (mutually exclusive with `--electrum-limit-exclude`, and also accepted when Electrum is not enabled).
`--zmqpubrawblock <endpoint>`, `--zmqpubhashblock <endpoint>`,
`--zmqpubrawtx <endpoint>`, `--zmqpubhashtx <endpoint>`, and
`--zmqpubsequence <endpoint>` publish connected blocks, block disconnects, and mempool
additions, confirmations, or removals over a ZMTP 3.1 NULL-mechanism PUB socket as 3-frame
messages (`topic`, `body`, and 4-byte little-endian sequence per topic), sharing one listener when
multiple topics bind the same non-zero TCP address or canonical IPC path. For `sequence`, block connects and disconnects carry
a 33-byte body (reversed 32-byte block hash plus `C` or `D`), and mempool additions and non-block
removals carry a 41-byte body (reversed 32-byte txid, `A` or `R`, and an 8-byte little-endian
monotonic mempool sequence number starting at 1).
All five flags accept `[[tcp://]<ip>:]<port>`, `tcp://localhost:<port>`, `ipc://<path>`, and
`unix:<path>` endpoints (normalized to `ipc://<path>` in logs and `getzmqnotifications`; bare ports after
`tcp://`, empty or directory IPC paths, and IPC paths that start with `@` or `*`, which libzmq does
not read as file names, are rejected; IPC sockets are unlinked on clean shutdown). Each flag is
repeatable up to 16 times per topic, deduplicating identical `(topic, endpoint)` bindings.
`--no-zmqpubrawblock`,
`--no-zmqpubhashblock`, `--no-zmqpubrawtx`, `--no-zmqpubhashtx`, and `--no-zmqpubsequence` clear all
ZMQ endpoints set in configuration for that topic (each mutually exclusive with its positive flag).
`--zmqpubrawblockhwm <count>`, `--zmqpubhashblockhwm <count>`, `--zmqpubrawtxhwm <count>`,
`--zmqpubhashtxhwm <count>`, and `--zmqpubsequencehwm <count>` set the per-topic outbound message
high-water mark (`1..=100000`, default `1000`).
As in Bitcoin Core, elo publishes nothing during the initial block download: it starts when the
tip has the minimum work and is at most 24 h old. elo serves up to 64 subscribers at a time and
enforces each topic's configured HWM independently per subscriber. It drops the newest messages above that, so a gap in the
sequence of a topic shows how many messages a subscriber lost.
elo verifies every script of every block. `--v1` forces the
v1 P2P transport instead of trying BIP324 v2 with v1 fallback, while `--no-v1`
restores BIP324 v2 with v1 fallback when `v1 = true` is set in configuration.
`--blocksonly` disables P2P transaction relay for all peers while continuing to
sync blocks, while `--no-blocksonly` re-enables P2P transaction relay when
`blocksonly = true` is set in configuration. With `--blocksonly`, elo differs from
Bitcoin Core in two ways: a transaction that you submit locally, such as with
`sendrawtransaction`, enters the mempool but elo does not announce it to any peer, and
the `relay` and `forcerelay` permissions do not lift the restriction. Because the mempool
lacks the transactions of new blocks, elo asks for full blocks, not compact blocks.
`--listen` enables inbound P2P connections (off by default unless `--listen`, `--bind`, or `--whitebind` is set),
while `--no-listen` disables them when enabled in configuration (mutually exclusive with `--listen`)
and suppresses inherited `bind`, `port`, `maxconnections`, `whitebind`, `listenonion`, `torcontrol`, and `torpassword` from configuration.
`--listenonion` makes elo ask Tor, over its ControlPort, for a v3 onion service that forwards to the onion
listener (on by default when listening, except on `regtest`), while `--no-listenonion` disables it (mutually
exclusive with `--listenonion`). elo tries again after 1 s, and then waits up to 60 s between attempts, while Tor
is not available. `--torcontrol <ip:port|unix:path>` sets the ControlPort TCP address or Unix domain socket path
(default `127.0.0.1:9051`, accepts `localhost:<port>` without DNS lookup). `--torpassword <pass>` sets the
ControlPort password (never logged), which elo sends only when Tor offers `HASHEDPASSWORD`. In the other cases
elo uses `NULL` or `SAFECOOKIE` authentication, and needs permission to read the cookie file of Tor for the
second one. elo does not use plain `COOKIE` authentication, because it gives the content of a file to a server
that did not prove that it is Tor. `--listenonion`, `--torcontrol` and `--torpassword` require `--listen`,
`--bind`, or `--whitebind`. With `--datadir`, elo keeps the private key of the onion service in
`<datadir>/<network>/onion_v3_private_key` with `0600` permissions, so the address stays the same after a
restart. Without it, each Tor connection gets a new address. When elo stops, it sends `DEL_ONION` to remove the
service.
`--externalip <addr[:port]>` adds a routable IPv4, IPv6, or Tor v3 `.onion` address to advertise to peers and
report in `getnetworkinfo` `localaddresses` (repeatable up to 16 times; the port defaults to the port of `--bind`,
or else to `--port`), while `--no-externalip` clears inherited `externalip` entries from configuration (mutually
exclusive with `--externalip`). elo advertises its addresses only while it listens and after the initial block
download, and at most one address to each peer in about 24 h. It gives an `.onion` address only to peers that it
reaches over Tor or that come in through the onion listener, and gives those peers no IPv4 or IPv6 address, so
that a peer cannot connect the two. To reach onion peers, set `--proxy` or `--onion`.
`--bind <ip>[:<port>][=onion]` sets
the bind address for inbound P2P connections (implies `--listen` unless `--no-listen` is set; default
`0.0.0.0:<port>`). Appending `=onion` binds a dedicated listener for inbound Tor traffic (without one, `--listenonion` uses
`127.0.0.1:<port+1>`, or a port that the system chooses when that one is in use). Each peer of the onion listener
has the address of Tor, not its own, so it gets no `--whitelist` permissions and elo does not discourage that
address. Two listeners cannot have the same address. `--port <port>` sets the default TCP port for inbound P2P connections (`1..=65535`;
defaults to the network port: `8333` on `mainnet`, `48333` on `testnet4`, `38333` on `signet`, and
`18444` on `regtest`) and `--maxconnections <count>` sets the maximum total P2P connections including
inbound slots (`1..=135`, default `135`); both require `--listen`, `--bind`, or `--whitebind`. Inbound slots equal
`--maxconnections` minus the reserved outbound and manual slots (within the `135` total cap), and
`--maxconnections` must leave at least one inbound slot: at least `20` in automatic mode (19 outbound
slots reserved), or at least `9` with `--connect` or standalone regtest (8 manual slots reserved).
`--maxuploadtarget <MiB>` tries to keep outbound P2P traffic under `<MiB>` per 24-hour
cycle (`0` for unlimited, default, or an integer `>= 144` MiB). When the target is approached
(remaining bytes in the cycle are at or below the recent-block relay reserve), elo stops serving
historical blocks, whose header time is more than one week (`604,800` seconds) before the best
header time, over `getdata` and `getblocktxn`, and disconnects unprivileged peers requesting them,
while continuing to serve recent blocks, compact-block `getblocktxn` replies for recent blocks,
headers, and transactions. The reserve is 4,000,000 bytes for each full 10 minutes left in the
cycle, so a target below 550 MiB refuses historical blocks from the start of each cycle.
Replies to `getbspent`, `getuproof`, and the BIP157 filter requests count towards the target but
are not refused. Manual peers (`--peer`, `--connect`, `addnode`)
and peers with the `download` permission are exempt from disconnection. Live budget and cycle
reset fields are reported by `getnettotals`.
`--whitelist [permissions@]<ip|cidr>` grants P2P permissions to peers matching the given IPv4/IPv6 host,
CIDR prefix, or netmask (repeatable up to 64 times), while `--no-whitelist` clears `whitelist` set in
configuration. `--whitebind [permissions@]<ip>[:<port>]` binds an inbound P2P listener
(repeatable up to 16 times, distinct from `--bind` and other `--whitebind` addresses; implies `--listen`,
replaces the default `0.0.0.0:<port>` bind unless `--bind` is also set, and cannot be combined with `--no-listen`)
and grants the configured permissions to peers accepted on that socket, while `--no-whitebind` clears
`whitebind` set in configuration. Supported `permissions` are `noban`, `relay`, `forcerelay`, `download`,
`mempool`, `addr`, `bloomfilter`, and `all` (`forcerelay` lifts the IBD relay hold and sends `feefilter`
`0` while keeping standard mempool validation; `bloomfilter` and `mempool` are accepted and reported in
`getpeerinfo` as no-ops until BIP37 and P2P `mempool` support are implemented); omitting `permissions@`
grants `noban,mempool,relay,download,addr`.
`--blockfilterindex`, `--txindex`, `--electrumindex`, `--utreexobridge`, `--serve-bspent`, `--swiftsync <hintsfile>`, `--nursery-bytes <bytes>`, and `--prune <MiB>` require `--datadir`, and `--electrumindex` also requires `--txindex`. `--blockfilterindex` advertises `NODE_COMPACT_FILTERS` and serves BIP157 compact filters over P2P only when `--listen`, `--bind`, or `--whitebind` is active (otherwise it serves RPC `getblockfilter` and REST `blockfilter`/`blockfilterheaders` endpoints only). `--prune` accepts `0` (disabled, default), `1` (manual pruning via `pruneblockchain`), or an integer `>= 550` (automatic pruning target in MiB), and cannot be combined with `--txindex`, `--electrumindex`, or `--utreexobridge`.
`--mempool-bytes <bytes>` bounds the memory of the mempool, 300 MB by default.
With `--datadir`, the mempool stays across a restart. See [Transaction relay](#transaction-relay).
`--no-blockfilterindex`, `--no-txindex`, `--no-electrumindex`, `--no-utreexobridge`, and `--no-serve-bspent` disable those features when enabled in
configuration. With `--serve-bspent` and `--listen`, elo serves per-block spent coins (`getbspent`/`bspent`) from its undo records (refusing pruned blocks with `notfound`). With `--swiftsync <hintsfile>`, elo verifies that `<hintsfile>` matches the active network and that `--datadir` has no stored blocks, downloads blocks and spent coins in parallel from outbound peers advertising both `NODE_NETWORK | NODE_WITNESS` and `NODE_BSPENT` within a bounded 64 MiB waiting-halves memory cap, validates every block through the SwiftSync checker up to the hints height, commits the coin store atomically on a zero accumulator sum, and then continues with normal sync; if final verification fails with a non-storage error such as a nonzero accumulator sum, elo discards staged SwiftSync state without accepting any coins and falls back to normal block-by-block sync, whereas if no capable outbound peer is available or a storage error occurs, elo stops with an error without accepting any coins. With `--utreexobridge`, elo runs a background Utreexo bridge consumer that maintains a live Utreexo Merkle forest in its own `<datadir>/<network>/utreexo_grid` file and stores per-block inclusion proofs in checksummed, height-ordered flat segments (`<datadir>/<network>/uproofs/` indexed by `<datadir>/<network>/uproof_meta`) synchronized atomically with the forest tip, catches up from stored blocks and undo records in checkpointed batches without holding back block validation, follows reorganizations through its bounded 288-block undo history (dropping proofs of disconnected blocks, or rebuilding from genesis if a reorganization goes deeper), waits for blocks from genesis under AssumeUTXO instead of starting from a snapshot, and verifies the known signet checkpoint at block 331,881 (stopping only the bridge consumer on mismatch while keeping the node running). `--utreexoproofsfrom <height>` (default `0`, requires `--utreexobridge`) keeps proofs only from `<height>` onward (`0` and `1` both store from block 1); lowering `<height>` later on an existing bridge is refused with an error instead of serving gaps and requires rebuilding `utreexo_grid`, `uproof_meta`, and `uproofs/`. With `--utreexobridge` off, elo creates no `utreexo_grid`, `uproof_meta`, or `uproofs/` files and does no extra work. `--script-threads <count>` sets the script verification thread count,
and `--asmap <path>`, `--no-asmap`, or `--embedded-asmap` selects a custom ASMap,
disables ASMap, or restores the embedded ASMap (`no-asmap = false` in `elo.toml`).
`--proxy <ip:port>` routes all outbound connections through a SOCKS5 proxy with
randomized RFC 1929 credentials for stream isolation and disables OS DNS
resolution for peer hostnames and clearnet DNS seeds. `--onion <ip:port>`
routes Tor v3 (`.onion`) peers through a dedicated SOCKS5 proxy (defaulting to
`--proxy` if set). Both `--proxy` and `--onion` also accept `localhost:<port>`
(resolved to `127.0.0.1:<port>` without a DNS lookup).
`--no-proxy` and `--no-onion` clear a proxy that is set in configuration.
`--no-proxy` keeps the `onion` proxy, and after `--no-onion`, Tor v3 peers use the
`proxy` address if set. Clear both to use no proxy at all.
`--onlynet <ipv4|ipv6|onion>` restricts outbound connections
to the specified network(s) and may be repeated. `--no-onlynet` clears `onlynet`
set in configuration (mutually exclusive with `--onlynet`). `--onlynet onion` without
clearnet networks requires `--proxy` or `--onion`; because DNS seeds and
clearnet fixed seeds are unavailable under `--onlynet onion`, a fresh node
requires `--peer`, `--connect`, or a populated `addrman.dat` to bootstrap. Value
options accept both `--flag value` and `--flag=value`. For paths starting with
`--` or a dash followed by an ASCII letter, use `--flag=value` (for example,
`--datadir=-data`). Run `elo --help` for the full list of options.

`--peer <host[:port]>` adds a manual peer (repeatable up to 8, exempt from the
automatic slot and netgroup limits) alongside the 8 full outbound and 2
block-relay-only automatic connections. `--connect <host[:port]>` runs in
exclusive mode (repeatable up to 8, mutually exclusive with `--peer`), dialing
only those peers with no automatic outbound, DNS seeds, or anchors. `--no-peer`
and `--no-connect` clear inherited `peer` or `connect` targets from configuration
(mutually exclusive with `--peer`, `--connect`, and each other), restoring automatic
discovery or standalone mode on regtest. Each peer
target is an IP address or a name. Before each dial, elo looks up a name
with the resolver of the OS, within 30 s. It takes at most 256 of its
addresses, in a random order, and dials them in that order until one takes the
connect. A failed lookup is an `end`, and elo looks up the name again
after the wait.

In automatic mode, elo fills its 8 full outbound and 2 block-relay-only slots
from its address table (enforcing at most one automatic outbound connection per
netgroup). It queries DNS seeds
only when the table has fewer than 1000 addresses or after 60 s with no
connection, looking up `x9.<seed>` first (nodes serving blocks and witness
data) and falling back to `<seed>`, taking at most 32 routable addresses into
the table. A lookup that times out ends that seed query at once. If all DNS
seeds fail or yield no dialable peer, elo falls back to the network's fixed
seed addresses.

Regtest has no seeds. Without `--peer` or `--connect` (and with no or an empty
`peer` or `connect` in `elo.toml`), `elo` on `regtest` runs standalone: it dials no
peers, looks up no seeds, uses no anchors, and gives no `No peers connected`
warning. A standalone elo receives blocks or peers via JSON-RPC or inbound P2P, so it requires
`--rpc` (with a datadir, an RPC cookie path, or an RPC user) or `--listen`/`--bind` (or `rpc`,
`listen`, or `bind` in `elo.toml`). Without one of those, elo exits with code 2. For example:

```sh
elo --datadir /tmp/elo-data --rpc 127.0.0.1:18443 regtest
```

The [mining RPCs](#mining) make its blocks. On start, a standalone elo
drops stored headers above its last connected block, because no peer can send
those blocks. A clean stop (`stop`, SIGINT or SIGTERM) saves all blocks. After a
crash or SIGKILL, a standalone elo loses the blocks since its last flush to disk,
which can be all blocks that it made since its start.

In automatic mode with `--datadir`, a clean stop (a signal or the `stop` RPC) writes
the addresses of the connected block-relay-only peers (up to 2) to
`<path>/<network>/anchors.dat`. On the
next start, elo reads that file, deletes it, and dials those addresses first
into the block-relay-only slots, before it looks up a seed. A connection to an
anchor relays blocks only: no addresses. A missing, torn, corrupt or too large
file gives no anchors. elo logs a `peer_cache` warning for a torn, corrupt or
too large file. A crash leaves no file, so elo does
not dial the same anchors again after each crash. `--connect` mode does not
use anchors.

### Custom signet

`--signetchallenge <hex>` selects a custom signet by its BIP325 block challenge, a
script of 1 to 10,000 bytes. `--no-signetchallenge` resets the challenge to the
global signet when `signetchallenge` is set in configuration (mutually exclusive
with `--signetchallenge`). `--signetseednode <host[:port]>` adds a seed
(repeatable up to 8), and `--no-signetseednode` clears inherited `signetseednode`
entries while keeping the active challenge (mutually exclusive with
`--signetseednode`). All four options apply only to `signet`; with another network,
elo exits with 2. Overriding `--signetchallenge` (or passing `--no-signetchallenge`)
clears inherited `signetseednode` entries whenever the effective challenge changes,
restoring the built-in global signet DNS seeds when switching back to the global
signet unless `--signetseednode` is also passed.

```sh
elo --datadir /tmp/elo-data --signetchallenge <hex> --signetseednode <host[:port]> signet
```

elo derives the P2P magic from the challenge: the first 4 bytes of the double
SHA-256 of the script with its compact-size length. This magic goes into the v1
frames, the BIP324 handshake, the block storage, `addrman.dat`, `anchors.dat`, `mempool.dat` and `fee_estimates.dat`.
The state of a custom signet is in `<datadir>/signet_<magic>/`, with the magic in
8 hex digits. The challenge of the global signet selects the global signet, with
its directory `<datadir>/signet/`.

A custom signet has the genesis block, the default port (38333) and the consensus
rules of signet, with the 10 min block interval in the difficulty rule. elo does not
support a signet with another block interval. A custom signet has a minimum chain
work of zero, no DNS seeds and no fixed seeds. Without `--signetseednode`, `--peer`,
`--connect`, an anchor or a populated `addrman.dat`, elo has no first peer and logs a
`bootstrap` warning.

A seed node is a public IP address, an `.onion` address or a name. An address goes
into the address table. For a name, elo looks up `x9.<name>` first and then the name,
as for the built-in seeds.
A name needs DNS, so automatic mode refuses it with `--proxy` or with only
`--onlynet onion`. For a node on a private or loopback address, use `--peer` or
`--connect`. On the global signet, the seed nodes replace the built-in DNS seeds, and
the fixed seeds stay as a fallback. `--connect` does not use seed nodes.

For each block above genesis, elo runs the block solution against the challenge, as
Bitcoin Core does, with the P2SH, WITNESS, DERSIG and NULLDUMMY script flags. The
solution is in the witness commitment output of the coinbase, in the first push that
starts with `ecc7daa2`. A block with no witness commitment, or with a malformed or
invalid solution, is invalid.

## Configuration

With `--conf <path>`, elo loads runtime options from a TOML configuration file
(at most 64 KiB). When `--conf` is omitted and `--datadir <path>` is set, elo
automatically loads `<path>/elo.toml` if present and ignores a missing file.
Pass `--no-conf` to disable automatic loading.
Supported TOML keys match the 79 runtime flags plus `includeconf` (`includeconf`, `datadir`, `blockfilterindex`,
`txindex`, `electrumindex`, `utreexobridge`, `utreexoproofsfrom`, `serve-bspent`, `nursery-bytes`, `prune`, `mempool-bytes`, `metrics`, `no-metrics`, `rpc`, `no-rpc`,
`rpc-cookie`, `no-rpc-cookie`, `rpc-auth`, `no-rpc-auth`, `rpc-allowip`, `rpc-whitelist`,
`rpc-whitelist-default`, `rest`, `electrum`, `no-electrum`, `electrum-tls`, `no-electrum-tls`, `electrum-tls-cert`, `electrum-tls-key`, `electrum-ws`, `no-electrum-ws`, `electrum-wss`, `no-electrum-wss`, `electrum-wss-cert`, `electrum-wss-key`, `electrum-public-host`, `no-electrum-public-host`, `electrum-max-connections-per-ip`, `electrum-max-subscriptions-per-ip`, `electrum-limit-exclude`, `zmqpubrawblock`, `no-zmqpubrawblock`, `zmqpubrawblockhwm`,
`zmqpubhashblock`, `no-zmqpubhashblock`, `zmqpubhashblockhwm`, `zmqpubrawtx`, `no-zmqpubrawtx`, `zmqpubrawtxhwm`,
`zmqpubhashtx`, `no-zmqpubhashtx`, `zmqpubhashtxhwm`, `zmqpubsequence`, `no-zmqpubsequence`, `zmqpubsequencehwm`, `v1`,
`blocksonly`, `listen`, `listenonion`, `torcontrol`, `torpassword`, `externalip`, `bind`, `port`, `maxconnections`, `maxuploadtarget`, `whitelist`, `whitebind`,
`script-threads`, `asmap`, `no-asmap`, `proxy`, `no-proxy`, `onion`,
`no-onion`, `onlynet`,
`signetchallenge`, `signetseednode`, `peer`, and
`connect`), placed at top level for global defaults or under `[main]`, `[testnet4]`, `[signet]`, and
`[regtest]` table sections. CLI arguments override the active network section,
which overrides global settings. Omitted settings use built-in defaults.

The loader accepts bare keys, single-line quoted strings, single-line and
multi-line arrays of quoted strings (with optional trailing commas and `#`
comments), booleans, non-negative decimal integers up to 2⁶³ − 1, and `#`
comments. Quote paths and addresses that include a host. Use integers
for `utreexoproofsfrom`, `nursery-bytes`, `prune`, `mempool-bytes`, `electrum-max-connections-per-ip`, `electrum-max-subscriptions-per-ip`, `script-threads`, `zmqpubrawblockhwm`,
`zmqpubhashblockhwm`, `zmqpubrawtxhwm`, `zmqpubhashtxhwm`, and `zmqpubsequencehwm`. A port alone can be an integer
for `metrics`, `rpc`, `electrum`, `electrum-tls`, `electrum-ws`, `electrum-wss`, `zmqpubrawblock`, `zmqpubhashblock`, `zmqpubrawtx`, `zmqpubhashtx`, and `zmqpubsequence`.
`zmqpubrawblock`, `zmqpubhashblock`, `zmqpubrawtx`, `zmqpubhashtx`, and `zmqpubsequence` also accept
`tcp://<ip>:<port>`, `tcp://localhost:<port>`, `ipc://<path>`, and `unix:<path>` strings, or a non-empty array of up to 16 endpoint strings. Set `no-metrics = true`,
`no-rpc = true`, or `no-rpc-cookie = true` in a section to clear the global `metrics` address,
`rpc` address, or `rpc-cookie` path (the TOML equivalents of `--no-metrics`, `--no-rpc`, and
`--no-rpc-cookie`); `false` is an error, as is pairing any of those keys with its `no-*`
counterpart in the same section. Setting `no-rpc = true` in a network section (or passing CLI
`--no-rpc`) disables JSON-RPC and suppresses inherited global `rpc-cookie`, `rpc-auth`,
`rpc-allowip`, `rpc-whitelist`, `rpc-whitelist-default`, and `rest` keys (explicit RPC-dependent
keys in the same section or on the CLI still fail validation). `no-rpc-cookie = true` restores
the default cookie file when `rpc` and `datadir` are set without `rpc-auth`, drops inherited
`rpc-whitelist` rules for `__cookie__` when `rpc-auth` is set unless `rpc-whitelist` is
overridden in the active section or on the CLI, and is also allowed
when `rpc` is unset. Set `no-electrum = true`, `no-electrum-tls = true`, `no-electrum-ws = true`, `no-electrum-wss = true`, or `no-electrum-public-host = true` in a section
to clear the global Electrum address, Electrum TLS address, Electrum WS address, Electrum WSS address, or Electrum public host (the TOML equivalents of `--no-electrum`, `--no-electrum-tls`, `--no-electrum-ws`, `--no-electrum-wss`, and `--no-electrum-public-host`); `false` is an error,
as is pairing any of those keys with its `no-*` counterpart in the same section. Set `no-zmqpubrawblock = true`,
`no-zmqpubhashblock = true`, `no-zmqpubrawtx = true`, `no-zmqpubhashtx = true`, or
`no-zmqpubsequence = true` in a section to clear the global ZMQ endpoint (the TOML equivalent of
`--no-zmqpubrawblock`, `--no-zmqpubhashblock`, `--no-zmqpubrawtx`, `--no-zmqpubhashtx`, and
`--no-zmqpubsequence`); `false` is an error, as is pairing any `zmqpub*` key with its
`no-zmqpub*` counterpart in the same section. Set `no-asmap = false`
in a section to restore the embedded ASMap (the TOML equivalent of `--embedded-asmap`)
when a global setting specifies `asmap` or `no-asmap = true`.

For `proxy` and `onion`, use a quoted `<ip>:<port>` or `localhost:<port>` string
(`localhost:<port>` resolves to `127.0.0.1:<port>` without a DNS lookup; bare ports,
port `0`, unspecified IPs, and empty strings are rejected). Set `no-proxy = true` or
`no-onion = true` in a section to clear the global address (the TOML equivalent of
`--no-proxy` and `--no-onion`). There is no default address to restore, so `false` is an
error, as is `proxy` with `no-proxy` or `onion` with `no-onion` in the same section. For
example, use Tor on all networks but regtest:

```toml
proxy = "127.0.0.1:9050"

[regtest]
no-proxy = true
```

`onlynet` takes an array of
distinct `ipv4`, `ipv6`, and/or `onion` strings; `onlynet = []` clears inherited
restrictions to allow all networks (the TOML equivalent of `--no-onlynet`). The
active network section's `onlynet` replaces the global list, and CLI `--onlynet`
or `--no-onlynet` replaces or clears the configured set.

`listen` takes a boolean, `listenonion` takes a boolean (default `true` when listening, except on `regtest`), `torcontrol` takes a quoted `<ip>:<port>`, `localhost:<port>`, or `unix:<path>` string, `torpassword` takes a quoted string, `externalip` takes an array of up to 16 routable `<ip>[:<port>]` or `<v3>.onion[:<port>]` strings (`externalip = []` clears inherited entries, the TOML equivalent of `--no-externalip`), `bind` takes a quoted `<ip>[:<port>][=onion]` or `localhost[:<port>][=onion]`
string, `port` takes an integer (`1..=65535`), `maxconnections` takes an integer
(`1..=135`), and `maxuploadtarget` takes an integer (`0` for unlimited, or `>= 144` MiB). `whitelist` takes an array of up to 64 `[permissions@]<ip|cidr>` strings
(`whitelist = []` clears inherited rules, the TOML equivalent of `--no-whitelist`), and
`whitebind` takes an array of up to 16 `[permissions@]<ip>[:<port>]` strings
(`whitebind = []` clears inherited listeners, the TOML equivalent of `--no-whitebind`).
`port`, `maxconnections`, `listenonion = true`, `torcontrol`, and `torpassword` require `listen = true`, `bind`, or non-empty `whitebind` (or CLI
`--listen`/`--bind`/`--whitebind`), and `maxconnections` must be at least `20` in automatic mode or
`9` with `connect` or standalone regtest. Setting `listen = false` in a network section
(or passing CLI `--no-listen`) disables inbound listening and suppresses inherited
global `bind`, `port`, `maxconnections`, `whitebind`, `listenonion`, `torcontrol`, and `torpassword` keys.

Use either `peer` or `connect` in each section. Each takes an array of up to 8
distinct targets in the same format as its CLI flag. The loader checks every
section, including inactive sections. Omitted ports use the network default,
so a global list can contain a duplicate on one network and be valid on another.
The active network's list replaces the global list. CLI `--peer` or `--connect`
replaces the entire configured list and selects the corresponding mode, while
`--no-peer` or `--no-connect` clears inherited targets.
`peer = []` or `connect = []` clears inherited targets and restores automatic
discovery, or standalone mode on regtest (which requires `rpc`, `listen`, or `bind`).

`signetchallenge` takes a hex string, and `signetseednode` takes an array of
up to 8 distinct seeds. Put them under `[signet]`. At top level, they are an error when
the network is not `signet`. In `[main]`, `[testnet4]` or `[regtest]`, they are always
an error. `signetseednode = []` clears inherited seed nodes. Overriding
`signetchallenge` in `[signet]` or on the CLI clears inherited `signetseednode`
entries whenever the effective challenge changes. CLI `--signetseednode` replaces
the entire configured list, and `--no-signetseednode` clears it.

`rpc-auth` takes a non-empty array of up to 16 entries in the format of `--rpc-auth`. The
active network's list replaces the global list, and CLI `--rpc-auth` replaces the entire
configured list. Set `no-rpc-auth = true` in a section to clear the global list (the TOML
equivalent of `--no-rpc-auth`); when `rpc` and `datadir` are set without `rpc-cookie`,
this restores the default cookie file. When a section's `no-rpc-auth = true` or CLI
`--no-rpc-auth` clears `rpc-auth` and neither the active section nor the CLI overrides
`rpc-whitelist`, inherited `rpc-whitelist` entries for non-`__cookie__` users are dropped
while any inherited `__cookie__` rule is preserved. `no-rpc-auth = false` is an error, as
is `rpc-auth` with `no-rpc-auth` in the same section. An error message about an entry does
not show the entry, because it can hold a password by mistake.

`rpc-allowip` takes an array of up to 64 IP/CIDR/netmask entries in the format of
`--rpc-allowip`; `rpc-allowip = []` clears inherited entries and restores loopback-only
access (the TOML equivalent of `--no-rpc-allowip`). `rpc-whitelist` takes an array of up to
64 `<user>:<methods>` entries in the format of `--rpc-whitelist`; `rpc-whitelist = []`
clears inherited whitelist rules (the TOML equivalent of `--no-rpc-whitelist`). Like
`no-rpc-auth = true`, empty `rpc-allowip` and `rpc-whitelist` arrays are allowed when `rpc`
is not set. `rpc-whitelist-default` takes a boolean (default `true`). For both `rpc-allowip`
and `rpc-whitelist`, the active network's list replaces the global list, and the CLI flag
replaces the entire configured list. `electrum-limit-exclude` takes an array of up to 64
IP/CIDR/netmask entries in the format of `--electrum-limit-exclude`; `electrum-limit-exclude = []`
clears inherited entries and restores loopback-only exclusions (the TOML equivalent of
`--no-electrum-limit-exclude`) and is allowed when Electrum is not set.

Keep the configuration file (and any files loaded via `includeconf`) separate
from the RPC cookie and its `.tmp` file.
elo checks for collisions only with a loaded configuration and its included
files. With `--no-conf`,
pointing `--rpc-cookie` at `<datadir>/elo.toml` replaces that file at startup
and deletes it on clean shutdown.
Only use trusted data directories because an auto-loaded file can change
listener addresses, file paths, and outbound peers.

`includeconf` takes a non-empty path string or a non-empty array of up to 16
path strings (each up to 64 KiB, resolved relative to the primary configuration
file's directory). Included files cannot contain `includeconf` (maximum depth
1), and files included from a network section cannot contain table headers.
Primary keys override earlier included files, which override later included
files, with the same cross-option suppression rules as section overrides.

## Signals and exit codes

SIGTERM and SIGINT (Ctrl-C) stop elo at any step, also in the wait before a
dial. It logs the signal and exits with 0. The `stop` RPC also stops elo,
logging `reason=rpc`, and exits with 0. Both first answer the RPC requests that
[wait for a block](#waiting-for-blocks).

elo logs a `stopping` line as soon as the signal or the RPC arrives, and one more at
each new phase of the stop: `index_drain`, `utxo_flush` and `peer_cache`. A signal
before elo is ready has one phase, `startup`. The `stop` line comes last, when all
data is on disk. A flush to a slow disk can take a while, so wait for that line and do
not send SIGKILL. A signal during the stop does not force an exit: elo finishes the
stop and logs the signal with the current phase, at most one line each second.

elo exits with 1 on a fault of
this host: its async runtime or its signal handlers do not start, it cannot
listen on the address of `--metrics` or `--rpc`, it cannot write the RPC cookie
file, a write to stdout fails, a read of `/dev/urandom` fails, its ASMap or
script pool or index fails, its storage fails or is locked or corrupt, the read
of `addrman.dat`, `banlist.json`, `mempool.dat` or `fee_estimates.dat` at a start or its write at a stop hits an I/O fault, or the
read or delete of `anchors.dat` at a start or its write at a stop fails. elo
also exits with 1 when the peer that you name is on a different network
(wrong magic), has a protocol version that is too old, or does not serve
witness blocks. A new dial cannot change these. A seed peer with these faults
gives a new dial. A bug panics: elo logs the panic and exits with 101. Bad usage exits with 2.
`-h`/`--help` and `-V`/`--version` print to stdout and exit with 0.

## Log

elo writes one line to stdout for each event, in logfmt. A collector of the log, such as the
container runtime, reads stdout and adds the time. elo sends nothing to a log server.

```text
level=info event=dial destination=127.0.0.1:18444 role=manual
level=info event=version peer=127.0.0.1:18444 version=70016 services=0000000000000c09 user_agent=/Satoshi:31.1.0/ start_height=0 relay=true role=manual transport=v1
level=info event=tip peer=127.0.0.1:18444 height=0 hash=0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206 work=0000000000000000000000000000000000000000000000000000000000000002
level=warn event=end destination=127.0.0.1:18444 reason="the peer closed the connection" wait_ms=5000
level=info event=stopping signal=SIGTERM phase=utxo_flush
level=info event=stop signal=SIGTERM
```

| `event` | `level` | Fields after `event` |
| --- | --- | --- |
| `start` | `info` | `version` `network` `transport` `script_threads`: elo is about to open storage. `v2` allows fallback to v1 and `v1` forces v1. With persistent storage, also `datadir`. With in-memory storage, also `storage=memory`. With a loaded configuration file, also `config` `config_source` (`cli` for `--conf`, `auto` for `<datadir>/elo.toml`) |
| `ready` | `info` | `headers` `blocks` `hash` `elapsed_ms`: storage, `mempool.dat`, `fee_estimates.dat`, enabled indexes, configured listeners, and the RPC cookie are active after `elapsed_ms` milliseconds. Configured listeners are pre-bound before storage opens, queue incoming connections in the kernel during storage open, and accept requests once `ready` prints. `headers` is the best header height. `blocks` and `hash` identify the last connected block. With `--blockfilterindex`, also `blockfilter`. With `--txindex`, also `txpos` `txid`. With `--electrumindex`, also `electrum`. These are the stored index heights (0 for a fresh index). Background index catch-up runs after `ready` |
| `asmap` | `info` | `source` `bytes` `version`: the loaded ASMap (`source` is `embedded` or the `--asmap` path) |
| `proxy` | `info` | `onlynet`: outbound proxy and network routing configuration, emitted at startup when `--proxy`, `--onion`, or `--onlynet` is set. With `--proxy`, also `proxy`. With `--onion`, also `onion` |
| `bootstrap` | `warn` | `reason`: automatic mode started under `--onlynet onion` with no manual peers, no anchors, and no reachable addresses in `addrman.dat`, or on a custom signet with no seed nodes and none of these |
| `dial` | `info` | `destination` `role` `asn`: elo starts a lookup and dial (`role` is `outbound_full`, `block_relay_only`, `feeler`, or `manual` for peer dials, and `asn` is emitted when ASMap maps the IP). When the dial of one address of a name fails and another address comes next, also `address` `attempt` `addresses` `reason`, at most one line each 5 s |
| `version` | `info` | `peer` `version` `services` `user_agent` `start_height` `relay` `role` `transport`: `transport` is `v1` or `v2`. When ASMap maps the peer IP, also `asn`. For `v2` connections, also `session_id` |
| `v2_fallback` | `warn` | `peer`: BIP324 v2 handshake triggered a plaintext v1 retry, even if the retry failed |
| `sync` | `info` | `peer` `phase` `height`: progress of the header sync, at most one line each 5 s and one line at each change of `phase`. `phase` is `presync`, `redownload` or `headers` |
| `tip` | `info` | `peer` `height` `hash` `work` |
| `reorg` | `warn` | `peer` `fork_height` `old_height` `new_height` `disconnected` `old_hash` `new_hash`: elo left its header chain above `fork_height` for a branch with more work (no `peer` for a block from RPC). `disconnected` is the number of blocks that left the UTXO set, and is 0 when only headers changed. One line for each reorg, before the `tip` and `block` lines of the new branch |
| `block` | `info` | `peer` `height` `hash` `transactions`: a block passed all checks and connected to the UTXO set (no `peer` for a block from RPC), at most one line each 5 s while behind the header tip and every block at the tip |
| `initial_sync` | `info` | `blocks` `elapsed_ms` `prefetches` `prefetch_ms` `block_connects` `block_connect_ms` `script_waits` `script_wait_ms` `flushes` `flush_ms` `compactions` `compaction_ms` `checkpoints` `checkpoint_ms` `forest_lookups` `forest_grid_reads` `false_positives`: emitted once when initial block sync first reaches the header tip, summarizing connected blocks, elapsed milliseconds, and the UTXO storage operation totals |
| `stall` | `warn` | `peer` `kind` `elapsed_s`: the peer has not answered in time (`kind` is `block`, `ping` or `chain_sync`) |
| `stale_tip` | `warn` | `height` `tip_age_s`: the chain tip is stale and elo starts extra-outbound peer recovery |
| `metrics` | `info` | `address`: elo serves its metrics there |
| `rpc` | `info` | `address` `allowip` `allowip_count` `whitelist_rules` `default_allow`: elo serves JSON-RPC there (`allowip` is `loopback` or `remote`, `allowip_count` is the allowlist entry count, `whitelist_rules` is the per-user whitelist count, and `default_allow` is whether unlisted users can call all methods). With an RPC cookie file, also `cookie`, its path. With `--rest`, also `rest=true` |
| `rpc_exposed` | `warn` | `address` `reason`: JSON-RPC is bound to a non-loopback address and `--rpc-allowip` permits non-loopback clients with cleartext HTTP Basic auth. With `--rest`, also `rest=true`, and `reason` also warns about unauthenticated `GET /rest/` access |
| `rpc_failure` | `warn` | `kind`: a connection to the RPC server failed (`accept`, `io`, `timeout` or `busy`) |
| `rpc_denied` | `warn` | `reason` `peer` `user` `method` `suppressed`: an RPC or REST request was denied by access control (`reason` is `allowip`, `allowip_dropped`, `whitelist`, `whitelist_default` or `auth`; `peer` is emitted for IP and auth rejections, `user` and `method` for whitelist rejections, and `suppressed` when lines were coalesced under the rate limit of at most 8 lines each 5 s) |
| `zmq` | `info` | `topic` `address`: elo publishes ZMQ notifications for `topic` (`rawblock`, `hashblock`, `rawtx`, `hashtx`, or `sequence`) there |
| `zmq_exposed` | `warn` | `address` `reason`: ZMQ is bound to a non-loopback address with unauthenticated cleartext ZMTP |
| `zmq_failure` | `warn` | `kind`: a ZMQ listener `accept` error occurred, at most one line each 5 s |
| `zmq_saturated` | `warn` | `connections` `limit`: open ZMQ peer connections reached the cap, once per saturation episode |
| `zmq_dropped` | `warn` | `topic` `reason` `dropped`: ZMQ dropped `dropped` notifications for active subscribers on `topic` because the internal channel (`channel`) or a subscriber queue (`queue`) was full, at most one line each 5 s per `topic` and `reason` |
| `electrum` | `info` | `address`: elo serves Electrum 1.4–1.7 there |
| `electrum_tls` | `info` | `address`: elo serves the Electrum protocol over TLS there |
| `electrum_ws` | `info` | `address`: elo serves the Electrum protocol over cleartext WebSocket there |
| `electrum_wss` | `info` | `address`: elo serves the Electrum protocol over encrypted WebSocket there |
| `electrum_exposed` | `warn` | `address` `reason`: Electrum is bound to a non-loopback address with unauthenticated cleartext Electrum protocol |
| `electrum_failure` | `warn` | `kind`: an Electrum listener `accept` error occurred, at most one line each 5 s |
| `electrum_saturated` | `warn` | `connections` `limit`: an Electrum connection was rejected because open client connections reached the cap, once per saturation episode |
| `electrum_peer_limited` | `warn` | `peer` `limit` `suppressed`: the canonical IP `peer` reached its connection `limit` (`--electrum-max-connections-per-ip`). All peers and Electrum listeners share a budget of 8 warnings per 5 s window. If elo skips warnings, the first warning after that window reports their total in `suppressed`, even if it names a different peer |
| `p2p_listen` | `info` | `address` `inbound_slots` `max_connections`: elo accepts inbound P2P connections there with up to `inbound_slots` inbound peers out of `max_connections` total connections |
| `tor_onion` | `info` | `address` `target`: Tor forwards the onion service `address` to the onion listener at `target`. When Tor has a SOCKS listener, also `socks` |
| `tor_failure` | `warn` | `reason` `wait_ms`: the Tor ControlPort session failed or could not start, and elo tries again after `wait_ms`, one line each time that the reason changes |
| `p2p_failure` | `warn` | `kind`: a P2P listener `accept` error occurred, at most one line each 5 s |
| `p2p_saturated` | `warn` | `connections` `limit`: pending inbound P2P handshakes reached the cap, once per saturation episode |
| `index` | `info` | `name` `height`: background index progress (`name` is `blockfilter`, `txpos`, `txid`, or `electrum`), at most one line each 5 s per index while behind the header tip and immediately on catch-up or rewind |
| `utreexo_bridge` | `info` | `height` `blocks_per_sec` `grid_blocks`: Utreexo bridge consumer progress (forest tip `height`, processing rate in `blocks_per_sec`, and allocated `grid_blocks` in `utreexo_grid`), at most one line each 5 s during catch-up and immediately on catch-up or rewind |
| `utreexo_rebuild` | `warn` | `height` `undo_bound` `reason`: Utreexo bridge consumer truncated `utreexo_grid` and started rebuilding from genesis because a reorganization exceeded the `undo_bound` (288-block) undo history |
| `utreexo_checkpoint` | `info` | `result` `height` `hash` `leaves`: Utreexo bridge known checkpoint check at `height` (`result` is `match` or `mismatch`, with block `hash` and cumulative `leaves`) |
| `utreexo_stopped` | `error` | `height` `reason`: Utreexo bridge consumer stopped at `height` (for example after a checkpoint mismatch) while the node keeps running |
| `swiftsync_complete` | `info` | `height` `hash` `coins` `elapsed_ms`: SwiftSync verified and committed `coins` unspent outputs at `height` (`hash`) in `elapsed_ms` ms before continuing with normal sync |
| `prune` | `info` | `mode` `prune_height` `size_on_disk_bytes`: block and undo pruning deleted one or more sealed segments and advanced `prune_height` (`mode` is `auto` for automatic pruning or `manual` for `pruneblockchain` RPC) |
| `mempool_wipe` | `warn` | `evicted` `height` `reason`: the mempool wiped all transactions after an internal fault while following the chain at `height` |
| `mempool_error` | `warn` | `kind` `reason`: an internal `storage` or `mempool` error occurred while accepting a peer transaction, at most one line each 5 s |
| `mempool_reload` | `info` | `loaded` `expired` `rejected` `errors`: summary of transactions reloaded from `mempool.dat` at startup |
| `mempool_save` | `warn` | `saved` `omitted` `bytes`: `mempool.dat` hit its 300 MB limit on shutdown and omitted the lowest fee-rate transactions |
| `fee_estimates_reload` | `info` | `best_height` `gap`: summary of fee estimation history reloaded from `fee_estimates.dat` at startup (`best_height` is the saved tip height and `gap` is the number of blocks decayed to the connected tip) |
| `relay_lag` | `warn` | `skipped`: the transaction relay broadcast receiver lagged and skipped `skipped` announcements, at most one line each 5 s |
| `filter_serve_error` | `warn` | `kind` `reason`: a storage fault (`corrupt` or `io`) occurred while serving a BIP157 filter, filter headers, or filter checkpoints request, at most one line each 5 s |
| `filter_serve_dropped` | `warn` | `peer` `limit`: a BIP157 filter request from `peer` was dropped because its per-peer serve queue reached `limit` (4), at most one line each 5 s |
| `migrate` | `info` | `phase` `from` `to` `headers` `blocks` `height`: in-place storage format migration (`phase` is `start`, `replay`, `done`, or `recover`; `headers` is emitted for `start`, `done`, and `recover`, and `height` during `replay`) |
| `peer_cache` | `warn` | `file` `action` `reason`: a periodic `addrman.dat` write or an interactive `banlist.json` write failed (`action=save`) or elo reset an unusable `addrman.dat`, `anchors.dat`, `banlist.json`, `mempool.dat` or `fee_estimates.dat` at startup (`action=reset`; `reason` is `corrupt` for `addrman.dat`, `anchors.dat` and `banlist.json`, the specific decode failure such as `too_short`, `too_large`, `bad_magic`, `wrong_network`, or `checksum_mismatch` for `mempool.dat`, and either the specific decode failure, `stale`, or `rollback` for `fee_estimates.dat`) |
| `end` | `warn` | `destination` `reason` `wait_ms`: elo dials again after `wait_ms`. `destination` is what the dial looked up or dialed: the peer of the command line, also a name, or the seed, such as `seed.bitcoin.sipa.be.:8333`. `peer` is always the address of a connection |
| `stopping` | `info` | `signal` or `reason=rpc` `phase`: elo is stopping. One line when the stop starts and one at each change of `phase`, which is `startup` (before elo is ready), `index_drain` (finish the index batch, with an index only), `utxo_flush` (write the UTXO set to disk) or `peer_cache` (write `anchors.dat`, `addrman.dat`, `banlist.json`, `mempool.dat` and `fee_estimates.dat`, with `--datadir` only). A signal during the stop, also after a fault, gives a line with that signal and the current `phase`, at most one each second |
| `exit` | `error` | `reason`: a fault of this host, or a peer that you name that a new dial cannot fix, and elo exits with 1 |
| `stop` | `info` | `signal` or `reason=rpc`: elo exits with 0 |
| `panic` | `error` | `reason`: a bug, and elo exits with 101. The full text of the panic, and the backtrace with `RUST_BACKTRACE=1`, go to stderr after the line |

The names of the events and of the fields are an interface, so a rename breaks the dashboards and
alerts that match on them. `src/logging.rs` holds all of them. A value with a space, a `=`, a `"` or
a control character is in quotes, with escapes. A value is at most 260 bytes, so a line is at most
16 KiB, whatever the peer sends. When a write to stdout fails, elo writes the `exit` line to stderr
only, because the write that failed can leave part of its line on stdout. When the write of a
`stopping`, `stop`, `exit` or `panic` line fails, elo writes that line to stderr, continues the
stop, and the exit code stays. When stdout is closed before elo starts, Rust opens `/dev/null` in
its place, so each line is lost and no write fails. Only the exit code then tells why elo ended.

## Metrics

With `--metrics`, elo serves its metrics at `GET /metrics`, in the Prometheus text format. A
scraper, such as Prometheus or Grafana Alloy, pulls them, and elo pushes nothing. The flag takes a
port on 127.0.0.1, or an address and a port, such as `0.0.0.0:9332` for a scraper in another
container. Port 0 takes a free port. elo logs the address in a `metrics` line before it dials.

| Metric | Type | Value |
| --- | --- | --- |
| `elo_header_tip_height` | gauge | The height of the tip of the header chain at the end of the last sync, or at the last new tip after it |
| `elo_header_tip_work` | gauge | The work of the chain up to that tip, in decimal with all its digits. Prometheus keeps each value as a 64-bit float, so it rounds a work above 2^53 |
| `elo_header_chain_height` | gauge | The height of the header chain after the last message from the peer, the start of the last handshake or the start of the last wait, also in a sync |
| `elo_header_presync_height` | gauge | The height of the last header that the first download of a low-work sync checked. These headers are not in the chain yet. 0 when no such download runs |
| `elo_header_redownload_height` | gauge | The height of the last header that the second download of a low-work sync checked, or the height where the sync starts before its first header. 0 when no such download runs, and `elo_header_low_work_download` tells that 0 from a start at height 0 |
| `elo_header_low_work_download` | gauge | 1 for the download of a low-work sync that runs, and 0 for each other. The `download` label is `presync` or `redownload`. Both are 0 when no such download runs |
| `elo_block_height` | gauge | The height of the highest block connected to the UTXO set, or 0 at genesis |
| `elo_blocks_connected_total` | counter | The blocks that passed all checks and connected to the UTXO set |
| `elo_blocks_disconnected_total` | counter | The blocks that a reorg disconnected from the UTXO set |
| `elo_chain_reorgs_total` | counter | The reorgs of the header chain. The `kind` label is `blocks` for a reorg that disconnected one or more blocks from the UTXO set, or `headers` for a reorg that disconnected none |
| `elo_blocks_in_flight` | gauge | The requested blocks currently in flight from the peer |
| `elo_utxo_coins` | gauge | The unspent transaction outputs in the UTXO set |
| `elo_utxo_nursery_bytes` | gauge | The estimated bytes held in the UTXO nursery |
| `elo_utxo_prefetches_total` | counter | The block-batch prefetches executed against the UTXO Coin Forest (0 without `--datadir`) |
| `elo_utxo_prefetch_seconds_total` | counter | The total seconds spent prefetching block batches from the UTXO Coin Forest (0 without `--datadir`) |
| `elo_utxo_block_connects_total` | counter | The block connects executed against the UTXO set, excluding prefetch and script waits |
| `elo_utxo_block_connect_seconds_total` | counter | The total seconds spent connecting blocks to the UTXO set, excluding prefetch and script waits |
| `elo_utxo_script_waits_total` | counter | The waits for block script verification batches to finish |
| `elo_utxo_script_wait_seconds_total` | counter | The total seconds spent waiting for block script verification batches to finish |
| `elo_utxo_flushes_total` | counter | The UTXO nursery flushes written to the Coin Forest (0 without `--datadir`) |
| `elo_utxo_flush_bytes_total` | counter | The table bytes written by UTXO nursery flushes (0 without `--datadir`) |
| `elo_utxo_flush_seconds_total` | counter | The total seconds spent writing UTXO nursery flushes to the Coin Forest (0 without `--datadir`) |
| `elo_utxo_compactions_total` | counter | The UTXO Coin Forest compaction steps completed (0 without `--datadir`) |
| `elo_utxo_compaction_bytes_total` | counter | The table bytes written by UTXO Coin Forest compactions (0 without `--datadir`) |
| `elo_utxo_compaction_seconds_total` | counter | The total seconds spent compacting the UTXO Coin Forest (0 without `--datadir`) |
| `elo_utxo_checkpoints_total` | counter | The UTXO storage checkpoints committed to disk (0 without `--datadir`) |
| `elo_utxo_checkpoint_seconds_total` | counter | The total seconds spent committing UTXO storage checkpoints, from the first write to the last sync (0 without `--datadir`) |
| `elo_utxo_forest_lookups_total` | counter | The coins looked up in the UTXO Coin Forest (0 without `--datadir`) |
| `elo_utxo_forest_grid_reads_total` | counter | The UTXO grid blocks read for Coin Forest coin lookups (0 without `--datadir`) |
| `elo_utxo_forest_filter_false_positives_total` | counter | The Coin Forest table lookups that a filter let through but the table did not hold (0 without `--datadir`) |
| `elo_mempool_transactions` | gauge | The unconfirmed transactions in the mempool |
| `elo_mempool_bytes` | gauge | The estimated bytes that the mempool holds in memory: the transactions, their indexes and the transaction graph. At most `--mempool-bytes` |
| `elo_mempool_min_fee_rate` | gauge | The rolling minimum fee rate in satoshis per 1000 virtual bytes. An eviction for size raises it. After the next block it halves every 12 h, or faster when the mempool is less than half full. 0 when no eviction for size holds it up |
| `elo_mempool_evictions_total` | counter | The transactions evicted from the mempool, by `cause`: `size` for the byte bound, `expiry` for 336 h in the mempool, `replaced` for a replacement, `conflict` for a transaction in a block that spends the same output, `reorg` for a transaction that the new chain makes invalid, or `fault` for an internal fault while following the chain. The descendants of a transaction leave with it and count too |
| `elo_mempool_accepts_total` | counter | The transactions that the mempool accepted, without those from `mempool.dat` |
| `elo_mempool_rejects_total` | counter | The transactions that the mempool rejected, without those from `mempool.dat`, by `reason`: the string that Bitcoin Core gives, such as `min relay fee not met`. A script failure counts as `mempool-script-verify-flag-failed` without the script error |
| `elo_mempool_errors_total` | counter | The internal storage or mempool errors hit while syncing or accepting transactions, by `source` (`sync` or `accept`) |
| `elo_tx_relay_lagged_announcements_total` | counter | The mempool transaction announcements dropped because the relay receiver lagged behind the broadcast channel |
| `elo_index_enabled` | gauge | Whether each background index is enabled (1) or disabled (0), by `name` (`blockfilter`, `txpos`, `txid`, or `electrum`) |
| `elo_index_height` | gauge | The active tip height of each background index, or 0 when disabled, empty or awaiting rewind, by `name` |
| `elo_index_lag_blocks` | gauge | The number of connected blocks each enabled background index is behind `elo_block_height`, or 0 when disabled or caught up, by `name` |
| `elo_filter_serve_errors_total` | counter | The storage faults hit while serving BIP157 compact block filters, headers, or checkpoints to peers, by `kind` (`corrupt` or `io`) |
| `elo_filter_serve_dropped_total` | counter | The BIP157 compact block filter requests dropped because a peer's filter serve queue was full |
| `elo_utreexo_bridge_enabled` | gauge | Whether the Utreexo bridge consumer is enabled (1) or disabled (0) |
| `elo_utreexo_bridge_height` | gauge | The active tip height of the Utreexo bridge forest, or 0 when disabled or at genesis |
| `elo_utreexo_bridge_blocks_per_second` | gauge | The processing rate of the Utreexo bridge consumer in blocks per second during its most recent batch, or 0 when disabled or idle |
| `elo_utreexo_bridge_grid_blocks` | gauge | The Grid blocks currently allocated by the Utreexo bridge forest, or 0 when disabled |
| `elo_utreexo_bridge_leaves` | gauge | Total leaves ever added to the Utreexo bridge forest, or 0 when disabled |
| `elo_utreexo_bridge_proof_height` | gauge | The highest block height with a stored Utreexo block proof, or 0 when disabled or no proofs are stored |
| `elo_utreexo_bridge_proof_first_height` | gauge | The lowest block height with a stored Utreexo block proof, or 0 when disabled or no proofs are stored |
| `elo_utreexo_bridge_proof_bytes` | gauge | Total bytes stored on disk by the Utreexo bridge proof segments and index, or 0 when disabled or no proofs are stored |
| `elo_utreexo_bridge_proofs_served_total` | counter | Utreexo `uproof` replies queued to inbound peers, by `transport` (`v1` or `v2`) |
| `elo_utreexo_bridge_proof_bytes_served_total` | counter | Utreexo `uproof` payload bytes queued to inbound peers, by `transport` (`v1` or `v2`) |
| `elo_utreexo_bridge_proof_notfound_total` | counter | Utreexo `getuproof` requests answered with `notfound`, by `transport` (`v1` or `v2`) and `reason` (`unavailable`, `unknown_block`, `above_tip`, `below_first_height`, `too_large`, or `busy`) |
| `elo_storage_size_bytes` | gauge | The estimated bytes used on disk by block and undo storage, or 0 for in-memory storage |
| `elo_prune_height` | gauge | The height of the highest block pruned from storage, or 0 when unpruned |
| `elo_peer_state` | gauge | 1 for the step of the connection, and 0 for each other. The `state` label is `dial`, `sync`, `synced` or `wait` |
| `elo_peer_transport` | gauge | 1 for `version="v2"` if any peer uses v2, `version="v1"` if all connected peers use v1, or `version="none"` if disconnected. Other versions read 0 |
| `elo_peer_v2_fallbacks_total` | counter | Plaintext v1 retries after a BIP324 v2 handshake, including failed retries |
| `elo_peer_stall_seconds` | gauge | The age in seconds of the longest active peer stall warning, or 0 when no stall is active |
| `elo_reconnects_total` | counter | Each failed lookup, dial or handshake and each connection that ended, after which elo waits and dials again |
| `elo_peers_connected` | gauge | The connected peers, by `role` (`outbound_full`, `block_relay_only`, `feeler`, `manual`, or `inbound`) |
| `elo_peer_outbound_groups` | gauge | The distinct network groups among automatic outbound peers |
| `elo_peer_outbound_asns` | gauge | The distinct ASNs mapped by ASMap among automatic outbound peers |
| `elo_peers_discouraged` | gauge | The distinct peer IP addresses currently discouraged for misbehavior |
| `elo_peer_connects_total` | counter | The peers that completed handshake, by `role` |
| `elo_peer_disconnects_total` | counter | The connected peers that disconnected, by `cause` (`remote`, `io`, `protocol`, `misbehavior`, `block_stall`, `stale_tip_eviction`, `feeler_complete`, `policy`, or `storage`) |
| `elo_peer_misbehavior_total` | counter | The misbehavior violations recorded against peers |
| `elo_peer_stale_tip_evictions_total` | counter | The automatic outbound peers evicted during stale-tip recovery |
| `elo_peer_block_stall_disconnects_total` | counter | The peers disconnected for stalling block downloads |
| `elo_peer_received_messages_total` | counter | The messages from the peer, for each command. The `command` label is `version`, `verack`, `ping`, `pong`, `getheaders`, `headers`, `wtxidrelay`, `sendaddrv2`, `sendpackages`, `sendheaders`, `inv`, `getdata`, `block`, `addr`, `addrv2`, `getaddr`, `tx`, `ancpkginfo`, `notfound`, `feefilter`, `sendcmpct`, `cmpctblock`, `getblocktxn`, `blocktxn`, `getcfilters`, `cfilter`, `getcfheaders`, `cfheaders`, `getcfcheckpt`, `cfcheckpt`, `getuproof`, `uproof`, `getbspent`, `bspent`, or `other` for each other command |
| `elo_peer_received_bytes_total` | counter | The bytes of the messages from the peer, with their headers, for each command |
| `elo_peer_sent_messages_total` | counter | The messages to the peer, for each command |
| `elo_peer_sent_bytes_total` | counter | The bytes of the messages to the peer, with their headers, for each command |
| `elo_peer_addresses_total` | counter | The addresses in `addr` and `addrv2` messages from the peer. The `outcome` label is `accepted`, or `rate_limited` for each address above the limit |
| `elo_rpc_failures_total` | counter | The connections to the RPC server that failed. The `kind` label is `accept` for an accept error, `io` for a read or write error, `timeout` for no answer in time, or `busy` for a connection refused at the connection limit. REST read errors and idle connections that elo closes do not count |
| `elo_rpc_denials_total` | counter | The RPC and REST requests denied by access control. The `reason` label is `allowip` for a client IP rejected with `403`, `allowip_dropped` for a disallowed client IP dropped when all 8 refusal slots are busy, `whitelist` for a method rejected by `--rpc-whitelist`, `whitelist_default` for a user rejected by `--no-rpc-whitelist-default`, or `auth` for an authentication failure rejected with `401` |
| `elo_zmq_connections` | gauge | The open ZMQ peer connections, including handshaking and unsubscribed peers |
| `elo_zmq_subscribers` | gauge | The active ZMQ subscribers, by `topic` (`rawblock`, `hashblock`, `rawtx`, `hashtx`, or `sequence`) |
| `elo_zmq_messages_sent_total` | counter | The ZMQ messages sent to subscribers, by `topic` (`rawblock`, `hashblock`, `rawtx`, `hashtx`, or `sequence`) |
| `elo_zmq_messages_dropped_total` | counter | The ZMQ messages that subscribers lost because a queue was full, by `topic` (`rawblock`, `hashblock`, `rawtx`, `hashtx`, or `sequence`) |
| `elo_zmq_failures_total` | counter | The ZMQ publisher or subscriber connections that failed. The `kind` label is `accept` for an accept error, `io` for a read or write error, or `timeout` for a handshake or unsubscribed timeout |
| `elo_electrum_connections` | gauge | The open Electrum client connections, at most 64 |
| `elo_electrum_failures_total` | counter | The connections to the Electrum server that failed. The `kind` label is `accept` for an accept error, `io` for a read or write error, `timeout` for an idle or write timeout, `busy` for a connection dropped at the global 64-connection cap, or `ip_limit` for a connection dropped at a per-IP connection cap. A clean client disconnect does not count |
| `elo_p2p_inbound_failures_total` | counter | The inbound P2P connections that failed before handshake completion. The `kind` label is `accept` for a non-transient accept error, `banned` for a connection dropped because the peer IP is banned or discouraged, or `handshake` for a failed inbound handshake |
| `elo_metrics_failures_total` | counter | The connections to the metrics that failed. The `kind` label is `accept` for an accept error, `io` for a read or write error, `timeout` for no answer in 1 s, or `evicted` for a connection that elo closed before its answer, because a newer one came and none of the 8 was idle. An idle connection that elo closes, after 1 s or for a newer one, does not count |

The tip moves when the `tip` line does: at the end of a sync, and then with each new tip. A received
message counts when elo has all of its frame and the frame is valid, and a sent message counts when
its write ends. The four counters of the messages have the same `command` values, also for the
commands that elo does not send. They count each connection, and do not go back to 0 at a reconnect.
As for the log, the names are an interface, and `src/metrics.rs` holds them.

elo accepts each connection to the metrics when it comes, and serves at most 8 at the same time. An
HTTP/1.1 connection stays open after its answer for the next request, up to 128 requests, unless the
client sends `Connection: close`. elo closes it after an error answer, or when it is idle for 1 s. A
connection is idle when it has its last answer and has sent no other request. A connection that has
sent nothing yet is not idle.

When 8 connections are open, a new one takes the place of the oldest idle one, and the requests in
progress continue. When no connection is idle, the new one takes the place of the oldest, which then
gets no answer and counts as `evicted`. So slow clients cannot hold off a scrape. Each request gets
its answer in at most 1 s, unless elo closes its connection for a newer one. The scrape timeout of
Prometheus is 10 s by default. A request head is at most 8 KiB. Another path gets 404, and another
method gets 405.

The chain height and the heights of the two downloads move with each message from the peer after the
handshake, so they show the progress of a long sync. On mainnet, a sync from genesis is a low-work
sync: the presync height goes up until its headers have the minimum work, then goes to 0. Then the
redownload height goes up, and the chain height follows it, at most 15,218 headers behind. On a
branch, the second download keeps its headers out of the chain until it ends, so only the redownload
height moves. A second download from genesis starts at height 0, so its height is 0 until its first
headers come. `elo_header_low_work_download` tells that start from no download. The chain height
goes down when elo takes a branch with more work and fewer headers. When a connection ends, the
heights of the two downloads go to 0, because each download ends with the connection. The chain
stays, and the chain height takes its height: this includes the headers that the chain took from a
message that then failed. At the start of the next handshake, elo starts the chain again from
genesis if it is below the minimum work, and then the chain height goes to 0.

`elo_block_height` and `elo_utxo_coins` move whenever a `block` message connects one or more blocks
to the UTXO set, or a reorg disconnects blocks back to the fork. A single `block` message can also
connect buffered blocks above it, and `elo_blocks_connected_total` adds each block that connected.
On a reorg, `elo_block_height` goes down to the fork if it was above it, `elo_utxo_coins` reflects
the UTXO set after the disconnect, and `elo_blocks_connected_total` does not go down. The new branch
can connect before the next scrape, so a scrape can miss the lower height. To see each reorg, use
`elo_chain_reorgs_total` and `elo_blocks_disconnected_total`, for example with an alert on
`increase(elo_chain_reorgs_total{kind="blocks"}[5m]) > 0`. The three counters do not go back to 0 at
a reconnect, and the connected blocks and UTXO set stay with the chain. With `--datadir`, elo replays
stored blocks on start, so `elo_block_height`, `elo_utxo_coins` and `elo_blocks_connected_total`
start at the replayed state. The two reorg counters start at 0.

## RPC

With `--rpc`, elo serves JSON-RPC at `POST /` (and `GET /rest/...` when `--rest` is enabled).
The flag takes a port on `127.0.0.1`, or an address and a port, such as `127.0.0.1:8332`. Port 0
takes a free port. Before it dials, elo logs an `rpc` line with the bound address, the path of the
cookie file, if any, `rest=true` with `--rest`, and the access-control posture (`allowip`,
`allowip_count`, `whitelist_rules`, and `default_allow`). Any other path gets `404`, and another method
on `/` gets `405` with `Allow: POST`.

Keep RPC on loopback. HTTP Basic sends the credentials over unencrypted HTTP.
Each `POST /` requires the credentials of a [user with a password](#users-with-a-password), or
those from the cookie file in `__cookie__:<hex>` format (32 random bytes from `/dev/urandom`
encoded as 64 lowercase hex digits).
Missing or invalid credentials return `401` with `WWW-Authenticate: Basic realm="jsonrpc"`. By
default, the cookie file is written to `<datadir>/.cookie` on `mainnet` and
`<datadir>/<network>/.cookie` on `testnet4`, `signet`, and `regtest`
(`<datadir>/signet_<magic>/.cookie` on a custom signet), or to the path passed to
`--rpc-cookie <path>`. elo creates the cookie file atomically with mode `0600` and deletes it on a
clean stop.

```sh
curl --config - \
  --header 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"getblockchaininfo","params":[]}' \
  http://127.0.0.1:8332/ <<EOF
user = "$(cat /path/to/datadir/.cookie)"
EOF
```

### Users with a password

`--rpc-auth <user>:<salt>$<hash>` accepts a user with a password. elo needs no writable path for
it, so it works in a read-only container and for a client that cannot read the cookie file. The
format is that of `rpcauth` in Bitcoin Core: `<hash>` is the HMAC-SHA256 of the password, with the
text of `<salt>` as the key, in 64 hex digits. The user and the salt are not empty and have no `:`.
The password can have one. The `share/rpcauth/rpcauth.py` script of Bitcoin Core makes an entry, and
so do these commands:

```sh
read -rsp 'Password: ' password
salt=$(openssl rand -hex 16)
hash=$(printf %s "$password" | openssl dgst -sha256 -hmac "$salt" -r | cut -d ' ' -f 1)
echo "alice:$salt\$$hash"
```

Use a long random password, such as the output of `openssl rand -hex 32`. elo does not limit the
rate of password guesses, and a person who can read the entry can guess a weak password offline.

Put the entry in single quotes on the command line, because a shell expands `$`. The flag is
repeatable up to 16 times. Two entries can have the same user, so that the old and the new password
both work during a change:

```sh
elo --rpc 8332 --rpc-auth 'alice:<salt>$<hash>' mainnet
bitcoin-cli -rpcport=8332 -rpcuser=alice -stdinrpcpass getblockcount
```

With `--rpc-auth`, elo does not write the default cookie file. To accept the cookie too, add
`--rpc-cookie <path>`.

### Access control

By default, elo answers only clients on loopback (`127.0.0.0/8` and `::1`), also when `--rpc` has
another address. `--rpc-allowip` replaces this list. To keep local clients, which Bitcoin Core
always allows, add `127.0.0.1` and `::1`:

```sh
elo --rpc 0.0.0.0:8332 --rpc-auth 'alice:<salt>$<hash>' --rpc-allowip 10.0.0.0/24 --rpc-allowip 127.0.0.1 mainnet
```

elo checks the address before it reads the request, for JSON-RPC and for [REST](#rest). Another
client gets `403` (`forbidden: client IP not allowed`), or a closed connection when elo already
refuses 8 others.

By default, each user can call every method. `--rpc-whitelist 'alice:getblockcount,uptime'` limits
a user to the methods in the list, and `alice:` denies every method. `--no-rpc-whitelist-default`
denies every method to the users without a rule. A denied call gets `403` naming the policy reason
(`forbidden: method <name> not allowed` for a whitelist rule, or
`forbidden: user has no rpc-whitelist rule` for `--no-rpc-whitelist-default`). A batch with a denied
call also gets `403` naming the first denied method (or the default-deny reason), and elo runs none
of its calls. A rule does not limit REST, which has no users. Every access-control rejection (both
`401` authentication failures and `403` policy rejections) increments `elo_rpc_denials_total` and
feeds the rate-limited `rpc_denied` log event.

The user of a rule is a user of `--rpc-auth`, or `__cookie__` when elo writes a cookie file. Another
name is an error, because a rule with a misspelled name leaves the real user without a limit.

Two rules differ from those of Bitcoin Core. Look at them before you copy its settings:

- `rpc-whitelist-default` has the opposite meaning of `rpcwhitelistdefault`: `true` allows every
  method to a user without a rule, and `false` denies it. In Bitcoin Core, one `rpcwhitelist` also
  denies every method to the users without one. In elo, that needs `--no-rpc-whitelist-default`.
- Two rules for the same user add their methods. Bitcoin Core allows only the methods that are in
  both.

### Requests

elo accepts JSON-RPC 1.0 (when `jsonrpc` is omitted, `null`, or `"1.0"`) and JSON-RPC 2.0
(`"jsonrpc": "2.0"`), with either positional array or named object `params`. JSON-RPC 2.0
notifications (requests without `id`) return `204 No Content`. Batch requests (JSON arrays of
request objects) return a JSON array of replies, `[]` for an empty batch, or `204 No Content` when
every item in the batch is a JSON-RPC 2.0 notification. For single requests, JSON-RPC 2.0 errors
return HTTP `200` with an `error` object. JSON-RPC 1.0 errors use legacy HTTP status codes
(`400` for invalid requests, `404` for unknown methods, and `500` for other RPC errors).

Missing or invalid credentials return `401` regardless of body length. Request bodies are capped at
1 MiB, so that the largest standard transaction fits in hex, or at 9,048,576 bytes for a single
`submitblock`, `generateblock`, or `getblocktemplate` (block proposal) request, so that a block of maximum weight fits in hex. A longer
body gets `413`. A body has a `Content-Length` or, in HTTP/1.1,
`Transfer-Encoding: chunked`. A chunked body has at most 65,536 chunks, chunk size lines of at most 256 bytes
and trailers of at most 4 KiB, and elo ignores its chunk extensions and trailers. A malformed chunk, or a request
with both headers, gets `400`, and another transfer coding gets `501`. Batches exceeding 4,096 requests or 16 MiB of serialized replies
return HTTP `400`. Each request/response exchange times out after 30 s, except while a
[wait request](#waiting-for-blocks) (`wait*`) waits, [`gettxoutsetinfo`, `dumptxoutset`, `dumpswiftsynchints`, or `loadtxoutset`](#unspent-outputs) runs, or
`getblocktemplate` waits on `longpollid`. Call `help "<command>"`
for argument types, defaults, parameter aliases, and return schemas.

An HTTP/1.1 connection stays open after its reply for the next request, up to 128 requests, unless the
client sends `Connection: close`. elo closes it after an error status, after a
[wait request](#waiting-for-blocks), or when it is idle for 30 s.

elo serves at most 32 RPC connections at a time, apart from the
[wait requests](#waiting-for-blocks). At the limit, a new connection takes the place of the oldest idle
one, which has its last reply and has sent no other request. This is not a failure, so elo does not log or
count it. When no connection is idle, the new one gets `503 Service Unavailable`, and the requests in
progress continue. Send the request again later.

| Category | Synopsis | Summary |
| --- | --- | --- |
| `Blockchain` | `dumpswiftsynchints "path"` | Writes SwiftSync hints for the connected tip to a new file inside --datadir; never overwrites existing files. Requires --datadir. Not available in a batch. |
| `Blockchain` | `dumptxoutset "path" ( "type" options )` | Writes the serialized UTXO set to a new file inside --datadir for use with loadtxoutset; never overwrites existing files. Requires --datadir. Not available in a batch. |
| `Blockchain` | `getbestblockhash` | Returns the hash of the best (tip) block in the most-work fully-validated chain. |
| `Blockchain` | `getblock "blockhash" ( verbosity )` | Returns a connected block as hex (verbosity 0) or a JSON object with the transaction ids (verbosity 1), the transactions and their fees (verbosity 2), or also the outputs that they spend (verbosity 3). Blocks other than genesis require --datadir. |
| `Blockchain` | `getblockchaininfo` | Returns an object containing various state info regarding blockchain processing. |
| `Blockchain` | `getblockcount` | Returns the height of the most-work fully-validated chain. |
| `Blockchain` | `getblockfilter "blockhash" ( "filtertype" )` | Retrieve a BIP 157 content filter for a particular block. Requires --blockfilterindex. |
| `Blockchain` | `getblockfrompeer "blockhash" peer_id` | Attempt to fetch block from a given peer. |
| `Blockchain` | `getblockhash height` | Returns hash of block in best-block-chain at height provided. |
| `Blockchain` | `getblockheader "blockhash" ( verbose )` | If verbose is false, returns serialized hex-encoded data for blockheader 'hash'. If verbose is true, returns a JSON object with information about blockheader 'hash'. |
| `Blockchain` | `getblockstats hash_or_height ( ["stats",...] )` | Compute per block statistics for a given window. All amounts are in satoshis. Non-header fields on blocks other than genesis require --datadir; fee and UTXO-size fields fail if undo data exceeds 4 MiB. |
| `Blockchain` | `getchainstates` | Returns information about active chainstates. |
| `Blockchain` | `getchaintips` | Return information about all known tips in the block tree. |
| `Blockchain` | `getchaintxstats ( nblocks "blockhash" )` | Compute statistics about the total number and rate of transactions in the chain. |
| `Blockchain` | `getdeploymentinfo ( "blockhash" )` | Returns an object containing various state info regarding deployments of consensus changes. |
| `Blockchain` | `getdescriptoractivity ( ["blockhash",...] [scanobjects,...] include_mempool )` | Get spend and receive activity for descriptors in specified blocks and the mempool. --blockfilterindex is optional. |
| `Blockchain` | `getdifficulty` | Returns the proof-of-work difficulty as a multiple of the minimum difficulty. |
| `Blockchain` | `getindexinfo ( "index_name" )` | Returns the status of one or all available indices currently running in the node. |
| `Blockchain` | `getmempoolancestors "txid" ( verbose )` | Returns all in-mempool ancestors of a transaction. |
| `Blockchain` | `getmempoolcluster "txid"` | Returns the cluster of a transaction in the mempool, split into mining-order chunks. |
| `Blockchain` | `getmempooldescendants "txid" ( verbose )` | Returns all in-mempool descendants of a transaction. |
| `Blockchain` | `getmempoolentry "txid"` | Returns the mempool data of one transaction. |
| `Blockchain` | `getmempoolfeeratediagram` | Returns the cumulative weight and fee points of the mempool chunks in mining order. |
| `Blockchain` | `getmempoolinfo` | Returns the state of the transaction mempool. |
| `Blockchain` | `getorphantxs ( verbosity )` | Returns transactions waiting in the orphanage for missing parents. |
| `Blockchain` | `getrawmempool ( verbose mempool_sequence )` | Returns the transactions in the mempool, the best fee rate first. |
| `Blockchain` | `gettxout "txid" n ( include_mempool )` | Returns details about an unspent transaction output, or null when it is spent or unknown. |
| `Blockchain` | `gettxoutproof ["txid",...] ( "blockhash" )` | Returns a hex-encoded proof that "txid" was included in a block. Omitting blockhash requires --txindex. |
| `Blockchain` | `gettxoutsetinfo ( "hash_type" hash_or_height use_index )` | Returns statistics about the set of unspent transaction outputs. It reads the full set, which can take minutes. Not available in a batch. |
| `Blockchain` | `gettxspendingprevout [{"txid":"hex","vout":n},...]` | Returns the mempool transaction, if any, that spends each given output. |
| `Blockchain` | `getutreexoroots ( height )` | Returns the Utreexo forest block height, block hash, total leaf count, and roots ordered from largest subtree (highest row / most significant set bit of num_leaves) to smallest subtree (lowest row / least significant set bit of num_leaves). Empty subtree roots are encoded as 64 zero hex characters. Requires --utreexobridge. |
| `Blockchain` | `importmempool "filepath" ( options )` | Imports a mempool file from inside --datadir into the live mempool. Requires --datadir and a node that has completed initial block download. |
| `Blockchain` | `invalidateblock "blockhash"` | Permanently marks a block as invalid, as if it violated a consensus rule. |
| `Blockchain` | `loadtxoutset "path"` | Loads a serialized UTXO snapshot from a file inside --datadir and starts background validation from genesis. Requires --datadir. Not available in a batch. |
| `Blockchain` | `preciousblock "blockhash"` | Treats a block as if it were received before others with the same work. |
| `Blockchain` | `pruneblockchain height` | Deletes block and undo files up to a specified height or timestamp. |
| `Blockchain` | `reconsiderblock "blockhash"` | Removes invalidity status of a block, its ancestors and its descendants, reconsider them for activation. |
| `Blockchain` | `savemempool` | Dumps the mempool to disk under --datadir. Requires --datadir. |
| `Blockchain` | `scanblocks "action" ( [scanobjects,...] start_height stop_height "filtertype" options )` | Return candidate block hashes for descriptors (requires --blockfilterindex). For OP_RETURN outputs, use getdescriptoractivity. Not available in a batch. |
| `Blockchain` | `scantxoutset "action" ( [scanobjects,...] )` | Scans the unspent transaction output set for entries that match certain output descriptors. Not available in a batch. |
| `Blockchain` | `verifychain ( checklevel nblocks )` | Verifies blockchain database. |
| `Blockchain` | `verifytxoutproof "proof"` | Verifies that a proof points to a transaction in a block, returning the transaction it commits to and throwing an RPC error if the block is not in our best chain. |
| `Blockchain` | `waitforblock "blockhash" ( timeout )` | Waits until a block is in the best chain, and returns the best block. Returns the current best block on timeout or shutdown. Not available in a batch. |
| `Blockchain` | `waitforblockheight height ( timeout )` | Waits until the best chain has at least a height, and returns the best block. Returns the current best block on timeout or shutdown. Not available in a batch. |
| `Blockchain` | `waitfornewblock ( timeout "current_tip" )` | Waits until the best block changes, and returns it. Returns the current best block on timeout or shutdown. Not available in a batch. |
| `Control` | `getmemoryinfo ( "mode" )` | Returns an object containing information about memory usage. |
| `Control` | `getrpcinfo` | Returns details of the RPC server. |
| `Control` | `help ( "command" )` | List all commands, or get help for a specified command. |
| `Control` | `logging ( ["include_category",...] ["exclude_category",...] )` | Gets and sets the logging configuration. |
| `Control` | `stop` | Request a graceful shutdown of elo. |
| `Control` | `uptime` | Returns the total uptime of the server in seconds. |
| `Generating` | `generateblock "output" ["rawtx",...] ( submit )` | Mine a block with the given raw transactions, in order. The coinbase takes the subsidy and the fees. Regtest only. |
| `Generating` | `generatetoaddress nblocks "address" ( maxtries )` | Mine blocks and connect them, with each coinbase paid to an address. Regtest only. |
| `Generating` | `generatetodescriptor num_blocks "descriptor" ( maxtries )` | Mine blocks and connect them, with each coinbase paid to an output descriptor. Regtest only. |
| `Mining` | `getblocktemplate ( "template_request" )` | Returns data needed to construct a block to work on, or validates a block proposal when mode is "proposal". Requests with longpollid are not available in a batch. |
| `Mining` | `getmininginfo` | Returns a json object containing mining-related information. |
| `Mining` | `getnetworkhashps ( nblocks height )` | Returns the estimated network hashes per second based on the last n blocks. |
| `Mining` | `getprioritisedtransactions` | Returns a map of all user-created (see prioritisetransaction) fee deltas by txid, and whether the tx is present in mempool. |
| `Mining` | `prioritisetransaction "txid" ( dummy ) fee_delta` | Accepts the transaction into mined blocks at a higher (or lower) priority. |
| `Mining` | `submitblock "hexdata" ( "dummy" )` | Check a serialized block and connect it when it extends the best chain, or starts a chain with more work. |
| `Mining` | `submitheader "hexdata"` | Decode the given hexdata as a header and submit it as a candidate chain tip if valid. Throws when the header is invalid. |
| `Network` | `addnode "node" "command" ( v2transport )` | Adds a manual peer, removes one, or dials a peer once. At most 8 manual peers exist at a time, with those of --peer, --connect and onetry. |
| `Network` | `clearbanned` | Lifts all bans and forgets all discouraged addresses. |
| `Network` | `disconnectnode ( "address" nodeid )` | Disconnects a peer at once. Give either its address or its nodeid. |
| `Network` | `getaddednodeinfo ( "node" )` | Returns the manual peers from addnode, --peer and --connect. A onetry peer is not in the list. |
| `Network` | `getaddrmaninfo` | Provides information about the node's address manager by returning the number of addresses in the `new` and `tried` tables and their sum for all networks. |
| `Network` | `getconnectioncount` | Returns the number of connections to other nodes. |
| `Network` | `getnettotals` | Returns information about network traffic, including bytes in, bytes out, and current time. |
| `Network` | `getnetworkinfo` | Returns an object containing various state info regarding P2P networking. |
| `Network` | `getnodeaddresses ( count "network" )` | Return known addresses, after filtering for quality and recency. These can potentially be used to find new peers in the network. |
| `Network` | `getpeerinfo` | Returns data about each connected network peer as a JSON array of objects. |
| `Network` | `listbanned` | Returns the bans of setban. The addresses that elo discourages for misbehavior are not in the list. |
| `Network` | `ping` | Requests that a ping be sent to all other nodes, to measure ping time. |
| `Network` | `setban "subnet" "command" ( bantime absolute )` | Bans an address or a subnet, or lifts the ban. A ban disconnects the peers in the subnet and stops all dials to it. With --datadir, bans persist in banlist.json across restarts. |
| `Network` | `setnetworkactive state` | Disable/enable all p2p network activity. |
| `Rawtransactions` | `analyzepsbt "psbt"` | Analyzes and provides information about the current status of a PSBT and its inputs, including Taproot key-path and standard Tapscript script-path spends. |
| `Rawtransactions` | `combinepsbt ["psbt",...]` | Combine multiple partially signed Bitcoin transactions into one transaction. |
| `Rawtransactions` | `combinerawtransaction ["hexstring",...]` | Combine multiple partially signed transactions into one transaction. |
| `Rawtransactions` | `converttopsbt "hexstring" ( permitsigdata iswitness )` | Converts a network serialized transaction to a PSBT. |
| `Rawtransactions` | `createpsbt [{"txid":"hex","vout":n,"sequence":n},...] [{"address":amount},{"data":"hex"},...] ( locktime replaceable version )` | Creates a transaction in the Partially Signed Transaction format. |
| `Rawtransactions` | `createrawtransaction [{"txid":"hex","vout":n,"sequence":n},...] [{"address":amount},{"data":"hex"},...] ( locktime replaceable version )` | Create a transaction spending the given inputs and creating new outputs. |
| `Rawtransactions` | `decodepsbt "psbt"` | Return a JSON object representing the serialized, base64-encoded partially signed Bitcoin transaction. |
| `Rawtransactions` | `decoderawtransaction "hexstring" ( iswitness )` | Return a JSON object representing the serialized, hex-encoded transaction. |
| `Rawtransactions` | `decodescript "hexstring"` | Decode a hex-encoded script. |
| `Rawtransactions` | `descriptorprocesspsbt "psbt" ["",{"desc":"str","range":n or [n,n]},...] ( "sighashtype" bip32derivs finalize )` | Update a PSBT from descriptors, the UTXO set and the mempool. Sign legacy, SegWit and Taproot inputs with the supplied keys and optionally finalize them. |
| `Rawtransactions` | `finalizepsbt "psbt" ( extract )` | Finalize the inputs of a PSBT, supporting legacy, SegWit v0, Taproot key-path, and standard Tapscript script-path spends. If the transaction is fully signed, it will produce a network serialized transaction which can be broadcast with sendrawtransaction. |
| `Rawtransactions` | `getrawtransaction "txid" ( verbosity "blockhash" )` | Return the raw transaction data as hex (verbosity 0), a JSON object (verbosity 1), or a JSON object with fee and prevout details (verbosity 2). A confirmed transaction requires --txindex or blockhash. |
| `Rawtransactions` | `joinpsbts ["psbt",...]` | Joins multiple distinct PSBTs with different inputs and outputs into one PSBT with inputs and outputs from all of the PSBTs. |
| `Rawtransactions` | `sendrawtransaction "hexstring" ( maxfeerate maxburnamount )` | Submits a raw transaction to the mempool and announces it to the peers that relay transactions. |
| `Rawtransactions` | `signrawtransactionwithkey "hexstring" ["privatekey",...] ( [{"txid":"hex","vout":n,"scriptPubKey":"hex","redeemScript":"hex","witnessScript":"hex","amount":amount},...] "sighashtype" )` | Sign inputs for raw transaction (serialized, hex-encoded). |
| `Rawtransactions` | `submitpackage ["rawtx",...] ( maxfeerate maxburnamount )` | Submits a package of raw transactions to the mempool and announces accepted transactions to peers. |
| `Rawtransactions` | `testmempoolaccept ["rawtx",...] ( maxfeerate )` | Returns whether the mempool would accept the raw transactions. The mempool does not change. |
| `Rawtransactions` | `utxoupdatepsbt "psbt" ( ["",{"desc":"str","range":n or [n,n]},...] )` | Updates PSBT inputs and outputs with data from output descriptors, the UTXO set, and the mempool. Legacy inputs use the mempool when unconfirmed, or --txindex or stored blocks when confirmed; pruned blocks cannot populate non_witness_utxo. |
| `Util` | `createmultisig nrequired ["key",...] ( "address_type" )` | Creates a multi-signature address with n signature of m keys required. |
| `Util` | `deriveaddresses "descriptor" ( range )` | Derives one or more addresses corresponding to an output descriptor. |
| `Util` | `estimatesmartfee conf_target ( "estimate_mode" )` | Estimates the fee rate that a transaction needs to begin confirmation within conf_target blocks. |
| `Util` | `getdescriptorinfo "descriptor"` | Analyses a descriptor. |
| `Util` | `signmessagewithprivkey "privkey" "message"` | Sign a message with the private key of an address. |
| `Util` | `validateaddress "address"` | Return information about the given bitcoin address. |
| `Util` | `verifymessage "address" "signature" "message"` | Verify a signed message. |
| `Zmq` | `getzmqnotifications` | Returns information about the active ZeroMQ notifications. |

On signet, `getblockchaininfo` has `signet_challenge`, the block challenge in hex. Other networks
do not have this field.

`getindexinfo` accepts `txindex`, `basic block filter index`, or `electrumindex`. An empty name returns all
enabled indexes. The transaction index reports the lower of its `txpos` and `txid` heights.
During a reorganization, an index whose tip has left the active chain reports height 0
and `synced: false` until it rewinds to an active block.

`getutreexoroots` requires `--utreexobridge` (returning error `-1` when disabled or when the
bridge consumer has stopped). It returns `height`, `blockhash` (display byte order), `num_leaves`
(total leaves ever added to the forest), and `roots` (32-byte SHA-512/256 hashes in forward byte
order, ordered from largest subtree / highest row / most significant set bit of `num_leaves` down
to smallest subtree / lowest row / least significant set bit of `num_leaves`; empty subtree roots
are encoded as 64 zero hex characters). When `height` is provided, elo serves it from the forest's
288-block undo history (or from the current tip if equal), and refuses heights above the forest
tip or older than the retained undo history with error `-8`.

`getrawtransaction` looks in the mempool first, and then in the transaction index. It excludes
the genesis coinbase. With a block hash, it searches only the specified connected block, even when
`--txindex` is disabled. For verbosity 0 and 1, when the transaction index covers that block, elo
reads only the transaction. If not, it reads the full block. Verbose results include
`in_active_chain` only when a block hash was supplied.

With verbosity 2, `getrawtransaction` adds the `fee`, the `prevout` of each input, and the `asm`,
`desc` and `address` of the scripts. A coinbase transaction has no `fee` and no `prevout`. For a
confirmed transaction, elo reads the undo data of the block, and the 4 MiB limit of `getblock`
below applies. For a mempool transaction, elo reads the mempool and the UTXO set, and an output of
another mempool transaction has `height` 0. Bitcoin Core adds no `fee` and no `prevout` to a
mempool transaction. During a chain reorganization, an output that a mempool transaction spends
can be absent until elo connects the new blocks. The request then gets error `-32603`. Send it
again later. Another verbosity gets error `-8`.

`getblock` with verbosity 2 or 3 also reads the undo data of the block, for the fees and for the
outputs that its inputs spend. The scripts of these outputs can be much larger than the block. If
the undo data of a block is more than 4 MiB, both get error `-1`, which Bitcoin Core does not do.
Blocks that spend only standard outputs stay below the limit, and verbosity 0 and 1 always serve
the block. Another verbosity gets error `-8`. The coinbase transaction has no `fee` and no
`prevout`.

`getblockstats` computes per-block statistics on demand and only reads the data required by the
selected `stats`. Header-only fields (`blockhash`, `height`, `mediantime`, `subsidy`, `time`) are
served from connected chain headers without `--datadir` or unpruned block files. Other fields on
blocks other than genesis require `--datadir` and unpruned block data. Fee and UTXO-size fields
also read undo data, where the same 4 MiB undo data limit applies (returning error `-1`, which
Bitcoin Core does not do).

In `getchainstates`, `coins_tip_cache_bytes` estimates the bytes currently held in each chainstate's
UTXO nursery. elo also reports this value as `coins_db_cache_bytes` for compatibility. Adding the
two fields would count the same memory twice. Use `bestblockhash` for the tip hash.

In `getnetworkinfo`, `version` is always `230000`, the number of Bitcoin Core 23.0.0, because clients
such as Core Lightning stop when the number is lower. `subversion` has the version of elo.
`localaddresses` has the addresses from `--externalip` (score `4`), the address of the onion service while Tor
serves it (score `3`), and the address of each P2P listener (score `1`) but the onion listener. elo advertises only
those that are routable. In `getpeerinfo`, `network` is `onion` for each peer that comes in through the onion
listener.

### Waiting for blocks

```sh
bitcoin-cli -datadir=/path/to/datadir -rpcclienttimeout=0 waitfornewblock 0 "<current tip>"
```

`waitfornewblock`, `waitforblock` and `waitforblockheight` keep the request open until the best block
matches, and then return `hash` and `height` of the best block. `timeout` is in milliseconds, and 0
waits with no time limit. When the time is up, or elo stops, the reply has the current best block, so
compare it with the block you wait for.

Give `waitfornewblock` the `current_tip` from the last reply. Without it, elo compares with the best
block at the time of the request, and a block that connects between two requests goes unseen.
A reorganization is also a change of the best block: the reply comes when the new branch has
more work than the old one, not while elo disconnects blocks. `waitforblock` returns when the block is anywhere
in the best chain, while Bitcoin Core returns only while that block is the tip.

At most 16 requests wait at a time — covering `wait*` (`waitfornewblock`, `waitforblock`, `waitforblockheight`), `gettxoutsetinfo`, `dumptxoutset`, `dumpswiftsynchints`, `loadtxoutset`, and `getblocktemplate` with `longpollid` — apart from the 32 connections that serve other requests. One more
gets error `-1`. elo closes the connection after a request that waited, and ends the wait when the
client closes its side of the connection. It also closes the connection when the client keeps sending
data during the wait. A wait method in a batch gets error `-32600`.

### Unspent outputs

```sh
bitcoin-cli -datadir=/path/to/datadir gettxout "<txid>" 0
bitcoin-cli -datadir=/path/to/datadir -rpcclienttimeout=0 gettxoutsetinfo none
```

`gettxout` returns `null` for an output that is spent or unknown. By default it also reads the
mempool: an output that a mempool transaction spends gives `null`, and an output that a mempool
transaction makes has 0 `confirmations`. Set `include_mempool` to `false` to read only the chain.

`gettxoutsetinfo` reads the full set at one block, while elo continues to connect blocks. The
`hash_type` is `hash_serialized_3` (the default) or `none`, which is faster. elo has no `muhash` and
no coinstatsindex, so `muhash` and `hash_or_height` give error `-8`, and `use_index` has no effect.
The reply has no `disk_size`.

elo makes one scan at a time, and the next request waits for it. A scan uses one of the 16 slots for
[wait requests](#waiting-for-blocks), has no time limit, and stops when the client closes its side of
the connection or elo stops. A `gettxoutsetinfo` in a batch gets error `-32600`. During the initial sync, elo can
write over the part of the set that a scan reads. elo then starts the scan again one time, and a second
failure gives error `-32603`. Send the request again when the sync is complete.

`dumptxoutset` and `loadtxoutset` write and load AssumeUTXO snapshots. Both require `--datadir` and
confine snapshot files inside the node data directory: relative paths resolve under `--datadir`, and
absolute paths must lie inside `--datadir`. Both reject `..` path traversal, symlinks (and parent
paths escaping `--datadir`), directories, trailing `/`, empty paths, and NUL bytes. Like
`gettxoutsetinfo`, both use one of the 16 slots in the [wait pool](#waiting-for-blocks), are exempt
from the 30 s exchange timeout, and are not available in a batch (returning error `-32600`).

`dumpswiftsynchints` writes a SwiftSync hints file for the connected tip to a new file inside
`--datadir`, following the same path confinement, symlink rejection, atomic `0600` temporary file
and non-overwriting install, `--datadir` requirement, [wait pool](#waiting-for-blocks) slot,
timeout exemption, and batch exclusion (`-32600`) rules as `dumptxoutset`. It scans a stable view of
the UTXO set and block metadata without holding up block connection, builds the spentness bitset on
demand without per-block tracking while the node runs, and streams each block record directly to
disk. Memory is bounded by the spentness bitset (sparse 4 KiB pages of 32,768 bits each, at most
one bit per output ever created for pages containing unspent outputs) plus a fixed streaming
scratch budget of at most 2 MiB (64 KiB write buffer, one 4 KiB `block_meta` sector, and one
block's unspent offsets and encoded Elias-Fano record). If compaction or a reorganization modifies
the underlying files during the scan, elo retries once and returns error `-32603` on a second
conflict. Snapshot-backed chains loaded via `loadtxoutset` are refused with error `-1` while
background validation is incomplete (or when per-block output ranges from genesis are unavailable).

`dumpswiftsynchints` returns a JSON object with `path` (canonical output path), `height` (connected
tip height), `blockhash` (tip block hash in display byte order), `unspent_outputs` (count of
unspent outputs marked in the file), `bytes_written` (total file size in bytes), and `sha256`
(SHA-256 digest of the file in forward lowercase hex, matching `sha256sum`).

The SwiftSync hints file format written by `dumpswiftsynchints` (version `1`) has a 13-byte header
followed by `stop_height` consecutive per-block records with no trailing bytes (legacy version `0`
omits `network_magic` for a 9-byte header and is refused by `--swiftsync`):

- `magic`: 4 ASCII bytes `UTXO` (`55 54 58 4f`).
- `version`: 1 byte (`u8`), `1` (or `0` for legacy network-less files).
- `network_magic`: 4 bytes (`[u8; 4]`, version `1` only), matching the P2P network magic of the
  chain.
- `stop_height`: 4 bytes (`u32` little-endian), `0..=2,000,000`, equal to the connected tip height
  (`0` for genesis only, which has 0 block records and a 13-byte file in version `1`).
- `blocks[1..=stop_height]`: one Elias-Fano record per block in ascending height order. Each record
  encodes the sorted 0-based indices of outputs created in that block (across all transactions in
  block order, including coinbase and unspendable outputs) that remain unspent at `stop_height`:
  - `count`: Bitcoin `CompactSize` (`0..=131,072`). When `count == 0`, the record is a single `0x00`
    byte.
  - When `count > 0`: `max_value` (`CompactSize`), followed by `low_bits` and `high_bits` packed
    LSB-first with zero trailing padding bits. With
    `low_width = 0` when `(max_value + 1) / count <= 1` and
    `min(floor(log2((max_value + 1) / count)), 63)` otherwise, `low_bits` stores `count * low_width`
    bits (`ceil(count * low_width / 8)` bytes) of `value & ((1 << low_width) - 1)` for each entry,
    and `high_bits` stores `count + (max_value >> low_width)` bits
    (`ceil((count + (max_value >> low_width)) / 8)` bytes) with bit `index + (value >> low_width)`
    set to `1` for each entry `0 <= index < count`.

### Peer control

```sh
bitcoin-cli -datadir=/path/to/datadir addnode 203.0.113.7:8333 add
bitcoin-cli -datadir=/path/to/datadir setban 203.0.113.0/24 add 3600
```

`addnode` changes the list of manual peers while elo runs. `add` keeps a peer, `onetry` dials it one
time, and `remove` takes it off the list but leaves an open connection as it is. `--peer` and
`--connect` peers are in the same list, so `getaddednodeinfo` shows them and `remove` removes them.
The list has 8 slots, and a `onetry` peer or a removed peer uses one until its connection ends. With
no free slot, the reply is error `-34`. `getaddednodeinfo` always shows the port. A standalone
`elo regtest` also takes peers from `addnode`. Once this list changes, a handshake that fails for the only
`--connect` peer no longer stops elo.

`disconnectnode` closes the connection before it replies. elo then dials the next peer. It dials a
manual peer again after 5 s, so use `addnode` with `remove` first to keep it away.

`setban` takes an IPv4 or IPv6 address, a subnet such as `203.0.113.0/24` or
`203.0.113.0/255.255.255.0`, or an onion address. A ban lasts 24 h unless `bantime` says otherwise.
It disconnects the peers in the subnet and stops the dials to it, also to manual peers, which
Bitcoin Core still dials. elo cannot see the address behind a name that a SOCKS5 proxy looks up, so
such a peer gets no ban. The list holds up to 1,024 bans; with `--datadir`, elo persists them in
`<path>/<network>/banlist.json` across restarts, and without `--datadir` a restart clears them.

`setban` with `remove` also ends the [discouragement](#protocol) of each address in the subnet, and
`clearbanned` ends all of it. `listbanned` shows only the bans. These errors are different from
Bitcoin Core: an unknown `command` gives `-8`, a node address that elo cannot read gives `-30`, and
`onetry` of a banned address gives `-8`.

### Transactions

`sendrawtransaction` returns the transaction id, also when the transaction is already in the
mempool. It refuses a fee rate above `maxfeerate` (0.10 BTC/kvB by default, 0 for no limit) and an
unspendable output with more than `maxburnamount` BTC (0 by default) with error `-25`. For the fee
rate, the error gives the actual and the maximum rate. `sendrawtransaction` and `testmempoolaccept`
compare `maxfeerate` with the base fee. `submitpackage` compares it with the modified fee, which
includes the delta of `prioritisetransaction`. A rule of the mempool gives error `-26` with
the reason of Bitcoin Core. A fee that is too low adds the numbers in satoshis, such as
`min relay fee not met, 0 < 11`, or `insufficient fee, 2001 < 2000 + 11` for a replacement. TRUC
and ephemeral dust rejections also add diagnostic details after the reason, such as the offending
version, virtual size, or outpoint. elo does not add the text that Bitcoin Core adds to other
reasons. A transaction with a spent or unknown input gives error `-25`, and a confirmed one gives
`-27`.

`testmempoolaccept` takes up to 25 transactions, parents first. It gives `allowed`, `txid`, `wtxid`,
`vsize` and `fees`, or a `reject-reason`, and never changes the mempool. `reject-details` is the
reason with the same details as in the error `-26`. A transaction with a spent or unknown input has no
`reject-details`. Above `maxfeerate`, elo gives the two rates there, where Bitcoin Core gives
nothing. After the first refusal, the later results have only their ids. Each transaction must meet
the mempool and relay minimum fees on its own. A zero-fee parent with dust gets `min relay fee not met`
even when its child spends the dust and pays for both. If eviction has raised the mempool minimum,
the reason is `mempool min fee not met`. `submitpackage` can accept the pair using their combined fee.

`getrawmempool` supports `mempool_sequence` when `verbose` is `false`, returning `{"txids": [...], "mempool_sequence": n}` so ZMQ `sequence` subscribers can reconcile snapshots; setting both `verbose` and `mempool_sequence` to `true` returns error `-8`. `savemempool` writes elo's checksummed `ELOMEMP1` `mempool.dat` under `--datadir` and returns `{"filename": "..."}`. `importmempool` loads an `ELOMEMP1` mempool file confined to `--datadir` with `use_current_time`, `apply_unbroadcast_set`, and `broadcast_transactions` options. During initial block download it returns error `-10` on all networks, including regtest. It rejects `apply_fee_delta_priority: true` and unknown or duplicate option keys with error `-8`. `getmempoolancestors`, `getmempooldescendants`
and `getmempoolcluster` return error `-5` when the transaction is not in the mempool, and
`getmempoolancestors` and `getmempooldescendants` omit the queried transaction itself.
`getmempoolfeeratediagram` starts at `(0, 0)` with cumulative weight and fee in BTC.
`gettxspendingprevout` takes between 1 and 4,096 outputs and has no `options` parameter.
`estimatesmartfee` learns from the blocks that confirm transactions of the mempool and persists its
statistics to `fee_estimates.dat` across clean restarts. It gives `errors` in place of `feerate`
until it has seen enough confirmations.

`descriptorprocesspsbt` accepts public descriptors for updates and private descriptors for
signing. Use a trusted connection when sending private keys. The default sighash is `DEFAULT`
for Taproot and `ALL` for other inputs. Specify any other sighash explicitly. A conflict with
an input's sighash or existing partial signatures returns error `-22`. Set `bip32derivs` to
`false` to omit new key paths or `finalize` to `false` to keep partial signatures. The response
includes `psbt` and `complete`, plus `hex` when finalization is enabled and all inputs are final.
Expansion is limited to 250,000 scripts and 250,000 keys per request, counting both public
and private keys.

### Mining

```sh
elo --datadir /tmp/elo-regtest --rpc 18445 --txindex regtest
bitcoin-cli -regtest -datadir=/tmp/elo-regtest -rpcport=18445 \
  generatetoaddress 101 bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080
```

`generatetoaddress`, `generatetodescriptor` and `generateblock` work on regtest only. Other
networks return error `-1` and make no block. `generatetoaddress` takes a regtest address: P2WPKH,
P2WSH, P2TR (`bcrt1...`), P2PKH (`m` or `n`) or P2SH (`2`). `generatetodescriptor` takes any
non-ranged output descriptor, with or without a checksum; ranged descriptors return error `-8`.
`generateblock` accepts a non-ranged output descriptor or falls back to a regtest address, also
returning error `-8` for ranged descriptors.

`generatetoaddress` and `generatetodescriptor` make up to 1,000 blocks in one call and try up to
`maxtries` nonces in total (1,000,000 by default, at most 10,000,000). They mine the blocks in
memory and commit them as one branch; when the tries run out, they commit and return the hashes of
the blocks made, and when submission is rejected, they commit no block and return an error.

`generateblock` takes raw transactions in hex or the ids of mempool transactions, in block order.
An id that is not in the mempool returns error `-5`. The coinbase takes the subsidy and the
fees, and commits to the witnesses when a transaction has one. A block that fails a check returns
error `-25` and changes nothing. With `submit` set to `false`, the reply has the block in `hex` and
elo does not connect it.

`submitblock` works on all networks. It returns `null` when the block connects, or the reason of
Bitcoin Core when it does not, such as `duplicate`, `prev-blk-not-found`, `high-hash` or
`bad-cb-amount`. It returns `inconclusive` for a block that passes its checks but does not have more
work than the current chain or waits for a block below it. elo keeps up to 288 such blocks (at most
32 MiB) in memory and changes to their branch when it gets more work. A restart drops them.
`submitblock` also returns `inconclusive`, and does not keep the block, while the chain is below its
minimum work or while blocks from a peer connect. Submit the block again in that case. elo checks the
full branch before it changes the chain, so an invalid block leaves the chain, the UTXO set and the
indexes as they were.

`getblocktemplate` implements BIP 22, BIP 23, BIP 9, and BIP 145 block template assembly. Callers
must pass `{"rules": ["segwit"]}` when SegWit is active, and `{"rules": ["segwit", "signet"]}` on
signet, where the template also has the rule `!signet` and `signet_challenge`, the block challenge in
hex. On non-regtest networks, it returns error `-9` when no peers are connected and error `-10`
during initial block download. On all networks (including regtest), a template request also returns
error `-10` while a chain reorganization is unsettled and waiting for new branch blocks to connect.
With `longpollid` set to the value returned by a previous template, the request uses one of the 16
slots in the [wait pool](#waiting-for-blocks) and waits (exempt from the 30 s exchange timeout)
until the tip or the mempool changes. A request that waits when a reorganization starts can thus get
error `-10`. A `getblocktemplate` template request with `longpollid` in a batch gets error `-32600`.
With `mode` set to `"proposal"` and `data` set to a serialized block in hex, elo checks the block
against consensus rules (excluding proof of work) without connecting it and returns `null` when
valid or a reject reason string otherwise.

`prioritisetransaction` adds a signed satoshi fee delta (stored in a bounded table of up to 4,096
entries) that adjusts transaction priority for block template assembly and updates `fees.modified`
in mempool RPCs. The minimum fee and replacement checks of the mempool also use the modified fee. A
transaction in the mempool that has a dust output gives error `-8`. A delta set before such a
transaction arrives makes the mempool refuse it, unless the delta is zero. `getprioritisedtransactions`
lists all active fee deltas and whether each transaction is currently in the mempool. A block clears
the deltas of confirmed transactions. For each input in order, elo also clears the delta of the
mempool transaction spending the same output and evicts it with its descendants. Transactions
evicted as descendants keep their deltas.

`getmininginfo` returns chain height, difficulty, target, network hash rate, mempool size, next
block target parameters, and warnings. Its `blockmintxfee` field gives the minimum fee rate for
block templates in BTC per kvB (`0.00000001`, or 1 satoshi per 1,000 virtual bytes).
`getblocktemplate` calculates the fee rate of each package from its total modified fees and
adjusted weight, so a child can pay for a parent. Only actual fees count toward the coinbase value.

`getnetworkhashps` estimates network hashes per second over the last `nblocks` blocks (default 120,
or `-1` since the last difficulty adjustment) at `height` (default `-1` for the current tip).

## REST

With `--rest`, elo also answers `GET /rest/...` on the RPC address. The interface is read-only and
off by default. Without the flag, these paths get `404`. The interface follows `bitcoind -rest`
with the exceptions below.

REST needs no credentials: each client that [`--rpc-allowip`](#access-control) allows can read the
chain, and by default these are the clients on loopback. Keep the address on loopback. A web page in
a browser on the same computer can also send requests to it.

```sh
elo --datadir /path/to/datadir --rpc 8332 --rest mainnet
curl http://127.0.0.1:8332/rest/chaininfo.json
```

| Path | Reply |
| --- | --- |
| `/rest/chaininfo.json` | The object of `getblockchaininfo`. JSON only. |
| `/rest/blockhashbyheight/<height>.<bin\|hex\|json>` | The hash of the connected block at a height. |
| `/rest/headers/<hash>.<bin\|hex\|json>?count=<count>` | Up to `count` headers of connected blocks, from `<hash>` up. `count` is 1 to 2,000, 5 by default. An unknown hash gives an empty reply. |
| `/rest/headers/<count>/<hash>.<bin\|hex\|json>` | The same, with the count in the path. |
| `/rest/block/<hash>.<bin\|hex\|json>` | A block. The JSON has each transaction with its fee and the outputs that it spends. |
| `/rest/block/notxdetails/<hash>.<bin\|hex\|json>` | A block. The JSON has only the transaction ids. |
| `/rest/blockpart/<hash>.<bin\|hex>?offset=<offset>&size=<size>` | `size` bytes of a serialized block, from byte `offset`. |
| `/rest/tx/<txid>.<bin\|hex\|json>` | A mempool transaction, or a confirmed transaction when `--txindex` is enabled. |
| `/rest/mempool/info.json` | The object of `getmempoolinfo`. JSON only. |
| `/rest/mempool/contents.json` | Mempool transactions, with optional `verbose` (default `true`) and `mempool_sequence` (default `false`) query parameters. JSON only. |
| `/rest/getutxos/[checkmempool/]<txid>-<n>[/<txid>-<n>...].<bin\|hex\|json>` | Up to 15 outpoints checked against the current UTXO set, optionally including the mempool. |
| `/rest/blockfilter/<filtertype>/<hash>.<bin\|hex\|json>` | The BIP 157 `basic` block filter for `<hash>`. Requires `--blockfilterindex`. |
| `/rest/blockfilterheaders/<filtertype>/<hash>.<bin\|hex\|json>?count=<count>` | Up to `count` BIP 157 `basic` filter headers of connected blocks, from `<hash>` up. `count` is 1 to 2,000, 5 by default. Requires `--blockfilterindex`. |
| `/rest/blockfilterheaders/<filtertype>/<count>/<hash>.<bin\|hex\|json>` | The same, with the count in the path. |
| `/rest/spenttxouts/<hash>.<bin\|hex\|json>` | Per-transaction lists of outputs spent in `<hash>`, starting with an empty list for the coinbase (`CTxOut` lists in `.bin` and `.hex`, `prevout` objects in `.json`). |

`.bin` is `application/octet-stream`, `.hex` is `text/plain` and `.json` is `application/json`. A
binary hash has the byte order of the P2P protocol, the reverse of the order in hex. Errors are
`text/plain`: `400` for a malformed hash, height, count, offset, size, outpoint, filter type,
query parameter, mempool subpath or disabled block filter index, `404` for a missing block,
transaction, filter or unknown format, and `500` for an internal error. Another method gets `405` with
`Allow: GET`. Blocks other than genesis require `--datadir`.

Temporary failures get `503 Service Unavailable` with `Retry-After: 1`. Wait at least one second
before retrying the request. This can happen when the chain service is unavailable, a storage
commit blocks a read, or an index changes during both read attempts. Corruption and I/O errors
get `500` without a retry hint.

The JSON of `/rest/block/` and all formats of `/rest/spenttxouts/` read the scripts of the outputs
that the block spends, and these scripts can be much larger than the block. If the undo data of a
block is more than 4 MiB, these paths get `500`, which Bitcoin Core does not do. Blocks that spend
only standard outputs stay below the limit. The other paths and formats still serve such a block.

Raw blocks, block parts, block filters in all formats and spent outputs in all formats have
`Cache-Control: public, immutable, max-age=86400`. All other replies have `Cache-Control: no-store`,
because a new block, mempool change or reorganization can change them. This includes `/rest/tx/` in
all formats and the JSON of a block, which has its confirmations and the next block.

elo does not have the remaining REST path of Bitcoin Core: `deploymentinfo`.

## Electrum

With `--electrum [<ip>:]<port>`, `--electrum-tls [<ip>:]<port>`, `--electrum-ws [<ip>:]<port>`, and/or `--electrum-wss [<ip>:]<port>`, elo serves the Electrum protocol versions `1.4` through `1.7` over plain TCP, native TLS (TLS 1.2 and TLS 1.3), cleartext WebSocket (`ws`, RFC 6455), and/or encrypted WebSocket (`wss`, RFC 6455 over TLS 1.2 and TLS 1.3). TCP and TLS use newline-delimited JSON-RPC 2.0, while WebSocket (`ws` and `wss`) frames each JSON-RPC request, response, and subscription notification as a single RFC 6455 text message without a trailing newline (supporting fragmented client text frames, `Ping`/`Pong`, and `Close` handshakes, and rejecting unmasked, binary, reserved-bit, or oversized frames). A port alone or `localhost:<port>` binds
`127.0.0.1:<port>` without a DNS lookup. Before it dials, elo logs `electrum`, `electrum_tls`, `electrum_ws`, and/or `electrum_wss` lines for the bound `address`es (with `electrum_exposed` on non-loopback cleartext `--electrum` or `--electrum-ws` binds).

Electrum accepts WebSocket upgrades on paths beginning with `/`. When it rejects an HTTP
handshake, it sends a short `text/plain; charset=utf-8` explanation with its byte length.
For `HEAD`, it omits both the body and `Content-Length`.

- `400 Bad Request` indicates a malformed request, missing `Host`, or invalid or incomplete upgrade.
- `405 Method Not Allowed` includes `Allow: GET` for HTTP/1.1 methods other than `GET`.
- `426 Upgrade Required` indicates a plain HTTP/1.1 `GET` or an unsupported WebSocket version.
  The response includes `Upgrade: websocket`, `Connection: Upgrade, close`, and `Sec-WebSocket-Version: 13`.
- `431 Request Header Fields Too Large` means the request head exceeded `8192` bytes
  before the final `\r\n\r\n`.

Server-initiated WebSocket `Close` frames carry a UTF-8 reason of at most 123 bytes.
Code `1001` distinguishes shutdown from idle timeouts (30 seconds without subscriptions
or 600 seconds with subscriptions). If a frame is partly sent, elo skips this close frame.
Protocol errors use `1002`, binary frames use `1003`, invalid UTF-8 uses `1007`, and
oversized messages use `1009` with the `1048576` byte limit in the reason. For a valid
client `Close`, elo sends the client's code (or `1000` if absent) with an empty reason.

All Electrum listeners require `--electrumindex`, which in turn requires `--txindex`
and `--datadir` (and cannot be combined with `--prune`). `--electrum-tls` requires both
`--electrum-tls-cert <path>` and `--electrum-tls-key <path>`, and `--electrum-wss` requires both
`--electrum-wss-cert <path>` and `--electrum-wss-key <path>` (allowing a dedicated CA-signed
browser certificate for `wss`), which elo loads and validates at startup before opening the
listeners. All enabled Electrum listeners can run side by side under one shared 64-connection cap
and graceful shutdown drain.

elo does not check the `Origin` header of a WebSocket handshake, and browsers do not apply the
same-origin policy to WebSockets. So a web page that you open may be able to use a `ws` or `wss`
listener that your browser can reach, also one on `127.0.0.1`: it can read chain and mempool data,
broadcast transactions, and use up the shared connections. Put a reverse proxy that checks `Origin`
in front of the listener if you must limit which sites can use it.

To generate a self-signed PEM certificate and private key for LAN or private remote wallet access
(Electrum wallets pin self-signed certificates on first connect):

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout electrum.key -out electrum.crt -days 3650 -subj "/CN=electrum.local"
```

Start elo with native TLS (and optional loopback plaintext plus host advertisement):

```sh
elo --datadir /path/to/datadir --txindex --electrumindex \
  --electrum 127.0.0.1:50001 \
  --electrum-tls 0.0.0.0:50002 --electrum-tls-cert electrum.crt --electrum-tls-key electrum.key \
  --electrum-public-host example.org mainnet
```

Keep `--electrum` on loopback when remote wallets connect via `--electrum-tls` (or terminate TLS in
front of `--electrum` with a reverse proxy). Certificate rotation requires a node restart.

`server.version` negotiates protocol `1.4` through `1.7` and rejects other versions. elo implements
these Electrum method families:

| Family | Methods |
| --- | --- |
| `server.*` | `server.version`, `server.banner`, `server.donation_address`, `server.peers.subscribe`, `server.ping`, `server.features` |
| `blockchain.*` | `blockchain.headers.subscribe`, `blockchain.block.header`, `blockchain.block.headers`, `blockchain.scripthash.get_first_use`, `blockchain.scripthash.get_history`, `blockchain.scripthash.get_status`, `blockchain.scripthash.get_balance`, `blockchain.scripthash.listunspent`, `blockchain.scripthash.get_mempool`, `blockchain.scripthash.subscribe`, `blockchain.scripthash.unsubscribe`, `blockchain.scriptpubkey.get_history`, `blockchain.scriptpubkey.get_balance`, `blockchain.scriptpubkey.listunspent`, `blockchain.scriptpubkey.get_mempool`, `blockchain.scriptpubkey.subscribe`, `blockchain.scriptpubkey.unsubscribe`, `blockchain.outpoint.get_status`, `blockchain.outpoint.subscribe`, `blockchain.outpoint.unsubscribe`, `blockchain.transaction.get`, `blockchain.transaction.get_confirmed_blockhash`, `blockchain.transaction.get_height`, `blockchain.transaction.get_merkle`, `blockchain.transaction.id_from_pos`, `blockchain.transaction.subscribe`, `blockchain.transaction.unsubscribe`, `blockchain.transaction.broadcast`, `blockchain.transaction.broadcast_package`, `blockchain.transaction.testmempoolaccept`, `blockchain.utxo.get_info`, `blockchain.estimatefee`, `blockchain.relayfee` |
| `mempool.*` | `mempool.get_fee_histogram`, `mempool.get_info`, `mempool.recent` |

For Electrum 1.7, `server.features` omits `hash_function`. The `blockchain.scriptpubkey.*`
methods take a hex script. The history and mempool results contain a `history` array, and
`listunspent` returns a `utxos` array. Script notifications identify the script by its script hash.
The `blockchain.scripthash.*` methods remain available with their original response shapes.

`blockchain.scripthash.get_history` accepts optional `from_height` (inclusive, default `0`) and
`to_height` (exclusive, or `-1` for the chain tip and mempool, default `-1`). Passing a non-negative
`to_height` omits mempool transactions and requires `to_height >= from_height`.
`blockchain.scripthash.get_first_use` returns `null` for an unused script hash or an object with
`block_hash`, `height`, `block_height`, and `tx_hash` for its earliest use (using an all-zero
`block_hash` and height `0` when first seen in the mempool). `blockchain.scripthash.get_status`
returns the script hash status digest (or `null`) without creating a subscription.

Outpoint queries take a transaction ID, an output index and an optional hex script hint.
An unknown output returns `{}` and can still be subscribed to. A known output has a
`funder_height` and, once spent, both `spender_txhash` and `spender_height`.
Script, outpoint, and transaction subscriptions share the connection and IP limits.

`blockchain.transaction.get_height` and `blockchain.transaction.subscribe` take a transaction
ID and return its block height, `0` for a mempool transaction, or `null` for an unknown ID.
A lookup that misses while the transaction index is catching up returns an error. A subscription
sends `[tx_hash, height]` when the height changes. `blockchain.transaction.unsubscribe` returns
whether it removed a subscription.

`blockchain.transaction.get_confirmed_blockhash` returns `block_hash` and `block_height` for
a confirmed transaction. Pass `true` as the second argument to include `block_header` in hex.
Unknown and unconfirmed transactions return an error.

`blockchain.utxo.get_info` takes a transaction ID and output index. It returns `value` in
satoshis, `scripthash`, and, for confirmed outputs, `confirmed_height`. It returns `null`
for missing or unspendable outputs and for outputs spent on chain or in the mempool.

Setting `--electrum-public-host <host>` makes `server.features` populate `hosts.<host>.ssl_port`
(when `--electrum-tls` is bound), `hosts.<host>.tcp_port` (when `--electrum` is bound),
`hosts.<host>.ws_port` (when `--electrum-ws` is bound), and `hosts.<host>.wss_port`
(when `--electrum-wss` is bound) with the active bound ports. When omitted, `hosts` is an empty object `{}`.

Per-IP connection and subscription limits are configurable (`--electrum-max-connections-per-ip`,
default `12`, up to `64`; `--electrum-max-subscriptions-per-ip`, default `16,384`, up to `262,144`)
and apply per canonical remote IP address (IPv4-mapped IPv6 addresses share limits with their IPv4
address). By default, elo excludes loopback subnets (`127.0.0.0/8` and `::1/128`) from both limits.
Clients behind a reverse proxy on a container bridge or LAN share the proxy's limits. To exempt
a trusted proxy, use `--electrum-limit-exclude <ip|cidr>`. This replaces the default exclusions.
Repeat the flag for each loopback subnet you want to keep exempt.

elo checks the global 64-connection cap first. If both caps are full, only `kind="busy"` counts
the rejection. Otherwise, each rejection at the per-IP cap increments
`elo_electrum_failures_total{kind="ip_limit"}`, even when elo suppresses the
`electrum_peer_limited` warning. Per-IP rejections never trigger `electrum_saturated`.

These operational limits are fixed at compile time:

| Limit | Value |
| --- | --- |
| Concurrent connections | `64` |
| Subscriptions per connection | `4,096` |
| Batch requests per JSON-RPC batch | `4,096` |
| Checkpoint requests per JSON-RPC batch | `16` |
| Request line cap | `1 MiB` |
| Response cap | `4 MiB` |
| Headers per `blockchain.block.headers` call | `2,016` |
| Script hash candidates | `10,000` |
| Unsubscribed idle timeout | `30 s` |
| Subscribed idle timeout | `600 s` |
| Write timeout | `30 s` |
| TLS handshake timeout | `10 s` |
| WebSocket handshake timeout | `10 s` |
| WebSocket handshake header cap | `8 KiB` |

## Transaction relay

elo keeps valid standard transactions in its mempool. It follows Bitcoin Core 31.1 policy with
an additional limit on how many transactions a replacement can remove. It
exchanges them with the full outbound, manual, and inbound peers that ask for relay in their
`version`. The 2 block-relay-only connections and the feelers carry no transactions, and with
`--blocksonly` no connection does.

elo names a transaction by its `wtxid` when the peer also sent `wtxidrelay` (BIP339), or else by its
`txid`. It asks for an announced transaction with `getdata`, from one peer at a time, applying a
2 s non-preferred request delay to announcements from inbound peers. When that peer
sends `notfound` or does not answer in 60 s, elo asks another peer that announced it. It ignores a
transaction that it did not ask for. Until elo has the recent blocks, it asks for no transaction.

elo announces each accepted transaction to each peer that does not know it, in batches at random
intervals of 2 s on average per outbound or manual peer and 5 s on average on a shared schedule
across inbound peers, when it pays the `feefilter` of the peer. elo sends its own `feefilter`
too. A transaction from `sendrawtransaction` that no peer asked for is announced again every
12 min, and also when the relay skipped announcements (`relay_lag`), at most once each 5 s.

These limits are fixed at compile time:

| Limit | Value |
| --- | --- |
| Transactions asked from one peer and not received | 100 |
| Announced transactions remembered for one peer | 5,000 |
| Transactions that wait for an announcement to one peer | 5,000 |
| Transactions asked by one peer that wait for a reply | 5,000 |
| Transactions with unknown parents (orphans), per peer | 404,000 weight units reserved per peer |
| Orphans global latency score limit | 3,000 (evicts from the highest-usage peer first) |
| Package limits (`submitpackage`, `testmempoolaccept`) | At most 25 transactions and 404,000 weight units |

A transaction can replace the mempool transactions that spend the same outputs. It must pay more
than all of them and their descendants, plus the incremental relay fee for its own size, and make
the fee rate diagram of the mempool strictly better. No opt-in signal is necessary.

Bitcoin Core 31.1 limits a replacement to 100 conflicting clusters. elo also limits it to 100
transactions, including descendants. For a one-parent-one-child replacement, elo counts each
transaction only once across both sets of conflicts. A replacement that would remove 101 transactions
from two clusters gets `too many potential replacements`.

A version 3 (TRUC, BIP431) transaction has at most 10,000 virtual bytes. It has at most 1 unconfirmed
parent and 1 unconfirmed child, both also of version 3, and a child has at most 1,000 virtual bytes. A
second child can replace the first under the rules above, also when they spend different outputs. A
transaction that breaks one of these rules gets `TRUC-violation`.

A transaction can have 1 output below the dust limit only when it pays no fee, or else it gets `dust`.
Each transaction that spends an output of an unconfirmed transaction must spend its dust too, or else
it gets `missing-ephemeral-spends`. Zero-fee or low-fee parents can enter the mempool together with
a fee-paying child as a multi-parent CPFP package of up to 25 transactions via `submitpackage`, or as
a one-parent-one-child (1p1c) pair when a rejected low-fee parent is paired with a waiting orphan
child. Package RBF remains restricted to 1p1c subpackages with no in-mempool ancestors when the
combined fees meet replacement rules and improve the mempool fee rate diagram.

A `submitpackage` package of more than one transaction must be a child with its parents: the child is
last, it spends an output of each other transaction, and no parent spends an output of another parent.
elo trims the mempool to its maximum size only after it evaluates the full package. A transaction of
the package that this trim removes gets `mempool full`, also when it was in the mempool before.

When a block connects, elo removes its transactions from the mempool, and each transaction that
conflicts with them. After a reorganization, it puts the transactions of the old branch back when
they are still valid, also without a fee, and without a check of the TRUC rules and of the spent dust.
elo cannot put back the transactions of a block that it connected before the
last restart.

With `--datadir`, a clean stop (a signal or the `stop` RPC) writes the mempool to
`<path>/<network>/mempool.dat`, in a checksummed format of elo that Bitcoin Core cannot read. Only the
owner can read the file, because it shows which transactions came from `sendrawtransaction`. It is at
most 300 MB, and the transactions with the lowest fee rates are left out above that, logging a
`mempool_save` warning with the `saved`, `omitted`, and `bytes` counts. On startup, elo logs a
`mempool_reload` summary when `mempool.dat` loads, or a `peer_cache` reset warning with the specific
decode failure reason when the file cannot be decoded. A crash or a signal before elo is ready does
not change the file.

On the next start, before it is ready, elo checks each transaction in the file again with the rules
for a new transaction. It drops those that are confirmed, invalid, below the minimum fee rate or older
than 336 h. The others keep their time of entry, and elo announces those that no peer asked for again.
A missing, torn, corrupt or too large file gives an empty mempool, and elo logs a `peer_cache` warning
unless the file is missing. Without `--datadir`, a restart empties the mempool.

On transaction-relay connections where the peer's `version` allows transaction relay (`relay=true`,
or the `relay` field is absent), elo negotiates BIP331 version 1 package relay by sending
`sendpackages` (version 1) before `verack` alongside `wtxidrelay` (BIP339) and `sendaddrv2`
(BIP155), and rejects `sendpackages` received after `verack`. Block-relay-only connections,
`--blocksonly` connections, and connections to peers whose `version` sets `relay=false` do not
send or negotiate `sendpackages` (an incoming `sendpackages` before `verack` from such a peer is
ignored per BIP331, while `wtxidrelay` and `sendaddrv2` are still sent for peers with protocol
version `70016` or higher, matching Bitcoin Core). When both `wtxidrelay` and `sendpackages`
version 1 are negotiated, elo accepts `ancpkginfo` announcements (bounded per peer) to fetch
unknown 1p1c children and their missing parents via `getdata` and submit matched 1p1c pairs through
`accept_package`, and emits `ancpkginfo` for local 1p1c packages whose parent alone falls below the
peer's fee filter. Multi-transaction BIP331 messages (`getpkgtxns`, `pkgtxns`, `pckginfo`) are not
supported.

## Build

Nix builds everything. `flake.lock` pins nixpkgs and the other inputs, and
`rust-toolchain.toml` pins the compiler.

Building elo and running its checks need Linux (`x86_64` or `aarch64`), with Nix or with Cargo.
On other systems, run the [published image](#image) with Docker.

```sh
nix build          # the binary, at ./result/bin/elo
nix flake check    # run the PR checks for the current system
nix develop        # a shell with the pinned toolchain (direnv: `direnv allow`)
```

Entering `nix develop` (or `direnv allow`) automatically runs
`git config --local core.hooksPath .githooks` in local git worktrees. It skips this when `CI` is
set, when `core.hooksPath` is already set, or when the repository hooks directory already has an
executable hook, so it never turns off hooks you already have. In that case, run the
`git config` command yourself to use the tracked hooks.
On `git commit`, `.githooks/pre-commit` runs the comment scan, `rustfmt`, `clippy` (including
fuzz targets when Rust sources, tests, manifests, lockfiles, or the toolchain change),
`alejandra --check` on staged `.nix` files, `actionlint` (with `shellcheck`) on staged files
under `.github/workflows/`, and `shellcheck --norc --shell=bash` on staged files under
`.githooks/`.

Run the pre-commit hook or individual checks manually inside `nix develop`:

```sh
.githooks/pre-commit                 # run all pre-commit checks locally
elo-check-comments                   # ast-grep comment scan and unread-file check
nix fmt                              # format Nix files with alejandra
nix build --no-link .#elo-lint       # every gate that only reads text, side by side
nix build --no-link .#elo-comments   # comment gate, alone
nix build --no-link .#elo-fmt        # rustfmt gate, alone
nix build --no-link .#elo-nix-fmt    # alejandra Nix formatting gate, alone
nix build --no-link .#elo-clippy     # clippy gate
nix build --no-link .#elo-test       # nextest gate
nix build --no-link .#elo-sync-bench-smoke  # sync benchmark regtest smoke test
nix build --no-link .#elo-fuzz       # fuzz build, clippy, and corpus gate
```

On x86_64 Linux, `nix flake check` also smoke-tests the elo image and the site container.
A push to `main` does not build `elo-fuzz-image` (which runs the `elo-fuzz` gate) or
`elo-mutants-image`. Garimpo builds both at 22:00 America/Sao_Paulo each day, from the
`batch-images` schedule in `garimpo.toml`, smoke-tests them and publishes them. The fuzz runs
start at 01:00 and the mutation runs at 02:00. A pull request that changes one of the
`when.paths` of an image in `ci.toml` builds and smoke-tests that image, but does not publish it.

Only garimpo publishes these two images. The steps `publish-elo-fuzz-image` and
`publish-elo-mutants-image` in `ci.toml` run in the scheduled run and in a manual run of `main`,
never on a push or a pull request, and `elo-garimpo` fails if that changes. Each step runs
`ci/smoke-batch-image.sh` on the image archive that it built, then `ci/push-image.sh`. To publish
by hand, start a manual run of the branch `main` of the project `elo` in garimpo. A manual run of
a commit SHA skips both steps, because a SHA is not the branch `main`.

Garimpo runs the flake checks on pull requests. Merging into `main` requires
`garimpo / all` to pass. For a pull request from a fork, a maintainer must review the changes,
push them to a branch in `lorenzolfm/elo`, and open a pull request from that branch so garimpo
can run the checks.

To audit dependencies in both lockfiles against the live RustSec advisory database:

```sh
nix develop -c cargo audit --deny yanked --file Cargo.lock
nix develop -c cargo audit --deny yanked --file fuzz/Cargo.lock
```

## Image

On pushes to `main`, garimpo publishes elo to GHCR as `ghcr.io/lorenzolfm/elo:main`,
`:sha-<commit>` and `:<commit>`. `:main` moves only while the commit is still the tip of `main`.
Before publishing, garimpo waits for the `elo-image-smoke` flake check. It runs the image
against a regtest `bitcoind` in a VM and checks that elo prints the expected `tip` and exits
cleanly on stop.

The image takes the same arguments as elo and runs as user 65534. It needs a port only for
`--metrics` or `--rpc`. It needs a writable path only for `--datadir` or the RPC cookie file.
For JSON-RPC without a writable path, use [`--rpc-auth`](#users-with-a-password).

The published image is `linux/amd64` only. Docker on macOS or Windows runs it in a Linux VM,
and emulates `amd64` on ARM machines such as Apple silicon, which is slower:

```sh
docker run --rm --read-only --cap-drop ALL --platform linux/amd64 ghcr.io/lorenzolfm/elo:main signet
```

To build the image on Linux and run it against a local regtest peer:

```sh
nix build .#elo-image && docker load --input result
docker run --rm --read-only --cap-drop ALL --network host elo:local --connect 127.0.0.1 regtest
```

To serve JSON-RPC on the loopback address of the host from a read-only container:

```sh
docker run --rm --read-only --cap-drop ALL --network host elo:local --rpc 8332 --rpc-auth 'alice:<salt>$<hash>' mainnet
```

elo is PID 1. The kernel gives PID 1 no default action for a signal, but elo has a handler for
SIGTERM. So a stop ends elo at once, and the container exits with 0.

garimpo publishes `ghcr.io/lorenzolfm/elo` without a build provenance attestation.
The same is true of `elo-fuzz` and `elo-mutants`. Images published earlier by GitHub Actions
retain their attestations. GitHub Actions continues to attest the static site image.

The static site deploy workflow also pushes `docker.io/lorenzolfm/elo-site:<commit>` tags (not
`:main`) with a signed GitHub build provenance attestation. To verify a published site image
(using `:<commit>` or `@sha256:<digest>`):

```sh
gh attestation verify oci://docker.io/lorenzolfm/elo-site:<commit> --repo lorenzolfm/elo
```

## Fuzz

Each target in `fuzz/fuzz_targets/` calls a function that only test builds and builds with
`--cfg fuzzing` have. The compiler is stable, so the targets run with no sanitizer.

```sh
nix develop -c cargo fuzz run --sanitizer none frame    # Ctrl-C stops it
```

A run writes new inputs to `fuzz/corpus/<target>/` and crashes to
`fuzz/artifacts/<target>/`, and git ignores both. CI replays each committed input
once and does no random run. To keep a crash fixed, copy it to the corpus and run
`git add -f`. The committed corpus is at most 1 MiB. A seed of `machines` also needs
a row in `SEED_ENDS`, which holds how the seed ends. To check the rows, run
`cargo test --lib`. It also fails on the new inputs of a random run, because they have
no row. `nix build .#elo-fuzz` sees only tracked files.

Unit tests also replay the seeds of `cluster_linearize`, `config_toml`, `fee_persist`, `machines`,
`mempool`, `mempool_accept`, `mempool_persist`, `policy`, `simulator`, `swiftsync_check`, `txgraph`, `utreexo_forest`,
`utxo`, `v2_frame` and `zmq`. The seeds of `mempool_accept` must reach each outcome in `OUTCOMES`. These
tests run in `elo-test`, so a rule change that breaks the seeds fails on its pull request. Then add
a seed for each outcome that is missing.

Each day, garimpo pushes the targets of the gate at the tip of `main` to GHCR, as
`ghcr.io/lorenzolfm/elo-fuzz:main` and `:sha-<commit>`, with the commit SHA in the
`org.opencontainers.image.revision` label. `:main` never moves to an older commit. To read the
commit of the published image:

```sh
nix run nixpkgs#skopeo -- inspect --format '{{index .Labels "org.opencontainers.image.revision"}}' \
  docker://ghcr.io/lorenzolfm/elo-fuzz:main
```

The image runs one session of `fuzz/session.sh`, on at most two cores, for the seconds that you
give it, up to one day. It needs no network and writes only to `/data`:

```sh
nix build .#elo-fuzz-image && docker load --input result
mkdir --parents /tmp/elo-fuzz
docker run --rm --read-only --network none --user "$(id -u):$(id -g)" \
  --volume /tmp/elo-fuzz:/data elo-fuzz:local 3600
```

A session fails if a target crashes, and each later session fails until you remove the file. The
crash is at `/tmp/elo-fuzz/crashes/<target>-<commit>-*`. To read it, check out that commit and run
the target with the limits of the session:

```sh
cargo fuzz build --sanitizer none <target>
(ulimit -v 1048576; fuzz/target/*/release/<target> -timeout=30 -runs=10000 <file>)
```

The input runs many times, so a leak reaches the limit.

A session does not start when its files take more than 1 GiB. Then remove files from
`/tmp/elo-fuzz/corpus` by hand.

## Mutants

To run mutation tests locally on the lines your branch changes, use the diff against `main`.

```sh
git -c core.quotePath=false diff origin/main... > /tmp/elo.diff
nix develop -c cargo mutants --in-diff /tmp/elo.diff
```

`nix develop -c cargo mutants` runs each mutant in the crate. `mutants.out/missed.txt` lists what the
tests missed. For a missed mutant, add a test, or add a class to `exclude_re` in
`.cargo/mutants.toml`, with its reason. Nextest uses the per-test timeouts in
`.config/nextest.toml`. If nextest terminates a hung test, cargo-mutants counts the mutant as
caught. If the whole test run exceeds cargo-mutants' timeout, it reports a timeout separately.

cargo-mutants does not mutate inside a macro call, such as `assert!` or `matches!`, or inside an
`impl` function named `new`. Check changes there by hand.

### What the filters skip

The exclusions in `.cargo/mutants.toml` cover diagnostic text.

- Replacing a `Debug` formatter with an empty body only suppresses diagnostic output.
- The error, run failure, signal and corruption formatters describe an outcome the code has
  already chosen. Keep the checks that detect corruption and the code that handles signals.
- `FormattedSetting` and `FormattedValue` print a setting and its value in an error message.
  `ErrorStyle::fmt_limit` and `SettingError::fmt_with` choose the wording for the CLI or config
  file. The parsers and limit checks stay in scope.

Other `Display` implementations can produce addresses, work values or metrics that programs read.
Keep those in scope, along with peer timers and RPC timeout checks. The build script verifies the
embedded AS map and generates no Rust source to filter.

Some mutations of `zmq::parse_property` return a fresh, nonempty remainder on every call.
The READY parser then loops and allocates until it hits the container memory limit. The
`mutants` profile runs the READY metadata test early and stops it after two seconds so that
nextest can catch the loop while keeping the parser in scope.

### Nightly shards

For the desktop, set the garimpo schedule to 30 shards and a six-hour slot when CI is idle.
The schedule owns the shard count and rotates the index from 0 through 29. Leave `--shard` out
of the target's `scope` so the worker can supply it. One shard per night covers a fixed inventory
in 30 nights. Changing the target defaults in `garimpo.toml` leaves existing schedules alone.

To list the first shard locally, run

```sh
nix develop -c cargo mutants --package elo --shard 0/30 --list
```

The target runs two jobs on 16 CPUs with 16 GiB of memory. Each job reuses incremental builds
between mutants. Both build directories live on the memory-backed `/tmp`, so increasing the job
count costs memory for the build cache as well as the compilers.

At commit `9c16bb6`, the filters leave 24,840 mutants, or 828 per shard. Recheck the
size after large changes with `nix develop -c cargo mutants --package elo --list | wc -l`.
The 30-night estimate assumes every run finishes and the inventory stays fixed. A missed
shard waits for the next pass.

### Check a shard report

The entrypoint writes `mutants.json`, `outcomes.json` and the diffs under
`/data/projects/elo/reports/$GARIMPO_RUN_ID`. An interrupted run can also leave a report.
Run this in the report directory. It prints the inventory size and the survivors only if
the baseline passed and every listed mutant has a final outcome.

```sh
jq -ers '
  .[0] as $inventory | .[1] as $report |
  $report.outcomes[0] as $baseline | $report.outcomes[1:] as $results |
  if length == 2 and $report.end_time != null and
     $baseline.scenario == "Baseline" and $baseline.summary == "Success" and
     ($inventory | length) > 0 and
     ($results | map(.scenario.Mutant.name) | sort) == ($inventory | map(.name) | sort) and
     all($results[]; .summary | IN("CaughtMutant", "MissedMutant", "Unviable", "Timeout"))
  then
    "Completed \($results | length) mutants",
    ($results[] | select(.summary == "MissedMutant") | .scenario.Mutant.name)
  else error("Incomplete or invalid mutation report")
  end
' mutants.json outcomes.json
```

This checks the inventory of one invocation. A filtered retry can pass with only part of a
shard. To verify shard coverage, compare the names in `jq -r '.[].name' mutants.json` with
the shard listing above using the same revision and shard index.

With survivors and no timeouts, cargo-mutants exits with code 2. Garimpo reports them as findings and
marks a completed scheduled run successful.

## Sync benchmark

`sync-bench` measures initial block sync against a single local `bitcoind` peer over a fixed chain,
using the `elo` and `bitcoind` binaries pinned by the flake. For each run it creates a fresh data
directory, starts the node with `--connect` / `-connect` to that peer, waits until the target height
connects, verifies the block hash at that height, shuts the node down cleanly so in-memory caches
flush to disk, and prints one JSON object per line to stdout.

```sh
nix run .#sync-bench -- \
  --network signet \
  --height 200000 \
  --peer 127.0.0.1:38333 \
  --prune 0 \
  --memory-limit 4G \
  --script-threads 4 \
  --node both \
  --runs 3
```

To compare two `elo` builds against the same local peer, pass `--node elo` and override `--elo`:

```sh
nix run .#sync-bench -- --network signet --height 200000 --peer 127.0.0.1:38333 \
  --memory-limit 4G --script-threads 4 --node elo --elo ./result/bin/elo
```

### Options

| Flag | Default | Description |
| --- | --- | --- |
| `--network <mainnet\|testnet4\|signet\|regtest>` | *(required)* | Network to sync on. |
| `--height <count>` | *(required)* | Fixed target block height (`1..=2147483647`). |
| `--peer <host[:port]>` | *(required)* | Address of the single local `bitcoind` peer (`[ipv6]:port` for IPv6; omitted port uses the network default). |
| `--prune <MiB>` | `0` | Prune target in MiB (`0` disables pruning; `>= 550` enables automatic pruning on both nodes). |
| `--memory-limit <size\|none>` | `none` | Cgroup v2 memory limit applied equally to both nodes (for example `512M`, `2G`, `4GiB`, or `none`). When set, `sync-bench` enforces `memory.max` (and sets `memory.swap.max=0` when available) via `systemd-run --scope` or a writable cgroup v2 directory, and fails if the kernel does not enforce the limit. |
| `--node <both\|elo\|bitcoind>` | `both` | Which node(s) to benchmark. `both` alternates `elo` then `bitcoind` in each run. |
| `--runs <count>` | `1` | Number of fresh runs per selected node. |
| `--script-threads <count>` | `CPUs - 1` clamped to `1..=15` | Script verification threads passed as `--script-threads` to `elo` and `-par` to `bitcoind` (`1..=15` when `bitcoind` runs, `1..=64` for `--node elo`). |
| `--assumevalid <0\|default\|<hex>>` | `0` | Value passed to `bitcoind -assumevalid`. Defaults to `0` so `bitcoind` verifies every signature, matching `elo`. |
| `--expected-hash <hex>` | *(none)* | Expected 64-hex block hash at `--height`. Fails on mismatch. Even when omitted, every run must end on the same block hash at `--height` or the script fails. |
| `--timeout <seconds>` | `0` | Overall timeout per run in seconds (`0` disables). |
| `--stall-timeout <seconds>` | `300` | Fail if block height does not advance for this many seconds (`0` disables). |
| `--work-dir <path>` | system temp dir | Parent directory for per-run temporary data directories. |
| `--keep-datadir` | off | Keep each per-run directory (data directory and node logs) and print its path to stderr when the run starts. |
| `--elo <path>` | flake `elo` | Override the `elo` binary path. |
| `--bitcoind <path>` | flake `bitcoind` | Override the `bitcoind` binary path. |
| `--cgroup-dir <path>` | *(auto)* | Writable cgroup v2 directory with the `memory` controller enabled for per-run child cgroups. |

A node that exits early, stalls below `--height`, or ends on a different block hash at `--height`
makes `sync-bench` exit non-zero. When a run fails, the error on stderr ends with the last 4 KiB of
each of the node's logs. A block hash mismatch prints no logs.

### Output fields

Each completed run prints one JSON line with:

| Field | Meaning |
| --- | --- |
| `run` | 1-based run number. |
| `node`, `version` | Node name (`elo` or `bitcoind`) and binary version. |
| `network`, `height`, `block_hash` | Network, target height, and 64-hex block hash at `height`. |
| `seconds` | Monotonic wall-clock seconds from process launch until `height` connects. |
| `peak_rss_bytes` | Peak resident memory of the node process in bytes (`max` of `/proc/<pid>/status` `VmHWM` and `wait4` `ru_maxrss`). |
| `read_bytes`, `write_bytes` | Bytes read from and written to the backing storage device by the process (`/proc/<pid>/io` `read_bytes` and `write_bytes`, sampled through clean shutdown). |
| `datadir_bytes` | Total size in bytes of the node's data directory after clean shutdown (logs and RPC cookies live outside the data directory). |
| `signatures_skipped` | Whether script verification was skipped (`false` for `elo`; checked from `bitcoind`'s `debug.log` for `bitcoind`). |
| `settings` | `peer`, `prune_mib`, `memory_limit_bytes`, `cgroup`, `script_threads`, and `assumevalid`. |

### What makes a comparison unfair

- **Skipped signatures (`-assumevalid`):** `elo` verifies every script and signature of every block.
  `bitcoind` skips script verification up to its built-in `assumevalid` block by default on
  `mainnet`, `testnet4`, and `signet`. Comparing `elo` against a `bitcoind` run with
  `signatures_skipped: true` measures different work; keep the default `--assumevalid 0`.
- **Unbounded memory or swap:** `bitcoind` defaults to a 1024 MiB `-dbcache`, while `elo` defaults
  to a 64 MiB nursery and leans more on the OS page cache. Without a shared cgroup `--memory-limit`
  (and `memory.swap.max=0`), both process heap and page cache are unconstrained and one node can
  absorb far more RAM than the other. Set `--memory-limit` so both nodes share the same RAM ceiling
  for heap and page cache combined.
- **Mismatched page-cache warmth:** On the first run, the local peer's block files may be cold on
  disk; by the second run, the peer's blocks are warm in the host page cache. Alternate nodes across
  multiple `--runs`, keep the peer warm beforehand (or drop host caches between runs), and put
  `--work-dir` on the same filesystem and device for both nodes.
- **Different prune targets or script threads:** Pruning changes write amplification, compaction,
  and final `datadir_bytes`, while `elo` defaults to up to 64 script threads and `bitcoind` caps
  `-par` at 15. Keep `--prune` and `--script-threads` identical across compared runs.
- **Extra indexes, wallet, or peer bottlenecks:** `sync-bench` passes `-disablewallet` to `bitcoind`
  and leaves optional indexes off on both nodes. Make sure the local peer serves blocks faster than
  the node under test validates them (avoid saturating one slow disk with both the peer and
  `--work-dir`), and do not run competing CPU or disk workloads during the benchmark.
- **Empty or tiny chains:** Short regtest chains with coinbase-only blocks exercise header sync,
  framing, and startup overhead rather than script verification and UTXO churn. Use a realistic
  `mainnet`, `testnet4`, or `signet` height when comparing sync performance.

## Reproducibility

```sh
nix build .#elo .#elo.cargoArtifacts              # the package and its dependencies
nix build --rebuild .#elo .#elo.cargoArtifacts    # builds both again, and fails if the bytes differ
```

`--rebuild` compares with an earlier build, so run the first command once.
