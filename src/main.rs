use elo::config::peer_target;

const USAGE: &str = "usage: elo [OPTIONS] <mainnet|testnet4|signet|regtest>";

const VERSION: &str = concat!("elo ", env!("CARGO_PKG_VERSION"));

const HELP: &str = "\
usage: elo [OPTIONS] <mainnet|testnet4|signet|regtest>

A Bitcoin node daemon.

Arguments:
  <network>
      Network to connect to: mainnet (8333), testnet4 (48333), signet (38333),
      or regtest (18444). Regtest without --peer or --connect runs standalone
      (requires --rpc with --datadir, --rpc-cookie, or --rpc-auth, or --listen
      or --bind): elo dials no peers and accepts blocks from JSON-RPC or
      inbound peers.

Options:
  --conf <path>
      Load TOML configuration from <path>. Mutually exclusive with --no-conf.
      Default: <datadir>/elo.toml if present.
  --no-conf
      Disable automatic loading of <datadir>/elo.toml. Mutually exclusive with --conf.
      The skipped file is not protected from replacement by --rpc-cookie.
  --datadir <path>
      Store chain state, blocks, undo data, mempool, address table, anchors, and bans under <path>/<network>/.
      Default: in-memory only.
  --blockfilterindex
      Enable BIP157/158 basic block filter index. Requires --datadir.
      Advertises NODE_COMPACT_FILTERS and serves BIP157 filters over P2P only
      when --listen or --bind is active (otherwise serves RPC getblockfilter
      and REST blockfilter endpoints only).
      Mutually exclusive with --no-blockfilterindex.
  --no-blockfilterindex
      Disable BIP157/158 basic block filter index (overrides config).
      Mutually exclusive with --blockfilterindex.
  --txindex
      Enable txpos and txid transaction indexes. Requires --datadir.
      Mutually exclusive with --no-txindex.
  --no-txindex
      Disable txpos and txid transaction indexes (overrides config).
      Mutually exclusive with --txindex.
  --electrumindex
      Enable Electrum script hash index. Requires --datadir and --txindex.
      Mutually exclusive with --no-electrumindex.
  --no-electrumindex
      Disable Electrum script hash index (overrides config).
      Mutually exclusive with --electrumindex.
  --utreexobridge
      Enable Utreexo bridge forest consumer. Requires --datadir.
      Cannot be combined with --prune. Mutually exclusive with --no-utreexobridge.
  --no-utreexobridge
      Disable Utreexo bridge forest consumer (overrides config).
      Mutually exclusive with --utreexobridge.
  --utreexoproofsfrom <height>
      Keep Utreexo block inclusion proofs only from <height> onward (0..=4294967295).
      Default: 0 (store proofs from block 1). Requires --utreexobridge.
      Lowering the height on an existing bridge requires a rebuild.
  --serve-bspent
      Serve per-block spent coins (getbspent/bspent) from undo records when listening.
      Default: off. Requires --datadir. Mutually exclusive with --no-serve-bspent.
  --no-serve-bspent
      Disable serving per-block spent coins (overrides config).
      Mutually exclusive with --serve-bspent.
  --swiftsync <hintsfile>
      Sync an empty data directory to the hintsfile height using SwiftSync from
      peers serving blocks and spent coins, then continue with normal sync.
      Requires --datadir. Refused on a non-empty data directory or wrong network.
  --nursery-bytes <bytes>
      UTXO nursery memory budget in bytes (positive integer). Requires --datadir.
      Default: 67108864 (64 MiB).
  --prune <MiB>
      Reduce storage requirements by deleting old block and undo segments.
      0 disables pruning (default), 1 enables manual pruning via pruneblockchain,
      and >= 550 enables automatic pruning to target <MiB> MiB. Requires --datadir.
      Cannot be combined with --txindex, --electrumindex, or --utreexobridge.
  --mempool-bytes <bytes>
      Mempool memory bound in bytes (positive integer).
      Default: 300000000 (300 MB).
  --metrics [<ip>:]<port>
      Serve Prometheus metrics at GET /metrics. Port alone binds 127.0.0.1:<port>.
      Mutually exclusive with --no-metrics.
  --no-metrics
      Clear the configured metrics server address (overrides config).
      Mutually exclusive with --metrics.
  --rpc [<ip>:]<port>
      Serve JSON-RPC. Port alone binds 127.0.0.1:<port>.
      Requires --datadir, --rpc-cookie, or --rpc-auth.
      Clients that are not on loopback also need --rpc-allowip.
      Mutually exclusive with --no-rpc.
  --no-rpc
      Disable JSON-RPC (overrides config) and suppress inherited RPC-dependent
      configuration keys. Mutually exclusive with --rpc.
  --rpc-cookie <path>
      Path for RPC cookie authentication file. Requires --rpc.
      Missing parent directories are created with owner-only access.
      Default: <datadir>/.cookie on mainnet; <datadir>/<network>/.cookie on
      testnet4, signet, and regtest. With --rpc-auth there is no default, and elo
      writes a cookie file only when this option is set.
      Mutually exclusive with --no-rpc-cookie.
  --no-rpc-cookie
      Clear the configured RPC cookie path (overrides config). Restores the default
      cookie file when --rpc and --datadir are set without --rpc-auth, and drops
      inherited rpc-whitelist rules for __cookie__ when rpc-auth is set unless
      rpc-whitelist is overridden. Mutually exclusive with --rpc-cookie.
  --rpc-auth <user>:<salt>$<hash>
      Accept an RPC user with a password, without a file on disk. <hash> is the
      HMAC-SHA256 of the password with <salt> as the key, in hex, as in the
      rpcauth option of Bitcoin Core. Quote the value, because a shell expands $.
      Repeatable up to 16 times. Requires --rpc.
      Mutually exclusive with --no-rpc-auth.
  --no-rpc-auth
      Clear the configured RPC users (overrides config). Restores the default
      cookie file when --rpc and --datadir are set without --rpc-cookie, and
      drops inherited rpc-whitelist rules for non-__cookie__ users unless
      rpc-whitelist is overridden. Mutually exclusive with --rpc-auth.
  --rpc-allowip <ip|cidr>
      Allow RPC and REST connections from the given IPv4/IPv6 address, CIDR
      prefix, or netmask. Repeatable up to 64 times. Requires --rpc.
      Replaces the default: loopback only (127.0.0.0/8 and ::1/128).
      Mutually exclusive with --no-rpc-allowip.
  --no-rpc-allowip
      Clear the configured RPC allowlist (overrides config) and restore the
      loopback-only default. Mutually exclusive with --rpc-allowip.
  --rpc-whitelist <user>:<methods>
      Restrict an RPC user (or __cookie__) to the comma-separated list of RPC
      methods. An empty method list denies all methods for that user.
      Repeated rules for a user add their methods. The user must have credentials.
      Repeatable up to 64 times. Requires --rpc.
      Mutually exclusive with --no-rpc-whitelist.
  --no-rpc-whitelist
      Clear the configured RPC whitelist rules (overrides config).
      Mutually exclusive with --rpc-whitelist.
  --rpc-whitelist-default
      Allow RPC users without a --rpc-whitelist rule to call all methods
      (default; overrides config). Requires --rpc.
      Mutually exclusive with --no-rpc-whitelist-default.
  --no-rpc-whitelist-default
      Deny all RPC methods for users without a --rpc-whitelist rule.
      Requires --rpc. Mutually exclusive with --rpc-whitelist-default.
  --rest
      Serve read-only chain, header and block data at GET /rest/ on the RPC port,
      without authentication. Requires --rpc. Default: off.
      Mutually exclusive with --no-rest.
  --no-rest
      Disable the REST interface (overrides config).
      Mutually exclusive with --rest.
  --electrum [<ip>:]<port>
      Serve the Electrum 1.4-1.7 JSON-RPC protocol over plain TCP.
      Port alone binds 127.0.0.1:<port>. Requires --electrumindex.
      Mutually exclusive with --no-electrum.
  --no-electrum
      Clear the configured Electrum server address (overrides config).
      Mutually exclusive with --electrum.
  --electrum-tls [<ip>:]<port>
      Serve the Electrum 1.4-1.7 JSON-RPC protocol over TLS (TLS 1.2/1.3).
      Port alone binds 127.0.0.1:<port>. Requires --electrumindex,
      --electrum-tls-cert, and --electrum-tls-key.
      Mutually exclusive with --no-electrum-tls.
  --no-electrum-tls
      Clear the configured Electrum TLS server address (overrides config).
      Mutually exclusive with --electrum-tls.
  --electrum-tls-cert <path>
      Path to the PEM certificate chain file for --electrum-tls.
      Requires --electrum-tls.
  --electrum-tls-key <path>
      Path to the PEM private key file for --electrum-tls.
      Requires --electrum-tls.
  --electrum-ws [<ip>:]<port>
      Serve the Electrum 1.4-1.7 JSON-RPC protocol over cleartext WebSocket
      (RFC 6455). Port alone binds 127.0.0.1:<port>. Requires --electrumindex.
      Mutually exclusive with --no-electrum-ws.
  --no-electrum-ws
      Clear the configured Electrum WebSocket address (overrides config).
      Mutually exclusive with --electrum-ws.
  --electrum-wss [<ip>:]<port>
      Serve the Electrum 1.4-1.7 JSON-RPC protocol over encrypted WebSocket
      (RFC 6455 over TLS 1.2/1.3). Port alone binds 127.0.0.1:<port>. Requires
      --electrumindex, --electrum-wss-cert, and --electrum-wss-key.
      Mutually exclusive with --no-electrum-wss.
  --no-electrum-wss
      Clear the configured Electrum WSS server address (overrides config).
      Mutually exclusive with --electrum-wss.
  --electrum-wss-cert <path>
      Path to the PEM certificate chain file for --electrum-wss.
      Requires --electrum-wss.
  --electrum-wss-key <path>
      Path to the PEM private key file for --electrum-wss.
      Requires --electrum-wss.
  --electrum-public-host <host>
      Advertise <host> with the bound Electrum tcp_port, ssl_port, ws_port,
      and/or wss_port in server.features hosts. Requires --electrum,
      --electrum-tls, --electrum-ws, or --electrum-wss.
      <host> is a host name or IP address without a scheme or port.
      Mutually exclusive with --no-electrum-public-host.
  --no-electrum-public-host
      Clear the configured Electrum public host (overrides config).
      Mutually exclusive with --electrum-public-host.
  --electrum-max-connections-per-ip <count>
      Maximum concurrent Electrum connections per remote IP (1..=64).
      Requires --electrum, --electrum-tls, --electrum-ws, or --electrum-wss.
      Default: 12.
  --electrum-max-subscriptions-per-ip <count>
      Maximum active Electrum script and outpoint subscriptions per IP
      (1..=262144). Requires --electrum, --electrum-tls, --electrum-ws, or
      --electrum-wss. Default: 16384.
  --electrum-limit-exclude <ip|cidr>
      Exclude an IPv4/IPv6 address, CIDR prefix, or IP/netmask from Electrum
      per-IP limits. Repeatable (up to 64); replaces the loopback-only default.
      Requires --electrum, --electrum-tls, --electrum-ws, or --electrum-wss.
      Mutually exclusive with --no-electrum-limit-exclude.
  --no-electrum-limit-exclude
      Clear electrum-limit-exclude set in configuration and restore the
      loopback-only default. Mutually exclusive with --electrum-limit-exclude.
  --zmqpubrawblock <endpoint>
      Publish connected raw blocks over ZMQ (ZMTP 3.1 PUB). Accepts
      [[tcp://]<ip>:]<port>, tcp://localhost:<port>, ipc://<path>, or
      unix:<path>. Port alone binds 127.0.0.1:<port>. Repeatable up to 16
      times. Mutually exclusive with --no-zmqpubrawblock.
  --no-zmqpubrawblock
      Clear configured ZMQ rawblock endpoints (overrides config).
      Mutually exclusive with --zmqpubrawblock.
  --zmqpubrawblockhwm <count>
      Outbound message high water mark for ZMQ rawblock subscribers
      (1..=100000, default 1000).
  --zmqpubhashblock <endpoint>
      Publish connected block hashes over ZMQ (ZMTP 3.1 PUB). Accepts
      [[tcp://]<ip>:]<port>, tcp://localhost:<port>, ipc://<path>, or
      unix:<path>. Port alone binds 127.0.0.1:<port>. Repeatable up to 16
      times. Mutually exclusive with --no-zmqpubhashblock.
  --no-zmqpubhashblock
      Clear configured ZMQ hashblock endpoints (overrides config).
      Mutually exclusive with --zmqpubhashblock.
  --zmqpubhashblockhwm <count>
      Outbound message high water mark for ZMQ hashblock subscribers
      (1..=100000, default 1000).
  --zmqpubrawtx <endpoint>
      Publish accepted and confirmed raw transactions over ZMQ (ZMTP 3.1 PUB).
      Accepts [[tcp://]<ip>:]<port>, tcp://localhost:<port>, ipc://<path>, or
      unix:<path>. Port alone binds 127.0.0.1:<port>. Repeatable up to 16
      times. Mutually exclusive with --no-zmqpubrawtx.
  --no-zmqpubrawtx
      Clear configured ZMQ rawtx endpoints (overrides config).
      Mutually exclusive with --zmqpubrawtx.
  --zmqpubrawtxhwm <count>
      Outbound message high water mark for ZMQ rawtx subscribers
      (1..=100000, default 1000).
  --zmqpubhashtx <endpoint>
      Publish accepted and confirmed transaction hashes over ZMQ (ZMTP 3.1 PUB).
      Accepts [[tcp://]<ip>:]<port>, tcp://localhost:<port>, ipc://<path>, or
      unix:<path>. Port alone binds 127.0.0.1:<port>. Repeatable up to 16
      times. Mutually exclusive with --no-zmqpubhashtx.
  --no-zmqpubhashtx
      Clear configured ZMQ hashtx endpoints (overrides config).
      Mutually exclusive with --zmqpubhashtx.
  --zmqpubhashtxhwm <count>
      Outbound message high water mark for ZMQ hashtx subscribers
      (1..=100000, default 1000).
  --zmqpubsequence <endpoint>
      Publish block connect/disconnect and mempool add/remove sequence events
      over ZMQ (ZMTP 3.1 PUB). Accepts [[tcp://]<ip>:]<port>,
      tcp://localhost:<port>, ipc://<path>, or unix:<path>. Port alone binds
      127.0.0.1:<port>. Repeatable up to 16 times. Mutually exclusive with
      --no-zmqpubsequence.
  --no-zmqpubsequence
      Clear configured ZMQ sequence endpoints (overrides config).
      Mutually exclusive with --zmqpubsequence.
  --zmqpubsequencehwm <count>
      Outbound message high water mark for ZMQ sequence subscribers
      (1..=100000, default 1000).
  --v1
      Force v1 P2P transport. Default: BIP324 v2 with v1 fallback.
      Mutually exclusive with --no-v1.
  --no-v1
      Use BIP324 v2 P2P transport with v1 fallback (overrides config).
      Mutually exclusive with --v1.
  --blocksonly
      Disable P2P transaction relay for all peers, also those with the relay or
      forcerelay permission, while continuing to sync blocks. Transactions
      submitted locally enter the mempool but are not sent to peers. Default: off.
      Mutually exclusive with --no-blocksonly.
  --no-blocksonly
      Enable P2P transaction relay (overrides config).
      Mutually exclusive with --blocksonly.
  --listen
      Accept inbound P2P connections. Default: off unless --listen, --bind, or --whitebind is set.
      Mutually exclusive with --no-listen.
  --no-listen
      Disable inbound P2P connections (overrides config).
      Mutually exclusive with --listen.
  --listenonion
      Automatically create a Tor v3 onion service over Tor ControlPort when listening.
      Default: on when listening is active. Mutually exclusive with --no-listenonion.
  --no-listenonion
      Disable automatic Tor v3 onion service creation (overrides config).
      Mutually exclusive with --listenonion.
  --torcontrol <ip:port|unix:path>
      Tor ControlPort endpoint for automatic onion services.
      Also accepts localhost:<port> and unix:<path>. Default: 127.0.0.1:9051.
  --torpassword <pass>
      Tor ControlPort password for HASHEDPASSWORD authentication.
  --externalip <addr[:port]>
      Advertise a routable IPv4, [IPv6], or .onion v3 address to peers and in
      getnetworkinfo. Repeatable up to 16 times. Mutually exclusive with --no-externalip.
      Default port: the port of --bind, or --port.
  --no-externalip
      Clear configured externalip entries (overrides config).
      Mutually exclusive with --externalip.
  --bind <ip>[:<port>][=onion]
      Bind address for inbound P2P connections (implies --listen unless --no-listen).
      Append =onion to bind a dedicated listener for inbound Tor traffic. Its peers
      get no --whitelist permissions, because Tor hides their addresses.
      Default: 0.0.0.0:<port>.
  --whitelist [permissions@]<ip|cidr>
      Grant P2P permissions to peers matching the given IPv4/IPv6 address, CIDR
      prefix, or netmask. Repeatable up to 64 times. Permissions are a
      comma-separated list of bloomfilter, noban, forcerelay, relay, mempool,
      download, addr, or all (omitting permissions@ grants implicit defaults:
      noban, mempool, relay, download, addr). forcerelay lifts the IBD relay
      hold and sends feefilter 0 while keeping standard mempool validation;
      bloomfilter and mempool are accepted and reported in getpeerinfo for
      bitcoind compatibility and are currently no-ops.
      Mutually exclusive with --no-whitelist.
  --no-whitelist
      Clear the configured P2P whitelist rules (overrides config).
      Mutually exclusive with --whitelist.
  --whitebind [permissions@]<ip>[:<port>]
      Bind an inbound P2P listener that grants the given permissions to every
      accepted connection (implies --listen; replaces default 0.0.0.0:<port>
      unless --bind is also set; cannot be used with --no-listen).
      Repeatable up to 16 times. Uses the same permission syntax as --whitelist.
      Mutually exclusive with --no-whitebind.
  --no-whitebind
      Clear the configured P2P whitebind listeners (overrides config).
      Mutually exclusive with --whitebind.
  --port <port>
      Default TCP port for inbound P2P connections (1..=65535).
      Default: network default port. Requires --listen, --bind, or --whitebind.
  --maxconnections <count>
      Maximum total P2P connections including inbound slots (1..=135; at least 20
      in automatic mode, or 9 with --connect or standalone regtest).
      Default: 135. Requires --listen, --bind, or --whitebind.
  --maxuploadtarget <MiB>
      Try to keep outbound P2P traffic under <MiB> per 24-hour cycle (0 for
      unlimited, or >= 144 MiB). When the target is approached, stops serving
      blocks older than one week and disconnects unprivileged peers requesting
      them while continuing to serve recent blocks, compact blocks, headers,
      and transactions. Default: 0 (unlimited).
  --script-threads <count>
      Number of script verification threads (1..=64).
      Default: CPUs - 1 clamped to 1..=64.
  --asmap <path>
      Load a custom ASMap file. Mutually exclusive with --no-asmap and --embedded-asmap.
      Default: embedded ASMap.
  --no-asmap
      Disable ASMap. Mutually exclusive with --asmap and --embedded-asmap.
  --embedded-asmap
      Use the embedded ASMap (overrides config).
      Mutually exclusive with --asmap and --no-asmap.
  --proxy <ip:port>
      Connect through a SOCKS5 proxy for all outbound connections.
      Also accepts localhost:<port> (127.0.0.1:<port> without DNS).
      Mutually exclusive with --no-proxy.
  --no-proxy
      Clear the configured proxy (overrides config). Keeps the onion proxy, if set.
      Mutually exclusive with --proxy.
  --onion <ip:port>
      Connect to Tor v3 (.onion) peers through a SOCKS5 proxy.
      Also accepts localhost:<port> (127.0.0.1:<port> without DNS).
      Default: the --proxy address. Mutually exclusive with --no-onion.
  --no-onion
      Clear the configured onion proxy (overrides config).
      Tor v3 peers then use the --proxy address, if set.
      Mutually exclusive with --onion.
  --onlynet <ipv4|ipv6|onion>
      Only connect to peers on the specified network. Repeatable.
      Using only 'onion' requires --proxy or --onion, and a fresh node needs
      --peer, --connect, or an existing addrman.dat because DNS and clearnet
      fixed seeds are unavailable. Mutually exclusive with --no-onlynet.
  --no-onlynet
      Clear the configured network restrictions (overrides config).
      Mutually exclusive with --onlynet.
  --peer <host[:port]>
      Connect to an additional peer as IPv4, [IPv6], or hostname with optional :port.
      Repeatable up to 8 times. Exempt from automatic slot and network-group limits.
      Mutually exclusive with --connect, --no-peer, and --no-connect.
  --no-peer
      Clear inherited peer or connect targets (overrides config) and restore
      automatic discovery, or standalone mode on regtest.
      Mutually exclusive with --peer, --connect, and --no-connect.
  --connect <host[:port]>
      Connect only to the specified peer as IPv4, [IPv6], or hostname with optional :port.
      Repeatable up to 8 times. Disables automatic outbound connections, seeds, and anchors.
      Mutually exclusive with --peer, --no-peer, and --no-connect.
  --no-connect
      Clear inherited peer or connect targets (overrides config) and restore
      automatic discovery, or standalone mode on regtest.
      Mutually exclusive with --peer, --connect, and --no-peer.
  --signetchallenge <hex>
      Block challenge script of a custom signet, as hex. Signet only.
      A custom challenge changes the P2P magic, turns off the built-in seeds, and
      keeps its state in <path>/signet_<magic>/. Changing the challenge clears
      inherited signetseednode entries. Default: the global signet.
      Mutually exclusive with --no-signetchallenge.
  --no-signetchallenge
      Use the global signet challenge (overrides config) and clear inherited
      custom signet seed nodes. Signet only.
      Mutually exclusive with --signetchallenge.
  --signetseednode <host[:port]>
      Seed for signet as a public IPv4, [IPv6], .onion address, or hostname with
      optional :port. Repeatable up to 8 times. Replaces the built-in DNS seeds.
      Signet only. Use --peer for a node on a private address.
      Mutually exclusive with --no-signetseednode.
  --no-signetseednode
      Clear inherited signetseednode entries (overrides config). Keeps the active
      signet challenge and restores built-in DNS seeds on the global signet.
      Signet only. Mutually exclusive with --signetseednode.
  -h, --help
      Print this help message and exit.
  -V, --version
      Print version information and exit.

For --metrics, --rpc, --electrum, --electrum-tls, --electrum-ws, --electrum-wss,
--zmqpubrawblock, --zmqpubhashblock, --zmqpubrawtx, --zmqpubhashtx, and
--zmqpubsequence, localhost:<port> binds 127.0.0.1:<port>.
For --proxy and --onion, localhost:<port> resolves to 127.0.0.1:<port> without DNS.
Value options accept both --flag value and --flag=value. Use --flag=value
for paths that look like options, such as --datadir=-data.
Options may appear before or after the network argument. Use -- to end option parsing.

Configuration files use TOML with top-level global keys and optional [main],
[testnet4], [signet], and [regtest] sections. Supported keys match the runtime
flags plus includeconf (includeconf, datadir, blockfilterindex, txindex,
electrumindex, utreexobridge, utreexoproofsfrom, serve-bspent, nursery-bytes,
prune, mempool-bytes, metrics, no-metrics, rpc, no-rpc, rpc-cookie,
no-rpc-cookie, rpc-auth, no-rpc-auth, rpc-allowip, rpc-whitelist,
rpc-whitelist-default, rest, electrum, no-electrum, electrum-tls,
no-electrum-tls, electrum-tls-cert, electrum-tls-key, electrum-ws,
no-electrum-ws, electrum-wss, no-electrum-wss, electrum-wss-cert,
electrum-wss-key, electrum-public-host, no-electrum-public-host,
electrum-max-connections-per-ip, electrum-max-subscriptions-per-ip,
electrum-limit-exclude, zmqpubrawblock, no-zmqpubrawblock, zmqpubrawblockhwm,
zmqpubhashblock, no-zmqpubhashblock, zmqpubhashblockhwm, zmqpubrawtx,
no-zmqpubrawtx, zmqpubrawtxhwm, zmqpubhashtx, no-zmqpubhashtx,
zmqpubhashtxhwm, zmqpubsequence, no-zmqpubsequence, zmqpubsequencehwm, v1,
blocksonly, listen, listenonion, torcontrol, torpassword, externalip, bind,
port, maxconnections, maxuploadtarget, whitelist, whitebind, script-threads,
asmap, no-asmap, proxy, no-proxy, onion, no-onion, onlynet, peer, connect,
signetchallenge, signetseednode). includeconf takes a non-empty path string or
non-empty array of up to 16 paths resolved relative to the primary file's
directory; included files cannot contain includeconf, section-scoped includes
cannot contain table headers, and primary keys override earlier then later
includes. Set no-asmap = false to restore
the embedded ASMap (the TOML equivalent of --embedded-asmap). Set no-metrics = true,
no-rpc = true, no-rpc-cookie = true, no-proxy = true, no-onion = true,
no-rpc-auth = true, no-electrum = true, no-electrum-tls = true,
no-electrum-ws = true, no-electrum-wss = true, no-electrum-public-host = true,
no-zmqpubrawblock = true, no-zmqpubhashblock = true, no-zmqpubrawtx = true,
no-zmqpubhashtx = true, or no-zmqpubsequence = true to clear an inherited
metrics address, rpc address (and suppress inherited RPC-dependent keys),
rpc-cookie path, proxy address, onion address, rpc-auth list, electrum address,
electrum TLS address, electrum WS address, electrum WSS address, electrum
public host, or ZMQ endpoint (false is an error). Use a single-line or
multi-line string array for onlynet (distinct ipv4, ipv6, or onion values; an
empty array clears inherited restrictions), for rpc-auth (1 to 16 entries), for
rpc-allowip, rpc-whitelist, electrum-limit-exclude, or whitelist (up to 64
entries; an empty array clears inherited entries), for whitebind (up to 16
entries; an empty array clears inherited entries), and for peer or connect (up
to 8 targets per section). An empty peer or connect array clears inherited
targets; on regtest, elo then runs standalone and requires rpc, listen, bind, or whitebind.
signetchallenge and signetseednode (a string array) go under [signet], or at top
level when the network is signet. An empty signetseednode array clears inherited
seed nodes, and changing signetchallenge in [signet] or on the CLI clears
inherited seed nodes. CLI flags override the active network section, then
global settings, then built-in defaults. Each rpc-auth,
rpc-allowip, rpc-whitelist, electrum-limit-exclude, whitelist, whitebind,
onlynet, peer, connect, or signetseednode setting replaces the inherited list.

Exit codes:
  0    Clean stop (SIGINT/SIGTERM, stop RPC, --help, or --version)
  1    Host, runtime, or storage fault
  2    Invalid command-line arguments or configuration
  101  Internal panic
";

const EXIT_USAGE: u8 = 2;

const RPC_WAITS_FINISH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

const REPEAT_SIGNAL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

fn main() -> std::process::ExitCode {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        last(&elo::logging::Last::Panic { reason: info });
        default_hook(info);
    }));

    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let options = match parse(&args) {
        Ok(CliAction::Run(options)) => *options,
        Ok(CliAction::Help) => return print(format_args!("{HELP}")),
        Ok(CliAction::Version) => return print(format_args!("{VERSION}\n")),
        Err(ParseError::ConfigIo { path, message }) => {
            return exit(&format_args!("config: {}: {message}", path.display()));
        }
        Err(error) => {
            use std::io::Write;
            let mut stderr = std::io::stderr().lock();
            let _ = match error {
                ParseError::Config(error) => writeln!(stderr, "elo: {error}"),
                _ => writeln!(
                    stderr,
                    "elo: {error}\n{USAGE}\nTry 'elo --help' for more information."
                ),
            };
            return std::process::ExitCode::from(EXIT_USAGE);
        }
    };

    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return exit(&format_args!("runtime: {error}")),
    };
    let code = runtime.block_on(run(options));
    runtime.shutdown_background();
    code
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct UtreexoBridgeOptions {
    proofs_from: u32,
}

#[derive(Debug, PartialEq, Eq)]
struct StorageOptions {
    datadir: std::path::PathBuf,
    blockfilterindex: bool,
    txindex: bool,
    electrumindex: bool,
    utreexobridge: Option<UtreexoBridgeOptions>,
    serve_bspent: bool,
    swiftsync: Option<std::path::PathBuf>,
    nursery_bytes: std::num::NonZeroUsize,
    prune: elo::chain::PruneMode,
}

#[derive(Debug, PartialEq, Eq)]
struct RpcOptions {
    address: std::net::SocketAddr,
    auth: elo::rpc::AuthConfig,
    allow_list: elo::rpc::RpcAllowList,
    whitelist: elo::rpc::RpcWhitelist,
    rest: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum AsmapOption {
    Embedded,
    File(std::path::PathBuf),
    Disabled,
}

#[derive(Debug, PartialEq, Eq)]
struct ConfigFile {
    path: std::path::PathBuf,
    source: elo::logging::ConfigSource,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ListenBindings {
    Bind(std::net::SocketAddr),
    Whitebinds(
        non_empty_vec::NonEmptyVec<(std::net::SocketAddr, elo::net_permissions::NetPermissions)>,
    ),
    BindAndWhitebinds {
        bind: std::net::SocketAddr,
        whitebinds: non_empty_vec::NonEmptyVec<(
            std::net::SocketAddr,
            elo::net_permissions::NetPermissions,
        )>,
    },
}

impl ListenBindings {
    fn targets(&self) -> Vec<(std::net::SocketAddr, elo::net_permissions::NetPermissions)> {
        let mut targets = Vec::new();
        match self {
            Self::Bind(addr) => {
                targets.push((*addr, elo::net_permissions::NetPermissions::NONE));
            }
            Self::Whitebinds(whitebinds) => {
                targets.extend(whitebinds.as_slice().iter().copied());
            }
            Self::BindAndWhitebinds { bind, whitebinds } => {
                targets.push((*bind, elo::net_permissions::NetPermissions::NONE));
                targets.extend(whitebinds.as_slice().iter().copied());
            }
        }
        assert!(!targets.is_empty());
        assert!(targets.len() <= elo::net_permissions::P2P_LISTENERS_MAX);
        targets
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TorOnionOptions {
    endpoint: elo::torcontrol::TorControlEndpoint,
    password: Option<elo::torcontrol::TorPassword>,
    virtual_port: std::num::NonZeroU16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ListenOptions {
    bindings: ListenBindings,
    max_connections: std::num::NonZeroUsize,
    inbound_slots: std::num::NonZeroUsize,
}

#[derive(Clone, Copy)]
struct StartupTimes {
    started: std::time::Instant,
    open_started: std::time::Instant,
}

struct BoundTcpListener {
    listener: tokio::net::TcpListener,
    address: std::net::SocketAddr,
}

struct BoundP2pListener {
    tcp: BoundTcpListener,
    origin: elo::net_permissions::InboundOrigin,
    inbound_slots: std::num::NonZeroUsize,
    max_connections: std::num::NonZeroUsize,
}

struct BoundRpcListener<'a> {
    tcp: BoundTcpListener,
    options: &'a RpcOptions,
}

struct BoundElectrumTlsListener {
    tcp: BoundTcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
}

struct BoundListeners<'a> {
    p2p: Vec<BoundP2pListener>,
    metrics: Option<BoundTcpListener>,
    electrum: Option<BoundTcpListener>,
    electrum_tls: Option<BoundElectrumTlsListener>,
    electrum_ws: Option<BoundTcpListener>,
    electrum_wss: Option<BoundElectrumTlsListener>,
    zmq: Option<(elo::zmq::MessageSender, elo::zmq::Publisher)>,
    rpc: Option<BoundRpcListener<'a>>,
}

fn bind_p2p(
    target: std::net::SocketAddr,
    origin: elo::net_permissions::InboundOrigin,
    listen: &ListenOptions,
) -> Result<BoundP2pListener, String> {
    let listener =
        elo::net::listen_p2p(target).map_err(|error| format!("p2p: {target}: {error}"))?;
    let address = listener
        .local_addr()
        .map_err(|error| format!("p2p: {target}: {error}"))?;
    assert_ne!(address.port(), 0);
    Ok(BoundP2pListener {
        tcp: BoundTcpListener { listener, address },
        origin,
        inbound_slots: listen.inbound_slots,
        max_connections: listen.max_connections,
    })
}

fn bind_automatic_onion(
    virtual_port: std::num::NonZeroU16,
    listen: &ListenOptions,
) -> Result<BoundP2pListener, String> {
    let bind = |port| {
        bind_p2p(
            std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)),
            elo::net_permissions::InboundOrigin::Onion,
            listen,
        )
    };
    match virtual_port.checked_add(1) {
        Some(preferred) => bind(preferred.get()).or_else(|_| bind(0)),
        None => bind(0),
    }
}

fn bind_listeners(options: &Options) -> Result<BoundListeners<'_>, String> {
    let mut p2p = Vec::new();
    if let Some(listen) = &options.listen {
        let mut targets: Vec<_> = listen
            .bindings
            .targets()
            .into_iter()
            .filter(|&(target, _)| options.onion_bind != Some(target))
            .map(|(target, permissions)| (target, permissions.into()))
            .collect();
        targets.extend(
            options
                .onion_bind
                .map(|target| (target, elo::net_permissions::InboundOrigin::Onion)),
        );
        for (target, origin) in targets {
            p2p.push(bind_p2p(target, origin, listen)?);
        }
        assert!(!p2p.is_empty());
    }
    let metrics = options
        .metrics
        .map(|address| {
            let (listener, address) =
                listen(address).map_err(|error| format!("metrics: {address}: {error}"))?;
            assert_ne!(address.port(), 0);
            Ok::<_, String>(BoundTcpListener { listener, address })
        })
        .transpose()?;
    let electrum = options
        .electrum
        .map(|address| {
            let (listener, address) = elo::electrum::listen(address)
                .map_err(|error| format!("electrum: {address}: {error}"))?;
            assert_ne!(address.port(), 0);
            Ok::<_, String>(BoundTcpListener { listener, address })
        })
        .transpose()?;
    let electrum_tls = options
        .electrum_tls
        .as_ref()
        .map(|tls| {
            let acceptor = elo::electrum::load_tls_acceptor(&tls.cert, &tls.key)
                .map_err(|error| format!("electrum-tls: {error}"))?;
            let (listener, address) = elo::electrum::listen(tls.address)
                .map_err(|error| format!("electrum-tls: {}: {error}", tls.address))?;
            assert_ne!(address.port(), 0);
            Ok::<_, String>(BoundElectrumTlsListener {
                tcp: BoundTcpListener { listener, address },
                acceptor,
            })
        })
        .transpose()?;
    let electrum_ws = options
        .electrum_ws
        .map(|address| {
            let (listener, address) = elo::electrum::listen(address)
                .map_err(|error| format!("electrum-ws: {address}: {error}"))?;
            assert_ne!(address.port(), 0);
            Ok::<_, String>(BoundTcpListener { listener, address })
        })
        .transpose()?;
    let electrum_wss = options
        .electrum_wss
        .as_ref()
        .map(|wss| {
            let acceptor = elo::electrum::load_wss_tls_acceptor(&wss.cert, &wss.key)
                .map_err(|error| format!("electrum-wss: {error}"))?;
            let (listener, address) = elo::electrum::listen(wss.address)
                .map_err(|error| format!("electrum-wss: {}: {error}", wss.address))?;
            assert_ne!(address.port(), 0);
            Ok::<_, String>(BoundElectrumTlsListener {
                tcp: BoundTcpListener { listener, address },
                acceptor,
            })
        })
        .transpose()?;
    let zmq_addresses = elo::zmq::Addresses {
        rawblock: options.zmqpubrawblock.clone(),
        hashblock: options.zmqpubhashblock.clone(),
        rawtx: options.zmqpubrawtx.clone(),
        hashtx: options.zmqpubhashtx.clone(),
        sequence: options.zmqpubsequence.clone(),
        hwm: options.zmq_hwm,
    };
    let zmq_configured = !zmq_addresses.is_empty();
    let zmq = elo::zmq::bind(zmq_addresses, clock).map_err(|error| format!("zmq: {error}"))?;
    let rpc = options
        .rpc
        .as_ref()
        .map(|rpc_options| {
            let (listener, address) = listen_rpc(rpc_options.address)
                .map_err(|error| format!("rpc: {}: {error}", rpc_options.address))?;
            assert_ne!(address.port(), 0);
            Ok::<_, String>(BoundRpcListener {
                tcp: BoundTcpListener { listener, address },
                options: rpc_options,
            })
        })
        .transpose()?;
    if let Some(listen) = &options.listen
        && let Some(tor) = &options.tor_onion
        && options.onion_bind.is_none()
    {
        p2p.push(bind_automatic_onion(tor.virtual_port, listen)?);
    }
    assert!(p2p.len() <= elo::net_permissions::P2P_LISTENERS_MAX);
    assert_eq!(!p2p.is_empty(), options.listen.is_some());
    assert_eq!(metrics.is_some(), options.metrics.is_some());
    assert_eq!(electrum.is_some(), options.electrum.is_some());
    assert_eq!(electrum_tls.is_some(), options.electrum_tls.is_some());
    assert_eq!(electrum_ws.is_some(), options.electrum_ws.is_some());
    assert_eq!(electrum_wss.is_some(), options.electrum_wss.is_some());
    assert_eq!(zmq.is_some(), zmq_configured);
    assert_eq!(rpc.is_some(), options.rpc.is_some());
    Ok(BoundListeners {
        p2p,
        metrics,
        electrum,
        electrum_tls,
        electrum_ws,
        electrum_wss,
        zmq,
        rpc,
    })
}

#[derive(Debug, PartialEq, Eq)]
struct ElectrumTlsOptions {
    address: std::net::SocketAddr,
    cert: std::path::PathBuf,
    key: std::path::PathBuf,
}

#[derive(Debug, PartialEq, Eq)]
struct Options {
    network: elo::chainparams::Network,
    signet_seed_nodes: Vec<elo::net::SeedNode>,
    peers: elo::node::PeerMode,
    transport: elo::net::Transport,
    blocksonly: bool,
    listen: Option<ListenOptions>,
    onion_bind: Option<std::net::SocketAddr>,
    tor_onion: Option<TorOnionOptions>,
    externalip: Vec<elo::net::NetSocketAddr>,
    max_upload_target: elo::peer_control::UploadTarget,
    whitelist: Vec<elo::net_permissions::WhitelistEntry>,
    storage: Option<StorageOptions>,
    mempool_bytes: std::num::NonZeroUsize,
    config: Option<ConfigFile>,
    metrics: Option<std::net::SocketAddr>,
    rpc: Option<RpcOptions>,
    electrum: Option<std::net::SocketAddr>,
    electrum_tls: Option<ElectrumTlsOptions>,
    electrum_ws: Option<std::net::SocketAddr>,
    electrum_wss: Option<ElectrumTlsOptions>,
    electrum_public_host: Option<elo::config::ElectrumPublicHost>,
    electrum_per_ip_limits: elo::electrum::PerIpLimits,
    zmqpubrawblock: Vec<elo::zmq::EndpointAddress>,
    zmqpubhashblock: Vec<elo::zmq::EndpointAddress>,
    zmqpubrawtx: Vec<elo::zmq::EndpointAddress>,
    zmqpubhashtx: Vec<elo::zmq::EndpointAddress>,
    zmqpubsequence: Vec<elo::zmq::EndpointAddress>,
    zmq_hwm: elo::zmq::TopicHwm,
    script_threads: elo::script_pool::ScriptThreads,
    asmap: AsmapOption,
    proxy: elo::net::ProxyConfig,
}

async fn run(options: Options) -> std::process::ExitCode {
    let started = std::time::Instant::now();
    let mut signals = match Signals::new() {
        Ok(signals) => signals,
        Err(error) => return exit(&format_args!("signals: {error}")),
    };
    let stopping = Stopping::new(log_or_fallback);
    let asmap = match load_asmap(&options.asmap) {
        Ok(asmap) => asmap,
        Err(error) => return exit(&format_args!("asmap: {error}")),
    };
    let script_pool = match elo::script_pool::ScriptPool::new(options.script_threads) {
        Ok(pool) => pool,
        Err(error) => return exit(&format_args!("script threads: {error}")),
    };
    if let Err(error) = log(&elo::logging::Event::Start {
        version: env!("CARGO_PKG_VERSION"),
        network: options.network,
        transport: options.transport,
        script_threads: options.script_threads,
        datadir: options
            .storage
            .as_ref()
            .map(|storage| storage.datadir.as_path()),
        config: options
            .config
            .as_ref()
            .map(|config| (config.path.as_path(), config.source)),
    }) {
        return exit_stdout(error);
    }
    if options.proxy.is_configured()
        && let Err(error) = log(&elo::logging::Event::Proxy(options.proxy))
    {
        return exit_stdout(error);
    }
    let open_started = std::time::Instant::now();
    let bound_listeners = match bind_listeners(&options) {
        Ok(listeners) => listeners,
        Err(reason) => return exit(&reason),
    };
    let swiftsync_stop_height = if let Some(hints_path) = options
        .storage
        .as_ref()
        .and_then(|storage| storage.swiftsync.as_deref())
    {
        if options.peers.is_standalone() {
            return exit(
                &"swiftsync requires a peer that serves blocks and spent coins (use --peer or --connect)",
            );
        }
        match elo::swiftsync::validate_hintsfile_for_network(hints_path, options.network) {
            Ok(stop_height) => Some(stop_height),
            Err(reason) => return exit(&reason),
        }
    } else {
        None
    };
    let (chain_owner, chain) = match &options.storage {
        Some(storage) => {
            let network_dir = storage.datadir.join(options.network.dir_name());
            let cancelled = std::sync::Arc::new(std::sync::OnceLock::new());
            let stop_opening = cancelled.clone();
            let mut opening = std::pin::pin!(elo::chain::ChainOwner::open_with_prune_and_progress(
                options.network,
                network_dir.clone(),
                clock(),
                storage.nursery_bytes,
                options.mempool_bytes,
                storage.prune,
                script_pool,
                move |event| {
                    if let Some(&signal) = stop_opening.get() {
                        return Err(Either::First(signal));
                    }
                    match event {
                        elo::chain::OpenEvent::Migration(event) => {
                            log(&elo::logging::Event::Migrate(event)).map_err(Either::Second)
                        }
                        elo::chain::OpenEvent::MempoolEntry => Ok(()),
                    }
                },
            ));
            let opened = match signals.unless(opening.as_mut()).await {
                Ok(opened) => opened,
                Err(signal) => {
                    drop(bound_listeners);
                    cancelled.set(signal).expect("first signal while opening");
                    stopping.begin(Stopped::Signal(signal), elo::logging::StopPhase::Startup);
                    return match signals.during(&stopping, opening).await {
                        Ok((owner, _)) => {
                            let shutdown = owner.shutdown_without_flush();
                            match signals.during(&stopping, shutdown).await {
                                Ok(()) => stop(signal),
                                Err(error) => exit(&format_args!("storage: {error}")),
                            }
                        }
                        Err(error) => open_chain_error_exit(&network_dir, error),
                    };
                }
            };
            match opened {
                Ok(opened) => opened,
                Err(error) => return open_chain_error_exit(&network_dir, error),
            }
        }
        None => match elo::chain::ChainOwner::spawn_with_config(
            options.network,
            options.mempool_bytes,
            script_pool,
        ) {
            Ok(opened) => opened,
            Err(error) => return exit(&format_args!("chain: {error}")),
        },
    };
    let outcome = run_opened(
        &options,
        swiftsync_stop_height,
        asmap,
        chain,
        bound_listeners,
        &mut signals,
        &stopping,
        StartupTimes {
            started,
            open_started,
        },
    )
    .await;
    let shutdown = match &outcome {
        Err(failure) if failure.needs_utxo_flush() => {
            stopping.enter(elo::logging::StopPhase::UtxoFlush);
            signals.during(&stopping, chain_owner.shutdown()).await
        }
        Ok(_) | Err(_) => {
            signals
                .during(&stopping, chain_owner.shutdown_without_flush())
                .await
        }
    };
    match (outcome, shutdown) {
        (Ok(Stopped::Rpc), Ok(())) => {
            last(&elo::logging::Last::StopRpc);
            std::process::ExitCode::SUCCESS
        }
        (Ok(Stopped::Signal(signal)), Ok(())) => stop(signal),
        (Ok(_), Err(error)) => exit(&format_args!("storage: {error}")),
        (Err(RunFailure::Stdout(error) | RunFailure::StartupStdout(error)), Ok(())) => {
            exit_stdout(error)
        }
        (Err(reason), Ok(())) => exit(&reason),
        (Err(reason), Err(error)) => exit(&format_args!("{reason}, shutdown: {error}")),
    }
}

fn open_chain_error_exit(
    network_dir: &std::path::Path,
    error: elo::chain::OpenChainProgressError<Either<Signal, std::io::Error>>,
) -> std::process::ExitCode {
    match error {
        elo::chain::OpenChainProgressError::Open(error) => {
            exit(&format_args!("storage: {}: {error}", network_dir.display()))
        }
        elo::chain::OpenChainProgressError::Progress(Either::Second(error)) => exit_stdout(error),
        elo::chain::OpenChainProgressError::Progress(Either::First(signal)) => stop(signal),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stopped {
    Rpc,
    Signal(Signal),
}

struct Stopping<L> {
    cause: std::cell::Cell<Option<Stopped>>,
    phase: std::cell::Cell<elo::logging::StopPhase>,
    acknowledged: std::cell::Cell<Option<tokio::time::Instant>>,
    log: L,
}

impl<L: Fn(&elo::logging::Event<'_>)> Stopping<L> {
    fn new(log: L) -> Self {
        Self {
            cause: std::cell::Cell::new(None),
            phase: std::cell::Cell::new(elo::logging::StopPhase::Startup),
            acknowledged: std::cell::Cell::new(None),
            log,
        }
    }

    fn begin(&self, cause: Stopped, phase: elo::logging::StopPhase) {
        let Some(previous) = self.cause.replace(Some(cause)) else {
            self.phase.set(phase);
            self.write(cause);
            return;
        };
        assert_eq!(previous, Stopped::Rpc);
        assert_eq!(self.phase.get(), phase);
        if let Stopped::Signal(signal) = cause {
            self.acknowledge(signal);
        }
    }

    fn enter(&self, phase: elo::logging::StopPhase) {
        let previous = self.phase.replace(phase);
        assert!(previous <= phase);
        if previous != phase
            && let Some(cause) = self.cause.get()
        {
            self.write(cause);
        }
    }

    fn acknowledge(&self, signal: Signal) {
        let now = tokio::time::Instant::now();
        let throttled = self
            .acknowledged
            .get()
            .is_some_and(|last| now.saturating_duration_since(last) < REPEAT_SIGNAL_INTERVAL);
        if !throttled {
            self.acknowledged.set(Some(now));
            self.write(Stopped::Signal(signal));
        }
    }

    fn write(&self, cause: Stopped) {
        let trigger = match &cause {
            Stopped::Rpc => elo::logging::StopTrigger::Rpc,
            Stopped::Signal(signal) => elo::logging::StopTrigger::Signal(signal),
        };
        (self.log)(&elo::logging::Event::Stopping {
            trigger,
            phase: self.phase.get(),
        });
    }
}

enum RunFailure {
    Startup(String),
    StartupStdout(std::io::Error),
    Fatal(String),
    Storage(String),
    Stdout(std::io::Error),
    Shutdown(elo::node::ShutdownError),
}

impl RunFailure {
    fn needs_utxo_flush(&self) -> bool {
        match self {
            Self::Fatal(_) | Self::Stdout(_) => true,
            Self::Startup(_) | Self::StartupStdout(_) | Self::Storage(_) | Self::Shutdown(_) => {
                false
            }
        }
    }

    fn index(error: elo::index::IndexError) -> Self {
        if error.is_storage() {
            Self::Storage(format!("index: {error}"))
        } else {
            Self::Fatal(format!("index: {error}"))
        }
    }

    fn utreexo_bridge(error: elo::utreexo_bridge::UtreexoBridgeError) -> Self {
        if error.is_storage() {
            Self::Storage(format!("utreexo_bridge: {error}"))
        } else {
            Self::Fatal(format!("utreexo_bridge: {error}"))
        }
    }
}

impl std::fmt::Display for RunFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Startup(reason) | Self::Fatal(reason) | Self::Storage(reason) => {
                f.write_str(reason)
            }
            Self::StartupStdout(error) | Self::Stdout(error) => write!(f, "stdout: {error}"),
            Self::Shutdown(error) => error.fmt(f),
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "startup handoff keeps parsed options, swiftsync target, asmap, chain handle, bound listeners, signal state, and startup timestamps explicit"
)]
async fn run_opened(
    options: &Options,
    swiftsync_stop_height: Option<u32>,
    asmap: Option<(elo::asmap::Asmap, elo::logging::AsmapSource<'_>)>,
    chain: elo::chain::ChainHandle,
    bound_listeners: BoundListeners<'_>,
    signals: &mut Signals,
    stopping: &Stopping<impl Fn(&elo::logging::Event<'_>)>,
    times: StartupTimes,
) -> Result<Stopped, RunFailure> {
    assert!(times.open_started >= times.started);
    if swiftsync_stop_height.is_some() {
        match chain.check_swiftsync_empty().await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                return Err(RunFailure::Startup(format!("swiftsync: {error}")));
            }
            Err(_) => {
                return Err(RunFailure::Startup(String::from("chain owner closed")));
            }
        }
    }
    if options.peers.is_standalone() {
        assert!(bound_listeners.rpc.is_some() || !bound_listeners.p2p.is_empty());
        chain
            .drop_unconnected_headers()
            .await
            .map_err(|error| RunFailure::Startup(format!("chain: {error}")))?
            .map_err(|error| RunFailure::Storage(format!("chain: {error}")))?;
    }
    let index_config = match &options.storage {
        Some(storage) => elo::index::IndexConfig {
            blockfilterindex: storage.blockfilterindex,
            txindex: storage.txindex,
            electrumindex: storage.electrumindex,
        },
        None => elo::index::IndexConfig::default(),
    };
    let (mut index_runner, indexes) =
        if index_config.blockfilterindex || index_config.txindex || index_config.electrumindex {
            let mut opening = std::pin::pin!(elo::index::IndexRunner::open_handle_with_heights(
                chain.clone(),
                index_config
            ));
            let opened = match signals.unless(opening.as_mut()).await {
                Ok(opened) => opened,
                Err(signal) => {
                    drop(bound_listeners);
                    let stopped = Stopped::Signal(signal);
                    stopping.begin(stopped, elo::logging::StopPhase::Startup);
                    let opened = signals.during(stopping, opening).await;
                    return opened
                        .map(|_| stopped)
                        .map_err(|error| RunFailure::Startup(format!("index: {error}")));
                }
            };
            let (runner, heights) =
                opened.map_err(|error| RunFailure::Startup(format!("index: {error}")))?;
            (Some(runner), heights)
        } else {
            (None, elo::index::IndexHeights::default())
        };
    let (mut utreexo_bridge_runner, utreexo_bridge_handle) = if let Some(bridge) = options
        .storage
        .as_ref()
        .and_then(|storage| storage.utreexobridge)
    {
        let dir = network_dir(options).expect("utreexobridge requires datadir");
        let mut opening = std::pin::pin!(elo::utreexo_bridge::UtreexoBridgeRunner::open(
            chain.clone(),
            dir,
            bridge.proofs_from,
        ));
        let opened = match signals.unless(opening.as_mut()).await {
            Ok(opened) => opened,
            Err(signal) => {
                drop(bound_listeners);
                let stopped = Stopped::Signal(signal);
                stopping.begin(stopped, elo::logging::StopPhase::Startup);
                let opened = signals.during(stopping, opening).await;
                return opened
                    .map(|_| stopped)
                    .map_err(|error| RunFailure::Startup(format!("utreexo_bridge: {error}")));
            }
        };
        let (runner, handle) =
            opened.map_err(|error| RunFailure::Startup(format!("utreexo_bridge: {error}")))?;
        (Some(runner), Some(handle))
    } else {
        (None, None)
    };
    let first_phase = if index_runner.is_some() || utreexo_bridge_runner.is_some() {
        elo::logging::StopPhase::IndexDrain
    } else {
        elo::logging::StopPhase::UtxoFlush
    };
    if let Some((map, source)) = &asmap {
        log(&elo::logging::Event::Asmap {
            source: *source,
            asmap: map,
        })
        .map_err(RunFailure::StartupStdout)?;
    }
    match chain.mempool_load_outcome() {
        elo::mempool_persist::LoadOutcome::Loaded(report) => {
            log(&elo::logging::Event::MempoolReload(report)).map_err(RunFailure::StartupStdout)?;
        }
        elo::mempool_persist::LoadOutcome::Missing => {}
        elo::mempool_persist::LoadOutcome::Corrupt(error) => {
            log(&elo::logging::Event::PeerCache(
                elo::logging::PeerCacheWarning::MempoolReset(error),
            ))
            .map_err(RunFailure::StartupStdout)?;
        }
    }
    match chain.fee_estimates_load_outcome() {
        elo::fee_persist::LoadOutcome::Loaded(report) => {
            log(&elo::logging::Event::FeeEstimatesReload(report))
                .map_err(RunFailure::StartupStdout)?;
        }
        elo::fee_persist::LoadOutcome::Empty | elo::fee_persist::LoadOutcome::Missing => {}
        elo::fee_persist::LoadOutcome::Reset(reason) => {
            log(&elo::logging::Event::PeerCache(
                elo::logging::PeerCacheWarning::FeeEstimatesReset(reason),
            ))
            .map_err(RunFailure::StartupStdout)?;
        }
    }
    let net_group = elo::netgroup::NetGroupManager::new(asmap.map(|(map, _)| map));
    let secret_key = elo::addrman::random_secret_key()
        .map_err(|error| RunFailure::Startup(format!("addrman: {error}")))?;
    let addr_rng = elo::addrman::SystemAddrRng::from_urandom()
        .map_err(|error| RunFailure::Startup(format!("addrman: {error}")))?;
    let network_dir = network_dir(options);
    let addrman = match &network_dir {
        Some(dir) => {
            let (addrman, outcome) =
                elo::addrman::AddrMan::load(dir, options.network, net_group, secret_key)
                    .map_err(|error| RunFailure::Startup(format!("addrman: {error}")))?;
            if outcome == elo::addrman::LoadOutcome::Corrupt {
                log(&elo::logging::Event::PeerCache(
                    elo::logging::PeerCacheWarning::AddrManReset,
                ))
                .map_err(RunFailure::StartupStdout)?;
            }
            addrman
        }
        None => elo::addrman::AddrMan::new(secret_key, options.network, net_group),
    };
    let anchors_dir = anchors_dir(options);
    let (anchors, anchor_removal) = match &anchors_dir {
        Some(dir) => elo::anchors::prepare(dir, options.network)
            .map_err(|error| RunFailure::Startup(format!("anchors: {error}")))?,
        None => Default::default(),
    };
    let bootstrap_warning = bootstrap_warning(
        options.network,
        &options.signet_seed_nodes,
        &options.peers,
        options.proxy,
        &anchors,
        addrman.reachable_len(options.proxy),
    );
    let mut peer_config = options
        .peers
        .build_policy(anchors)
        .map_err(|error| RunFailure::Startup(format!("peer manager: {error}")))?
        .with_proxy(options.proxy)
        .with_whitelist(options.whitelist.clone());
    let p2p_listeners = bound_listeners.p2p;
    if let Some(bound) = p2p_listeners.first() {
        peer_config = peer_config.with_max_connections(bound.max_connections.get());
    }
    let bans = match &network_dir {
        Some(dir) => match elo::ban::load(dir, clock())
            .map_err(|error| RunFailure::Startup(format!("banlist: {error}")))?
        {
            elo::ban::LoadOutcome::Loaded(bans) => bans,
            elo::ban::LoadOutcome::Missing => elo::ban::BanList::default(),
            elo::ban::LoadOutcome::Corrupt => {
                log(&elo::logging::Event::PeerCache(
                    elo::logging::PeerCacheWarning::BanListReset,
                ))
                .map_err(RunFailure::StartupStdout)?;
                elo::ban::BanList::default()
            }
        },
        None => elo::ban::BanList::default(),
    };
    let eviction_secret = elo::addrman::random_secret_key()
        .map_err(|error| RunFailure::Startup(format!("eviction keys: {error}")))?;
    let eviction_k0 = u64::from_le_bytes(eviction_secret[0..8].try_into().expect("8 bytes"));
    let eviction_k1 = u64::from_le_bytes(eviction_secret[8..16].try_into().expect("8 bytes"));
    let peer_manager = elo::peer_manager::PeerManager::new(peer_config, addrman)
        .with_eviction_keys((eviction_k0, eviction_k1))
        .with_bans(bans);
    let local_services = if !p2p_listeners.is_empty() {
        let mut services = if options
            .storage
            .as_ref()
            .is_some_and(|storage| !storage.prune.is_enabled())
        {
            elo::net::ServiceFlags::NETWORK_WITNESS
        } else {
            elo::net::ServiceFlags::NONE
        };
        if options
            .storage
            .as_ref()
            .is_some_and(|storage| storage.blockfilterindex)
        {
            services = services.with(elo::net::ServiceFlags::COMPACT_FILTERS);
        }
        if options
            .storage
            .as_ref()
            .is_some_and(|storage| storage.serve_bspent && !storage.prune.is_enabled())
        {
            services = services.with(elo::net::ServiceFlags::BSPENT);
        }
        if options.transport != elo::net::Transport::V1Only {
            services = services.with(elo::net::ServiceFlags::P2P_V2);
        }
        services
    } else {
        elo::net::ServiceFlags::NONE
    };
    if let Some(bound) = p2p_listeners.first() {
        assert_eq!(
            peer_manager.inbound_slots_limit(),
            bound.inbound_slots.get()
        );
    }
    let local_addresses = elo::net::SharedLocalAddresses::new();
    let mut onion_target = None;
    for bound in &p2p_listeners {
        match bound.origin {
            elo::net_permissions::InboundOrigin::Direct(_) => {
                let address = elo::net::NetSocketAddr::from_socket_addr(bound.tcp.address);
                assert!(local_addresses.insert(address, elo::net::LocalScore::Bind));
            }
            elo::net_permissions::InboundOrigin::Onion => {
                assert!(onion_target.is_none());
                onion_target = Some(bound.tcp.address);
            }
        }
    }
    for &external in &options.externalip {
        assert!(local_addresses.insert(external, elo::net::LocalScore::Manual));
    }
    let tor_controller = options.tor_onion.as_ref().map(|tor| {
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let controller = elo::torcontrol::TorController::new(elo::torcontrol::TorControlConfig {
            endpoint: tor.endpoint.clone(),
            password: tor.password.clone(),
            target: onion_target.expect("an onion service has a bound listener"),
            virtual_port: tor.virtual_port,
            key_dir: network_dir.clone(),
            local_addresses: local_addresses.clone(),
        });
        (stop, tokio::spawn(controller.run(stopped, log_or_fallback)))
    });

    if let Err(signal) = signals.unless(tokio::task::yield_now()).await {
        let stopped = Stopped::Signal(signal);
        stopping.begin(stopped, elo::logging::StopPhase::Startup);
        return Ok(stopped);
    }
    let metrics_listener = bound_listeners.metrics;
    let electrum_listener = bound_listeners.electrum;
    let electrum_tls_listener = bound_listeners.electrum_tls;
    let electrum_ws_listener = bound_listeners.electrum_ws;
    let electrum_wss_listener = bound_listeners.electrum_wss;
    let zmq_publisher = match bound_listeners.zmq {
        Some((sender, publisher)) => {
            chain
                .attach_zmq(sender)
                .await
                .map_err(|error| RunFailure::Startup(format!("chain: {error}")))?;
            Some(publisher)
        }
        None => None,
    };
    let anchors_outcome = anchor_removal
        .commit_with_outcome()
        .map_err(|error| RunFailure::Startup(format!("anchors: {error}")))?;
    if anchors_outcome == elo::anchors::LoadOutcome::Corrupt {
        log(&elo::logging::Event::PeerCache(
            elo::logging::PeerCacheWarning::AnchorsReset,
        ))
        .map_err(RunFailure::StartupStdout)?;
    }
    if let Some(warning) = bootstrap_warning {
        log(&elo::logging::Event::Bootstrap(warning)).map_err(RunFailure::StartupStdout)?;
    }
    let rpc_peers: std::rc::Rc<elo::node::RpcPeers> =
        std::rc::Rc::new(std::cell::RefCell::new(std::collections::BTreeMap::new()));
    let rpc_stale_tip: std::rc::Rc<elo::node::RpcStaleTip> =
        std::rc::Rc::new(std::cell::Cell::new(false));
    let (submitter, submissions) = elo::submission::channel();
    let (peer_controller, peer_commands) = elo::peer_control::channel();
    let rpc = match bound_listeners.rpc {
        None => None,
        Some(BoundRpcListener {
            tcp:
                BoundTcpListener {
                    listener: rpc_listener,
                    address,
                },
            options: rpc_options,
        }) => {
            let peer_view = std::rc::Rc::clone(&rpc_peers);
            let stale_tip_view = std::rc::Rc::clone(&rpc_stale_tip);
            let server = elo::rpc::Server::start_with_handle_and_proxy(
                chain.clone(),
                rpc_options.auth.clone(),
                times.started,
                move || peer_view.borrow().values().cloned().collect(),
                move || stale_tip_view.get(),
                options.proxy,
            )
            .map_err(|error| {
                RunFailure::Startup(match rpc_options.auth.cookie() {
                    Some(cookie) => format!("rpc: {}: {error}", cookie.display()),
                    None => format!("rpc: {error}"),
                })
            })?;
            let zmq_notifications = zmq_publisher
                .as_ref()
                .map(elo::zmq::Publisher::notifications)
                .unwrap_or_default();
            let mut server = server
                .with_indexes(index_config)
                .with_zmq_notifications(zmq_notifications)
                .with_submitter(submitter)
                .with_peer_controller(peer_controller)
                .with_allow_list(rpc_options.allow_list.clone())
                .with_whitelist(rpc_options.whitelist.clone())
                .with_rest(rpc_options.rest)
                .with_standalone(options.peers.is_standalone())
                .with_local_services(local_services)
                .with_blocksonly(options.blocksonly)
                .with_local_addresses(local_addresses.clone());
            if let Some(storage) = &options.storage {
                server = server.with_snapshot_dir(storage.datadir.clone());
            }
            if let Some(handle) = &utreexo_bridge_handle {
                server = server.with_utreexo_bridge(handle.clone());
            }
            Some((server, rpc_listener, address, rpc_options))
        }
    };
    let listener = match metrics_listener {
        None => None,
        Some(BoundTcpListener { listener, address }) => {
            log(&elo::logging::Event::Metrics { address }).map_err(RunFailure::StartupStdout)?;
            Some(listener)
        }
    };
    let rpc = match rpc {
        None => None,
        Some((server, rpc_listener, address, rpc_options)) => {
            log(&elo::logging::Event::Rpc {
                address,
                cookie: rpc_options.auth.cookie(),
                allow_list: &rpc_options.allow_list,
                whitelist: &rpc_options.whitelist,
                rest: rpc_options.rest,
            })
            .map_err(RunFailure::StartupStdout)?;
            if let Some(event) =
                rpc_exposed_event(address, &rpc_options.allow_list, rpc_options.rest)
            {
                log(&event).map_err(RunFailure::StartupStdout)?;
            }
            Some((server, rpc_listener))
        }
    };
    if let Some(publisher) = &zmq_publisher {
        let mut bound_addresses = Vec::new();
        for (topic, address) in publisher.addresses() {
            log(&elo::logging::Event::Zmq { topic, address }).map_err(RunFailure::StartupStdout)?;
            bound_addresses.push(address);
        }
        for event in zmq_exposed_events(bound_addresses) {
            log(&event).map_err(RunFailure::StartupStdout)?;
        }
    }
    let electrum_endpoints = elo::electrum::Endpoints::new(
        electrum_listener,
        electrum_tls_listener,
        electrum_ws_listener,
        electrum_wss_listener,
    );
    let mut electrum_runner = match electrum_endpoints {
        None => None,
        Some(endpoints) => {
            if let Some(BoundTcpListener { address, .. }) = endpoints.tcp() {
                log(&elo::logging::Event::Electrum { address: *address })
                    .map_err(RunFailure::StartupStdout)?;
                if let Some(event) = electrum_exposed_event(*address) {
                    log(&event).map_err(RunFailure::StartupStdout)?;
                }
            }
            if let Some(BoundElectrumTlsListener { tcp, .. }) = endpoints.tls() {
                log(&elo::logging::Event::ElectrumTls {
                    address: tcp.address,
                })
                .map_err(RunFailure::StartupStdout)?;
            }
            if let Some(BoundTcpListener { address, .. }) = endpoints.ws() {
                log(&elo::logging::Event::ElectrumWs { address: *address })
                    .map_err(RunFailure::StartupStdout)?;
                if let Some(event) = electrum_exposed_event(*address) {
                    log(&event).map_err(RunFailure::StartupStdout)?;
                }
            }
            if let Some(BoundElectrumTlsListener { tcp, .. }) = endpoints.wss() {
                log(&elo::logging::Event::ElectrumWss {
                    address: tcp.address,
                })
                .map_err(RunFailure::StartupStdout)?;
            }
            let bound_port = |address: std::net::SocketAddr| {
                std::num::NonZeroU16::new(address.port()).expect("bound port is non-zero")
            };
            let mut server = elo::electrum::Server::new(chain.clone(), clock)
                .with_per_ip_limits(options.electrum_per_ip_limits.clone());
            if let Some(host) = &options.electrum_public_host {
                server = server.with_advertised_host(elo::electrum::AdvertisedHost {
                    host: host.clone(),
                    ports: endpoints.as_ref().map(
                        |tcp| bound_port(tcp.address),
                        |tls| bound_port(tls.tcp.address),
                    ),
                });
            }
            Some(server.into_runner(endpoints.map(
                |tcp| tcp.listener,
                |tls| elo::electrum::TlsListener {
                    listener: tls.tcp.listener,
                    acceptor: tls.acceptor,
                },
            )))
        }
    };
    for bound in &p2p_listeners {
        log(&elo::logging::Event::P2pListen {
            address: bound.tcp.address,
            inbound_slots: bound.inbound_slots,
            max_connections: bound.max_connections,
        })
        .map_err(RunFailure::StartupStdout)?;
    }
    let mut metrics = elo::metrics::Metrics::from_handle_with_indexes(&chain, index_config);
    if let Some(handle) = &utreexo_bridge_handle {
        metrics = metrics.with_utreexo_bridge(handle.clone());
    }
    let serve = async {
        match listener {
            Some(listener) => metrics.serve(listener).await,
            None => std::future::pending().await,
        }
    };
    let zmq_serve = async {
        match zmq_publisher {
            Some(publisher) => publisher.serve(&metrics, log).await,
            None => std::future::pending().await,
        }
    };
    let mut prune_events = chain.watch_prune_events();
    let index_chain = chain.clone();
    let index_serve = async {
        match &mut index_runner {
            Some(runner) => {
                let mut throttle = elo::index::IndexProgressThrottle::default();
                runner
                    .run(|progress| {
                        let tip_height = index_chain.snapshot().tip().height();
                        if throttle.should_emit(progress, tip_height, tokio::time::Instant::now()) {
                            log(&elo::logging::Event::Index {
                                name: progress.name.name(),
                                height: progress.height,
                            })
                        } else {
                            Ok(())
                        }
                    })
                    .await
            }
            None => std::future::pending().await,
        }
    };
    let utreexo_bridge_serve = async {
        match &mut utreexo_bridge_runner {
            Some(runner) => {
                let mut throttle = elo::utreexo_bridge::UtreexoBridgeProgressThrottle::default();
                let result = runner
                    .run(|event| match event {
                        elo::utreexo_bridge::UtreexoBridgeEvent::Progress {
                            height,
                            blocks_per_sec,
                            grid_blocks,
                            caught_up,
                            rewound,
                        } => {
                            if throttle.should_emit(caught_up, rewound, tokio::time::Instant::now())
                            {
                                log(&elo::logging::Event::UtreexoBridge {
                                    height,
                                    blocks_per_sec,
                                    grid_blocks,
                                })
                            } else {
                                Ok(())
                            }
                        }
                        elo::utreexo_bridge::UtreexoBridgeEvent::Rebuild {
                            height,
                            undo_bound,
                            reason,
                        } => log(&elo::logging::Event::UtreexoRebuild {
                            height,
                            undo_bound,
                            reason,
                        }),
                        elo::utreexo_bridge::UtreexoBridgeEvent::Checkpoint {
                            height,
                            hash,
                            leaves,
                            matched,
                        } => log(&elo::logging::Event::UtreexoCheckpoint {
                            height,
                            hash,
                            leaves,
                            matched,
                        }),
                        elo::utreexo_bridge::UtreexoBridgeEvent::Stopped { height, reason } => {
                            log(&elo::logging::Event::UtreexoStopped {
                                height,
                                reason: &reason,
                            })
                        }
                    })
                    .await;
                match result {
                    Ok(_) => {
                        std::future::pending::<Result<std::convert::Infallible, std::io::Error>>()
                            .await
                    }
                    Err(error) => Err(error),
                }
            }
            None => std::future::pending().await,
        }
    };
    let snapshot = chain.snapshot();
    let serve_bspent = options
        .storage
        .as_ref()
        .is_some_and(|storage| storage.serve_bspent);
    let mut node = elo::node::Node::new_with_handle(
        chain,
        peer_manager,
        addr_rng,
        &options.peers,
        options.transport,
        options.proxy,
        &metrics,
        &rpc_peers,
        &rpc_stale_tip,
        network_dir,
    )
    .map_err(|_| RunFailure::Startup(String::from("chain already has an active peer manager")))?
    .with_submissions(submissions)
    .with_peer_commands(peer_commands)
    .with_local_services(local_services)
    .with_blocksonly(options.blocksonly)
    .with_local_addresses(local_addresses.clone())
    .with_serve_bspent(serve_bspent)
    .with_max_upload_target(options.max_upload_target)
    .with_signet_seed_nodes(options.signet_seed_nodes.clone());
    if let Some(stop_height) = swiftsync_stop_height {
        let hints_path = options
            .storage
            .as_ref()
            .and_then(|storage| storage.swiftsync.clone())
            .expect("swiftsync stop height requires hints path");
        node = node.with_swiftsync(elo::node::SwiftSyncRunConfig::new(
            hints_path,
            stop_height,
            options.network.magic(),
        ));
    }
    for bound in p2p_listeners {
        node = node.with_p2p_listener_from(bound.tcp.listener, bound.origin);
    }
    if let Some(handle) = utreexo_bridge_handle {
        node = node.with_utreexo_bridge(handle);
    }
    log(&elo::logging::Event::Ready {
        headers: snapshot.tip().height(),
        blocks: snapshot.block_count(),
        hash: snapshot.best_block_hash(),
        elapsed: times.open_started.elapsed(),
        indexes,
    })
    .map_err(RunFailure::StartupStdout)?;
    let done = {
        let prune_serve = async {
            loop {
                match prune_events.recv().await {
                    Ok(event) => {
                        log(&elo::logging::Event::Prune(event))?;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        return std::future::pending().await;
                    }
                }
            }
        };
        let zmq_and_prune_serve = async {
            match either(utreexo_bridge_serve, either(zmq_serve, prune_serve)).await {
                Either::First(result)
                | Either::Second(Either::First(result))
                | Either::Second(Either::Second(result)) => result,
            }
        };
        let (rpc_server, rpc_listener) = rpc.unzip();
        let stop_rpc = async {
            if let Some(server) = &rpc_server {
                server.stop_requested().await;
                stopping.begin(Stopped::Rpc, first_phase);
            }
            std::future::pending().await
        };
        let mut rpc_serve = std::pin::pin!(async {
            match rpc_server.as_ref().zip(rpc_listener) {
                Some((server, listener)) => {
                    let denial_limiter = elo::rpc::DenialLogLimiter::default();
                    server
                        .serve(
                            listener,
                            |kind| {
                                metrics.rpc_failed(kind);
                                log(&elo::logging::Event::RpcFailure { kind })
                            },
                            |denial| {
                                metrics.rpc_denied(denial.reason());
                                match denial_limiter.check(tokio::time::Instant::now()) {
                                    elo::rpc::DenialLogDecision::Emit { suppressed } => {
                                        log(&elo::logging::Event::RpcDenied { denial, suppressed })
                                    }
                                    elo::rpc::DenialLogDecision::Suppress => Ok(()),
                                }
                            },
                        )
                        .await
                }
                None => std::future::pending().await,
            }
        });
        let electrum_serve = async {
            match &mut electrum_runner {
                Some(runner) => runner.run(&metrics, log).await,
                None => std::future::pending().await,
            }
        };
        let done = beside(
            serve,
            beside(
                stop_rpc,
                either(
                    Box::pin(electrum_serve),
                    either(
                        Box::pin(zmq_and_prune_serve),
                        either(
                            Box::pin(index_serve),
                            either(rpc_serve.as_mut(), Box::pin(signals.unless(node.run(log)))),
                        ),
                    ),
                ),
            ),
        )
        .await;
        if let Either::Second(Either::Second(Either::Second(Either::Second(Err(signal))))) = &done {
            stopping.begin(Stopped::Signal(*signal), first_phase);
            if let Some(server) = &rpc_server {
                let finish = either(rpc_serve, server.finish_waits());
                let finish = tokio::time::timeout(RPC_WAITS_FINISH_TIMEOUT, finish);
                let _ = signals.during(stopping, finish).await;
            }
        }
        if let Some(runner) = electrum_runner {
            signals.during(stopping, runner.drain(&metrics)).await;
        }
        if let Some((stop, controller)) = tor_controller {
            let _ = stop.send(true);
            let _ = signals.during(stopping, controller).await;
        }
        done
    };
    let mut outcome = match done {
        Either::First(Ok(never))
        | Either::Second(Either::First(Ok(never)))
        | Either::Second(Either::Second(Either::First(Ok(never)))) => match never {},
        Either::First(Err(error))
        | Either::Second(Either::First(Err(error)))
        | Either::Second(Either::Second(Either::First(Err(elo::index::RunError::Stdout(error)))))
        | Either::Second(Either::Second(Either::Second(Either::First(Err(error))))) => {
            Err(RunFailure::Stdout(error))
        }
        Either::Second(Either::Second(Either::First(Err(elo::index::RunError::Index(error))))) => {
            Err(RunFailure::index(error))
        }
        Either::Second(Either::Second(Either::Second(Either::First(Ok(()))))) => {
            stopping.begin(Stopped::Rpc, first_phase);
            Ok(Stopped::Rpc)
        }
        Either::Second(Either::Second(Either::Second(Either::Second(Err(signal))))) => {
            Ok(Stopped::Signal(signal))
        }
        Either::Second(Either::Second(Either::Second(Either::Second(Ok(error))))) => {
            Err(match error {
                elo::node::RunStop::Storage(reason) => RunFailure::Storage(reason),
                elo::node::RunStop::Fatal(reason) => RunFailure::Fatal(reason),
                elo::node::RunStop::Stdout(error) => RunFailure::Stdout(error),
            })
        }
    };
    stopping.enter(first_phase);
    if let Some(runner) = &mut index_runner
        && let Err(error) = signals.during(stopping, runner.drain()).await
    {
        outcome = Err(match outcome {
            Err(reason) if matches!(reason, RunFailure::Storage(_)) || error.is_storage() => {
                RunFailure::Storage(format!("{reason}, index: {error}"))
            }
            Err(reason) => RunFailure::Fatal(format!("{reason}, index: {error}")),
            Ok(_) => RunFailure::index(error),
        });
    }
    if let Some(runner) = &mut utreexo_bridge_runner
        && let Err(error) = signals.during(stopping, runner.drain()).await
    {
        let bridge_error = RunFailure::utreexo_bridge(error);
        outcome = Err(match outcome {
            Err(reason)
                if matches!(reason, RunFailure::Storage(_))
                    || matches!(bridge_error, RunFailure::Storage(_)) =>
            {
                RunFailure::Storage(format!("{reason}, {bridge_error}"))
            }
            Err(reason) => RunFailure::Fatal(format!("{reason}, {bridge_error}")),
            Ok(_) => bridge_error,
        });
    }
    match outcome {
        Ok(reason) => {
            let shutdown =
                node.shutdown_with_log(anchors_dir.as_deref(), |phase| stopping.enter(phase), log);
            match signals.during(stopping, shutdown).await {
                Ok(()) => {
                    drain_prune_events(&mut prune_events, log).map_err(|error| {
                        RunFailure::Shutdown(elo::node::ShutdownError::Stdout(error))
                    })?;
                    Ok(reason)
                }
                Err(error) => Err(RunFailure::Shutdown(error)),
            }
        }
        Err(error) => {
            stopping.enter(elo::logging::StopPhase::UtxoFlush);
            signals.during(stopping, node.drain_background()).await;
            Err(error)
        }
    }
}

fn drain_prune_events(
    prune_events: &mut tokio::sync::broadcast::Receiver<elo::chain::PruneEvent>,
    mut on_log: impl FnMut(&elo::logging::Event<'_>) -> Result<(), std::io::Error>,
) -> Result<(), std::io::Error> {
    const DRAIN_ITERATIONS_MAX: usize = elo::chain::PRUNE_EVENTS_CAPACITY + 1;
    for _ in 0..DRAIN_ITERATIONS_MAX {
        match prune_events.try_recv() {
            Ok(event) => on_log(&elo::logging::Event::Prune(event))?,
            Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => {}
            Err(
                tokio::sync::broadcast::error::TryRecvError::Empty
                | tokio::sync::broadcast::error::TryRecvError::Closed,
            ) => break,
        }
    }
    Ok(())
}

fn network_dir(options: &Options) -> Option<std::path::PathBuf> {
    options
        .storage
        .as_ref()
        .map(|storage| storage.datadir.join(options.network.dir_name()))
}

fn anchors_dir(options: &Options) -> Option<std::path::PathBuf> {
    match (&options.storage, &options.peers) {
        (Some(storage), elo::node::PeerMode::Automatic { .. }) => {
            Some(storage.datadir.join(options.network.dir_name()))
        }
        (_, elo::node::PeerMode::ConnectOnly { .. } | elo::node::PeerMode::Standalone)
        | (None, elo::node::PeerMode::Automatic { .. }) => None,
    }
}

fn load_asmap(
    option: &AsmapOption,
) -> Result<Option<(elo::asmap::Asmap, elo::logging::AsmapSource<'_>)>, elo::asmap::LoadError> {
    match option {
        AsmapOption::Embedded => {
            let map = elo::asmap::Asmap::embedded().map_err(elo::asmap::LoadError::Invalid)?;
            Ok(Some((map, elo::logging::AsmapSource::Embedded)))
        }
        AsmapOption::File(path) => {
            let map = elo::asmap::Asmap::from_file(path)?;
            Ok(Some((map, elo::logging::AsmapSource::File(path))))
        }
        AsmapOption::Disabled => Ok(None),
    }
}

fn clock() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn listen(
    address: std::net::SocketAddr,
) -> Result<(tokio::net::TcpListener, std::net::SocketAddr), std::io::Error> {
    let listener = elo::metrics::Metrics::listen(address)?;
    let address = listener.local_addr()?;
    assert_ne!(address.port(), 0);
    Ok((listener, address))
}

fn listen_rpc(
    address: std::net::SocketAddr,
) -> Result<(tokio::net::TcpListener, std::net::SocketAddr), std::io::Error> {
    let listener = elo::rpc::Server::listen(address)?;
    let address = listener.local_addr()?;
    assert_ne!(address.port(), 0);
    Ok((listener, address))
}

enum Either<A, B> {
    First(A),
    Second(B),
}

async fn either<A, B>(
    first: impl Future<Output = A>,
    second: impl Future<Output = B>,
) -> Either<A, B> {
    let mut first = std::pin::pin!(first);
    let mut second = std::pin::pin!(second);
    std::future::poll_fn(|context| {
        if let std::task::Poll::Ready(output) = second.as_mut().poll(context) {
            return std::task::Poll::Ready(Either::Second(output));
        }
        if let std::task::Poll::Ready(output) = first.as_mut().poll(context) {
            return std::task::Poll::Ready(Either::First(output));
        }
        std::task::Poll::Pending
    })
    .await
}

async fn beside<T>(
    background: impl Future<Output = std::convert::Infallible>,
    work: impl Future<Output = T>,
) -> T {
    let mut background = std::pin::pin!(background);
    let mut work = std::pin::pin!(work);
    std::future::poll_fn(|context| {
        if let std::task::Poll::Ready(output) = work.as_mut().poll(context) {
            return std::task::Poll::Ready(output);
        }
        match background.as_mut().poll(context) {
            std::task::Poll::Ready(never) => match never {},
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    })
    .await
}

fn stop(signal: Signal) -> std::process::ExitCode {
    last(&elo::logging::Last::Stop { signal: &signal });
    std::process::ExitCode::SUCCESS
}

fn exit(reason: &dyn std::fmt::Display) -> std::process::ExitCode {
    last(&elo::logging::Last::Exit { reason });
    std::process::ExitCode::FAILURE
}

fn exit_stdout(error: std::io::Error) -> std::process::ExitCode {
    last(&elo::logging::Last::Stdout { error: &error });
    std::process::ExitCode::FAILURE
}

fn print(text: std::fmt::Arguments<'_>) -> std::process::ExitCode {
    use std::io::Write;
    let mut stdout = std::io::stdout().lock();
    match stdout.write_fmt(text).and_then(|()| stdout.flush()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => exit_stdout(error),
    }
}

fn log(event: &elo::logging::Event<'_>) -> Result<(), std::io::Error> {
    event.write(&mut std::io::stdout().lock())
}

fn log_or_fallback(event: &elo::logging::Event<'_>) {
    event.write_or_fallback(&mut std::io::stdout().lock(), &mut std::io::stderr().lock());
}

fn last(event: &elo::logging::Last<'_>) {
    event.write(&mut std::io::stdout().lock(), &mut std::io::stderr().lock());
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Signal {
    Terminate,
    Interrupt,
}

impl std::fmt::Display for Signal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Signal::Terminate => write!(f, "SIGTERM"),
            Signal::Interrupt => write!(f, "SIGINT"),
        }
    }
}

struct Signals {
    terminate: tokio::signal::unix::Signal,
    interrupt: tokio::signal::unix::Signal,
}

impl Signals {
    fn new() -> Result<Self, std::io::Error> {
        Ok(Self {
            terminate: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?,
            interrupt: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?,
        })
    }

    async fn unless<T>(&mut self, work: impl Future<Output = T>) -> Result<T, Signal> {
        let mut work = std::pin::pin!(work);
        std::future::poll_fn(|context| {
            if let std::task::Poll::Ready(signal) = self.poll_next(context) {
                return std::task::Poll::Ready(Err(signal));
            }
            work.as_mut().poll(context).map(Ok)
        })
        .await
    }

    async fn during<T>(
        &mut self,
        stopping: &Stopping<impl Fn(&elo::logging::Event<'_>)>,
        work: impl Future<Output = T>,
    ) -> T {
        let mut work = std::pin::pin!(work);
        loop {
            match self.unless(work.as_mut()).await {
                Ok(output) => return output,
                Err(signal) => stopping.acknowledge(signal),
            }
        }
    }

    fn poll_next(&mut self, context: &mut std::task::Context<'_>) -> std::task::Poll<Signal> {
        for (handler, signal) in [
            (&mut self.terminate, Signal::Terminate),
            (&mut self.interrupt, Signal::Interrupt),
        ] {
            if let std::task::Poll::Ready(received) = handler.poll_recv(context) {
                assert!(received.is_some(), "{signal}: the signal driver ended");
                return std::task::Poll::Ready(signal);
            }
        }
        std::task::Poll::Pending
    }
}

#[derive(Debug, PartialEq, Eq)]
enum CliAction {
    Run(Box<Options>),
    Help,
    Version,
}

#[derive(Debug, PartialEq, Eq)]
enum ParseError {
    UnknownFlag(String),
    UnexpectedValue(&'static str),
    DuplicateFlag(&'static str),
    ConflictingFlags(&'static str, &'static str),
    MissingValue(&'static str),
    MissingNetwork,
    UnknownNetwork(String),
    UnexpectedPositional(String),
    CookieOverwritesConfig(std::path::PathBuf),
    Setting(elo::config::SettingError),
    Config(elo::config::ConfigError),
    ConfigIo {
        path: std::path::PathBuf,
        message: String,
    },
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ParseError::UnknownFlag(flag) => write!(f, "unknown flag '{flag}'"),
            ParseError::UnexpectedValue(flag) => write!(f, "flag '{flag}' does not take a value"),
            ParseError::DuplicateFlag(flag) => write!(f, "duplicate flag '{flag}'"),
            ParseError::ConflictingFlags(first, second) => {
                write!(f, "flags '{first}' and '{second}' cannot be used together")
            }
            ParseError::MissingValue(flag) => write!(f, "flag '{flag}' requires a value"),
            ParseError::MissingNetwork => write!(
                f,
                "missing required <network> argument (expected mainnet, testnet4, signet, or regtest)"
            ),
            ParseError::UnknownNetwork(network) => write!(
                f,
                "unknown network '{network}' (expected mainnet, testnet4, signet, or regtest)"
            ),
            ParseError::UnexpectedPositional(arg) => {
                write!(f, "unexpected positional argument '{arg}'")
            }
            ParseError::CookieOverwritesConfig(path) => {
                write!(
                    f,
                    "RPC cookie would overwrite configuration file '{}'",
                    path.display()
                )
            }
            ParseError::Setting(error) => error.fmt_with(elo::config::ErrorStyle::Cli, f),
            ParseError::Config(error) => write!(f, "{error}"),
            ParseError::ConfigIo { path, message } => {
                write!(f, "config: {}: {message}", path.display())
            }
        }
    }
}

fn rpc_exposed_event(
    address: std::net::SocketAddr,
    allow_list: &elo::rpc::RpcAllowList,
    rest: bool,
) -> Option<elo::logging::Event<'static>> {
    assert_ne!(address.port(), 0);
    if address.ip().to_canonical().is_loopback() {
        return None;
    }
    match allow_list.scope() {
        elo::rpc::RpcAllowScope::Loopback => None,
        elo::rpc::RpcAllowScope::Remote => Some(elo::logging::Event::RpcExposed { address, rest }),
    }
}

fn zmq_exposed_events<'a>(
    addresses: impl IntoIterator<Item = &'a elo::zmq::EndpointAddress>,
) -> Vec<elo::logging::Event<'static>> {
    let mut unique = Vec::new();
    for address in addresses {
        if let Some(tcp) = address.tcp()
            && !tcp.ip().to_canonical().is_loopback()
            && !unique.contains(&tcp)
        {
            unique.push(tcp);
        }
    }
    unique
        .into_iter()
        .map(|address| elo::logging::Event::ZmqExposed { address })
        .collect()
}

fn electrum_exposed_event(address: std::net::SocketAddr) -> Option<elo::logging::Event<'static>> {
    assert_ne!(address.port(), 0);
    if address.ip().to_canonical().is_loopback() {
        return None;
    }
    Some(elo::logging::Event::ElectrumExposed { address })
}

fn bootstrap_warning(
    network: elo::chainparams::Network,
    seeds: &[elo::net::SeedNode],
    peers: &elo::node::PeerMode,
    proxy: elo::net::ProxyConfig,
    anchors: &[elo::net::PeerAddress],
    reachable_addrs: usize,
) -> Option<elo::logging::BootstrapWarning> {
    let has_first_peer = !peers.targets().is_empty()
        || !seeds.is_empty()
        || anchors
            .iter()
            .any(|anchor| proxy.allows_net_addr(anchor.net_addr()))
        || reachable_addrs > 0;
    if !peers.is_automatic() || has_first_peer {
        None
    } else if !proxy.onlynet.allows_clearnet() {
        Some(elo::logging::BootstrapWarning::Onion)
    } else if matches!(network, elo::chainparams::Network::CustomSignet(_)) {
        Some(elo::logging::BootstrapWarning::CustomSignet)
    } else {
        None
    }
}

fn validate_seed_proxy_compatibility(
    seeds: &[elo::net::SeedNode],
    proxy: elo::net::ProxyConfig,
    source: OptionSource,
    onlynet_source: OptionSource,
) -> Result<(), ParseError> {
    if let Some(seed) = seeds
        .iter()
        .find(|seed| seed.needs_dns() && !proxy.allows_dns_seeds())
    {
        return Err(
            source.setting_error(elo::config::SettingError::SeedNodeNeedsDns(
                seed.to_string(),
            )),
        );
    }
    let targets: Vec<_> = seeds
        .iter()
        .filter_map(elo::net::SeedNode::peer_target)
        .collect();
    validate_targets_proxy_compatibility("signetseednode", &targets, proxy, source, onlynet_source)
}

fn validate_peer_proxy_compatibility(
    peers: &elo::node::PeerMode,
    proxy: elo::net::ProxyConfig,
    source: OptionSource,
    onlynet_source: OptionSource,
) -> Result<(), ParseError> {
    let setting = if peers.is_connect_only() {
        "connect"
    } else {
        "peer"
    };
    validate_targets_proxy_compatibility(setting, peers.targets(), proxy, source, onlynet_source)
}

fn validate_targets_proxy_compatibility(
    setting: &'static str,
    targets: &[elo::node::PeerTarget],
    proxy: elo::net::ProxyConfig,
    source: OptionSource,
    onlynet_source: OptionSource,
) -> Result<(), ParseError> {
    use elo::config::SettingError;

    assert!(!setting.is_empty());
    assert!(!setting.starts_with('-'));
    assert!(
        targets.len() <= elo::peer_manager::MANUAL_PEERS_MAX.max(elo::seeds::SIGNET_SEED_NODES_MAX)
    );
    for target in targets {
        let Err(error) = target.check_route(proxy) else {
            continue;
        };
        let peer = target.to_string();
        return Err(source.setting_error(match error {
            elo::node::RouteError::NetworkDisabled => SettingError::PeerNetworkDisabled {
                setting,
                peer,
                onlynet: onlynet_source.style(),
            },
            elo::node::RouteError::OnionNeedsProxy => {
                SettingError::OnionPeerRequiresProxy { setting, peer }
            }
        }));
    }
    Ok(())
}

fn looks_like_flag(value: &std::ffi::OsStr) -> bool {
    use std::os::unix::ffi::OsStrExt;

    match value.as_bytes() {
        [b'-', b'-', ..] => true,
        [b'-', byte, ..] => byte.is_ascii_alphabetic(),
        _ => false,
    }
}

fn take_value<'a>(
    flag: &'static str,
    inline: Option<&'a std::ffi::OsStr>,
    args: &'a [std::ffi::OsString],
    index: &mut usize,
) -> Result<&'a std::ffi::OsStr, ParseError> {
    if let Some(value) = inline {
        return Ok(value);
    }
    let Some(value) = args.get(*index) else {
        return Err(ParseError::MissingValue(flag));
    };
    if looks_like_flag(value.as_os_str()) {
        return Err(ParseError::MissingValue(flag));
    }
    *index += 1;
    Ok(value.as_os_str())
}

fn parse_switch(
    name: &[u8],
    inline: Option<&std::ffi::OsStr>,
    previous: Option<bool>,
    [positive, negative]: [&'static str; 2],
) -> Result<bool, ParseError> {
    let enabled = name == positive.as_bytes();
    let flag = if enabled { positive } else { negative };
    assert_eq!(name, flag.as_bytes());
    if inline.is_some() {
        return Err(ParseError::UnexpectedValue(flag));
    }
    match previous {
        None => Ok(enabled),
        Some(value) if value == enabled => Err(ParseError::DuplicateFlag(flag)),
        Some(_) => Err(ParseError::ConflictingFlags(positive, negative)),
    }
}

struct ListOptionSpec {
    positive: &'static str,
    negative: &'static str,
    values_max: usize,
    too_many: elo::config::SettingError,
}

fn parse_list_option<T>(
    name: &[u8],
    inline: Option<&std::ffi::OsStr>,
    previous: Option<ListOption<T>>,
    spec: ListOptionSpec,
    args: &[std::ffi::OsString],
    index: &mut usize,
    parse_value: impl FnOnce(&std::ffi::OsStr, &[T]) -> Result<T, ParseError>,
) -> Result<ListOption<T>, ParseError> {
    let start_index = *index;
    assert!(start_index <= args.len());
    let setting = spec
        .positive
        .strip_prefix("--")
        .expect("positive list flag starts with --");
    assert_eq!(spec.negative.strip_prefix("--no-"), Some(setting));
    assert!(spec.values_max > 0);
    if let Some(ListOption::Values(values)) = &previous {
        assert!(values.len() <= spec.values_max);
    }
    let polarity = if name == spec.positive.as_bytes() {
        FlagPolarity::Positive
    } else {
        assert_eq!(name, spec.negative.as_bytes());
        FlagPolarity::Negative
    };
    let result = match polarity {
        FlagPolarity::Positive => match previous {
            None => take_value(spec.positive, inline, args, index)
                .and_then(|value| parse_value(value, &[]))
                .map(|parsed| ListOption::Values(non_empty_vec::NonEmptyVec::single(parsed))),
            Some(ListOption::Values(mut values)) => {
                match take_value(spec.positive, inline, args, index) {
                    Err(error) => Err(error),
                    Ok(value) => {
                        if values.len() == spec.values_max {
                            Err(ParseError::Setting(spec.too_many))
                        } else {
                            assert!(values.len() < spec.values_max);
                            let previous_count = values.len();
                            parse_value(value, values.as_slice()).map(|parsed| {
                                values.push(parsed);
                                assert_eq!(values.len(), previous_count + 1);
                                assert!(values.len() <= spec.values_max);
                                ListOption::Values(values)
                            })
                        }
                    }
                }
            }
            Some(ListOption::Cleared) => {
                Err(ParseError::ConflictingFlags(spec.positive, spec.negative))
            }
        },
        FlagPolarity::Negative => {
            if inline.is_some() {
                Err(ParseError::UnexpectedValue(spec.negative))
            } else {
                match previous {
                    None => Ok(ListOption::Cleared),
                    Some(ListOption::Cleared) => Err(ParseError::DuplicateFlag(spec.negative)),
                    Some(ListOption::Values(_)) => {
                        Err(ParseError::ConflictingFlags(spec.positive, spec.negative))
                    }
                }
            }
        }
    };
    assert!(*index >= start_index);
    assert!(*index <= args.len());
    if polarity == FlagPolarity::Negative || inline.is_some() {
        assert_eq!(*index, start_index);
    }
    result
}

fn parse_path(
    setting: &'static str,
    value: &std::ffi::OsStr,
) -> Result<std::path::PathBuf, ParseError> {
    assert!(!setting.is_empty());
    assert!(!setting.starts_with('-'));
    if value.is_empty() {
        return Err(ParseError::Setting(elo::config::SettingError::EmptyPath(
            setting,
        )));
    }
    Ok(std::path::PathBuf::from(value))
}

fn parse_bind_address(
    setting: &'static str,
    value: &std::ffi::OsStr,
) -> Result<std::net::SocketAddr, ParseError> {
    assert!(!setting.is_empty());
    assert!(!setting.starts_with('-'));
    value
        .to_str()
        .and_then(elo::config::bind_address)
        .ok_or_else(|| {
            ParseError::Setting(elo::config::SettingError::InvalidAddress {
                setting,
                value: value.to_string_lossy().into_owned(),
            })
        })
}

fn parse_zmq_address(
    setting: &'static str,
    value: &std::ffi::OsStr,
) -> Result<elo::zmq::EndpointAddress, ParseError> {
    assert!(setting.starts_with("zmqpub"));
    let Some(text) = value.to_str() else {
        return Err(ParseError::Setting(
            elo::config::SettingError::InvalidZmqAddress {
                setting,
                value: value.to_string_lossy().into_owned(),
            },
        ));
    };
    elo::config::parse_zmq_address_setting(setting, text).map_err(ParseError::Setting)
}

fn parse_zmq_hwm(
    setting: &'static str,
    value: &std::ffi::OsStr,
) -> Result<elo::zmq::HighWaterMark, ParseError> {
    assert!(setting.starts_with("zmqpub"));
    assert!(setting.ends_with("hwm"));
    value
        .to_str()
        .and_then(elo::config::zmq_hwm)
        .ok_or_else(|| {
            ParseError::Setting(elo::config::SettingError::InvalidZmqHwm {
                setting,
                value: value.to_string_lossy().into_owned(),
            })
        })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FlagPolarity {
    Positive,
    Negative,
}

trait NegatableOption {
    fn is_disabled(&self) -> bool;
    fn disabled() -> Self;
}

impl NegatableOption for elo::config::MetricsSetting {
    fn is_disabled(&self) -> bool {
        matches!(self, Self::Disabled)
    }

    fn disabled() -> Self {
        Self::Disabled
    }
}

impl NegatableOption for elo::config::RpcSetting {
    fn is_disabled(&self) -> bool {
        matches!(self, Self::Disabled)
    }

    fn disabled() -> Self {
        Self::Disabled
    }
}

impl NegatableOption for RpcCookieOption {
    fn is_disabled(&self) -> bool {
        matches!(self, Self::Disabled)
    }

    fn disabled() -> Self {
        Self::Disabled
    }
}

fn parse_negatable_setting<T: NegatableOption>(
    polarity: FlagPolarity,
    inline: Option<&std::ffi::OsStr>,
    previous: Option<T>,
    [positive, negative]: [&'static str; 2],
    args: &[std::ffi::OsString],
    index: &mut usize,
    parse_value: impl FnOnce(&std::ffi::OsStr) -> Result<T, ParseError>,
) -> Result<T, ParseError> {
    let start_index = *index;
    assert!(start_index <= args.len());
    let setting = positive
        .strip_prefix("--")
        .expect("positive negatable flag starts with --");
    assert!(!setting.is_empty());
    assert_eq!(negative.strip_prefix("--no-"), Some(setting));
    let result = match polarity {
        FlagPolarity::Negative => {
            if inline.is_some() {
                Err(ParseError::UnexpectedValue(negative))
            } else {
                match previous {
                    None => Ok(T::disabled()),
                    Some(existing) if existing.is_disabled() => {
                        Err(ParseError::DuplicateFlag(negative))
                    }
                    Some(_) => Err(ParseError::ConflictingFlags(positive, negative)),
                }
            }
        }
        FlagPolarity::Positive => match previous {
            None => {
                let value = take_value(positive, inline, args, index)?;
                parse_value(value)
            }
            Some(existing) if existing.is_disabled() => {
                Err(ParseError::ConflictingFlags(positive, negative))
            }
            Some(_) => Err(ParseError::DuplicateFlag(positive)),
        },
    };
    assert!(*index >= start_index);
    assert!(*index <= args.len());
    if polarity == FlagPolarity::Negative || inline.is_some() {
        assert_eq!(*index, start_index);
    } else if result.is_ok() {
        assert_eq!(*index, start_index + 1);
    }
    result
}

fn parse_electrum_setting(
    polarity: FlagPolarity,
    inline: Option<&std::ffi::OsStr>,
    previous: Option<elo::config::ElectrumSetting>,
    [positive, negative]: [&'static str; 2],
    args: &[std::ffi::OsString],
    index: &mut usize,
) -> Result<elo::config::ElectrumSetting, ParseError> {
    use elo::config::ElectrumSetting;

    let setting = positive
        .strip_prefix("--")
        .expect("positive electrum flag starts with --");
    assert_eq!(negative.strip_prefix("--no-"), Some(setting));
    let start_index = *index;
    assert!(start_index <= args.len());
    let result = match polarity {
        FlagPolarity::Negative => {
            if inline.is_some() {
                Err(ParseError::UnexpectedValue(negative))
            } else {
                match previous {
                    None => Ok(ElectrumSetting::Disabled),
                    Some(ElectrumSetting::Disabled) => Err(ParseError::DuplicateFlag(negative)),
                    Some(ElectrumSetting::Address(_)) => {
                        Err(ParseError::ConflictingFlags(positive, negative))
                    }
                }
            }
        }
        FlagPolarity::Positive => match previous {
            None => {
                let value = take_value(positive, inline, args, index)?;
                parse_bind_address(setting, value).map(ElectrumSetting::Address)
            }
            Some(ElectrumSetting::Address(_)) => Err(ParseError::DuplicateFlag(positive)),
            Some(ElectrumSetting::Disabled) => {
                Err(ParseError::ConflictingFlags(positive, negative))
            }
        },
    };
    assert!(*index >= start_index);
    assert!(*index <= args.len());
    result
}

fn parse_electrum_public_host_setting(
    polarity: FlagPolarity,
    inline: Option<&std::ffi::OsStr>,
    previous: Option<elo::config::ElectrumPublicHostSetting>,
    args: &[std::ffi::OsString],
    index: &mut usize,
) -> Result<elo::config::ElectrumPublicHostSetting, ParseError> {
    use elo::config::ElectrumPublicHostSetting;

    let start_index = *index;
    assert!(start_index <= args.len());
    let result = match polarity {
        FlagPolarity::Negative => {
            if inline.is_some() {
                Err(ParseError::UnexpectedValue("--no-electrum-public-host"))
            } else {
                match previous {
                    None => Ok(ElectrumPublicHostSetting::Disabled),
                    Some(ElectrumPublicHostSetting::Disabled) => {
                        Err(ParseError::DuplicateFlag("--no-electrum-public-host"))
                    }
                    Some(ElectrumPublicHostSetting::Host(_)) => Err(ParseError::ConflictingFlags(
                        "--electrum-public-host",
                        "--no-electrum-public-host",
                    )),
                }
            }
        }
        FlagPolarity::Positive => match previous {
            None => {
                let value = take_value("--electrum-public-host", inline, args, index)?;
                let Some(text) = value.to_str() else {
                    return Err(ParseError::Setting(
                        elo::config::SettingError::InvalidElectrumPublicHost(
                            value.to_string_lossy().into_owned(),
                        ),
                    ));
                };
                let Some(host) = elo::config::ElectrumPublicHost::new(text) else {
                    return Err(ParseError::Setting(
                        elo::config::SettingError::InvalidElectrumPublicHost(text.to_owned()),
                    ));
                };
                Ok(ElectrumPublicHostSetting::Host(host))
            }
            Some(ElectrumPublicHostSetting::Host(_)) => {
                Err(ParseError::DuplicateFlag("--electrum-public-host"))
            }
            Some(ElectrumPublicHostSetting::Disabled) => Err(ParseError::ConflictingFlags(
                "--electrum-public-host",
                "--no-electrum-public-host",
            )),
        },
    };
    assert!(*index >= start_index);
    assert!(*index <= args.len());
    result
}

fn parse_zmq_setting(
    name: &[u8],
    inline: Option<&std::ffi::OsStr>,
    previous: Option<ListOption<elo::zmq::EndpointAddress>>,
    [positive, negative]: [&'static str; 2],
    args: &[std::ffi::OsString],
    index: &mut usize,
) -> Result<ListOption<elo::zmq::EndpointAddress>, ParseError> {
    let setting = positive
        .strip_prefix("--")
        .expect("positive ZMQ flag starts with --");
    assert!(setting.starts_with("zmqpub"));
    assert_eq!(negative.strip_prefix("--no-"), Some(setting));
    parse_list_option(
        name,
        inline,
        previous,
        ListOptionSpec {
            positive,
            negative,
            values_max: elo::zmq::ENDPOINTS_PER_TOPIC_MAX,
            too_many: elo::config::SettingError::TooManyZmqEndpoints(setting),
        },
        args,
        index,
        |value, _| parse_zmq_address(setting, value),
    )
}

fn parse_proxy_address(
    setting: &'static str,
    value: &std::ffi::OsStr,
) -> Result<std::net::SocketAddr, ParseError> {
    assert!(!setting.is_empty());
    assert!(!setting.starts_with('-'));
    value
        .to_str()
        .and_then(elo::config::proxy_address)
        .ok_or_else(|| {
            ParseError::Setting(elo::config::SettingError::InvalidProxyAddress {
                setting,
                value: value.to_string_lossy().into_owned(),
            })
        })
}

fn parse_proxy_setting(
    name: &[u8],
    inline: Option<&std::ffi::OsStr>,
    previous: Option<elo::config::ProxySetting>,
    [positive, negative]: [&'static str; 2],
    args: &[std::ffi::OsString],
    index: &mut usize,
) -> Result<elo::config::ProxySetting, ParseError> {
    use elo::config::ProxySetting;

    let setting = positive
        .strip_prefix("--")
        .expect("positive proxy flag starts with --");
    assert_eq!(negative.strip_prefix("--no-"), Some(setting));
    if name == negative.as_bytes() {
        if inline.is_some() {
            return Err(ParseError::UnexpectedValue(negative));
        }
        return match previous {
            None => Ok(ProxySetting::Disabled),
            Some(ProxySetting::Disabled) => Err(ParseError::DuplicateFlag(negative)),
            Some(ProxySetting::Address(_)) => Err(ParseError::ConflictingFlags(positive, negative)),
        };
    }
    assert_eq!(name, positive.as_bytes());
    match previous {
        None => {
            let value = take_value(positive, inline, args, index)?;
            parse_proxy_address(setting, value).map(ProxySetting::Address)
        }
        Some(ProxySetting::Address(_)) => Err(ParseError::DuplicateFlag(positive)),
        Some(ProxySetting::Disabled) => Err(ParseError::ConflictingFlags(positive, negative)),
    }
}

fn parse_onlynet(
    value: &std::ffi::OsStr,
    mut networks: elo::net::AllowedNetworks,
) -> Result<elo::net::AllowedNetworks, ParseError> {
    let (_, enabled) = value
        .to_str()
        .and_then(|text| elo::config::onlynet_entry(&mut networks, text))
        .ok_or_else(|| {
            ParseError::Setting(elo::config::SettingError::InvalidOnlyNet(
                value.to_string_lossy().into_owned(),
            ))
        })?;
    *enabled = true;
    assert!(networks.ipv4 || networks.ipv6 || networks.onion);
    Ok(networks)
}

fn parse_onlynet_option(
    polarity: FlagPolarity,
    inline: Option<&std::ffi::OsStr>,
    previous: Option<OnlyNetOption>,
    args: &[std::ffi::OsString],
    index: &mut usize,
) -> Result<OnlyNetOption, ParseError> {
    let start_index = *index;
    assert!(start_index <= args.len());
    let result = match polarity {
        FlagPolarity::Positive => {
            let networks = match previous {
                None => Ok(elo::net::AllowedNetworks::NONE),
                Some(OnlyNetOption::Allowed(networks)) => Ok(networks.get()),
                Some(OnlyNetOption::Cleared) => {
                    Err(ParseError::ConflictingFlags("--onlynet", "--no-onlynet"))
                }
            };
            networks.and_then(|networks| {
                let value = take_value("--onlynet", inline, args, index)?;
                let networks = parse_onlynet(value, networks)?;
                Ok(OnlyNetOption::Allowed(
                    allowed_networks::NonEmptyAllowedNetworks::new(networks),
                ))
            })
        }
        FlagPolarity::Negative => {
            if inline.is_some() {
                Err(ParseError::UnexpectedValue("--no-onlynet"))
            } else {
                match previous {
                    None => Ok(OnlyNetOption::Cleared),
                    Some(OnlyNetOption::Cleared) => Err(ParseError::DuplicateFlag("--no-onlynet")),
                    Some(OnlyNetOption::Allowed(_)) => {
                        Err(ParseError::ConflictingFlags("--onlynet", "--no-onlynet"))
                    }
                }
            }
        }
    };
    assert!(*index >= start_index);
    assert!(*index <= args.len());
    if polarity == FlagPolarity::Negative || inline.is_some() {
        assert_eq!(*index, start_index);
    } else if result.is_ok() {
        assert_eq!(*index, start_index + 1);
    }
    result
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PeerFlag {
    Peer,
    NoPeer,
    Connect,
    NoConnect,
}

fn parse_peer_flag_option<'a>(
    flag: PeerFlag,
    inline: Option<&'a std::ffi::OsStr>,
    previous: Option<PeerFlagOption<'a>>,
    args: &'a [std::ffi::OsString],
    index: &mut usize,
) -> Result<PeerFlagOption<'a>, ParseError> {
    let start_index = *index;
    assert!(start_index <= args.len());
    if let Some(PeerFlagOption::Peer(list) | PeerFlagOption::Connect(list)) = &previous {
        assert!(list.len() <= elo::peer_manager::MANUAL_PEERS_MAX);
    }
    let result = match flag {
        PeerFlag::Peer => match previous {
            Some(PeerFlagOption::Connect(_)) => {
                Err(ParseError::ConflictingFlags("--peer", "--connect"))
            }
            Some(PeerFlagOption::NoPeer) => {
                Err(ParseError::ConflictingFlags("--peer", "--no-peer"))
            }
            Some(PeerFlagOption::NoConnect) => {
                Err(ParseError::ConflictingFlags("--peer", "--no-connect"))
            }
            Some(PeerFlagOption::Peer(mut list)) => {
                let value = take_value("--peer", inline, args, index)?;
                if list.len() == elo::peer_manager::MANUAL_PEERS_MAX {
                    Err(ParseError::Setting(
                        elo::config::SettingError::TooManyPeers("peer"),
                    ))
                } else {
                    assert!(list.len() < elo::peer_manager::MANUAL_PEERS_MAX);
                    let previous_count = list.len();
                    list.push(value);
                    assert_eq!(list.len(), previous_count + 1);
                    assert!(list.len() <= elo::peer_manager::MANUAL_PEERS_MAX);
                    Ok(PeerFlagOption::Peer(list))
                }
            }
            None => {
                let value = take_value("--peer", inline, args, index)?;
                Ok(PeerFlagOption::Peer(non_empty_vec::NonEmptyVec::single(
                    value,
                )))
            }
        },
        PeerFlag::NoPeer => {
            if inline.is_some() {
                Err(ParseError::UnexpectedValue("--no-peer"))
            } else {
                match previous {
                    Some(PeerFlagOption::NoPeer) => Err(ParseError::DuplicateFlag("--no-peer")),
                    Some(PeerFlagOption::Peer(_)) => {
                        Err(ParseError::ConflictingFlags("--peer", "--no-peer"))
                    }
                    Some(PeerFlagOption::Connect(_)) => {
                        Err(ParseError::ConflictingFlags("--connect", "--no-peer"))
                    }
                    Some(PeerFlagOption::NoConnect) => {
                        Err(ParseError::ConflictingFlags("--no-peer", "--no-connect"))
                    }
                    None => Ok(PeerFlagOption::NoPeer),
                }
            }
        }
        PeerFlag::Connect => match previous {
            Some(PeerFlagOption::Peer(_)) => {
                Err(ParseError::ConflictingFlags("--peer", "--connect"))
            }
            Some(PeerFlagOption::NoPeer) => {
                Err(ParseError::ConflictingFlags("--connect", "--no-peer"))
            }
            Some(PeerFlagOption::NoConnect) => {
                Err(ParseError::ConflictingFlags("--connect", "--no-connect"))
            }
            Some(PeerFlagOption::Connect(mut list)) => {
                let value = take_value("--connect", inline, args, index)?;
                if list.len() == elo::peer_manager::MANUAL_PEERS_MAX {
                    Err(ParseError::Setting(
                        elo::config::SettingError::TooManyPeers("connect"),
                    ))
                } else {
                    assert!(list.len() < elo::peer_manager::MANUAL_PEERS_MAX);
                    let previous_count = list.len();
                    list.push(value);
                    assert_eq!(list.len(), previous_count + 1);
                    assert!(list.len() <= elo::peer_manager::MANUAL_PEERS_MAX);
                    Ok(PeerFlagOption::Connect(list))
                }
            }
            None => {
                let value = take_value("--connect", inline, args, index)?;
                Ok(PeerFlagOption::Connect(non_empty_vec::NonEmptyVec::single(
                    value,
                )))
            }
        },
        PeerFlag::NoConnect => {
            if inline.is_some() {
                Err(ParseError::UnexpectedValue("--no-connect"))
            } else {
                match previous {
                    Some(PeerFlagOption::NoConnect) => {
                        Err(ParseError::DuplicateFlag("--no-connect"))
                    }
                    Some(PeerFlagOption::Peer(_)) => {
                        Err(ParseError::ConflictingFlags("--peer", "--no-connect"))
                    }
                    Some(PeerFlagOption::Connect(_)) => {
                        Err(ParseError::ConflictingFlags("--connect", "--no-connect"))
                    }
                    Some(PeerFlagOption::NoPeer) => {
                        Err(ParseError::ConflictingFlags("--no-peer", "--no-connect"))
                    }
                    None => Ok(PeerFlagOption::NoConnect),
                }
            }
        }
    };
    assert!(*index >= start_index);
    assert!(*index <= args.len());
    if matches!(flag, PeerFlag::NoPeer | PeerFlag::NoConnect) || inline.is_some() {
        assert_eq!(*index, start_index);
    } else if result.is_ok() {
        assert_eq!(*index, start_index + 1);
    }
    result
}

fn parse_bytes(
    setting: &'static str,
    value: &std::ffi::OsStr,
) -> Result<std::num::NonZeroUsize, ParseError> {
    assert!(!setting.is_empty());
    assert!(!setting.starts_with('-'));
    let invalid = || {
        ParseError::Setting(elo::config::SettingError::InvalidBytes {
            setting,
            value: value.to_string_lossy().into_owned(),
        })
    };
    let text = value.to_str().ok_or_else(invalid)?;
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    text.parse().map_err(|_| invalid())
}

fn parse_p2p_bind(value: &std::ffi::OsStr) -> Result<elo::config::P2pBindAddr, ParseError> {
    value
        .to_str()
        .and_then(elo::config::P2pBindAddr::parse)
        .ok_or_else(|| {
            ParseError::Setting(elo::config::SettingError::InvalidBind(
                value.to_string_lossy().into_owned(),
            ))
        })
}

fn parse_port(value: &std::ffi::OsStr) -> Result<std::num::NonZeroU16, ParseError> {
    let invalid = || {
        ParseError::Setting(elo::config::SettingError::InvalidPort(
            value.to_string_lossy().into_owned(),
        ))
    };
    let text = value.to_str().ok_or_else(invalid)?;
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    text.parse().map_err(|_| invalid())
}

fn parse_max_connections(value: &std::ffi::OsStr) -> Result<std::num::NonZeroUsize, ParseError> {
    let invalid = || {
        ParseError::Setting(elo::config::SettingError::InvalidMaxConnections(
            value.to_string_lossy().into_owned(),
        ))
    };
    let text = value.to_str().ok_or_else(invalid)?;
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    text.parse::<std::num::NonZeroUsize>()
        .ok()
        .filter(|count| count.get() <= elo::peer_manager::PEERS_COUNT_MAX)
        .ok_or_else(invalid)
}

fn parse_electrum_max_connections_per_ip(
    value: &std::ffi::OsStr,
) -> Result<std::num::NonZeroUsize, ParseError> {
    let invalid = || {
        ParseError::Setting(
            elo::config::SettingError::InvalidElectrumMaxConnectionsPerIp(
                value.to_string_lossy().into_owned(),
            ),
        )
    };
    let text = value.to_str().ok_or_else(invalid)?;
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    text.parse::<std::num::NonZeroUsize>()
        .ok()
        .filter(|count| count.get() <= elo::electrum::CONNECTIONS_MAX)
        .ok_or_else(invalid)
}

fn parse_electrum_max_subscriptions_per_ip(
    value: &std::ffi::OsStr,
) -> Result<std::num::NonZeroUsize, ParseError> {
    let invalid = || {
        ParseError::Setting(
            elo::config::SettingError::InvalidElectrumMaxSubscriptionsPerIp(
                value.to_string_lossy().into_owned(),
            ),
        )
    };
    let text = value.to_str().ok_or_else(invalid)?;
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    text.parse::<std::num::NonZeroUsize>()
        .ok()
        .filter(|count| count.get() <= elo::electrum::SUBSCRIPTIONS_PER_IP_MAX_LIMIT)
        .ok_or_else(invalid)
}

fn parse_utreexo_proofs_from(value: &std::ffi::OsStr) -> Result<u32, ParseError> {
    let invalid = || {
        ParseError::Setting(elo::config::SettingError::InvalidUtreexoProofsFrom(
            value.to_string_lossy().into_owned(),
        ))
    };
    let text = value.to_str().ok_or_else(invalid)?;
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    text.parse::<u32>().map_err(|_| invalid())
}

fn parse_prune(value: &std::ffi::OsStr) -> Result<elo::chain::PruneMode, ParseError> {
    let invalid = || {
        ParseError::Setting(elo::config::SettingError::InvalidPrune(
            value.to_string_lossy().into_owned(),
        ))
    };
    let text = value.to_str().ok_or_else(invalid)?;
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    let mib: u64 = text.parse().map_err(|_| invalid())?;
    elo::chain::PruneMode::from_mib(mib).ok_or_else(invalid)
}

fn parse_max_upload_target(
    value: &std::ffi::OsStr,
) -> Result<elo::peer_control::UploadTarget, ParseError> {
    let invalid = || {
        ParseError::Setting(elo::config::SettingError::InvalidMaxUploadTarget(
            value.to_string_lossy().into_owned(),
        ))
    };
    let text = value.to_str().ok_or_else(invalid)?;
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    let mib: u64 = text.parse().map_err(|_| invalid())?;
    elo::peer_control::UploadTarget::from_mib(mib).ok_or_else(invalid)
}

fn parse_script_threads(
    value: &std::ffi::OsStr,
) -> Result<elo::script_pool::ScriptThreads, ParseError> {
    let invalid = || {
        ParseError::Setting(elo::config::SettingError::InvalidScriptThreads(
            value.to_string_lossy().into_owned(),
        ))
    };
    let count: usize = value
        .to_str()
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    elo::script_pool::ScriptThreads::new(count).ok_or_else(invalid)
}

fn parse_signet_challenge(
    value: &std::ffi::OsStr,
) -> Result<elo::chainparams::SignetConfig, ParseError> {
    value
        .to_str()
        .ok_or(elo::chainparams::SignetChallengeError::Hex)
        .and_then(elo::chainparams::SignetConfig::from_hex)
        .map_err(|err| ParseError::Setting(elo::config::SettingError::InvalidSignetChallenge(err)))
}

fn parse_signet_seed_node(
    value: &std::ffi::OsStr,
    existing: &[elo::net::SeedNode],
) -> Result<elo::net::SeedNode, ParseError> {
    let text = value.to_string_lossy().into_owned();
    let Some(seed) = value.to_str().and_then(elo::config::signet_seed_node) else {
        return Err(ParseError::Setting(
            elo::config::SettingError::InvalidSeedNode(text),
        ));
    };
    if existing.contains(&seed) {
        return Err(ParseError::Setting(
            elo::config::SettingError::DuplicatePeer {
                setting: "signetseednode",
                value: text,
            },
        ));
    }
    Ok(seed)
}

enum ConfOption {
    File(std::path::PathBuf),
    Disabled,
}

#[derive(Clone, Copy)]
enum OptionSource<'a> {
    Cli,
    Config(&'a elo::config::Config, elo::config::SourceSpan),
}

impl OptionSource<'_> {
    fn style(self) -> elo::config::ErrorStyle {
        match self {
            Self::Cli => elo::config::ErrorStyle::Cli,
            Self::Config(..) => elo::config::ErrorStyle::Config,
        }
    }

    fn setting_error(self, error: elo::config::SettingError) -> ParseError {
        match self {
            Self::Cli => ParseError::Setting(error),
            Self::Config(config, span) => {
                ParseError::Config(config.error(span, elo::config::ConfigErrorKind::Setting(error)))
            }
        }
    }
}

enum RpcCookieOption {
    Path(std::path::PathBuf),
    Disabled,
}

mod allowed_networks {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct NonEmptyAllowedNetworks(elo::net::AllowedNetworks);

    impl NonEmptyAllowedNetworks {
        pub(super) fn new(networks: elo::net::AllowedNetworks) -> Self {
            assert!(networks.ipv4 || networks.ipv6 || networks.onion);
            Self(networks)
        }

        pub(super) fn get(self) -> elo::net::AllowedNetworks {
            assert!(self.0.ipv4 || self.0.ipv6 || self.0.onion);
            self.0
        }
    }
}

enum OnlyNetOption {
    Allowed(allowed_networks::NonEmptyAllowedNetworks),
    Cleared,
}

enum PeerFlagOption<'a> {
    Peer(non_empty_vec::NonEmptyVec<&'a std::ffi::OsStr>),
    Connect(non_empty_vec::NonEmptyVec<&'a std::ffi::OsStr>),
    NoPeer,
    NoConnect,
}

enum SignetChallengeOption {
    Challenge(elo::chainparams::SignetConfig),
    Default,
}

mod non_empty_vec {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(super) struct NonEmptyVec<T>(Vec<T>);

    impl<T> NonEmptyVec<T> {
        pub(super) fn single(first: T) -> Self {
            Self(vec![first])
        }

        pub(super) fn from_vec(values: Vec<T>) -> Option<Self> {
            if values.is_empty() {
                None
            } else {
                Some(Self(values))
            }
        }

        pub(super) fn len(&self) -> usize {
            assert!(!self.0.is_empty());
            self.0.len()
        }

        pub(super) fn as_slice(&self) -> &[T] {
            assert!(!self.0.is_empty());
            &self.0
        }

        pub(super) fn push(&mut self, value: T) {
            assert!(!self.0.is_empty());
            self.0.push(value);
        }

        pub(super) fn into_vec(self) -> Vec<T> {
            assert!(!self.0.is_empty());
            self.0
        }
    }
}

enum ListOption<T> {
    Values(non_empty_vec::NonEmptyVec<T>),
    Cleared,
}

impl<T> ListOption<T> {
    fn from_entries(entries: Vec<T>) -> Self {
        match non_empty_vec::NonEmptyVec::from_vec(entries) {
            Some(values) => Self::Values(values),
            None => Self::Cleared,
        }
    }
}

fn parse_peer_targets(
    setting: &'static str,
    raw: &[&std::ffi::OsStr],
    network: elo::chainparams::Network,
) -> Result<Vec<elo::node::PeerTarget>, ParseError> {
    assert!(!setting.is_empty());
    assert!(!setting.starts_with('-'));
    assert!(!raw.is_empty());
    assert!(raw.len() <= elo::peer_manager::MANUAL_PEERS_MAX);
    let mut targets = Vec::with_capacity(raw.len());
    for &entry in raw {
        let target = entry
            .to_str()
            .and_then(|text| peer_target(text, network))
            .ok_or_else(|| {
                ParseError::Setting(elo::config::SettingError::InvalidPeer {
                    setting,
                    value: entry.to_string_lossy().into_owned(),
                })
            })?;
        if targets.contains(&target) {
            return Err(ParseError::Setting(
                elo::config::SettingError::DuplicatePeer {
                    setting,
                    value: entry.to_string_lossy().into_owned(),
                },
            ));
        }
        targets.push(target);
    }
    assert_eq!(targets.len(), raw.len());
    assert!(targets.len() <= elo::peer_manager::MANUAL_PEERS_MAX);
    Ok(targets)
}

fn cookie_overwrites_config(
    config: &std::path::Path,
    cookie: &std::path::Path,
) -> Result<bool, ParseError> {
    use std::os::unix::fs::MetadataExt;

    let io_error = |path: &std::path::Path, error: std::io::Error| ParseError::ConfigIo {
        path: path.to_owned(),
        message: error.to_string(),
    };
    let source = config.metadata().map_err(|error| io_error(config, error))?;
    for path in [cookie, &elo::rpc::cookie_temp_path(cookie)] {
        let destination = match path.metadata() {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(io_error(path, error)),
        };
        if (source.dev(), source.ino()) == (destination.dev(), destination.ino()) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn parse(args: &[std::ffi::OsString]) -> Result<CliAction, ParseError> {
    use elo::config::{
        AsmapConfig, ConfigErrorKind, ElectrumSetting, MetricsSetting, ProxySetting,
        RpcAuthSetting, RpcCookieOverride, RpcCookieSetting, RpcSetting, ZmqEndpointSetting,
    };
    use std::os::unix::ffi::OsStrExt;

    let mut conf = None;
    let mut datadir = None;
    let mut blockfilterindex = None;
    let mut txindex = None;
    let mut electrumindex = None;
    let mut utreexobridge = None;
    let mut utreexoproofsfrom: Option<u32> = None;
    let mut serve_bspent = None;
    let mut swiftsync: Option<std::path::PathBuf> = None;
    let mut nursery_bytes: Option<std::num::NonZeroUsize> = None;
    let mut prune: Option<elo::chain::PruneMode> = None;
    let mut mempool_bytes: Option<std::num::NonZeroUsize> = None;
    let mut metrics = None;
    let mut rpc_address = None;
    let mut rpc_cookie = None;
    let mut rpc_auth: Option<ListOption<elo::rpc::RpcAuth>> = None;
    let mut rpc_allowip: Option<ListOption<elo::rpc::RpcAllowIp>> = None;
    let mut rpc_whitelist: Option<ListOption<elo::rpc::RpcWhitelistEntry>> = None;
    let mut rpc_whitelist_default = None;
    let mut rest = None;
    let mut electrum = None;
    let mut electrum_tls = None;
    let mut electrum_tls_cert = None;
    let mut electrum_tls_key = None;
    let mut electrum_ws = None;
    let mut electrum_wss = None;
    let mut electrum_wss_cert = None;
    let mut electrum_wss_key = None;
    let mut electrum_public_host = None;
    let mut electrum_max_connections_per_ip = None;
    let mut electrum_max_subscriptions_per_ip = None;
    let mut electrum_limit_exclude: Option<ListOption<elo::electrum::ElectrumLimitExclude>> = None;
    let mut zmqpubrawblock: Option<ListOption<elo::zmq::EndpointAddress>> = None;
    let mut zmqpubhashblock: Option<ListOption<elo::zmq::EndpointAddress>> = None;
    let mut zmqpubrawtx: Option<ListOption<elo::zmq::EndpointAddress>> = None;
    let mut zmqpubhashtx: Option<ListOption<elo::zmq::EndpointAddress>> = None;
    let mut zmqpubsequence: Option<ListOption<elo::zmq::EndpointAddress>> = None;
    let mut zmqpubrawblockhwm = None;
    let mut zmqpubhashblockhwm = None;
    let mut zmqpubrawtxhwm = None;
    let mut zmqpubhashtxhwm = None;
    let mut zmqpubsequencehwm = None;
    let mut force_v1 = None;
    let mut blocksonly = None;
    let mut listen = None;
    let mut listenonion = None;
    let mut torcontrol = None;
    let mut torpassword = None;
    let mut externalip: Option<ListOption<elo::config::ExternalIpAddr>> = None;
    let mut bind: Option<elo::config::P2pBindAddr> = None;
    let mut onion_bind: Option<elo::config::P2pBindAddr> = None;
    let mut whitelist: Option<ListOption<elo::net_permissions::WhitelistEntry>> = None;
    let mut whitebind: Option<ListOption<elo::net_permissions::WhitebindEntry>> = None;
    let mut port = None;
    let mut maxconnections = None;
    let mut maxuploadtarget = None;
    let mut script_threads = None;
    let mut asmap = None;
    let mut proxy = None;
    let mut onion = None;
    let mut onlynet: Option<OnlyNetOption> = None;
    let mut peer_flag: Option<PeerFlagOption<'_>> = None;
    let mut signet_challenge: Option<SignetChallengeOption> = None;
    let mut signet_seed_nodes: Option<ListOption<elo::net::SeedNode>> = None;
    let mut positionals: Vec<&std::ffi::OsStr> = Vec::new();
    let mut after_double_dash = false;
    let mut index = 0;

    while index < args.len() {
        let arg = args[index].as_os_str();
        index += 1;
        if after_double_dash {
            positionals.push(arg);
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            continue;
        }
        let bytes = arg.as_bytes();
        match bytes {
            b"-h" => return Ok(CliAction::Help),
            b"-V" => return Ok(CliAction::Version),
            [b'-', b'-', ..] => {
                let (name, inline) = match bytes.iter().position(|&byte| byte == b'=') {
                    Some(eq) => (
                        &bytes[..eq],
                        Some(std::ffi::OsStr::from_bytes(&bytes[eq + 1..])),
                    ),
                    None => (bytes, None),
                };
                match name {
                    b"--help" => {
                        if inline.is_some() {
                            return Err(ParseError::UnexpectedValue("--help"));
                        }
                        return Ok(CliAction::Help);
                    }
                    b"--version" => {
                        if inline.is_some() {
                            return Err(ParseError::UnexpectedValue("--version"));
                        }
                        return Ok(CliAction::Version);
                    }
                    b"--conf" => match conf {
                        Some(ConfOption::File(_)) => {
                            return Err(ParseError::DuplicateFlag("--conf"));
                        }
                        Some(ConfOption::Disabled) => {
                            return Err(ParseError::ConflictingFlags("--conf", "--no-conf"));
                        }
                        None => {
                            let value = take_value("--conf", inline, args, &mut index)?;
                            conf = Some(ConfOption::File(parse_path("conf", value)?));
                        }
                    },
                    b"--no-conf" => {
                        if inline.is_some() {
                            return Err(ParseError::UnexpectedValue("--no-conf"));
                        }
                        match conf {
                            Some(ConfOption::Disabled) => {
                                return Err(ParseError::DuplicateFlag("--no-conf"));
                            }
                            Some(ConfOption::File(_)) => {
                                return Err(ParseError::ConflictingFlags("--conf", "--no-conf"));
                            }
                            None => {
                                conf = Some(ConfOption::Disabled);
                            }
                        }
                    }
                    b"--datadir" => {
                        if datadir.is_some() {
                            return Err(ParseError::DuplicateFlag("--datadir"));
                        }
                        let value = take_value("--datadir", inline, args, &mut index)?;
                        datadir = Some(parse_path("datadir", value)?);
                    }
                    b"--blockfilterindex" | b"--no-blockfilterindex" => {
                        blockfilterindex = Some(parse_switch(
                            name,
                            inline,
                            blockfilterindex,
                            ["--blockfilterindex", "--no-blockfilterindex"],
                        )?);
                    }
                    b"--txindex" | b"--no-txindex" => {
                        txindex = Some(parse_switch(
                            name,
                            inline,
                            txindex,
                            ["--txindex", "--no-txindex"],
                        )?);
                    }
                    b"--electrumindex" | b"--no-electrumindex" => {
                        electrumindex = Some(parse_switch(
                            name,
                            inline,
                            electrumindex,
                            ["--electrumindex", "--no-electrumindex"],
                        )?);
                    }
                    b"--utreexobridge" | b"--no-utreexobridge" => {
                        utreexobridge = Some(parse_switch(
                            name,
                            inline,
                            utreexobridge,
                            ["--utreexobridge", "--no-utreexobridge"],
                        )?);
                    }
                    b"--utreexoproofsfrom" => {
                        if utreexoproofsfrom.is_some() {
                            return Err(ParseError::DuplicateFlag("--utreexoproofsfrom"));
                        }
                        let value = take_value("--utreexoproofsfrom", inline, args, &mut index)?;
                        utreexoproofsfrom = Some(parse_utreexo_proofs_from(value)?);
                    }
                    b"--serve-bspent" | b"--no-serve-bspent" => {
                        serve_bspent = Some(parse_switch(
                            name,
                            inline,
                            serve_bspent,
                            ["--serve-bspent", "--no-serve-bspent"],
                        )?);
                    }
                    b"--swiftsync" => {
                        if swiftsync.is_some() {
                            return Err(ParseError::DuplicateFlag("--swiftsync"));
                        }
                        let value = take_value("--swiftsync", inline, args, &mut index)?;
                        swiftsync = Some(parse_path("swiftsync", value)?);
                    }
                    b"--nursery-bytes" => {
                        if nursery_bytes.is_some() {
                            return Err(ParseError::DuplicateFlag("--nursery-bytes"));
                        }
                        let value = take_value("--nursery-bytes", inline, args, &mut index)?;
                        nursery_bytes = Some(parse_bytes("nursery-bytes", value)?);
                    }
                    b"--prune" => {
                        if prune.is_some() {
                            return Err(ParseError::DuplicateFlag("--prune"));
                        }
                        let value = take_value("--prune", inline, args, &mut index)?;
                        prune = Some(parse_prune(value)?);
                    }
                    b"--mempool-bytes" => {
                        if mempool_bytes.is_some() {
                            return Err(ParseError::DuplicateFlag("--mempool-bytes"));
                        }
                        let value = take_value("--mempool-bytes", inline, args, &mut index)?;
                        mempool_bytes = Some(parse_bytes("mempool-bytes", value)?);
                    }
                    b"--metrics" => {
                        metrics = Some(parse_negatable_setting(
                            FlagPolarity::Positive,
                            inline,
                            metrics,
                            ["--metrics", "--no-metrics"],
                            args,
                            &mut index,
                            |value| {
                                parse_bind_address("metrics", value).map(MetricsSetting::Address)
                            },
                        )?);
                    }
                    b"--no-metrics" => {
                        metrics = Some(parse_negatable_setting(
                            FlagPolarity::Negative,
                            inline,
                            metrics,
                            ["--metrics", "--no-metrics"],
                            args,
                            &mut index,
                            |value| {
                                parse_bind_address("metrics", value).map(MetricsSetting::Address)
                            },
                        )?);
                    }
                    b"--rpc" => {
                        rpc_address = Some(parse_negatable_setting(
                            FlagPolarity::Positive,
                            inline,
                            rpc_address,
                            ["--rpc", "--no-rpc"],
                            args,
                            &mut index,
                            |value| parse_bind_address("rpc", value).map(RpcSetting::Address),
                        )?);
                    }
                    b"--no-rpc" => {
                        rpc_address = Some(parse_negatable_setting(
                            FlagPolarity::Negative,
                            inline,
                            rpc_address,
                            ["--rpc", "--no-rpc"],
                            args,
                            &mut index,
                            |value| parse_bind_address("rpc", value).map(RpcSetting::Address),
                        )?);
                    }
                    b"--rpc-cookie" => {
                        rpc_cookie = Some(parse_negatable_setting(
                            FlagPolarity::Positive,
                            inline,
                            rpc_cookie,
                            ["--rpc-cookie", "--no-rpc-cookie"],
                            args,
                            &mut index,
                            |value| parse_path("rpc-cookie", value).map(RpcCookieOption::Path),
                        )?);
                    }
                    b"--no-rpc-cookie" => {
                        rpc_cookie = Some(parse_negatable_setting(
                            FlagPolarity::Negative,
                            inline,
                            rpc_cookie,
                            ["--rpc-cookie", "--no-rpc-cookie"],
                            args,
                            &mut index,
                            |value| parse_path("rpc-cookie", value).map(RpcCookieOption::Path),
                        )?);
                    }
                    b"--rpc-auth" | b"--no-rpc-auth" => {
                        rpc_auth = Some(parse_list_option(
                            name,
                            inline,
                            rpc_auth.take(),
                            ListOptionSpec {
                                positive: "--rpc-auth",
                                negative: "--no-rpc-auth",
                                values_max: elo::rpc::RPC_AUTH_MAX,
                                too_many: elo::config::SettingError::TooManyRpcAuth,
                            },
                            args,
                            &mut index,
                            |value, _| {
                                value.to_str().and_then(elo::rpc::RpcAuth::parse).ok_or(
                                    ParseError::Setting(elo::config::SettingError::InvalidRpcAuth),
                                )
                            },
                        )?);
                    }
                    b"--rpc-allowip" | b"--no-rpc-allowip" => {
                        rpc_allowip = Some(parse_list_option(
                            name,
                            inline,
                            rpc_allowip.take(),
                            ListOptionSpec {
                                positive: "--rpc-allowip",
                                negative: "--no-rpc-allowip",
                                values_max: elo::rpc::RPC_ALLOWIP_MAX,
                                too_many: elo::config::SettingError::TooManyRpcAllowIp,
                            },
                            args,
                            &mut index,
                            |value, _| {
                                value
                                    .to_str()
                                    .and_then(elo::rpc::RpcAllowIp::parse)
                                    .ok_or_else(|| {
                                        ParseError::Setting(
                                            elo::config::SettingError::InvalidRpcAllowIp(
                                                value.to_string_lossy().into_owned(),
                                            ),
                                        )
                                    })
                            },
                        )?);
                    }
                    b"--rpc-whitelist" | b"--no-rpc-whitelist" => {
                        rpc_whitelist = Some(parse_list_option(
                            name,
                            inline,
                            rpc_whitelist.take(),
                            ListOptionSpec {
                                positive: "--rpc-whitelist",
                                negative: "--no-rpc-whitelist",
                                values_max: elo::rpc::RPC_WHITELIST_MAX,
                                too_many: elo::config::SettingError::TooManyRpcWhitelist,
                            },
                            args,
                            &mut index,
                            |value, _| {
                                let text = value.to_str().ok_or(ParseError::Setting(
                                    elo::config::SettingError::InvalidRpcWhitelist,
                                ))?;
                                elo::rpc::RpcWhitelistEntry::parse(text).map_err(|err| {
                                    ParseError::Setting(match err {
                                        elo::rpc::RpcWhitelistParseError::Format => {
                                            elo::config::SettingError::InvalidRpcWhitelist
                                        }
                                        elo::rpc::RpcWhitelistParseError::UnknownMethod(method) => {
                                            elo::config::SettingError::UnknownRpcWhitelistMethod(
                                                method,
                                            )
                                        }
                                    })
                                })
                            },
                        )?);
                    }
                    b"--rpc-whitelist-default" | b"--no-rpc-whitelist-default" => {
                        rpc_whitelist_default = Some(parse_switch(
                            name,
                            inline,
                            rpc_whitelist_default,
                            ["--rpc-whitelist-default", "--no-rpc-whitelist-default"],
                        )?);
                    }
                    b"--rest" | b"--no-rest" => {
                        rest = Some(parse_switch(name, inline, rest, ["--rest", "--no-rest"])?);
                    }
                    b"--electrum" => {
                        electrum = Some(parse_electrum_setting(
                            FlagPolarity::Positive,
                            inline,
                            electrum,
                            ["--electrum", "--no-electrum"],
                            args,
                            &mut index,
                        )?);
                    }
                    b"--no-electrum" => {
                        electrum = Some(parse_electrum_setting(
                            FlagPolarity::Negative,
                            inline,
                            electrum,
                            ["--electrum", "--no-electrum"],
                            args,
                            &mut index,
                        )?);
                    }
                    b"--electrum-tls" => {
                        electrum_tls = Some(parse_electrum_setting(
                            FlagPolarity::Positive,
                            inline,
                            electrum_tls,
                            ["--electrum-tls", "--no-electrum-tls"],
                            args,
                            &mut index,
                        )?);
                    }
                    b"--no-electrum-tls" => {
                        electrum_tls = Some(parse_electrum_setting(
                            FlagPolarity::Negative,
                            inline,
                            electrum_tls,
                            ["--electrum-tls", "--no-electrum-tls"],
                            args,
                            &mut index,
                        )?);
                    }
                    b"--electrum-tls-cert" => {
                        if electrum_tls_cert.is_some() {
                            return Err(ParseError::DuplicateFlag("--electrum-tls-cert"));
                        }
                        let value = take_value("--electrum-tls-cert", inline, args, &mut index)?;
                        electrum_tls_cert = Some(parse_path("electrum-tls-cert", value)?);
                    }
                    b"--electrum-tls-key" => {
                        if electrum_tls_key.is_some() {
                            return Err(ParseError::DuplicateFlag("--electrum-tls-key"));
                        }
                        let value = take_value("--electrum-tls-key", inline, args, &mut index)?;
                        electrum_tls_key = Some(parse_path("electrum-tls-key", value)?);
                    }
                    b"--electrum-ws" => {
                        electrum_ws = Some(parse_electrum_setting(
                            FlagPolarity::Positive,
                            inline,
                            electrum_ws,
                            ["--electrum-ws", "--no-electrum-ws"],
                            args,
                            &mut index,
                        )?);
                    }
                    b"--no-electrum-ws" => {
                        electrum_ws = Some(parse_electrum_setting(
                            FlagPolarity::Negative,
                            inline,
                            electrum_ws,
                            ["--electrum-ws", "--no-electrum-ws"],
                            args,
                            &mut index,
                        )?);
                    }
                    b"--electrum-wss" => {
                        electrum_wss = Some(parse_electrum_setting(
                            FlagPolarity::Positive,
                            inline,
                            electrum_wss,
                            ["--electrum-wss", "--no-electrum-wss"],
                            args,
                            &mut index,
                        )?);
                    }
                    b"--no-electrum-wss" => {
                        electrum_wss = Some(parse_electrum_setting(
                            FlagPolarity::Negative,
                            inline,
                            electrum_wss,
                            ["--electrum-wss", "--no-electrum-wss"],
                            args,
                            &mut index,
                        )?);
                    }
                    b"--electrum-wss-cert" => {
                        if electrum_wss_cert.is_some() {
                            return Err(ParseError::DuplicateFlag("--electrum-wss-cert"));
                        }
                        let value = take_value("--electrum-wss-cert", inline, args, &mut index)?;
                        electrum_wss_cert = Some(parse_path("electrum-wss-cert", value)?);
                    }
                    b"--electrum-wss-key" => {
                        if electrum_wss_key.is_some() {
                            return Err(ParseError::DuplicateFlag("--electrum-wss-key"));
                        }
                        let value = take_value("--electrum-wss-key", inline, args, &mut index)?;
                        electrum_wss_key = Some(parse_path("electrum-wss-key", value)?);
                    }
                    b"--electrum-public-host" => {
                        electrum_public_host = Some(parse_electrum_public_host_setting(
                            FlagPolarity::Positive,
                            inline,
                            electrum_public_host,
                            args,
                            &mut index,
                        )?);
                    }
                    b"--no-electrum-public-host" => {
                        electrum_public_host = Some(parse_electrum_public_host_setting(
                            FlagPolarity::Negative,
                            inline,
                            electrum_public_host,
                            args,
                            &mut index,
                        )?);
                    }
                    b"--electrum-max-connections-per-ip" => {
                        if electrum_max_connections_per_ip.is_some() {
                            return Err(ParseError::DuplicateFlag(
                                "--electrum-max-connections-per-ip",
                            ));
                        }
                        let value = take_value(
                            "--electrum-max-connections-per-ip",
                            inline,
                            args,
                            &mut index,
                        )?;
                        electrum_max_connections_per_ip =
                            Some(parse_electrum_max_connections_per_ip(value)?);
                    }
                    b"--electrum-max-subscriptions-per-ip" => {
                        if electrum_max_subscriptions_per_ip.is_some() {
                            return Err(ParseError::DuplicateFlag(
                                "--electrum-max-subscriptions-per-ip",
                            ));
                        }
                        let value = take_value(
                            "--electrum-max-subscriptions-per-ip",
                            inline,
                            args,
                            &mut index,
                        )?;
                        electrum_max_subscriptions_per_ip =
                            Some(parse_electrum_max_subscriptions_per_ip(value)?);
                    }
                    b"--electrum-limit-exclude" | b"--no-electrum-limit-exclude" => {
                        electrum_limit_exclude = Some(parse_list_option(
                            name,
                            inline,
                            electrum_limit_exclude.take(),
                            ListOptionSpec {
                                positive: "--electrum-limit-exclude",
                                negative: "--no-electrum-limit-exclude",
                                values_max: elo::electrum::LIMIT_EXCLUDE_MAX,
                                too_many: elo::config::SettingError::TooManyElectrumLimitExclude,
                            },
                            args,
                            &mut index,
                            |value, _| {
                                value
                                    .to_str()
                                    .and_then(elo::electrum::ElectrumLimitExclude::parse)
                                    .ok_or_else(|| {
                                        ParseError::Setting(
                                            elo::config::SettingError::InvalidElectrumLimitExclude(
                                                value.to_string_lossy().into_owned(),
                                            ),
                                        )
                                    })
                            },
                        )?);
                    }
                    b"--zmqpubrawblock" | b"--no-zmqpubrawblock" => {
                        zmqpubrawblock = Some(parse_zmq_setting(
                            name,
                            inline,
                            zmqpubrawblock.take(),
                            ["--zmqpubrawblock", "--no-zmqpubrawblock"],
                            args,
                            &mut index,
                        )?);
                    }
                    b"--zmqpubrawblockhwm" => {
                        if zmqpubrawblockhwm.is_some() {
                            return Err(ParseError::DuplicateFlag("--zmqpubrawblockhwm"));
                        }
                        let value = take_value("--zmqpubrawblockhwm", inline, args, &mut index)?;
                        zmqpubrawblockhwm = Some(parse_zmq_hwm("zmqpubrawblockhwm", value)?);
                    }
                    b"--zmqpubhashblock" | b"--no-zmqpubhashblock" => {
                        zmqpubhashblock = Some(parse_zmq_setting(
                            name,
                            inline,
                            zmqpubhashblock.take(),
                            ["--zmqpubhashblock", "--no-zmqpubhashblock"],
                            args,
                            &mut index,
                        )?);
                    }
                    b"--zmqpubhashblockhwm" => {
                        if zmqpubhashblockhwm.is_some() {
                            return Err(ParseError::DuplicateFlag("--zmqpubhashblockhwm"));
                        }
                        let value = take_value("--zmqpubhashblockhwm", inline, args, &mut index)?;
                        zmqpubhashblockhwm = Some(parse_zmq_hwm("zmqpubhashblockhwm", value)?);
                    }
                    b"--zmqpubrawtx" | b"--no-zmqpubrawtx" => {
                        zmqpubrawtx = Some(parse_zmq_setting(
                            name,
                            inline,
                            zmqpubrawtx.take(),
                            ["--zmqpubrawtx", "--no-zmqpubrawtx"],
                            args,
                            &mut index,
                        )?);
                    }
                    b"--zmqpubrawtxhwm" => {
                        if zmqpubrawtxhwm.is_some() {
                            return Err(ParseError::DuplicateFlag("--zmqpubrawtxhwm"));
                        }
                        let value = take_value("--zmqpubrawtxhwm", inline, args, &mut index)?;
                        zmqpubrawtxhwm = Some(parse_zmq_hwm("zmqpubrawtxhwm", value)?);
                    }
                    b"--zmqpubhashtx" | b"--no-zmqpubhashtx" => {
                        zmqpubhashtx = Some(parse_zmq_setting(
                            name,
                            inline,
                            zmqpubhashtx.take(),
                            ["--zmqpubhashtx", "--no-zmqpubhashtx"],
                            args,
                            &mut index,
                        )?);
                    }
                    b"--zmqpubhashtxhwm" => {
                        if zmqpubhashtxhwm.is_some() {
                            return Err(ParseError::DuplicateFlag("--zmqpubhashtxhwm"));
                        }
                        let value = take_value("--zmqpubhashtxhwm", inline, args, &mut index)?;
                        zmqpubhashtxhwm = Some(parse_zmq_hwm("zmqpubhashtxhwm", value)?);
                    }
                    b"--zmqpubsequence" | b"--no-zmqpubsequence" => {
                        zmqpubsequence = Some(parse_zmq_setting(
                            name,
                            inline,
                            zmqpubsequence.take(),
                            ["--zmqpubsequence", "--no-zmqpubsequence"],
                            args,
                            &mut index,
                        )?);
                    }
                    b"--zmqpubsequencehwm" => {
                        if zmqpubsequencehwm.is_some() {
                            return Err(ParseError::DuplicateFlag("--zmqpubsequencehwm"));
                        }
                        let value = take_value("--zmqpubsequencehwm", inline, args, &mut index)?;
                        zmqpubsequencehwm = Some(parse_zmq_hwm("zmqpubsequencehwm", value)?);
                    }
                    b"--v1" | b"--no-v1" => {
                        force_v1 = Some(parse_switch(name, inline, force_v1, ["--v1", "--no-v1"])?);
                    }
                    b"--blocksonly" | b"--no-blocksonly" => {
                        blocksonly = Some(parse_switch(
                            name,
                            inline,
                            blocksonly,
                            ["--blocksonly", "--no-blocksonly"],
                        )?);
                    }
                    b"--listen" | b"--no-listen" => {
                        listen = Some(parse_switch(
                            name,
                            inline,
                            listen,
                            ["--listen", "--no-listen"],
                        )?);
                    }
                    b"--listenonion" | b"--no-listenonion" => {
                        listenonion = Some(parse_switch(
                            name,
                            inline,
                            listenonion,
                            ["--listenonion", "--no-listenonion"],
                        )?);
                    }
                    b"--torcontrol" => {
                        if torcontrol.is_some() {
                            return Err(ParseError::DuplicateFlag("--torcontrol"));
                        }
                        let value = take_value("--torcontrol", inline, args, &mut index)?;
                        let text = value.to_str().ok_or_else(|| {
                            ParseError::Setting(elo::config::SettingError::InvalidTorControl(
                                value.to_string_lossy().into_owned(),
                            ))
                        })?;
                        let endpoint = elo::torcontrol::TorControlEndpoint::parse(text)
                            .ok_or_else(|| {
                                ParseError::Setting(elo::config::SettingError::InvalidTorControl(
                                    text.to_owned(),
                                ))
                            })?;
                        torcontrol = Some(endpoint);
                    }
                    b"--torpassword" => {
                        if torpassword.is_some() {
                            return Err(ParseError::DuplicateFlag("--torpassword"));
                        }
                        let value = take_value("--torpassword", inline, args, &mut index)?;
                        let text = value.to_str().ok_or(ParseError::Setting(
                            elo::config::SettingError::InvalidTorPassword,
                        ))?;
                        let password = elo::torcontrol::TorPassword::new(text.to_owned()).ok_or(
                            ParseError::Setting(elo::config::SettingError::InvalidTorPassword),
                        )?;
                        torpassword = Some(password);
                    }
                    b"--externalip" | b"--no-externalip" => {
                        externalip = Some(parse_list_option(
                            name,
                            inline,
                            externalip.take(),
                            ListOptionSpec {
                                positive: "--externalip",
                                negative: "--no-externalip",
                                values_max: elo::config::EXTERNALIP_MAX,
                                too_many: elo::config::SettingError::TooManyExternalIps,
                            },
                            args,
                            &mut index,
                            |value, _| {
                                let text = value.to_str().ok_or_else(|| {
                                    ParseError::Setting(
                                        elo::config::SettingError::InvalidExternalIp(
                                            value.to_string_lossy().into_owned(),
                                        ),
                                    )
                                })?;
                                elo::config::ExternalIpAddr::parse(text).ok_or_else(|| {
                                    ParseError::Setting(
                                        elo::config::SettingError::InvalidExternalIp(
                                            text.to_owned(),
                                        ),
                                    )
                                })
                            },
                        )?);
                    }
                    b"--bind" => {
                        let value = take_value("--bind", inline, args, &mut index)?;
                        let parsed = parse_p2p_bind(value)?;
                        if parsed.onion {
                            if onion_bind.is_some() {
                                return Err(ParseError::DuplicateFlag("--bind"));
                            }
                            onion_bind = Some(parsed);
                        } else {
                            if bind.is_some() {
                                return Err(ParseError::DuplicateFlag("--bind"));
                            }
                            bind = Some(parsed);
                        }
                    }
                    b"--whitelist" | b"--no-whitelist" => {
                        whitelist = Some(parse_list_option(
                            name,
                            inline,
                            whitelist.take(),
                            ListOptionSpec {
                                positive: "--whitelist",
                                negative: "--no-whitelist",
                                values_max: elo::net_permissions::P2P_WHITELIST_MAX,
                                too_many: elo::config::SettingError::TooManyWhitelists,
                            },
                            args,
                            &mut index,
                            |value, _| {
                                let text = value.to_str().ok_or_else(|| {
                                    ParseError::Setting(
                                        elo::config::SettingError::InvalidWhitelist {
                                            value: value.to_string_lossy().into_owned(),
                                            reason:
                                                elo::net_permissions::PermissionParseError::InvalidTarget(
                                                    value.to_string_lossy().into_owned(),
                                                ),
                                        },
                                    )
                                })?;
                                elo::net_permissions::WhitelistEntry::parse(text).map_err(
                                    |reason| {
                                        ParseError::Setting(
                                            elo::config::SettingError::InvalidWhitelist {
                                                value: text.to_owned(),
                                                reason,
                                            },
                                        )
                                    },
                                )
                            },
                        )?);
                    }
                    b"--whitebind" | b"--no-whitebind" => {
                        whitebind = Some(parse_list_option(
                            name,
                            inline,
                            whitebind.take(),
                            ListOptionSpec {
                                positive: "--whitebind",
                                negative: "--no-whitebind",
                                values_max: elo::net_permissions::P2P_WHITEBIND_MAX,
                                too_many: elo::config::SettingError::TooManyWhitebinds,
                            },
                            args,
                            &mut index,
                            |value, _| {
                                let text = value.to_str().ok_or_else(|| {
                                    ParseError::Setting(
                                        elo::config::SettingError::InvalidWhitebind {
                                            value: value.to_string_lossy().into_owned(),
                                            reason:
                                                elo::net_permissions::PermissionParseError::InvalidTarget(
                                                    value.to_string_lossy().into_owned(),
                                                ),
                                        },
                                    )
                                })?;
                                elo::net_permissions::WhitebindEntry::parse(text).map_err(
                                    |reason| {
                                        ParseError::Setting(
                                            elo::config::SettingError::InvalidWhitebind {
                                                value: text.to_owned(),
                                                reason,
                                            },
                                        )
                                    },
                                )
                            },
                        )?);
                    }
                    b"--port" => {
                        if port.is_some() {
                            return Err(ParseError::DuplicateFlag("--port"));
                        }
                        let value = take_value("--port", inline, args, &mut index)?;
                        port = Some(parse_port(value)?);
                    }
                    b"--maxconnections" => {
                        if maxconnections.is_some() {
                            return Err(ParseError::DuplicateFlag("--maxconnections"));
                        }
                        let value = take_value("--maxconnections", inline, args, &mut index)?;
                        maxconnections = Some(parse_max_connections(value)?);
                    }
                    b"--maxuploadtarget" => {
                        if maxuploadtarget.is_some() {
                            return Err(ParseError::DuplicateFlag("--maxuploadtarget"));
                        }
                        let value = take_value("--maxuploadtarget", inline, args, &mut index)?;
                        maxuploadtarget = Some(parse_max_upload_target(value)?);
                    }
                    b"--script-threads" => {
                        if script_threads.is_some() {
                            return Err(ParseError::DuplicateFlag("--script-threads"));
                        }
                        let value = take_value("--script-threads", inline, args, &mut index)?;
                        script_threads = Some(parse_script_threads(value)?);
                    }
                    b"--asmap" => match asmap {
                        Some(AsmapOption::File(_)) => {
                            return Err(ParseError::DuplicateFlag("--asmap"));
                        }
                        Some(AsmapOption::Disabled) => {
                            return Err(ParseError::ConflictingFlags("--asmap", "--no-asmap"));
                        }
                        Some(AsmapOption::Embedded) => {
                            return Err(ParseError::ConflictingFlags(
                                "--asmap",
                                "--embedded-asmap",
                            ));
                        }
                        None => {
                            let value = take_value("--asmap", inline, args, &mut index)?;
                            asmap = Some(AsmapOption::File(parse_path("asmap", value)?));
                        }
                    },
                    b"--no-asmap" => {
                        if inline.is_some() {
                            return Err(ParseError::UnexpectedValue("--no-asmap"));
                        }
                        match asmap {
                            Some(AsmapOption::Disabled) => {
                                return Err(ParseError::DuplicateFlag("--no-asmap"));
                            }
                            Some(AsmapOption::File(_)) => {
                                return Err(ParseError::ConflictingFlags("--asmap", "--no-asmap"));
                            }
                            Some(AsmapOption::Embedded) => {
                                return Err(ParseError::ConflictingFlags(
                                    "--no-asmap",
                                    "--embedded-asmap",
                                ));
                            }
                            None => {
                                asmap = Some(AsmapOption::Disabled);
                            }
                        }
                    }
                    b"--embedded-asmap" => {
                        if inline.is_some() {
                            return Err(ParseError::UnexpectedValue("--embedded-asmap"));
                        }
                        match asmap {
                            Some(AsmapOption::Embedded) => {
                                return Err(ParseError::DuplicateFlag("--embedded-asmap"));
                            }
                            Some(AsmapOption::File(_)) => {
                                return Err(ParseError::ConflictingFlags(
                                    "--asmap",
                                    "--embedded-asmap",
                                ));
                            }
                            Some(AsmapOption::Disabled) => {
                                return Err(ParseError::ConflictingFlags(
                                    "--no-asmap",
                                    "--embedded-asmap",
                                ));
                            }
                            None => {
                                asmap = Some(AsmapOption::Embedded);
                            }
                        }
                    }
                    b"--proxy" | b"--no-proxy" => {
                        proxy = Some(parse_proxy_setting(
                            name,
                            inline,
                            proxy,
                            ["--proxy", "--no-proxy"],
                            args,
                            &mut index,
                        )?);
                    }
                    b"--onion" | b"--no-onion" => {
                        onion = Some(parse_proxy_setting(
                            name,
                            inline,
                            onion,
                            ["--onion", "--no-onion"],
                            args,
                            &mut index,
                        )?);
                    }
                    b"--onlynet" => {
                        onlynet = Some(parse_onlynet_option(
                            FlagPolarity::Positive,
                            inline,
                            onlynet.take(),
                            args,
                            &mut index,
                        )?);
                    }
                    b"--no-onlynet" => {
                        onlynet = Some(parse_onlynet_option(
                            FlagPolarity::Negative,
                            inline,
                            onlynet.take(),
                            args,
                            &mut index,
                        )?);
                    }
                    b"--peer" => {
                        peer_flag = Some(parse_peer_flag_option(
                            PeerFlag::Peer,
                            inline,
                            peer_flag.take(),
                            args,
                            &mut index,
                        )?);
                    }
                    b"--no-peer" => {
                        peer_flag = Some(parse_peer_flag_option(
                            PeerFlag::NoPeer,
                            inline,
                            peer_flag.take(),
                            args,
                            &mut index,
                        )?);
                    }
                    b"--connect" => {
                        peer_flag = Some(parse_peer_flag_option(
                            PeerFlag::Connect,
                            inline,
                            peer_flag.take(),
                            args,
                            &mut index,
                        )?);
                    }
                    b"--no-connect" => {
                        peer_flag = Some(parse_peer_flag_option(
                            PeerFlag::NoConnect,
                            inline,
                            peer_flag.take(),
                            args,
                            &mut index,
                        )?);
                    }
                    b"--signetchallenge" => match signet_challenge {
                        Some(SignetChallengeOption::Challenge(_)) => {
                            return Err(ParseError::DuplicateFlag("--signetchallenge"));
                        }
                        Some(SignetChallengeOption::Default) => {
                            return Err(ParseError::ConflictingFlags(
                                "--signetchallenge",
                                "--no-signetchallenge",
                            ));
                        }
                        None => {
                            let value = take_value("--signetchallenge", inline, args, &mut index)?;
                            signet_challenge = Some(SignetChallengeOption::Challenge(
                                parse_signet_challenge(value)?,
                            ));
                        }
                    },
                    b"--no-signetchallenge" => {
                        if inline.is_some() {
                            return Err(ParseError::UnexpectedValue("--no-signetchallenge"));
                        }
                        match signet_challenge {
                            Some(SignetChallengeOption::Default) => {
                                return Err(ParseError::DuplicateFlag("--no-signetchallenge"));
                            }
                            Some(SignetChallengeOption::Challenge(_)) => {
                                return Err(ParseError::ConflictingFlags(
                                    "--signetchallenge",
                                    "--no-signetchallenge",
                                ));
                            }
                            None => {
                                signet_challenge = Some(SignetChallengeOption::Default);
                            }
                        }
                    }
                    b"--signetseednode" | b"--no-signetseednode" => {
                        signet_seed_nodes = Some(parse_list_option(
                            name,
                            inline,
                            signet_seed_nodes.take(),
                            ListOptionSpec {
                                positive: "--signetseednode",
                                negative: "--no-signetseednode",
                                values_max: elo::seeds::SIGNET_SEED_NODES_MAX,
                                too_many: elo::config::SettingError::TooManySeedNodes,
                            },
                            args,
                            &mut index,
                            parse_signet_seed_node,
                        )?);
                    }
                    _ => {
                        return Err(ParseError::UnknownFlag(arg.to_string_lossy().into_owned()));
                    }
                }
            }
            [b'-', _, ..] => {
                return Err(ParseError::UnknownFlag(arg.to_string_lossy().into_owned()));
            }
            _ => {
                positionals.push(arg);
            }
        }
    }

    let network = match positionals.as_slice() {
        [] => return Err(ParseError::MissingNetwork),
        [network] => *network,
        [_, extra, ..] => {
            return Err(ParseError::UnexpectedPositional(
                extra.to_string_lossy().into_owned(),
            ));
        }
    };
    let network = match network.to_str() {
        Some("mainnet") => elo::chainparams::Network::Mainnet,
        Some("testnet4") => elo::chainparams::Network::Testnet4,
        Some("signet") => elo::chainparams::Network::Signet,
        Some("regtest") => elo::chainparams::Network::Regtest,
        _ => {
            return Err(ParseError::UnknownNetwork(
                network.to_string_lossy().into_owned(),
            ));
        }
    };
    let loaded = match (conf, &datadir) {
        (Some(ConfOption::File(path)), _) => elo::config::load_required(&path)
            .map(|config| Some((config, elo::logging::ConfigSource::Cli))),
        (Some(ConfOption::Disabled), _) => Ok(None),
        (None, Some(dir)) => {
            let path = dir.join(elo::config::DEFAULT_FILE_NAME);
            elo::config::load_optional(&path)
                .map(|file| file.map(|config| (config, elo::logging::ConfigSource::Auto)))
        }
        (None, None) => Ok(None),
    }
    .map_err(|error| match error {
        elo::config::LoadError::Io { path, message } => ParseError::ConfigIo { path, message },
        elo::config::LoadError::Parse(error) => ParseError::Config(error),
    })?;

    let mut datadir = datadir.map(|path| (path, OptionSource::Cli));
    let mut blockfilterindex = blockfilterindex.map(|enabled| (enabled, OptionSource::Cli));
    let mut txindex = txindex.map(|enabled| (enabled, OptionSource::Cli));
    let mut electrumindex = electrumindex.map(|enabled| (enabled, OptionSource::Cli));
    let utreexobridge_cli_disabled = utreexobridge == Some(false);
    let mut utreexobridge = utreexobridge.map(|enabled| (enabled, OptionSource::Cli));
    let mut utreexoproofsfrom = utreexoproofsfrom.map(|height| (height, OptionSource::Cli));
    let mut serve_bspent = serve_bspent.map(|enabled| (enabled, OptionSource::Cli));
    let swiftsync = swiftsync.map(|path| (path, OptionSource::Cli));
    let mut nursery_bytes = nursery_bytes.map(|bytes| (bytes, OptionSource::Cli));
    let mut prune = prune.map(|mode| (mode, OptionSource::Cli));
    let mut rpc_address = rpc_address.map(|address| (address, OptionSource::Cli));
    let mut rpc_cookie = rpc_cookie.map(|path| (path, OptionSource::Cli));
    let mut rpc_auth = rpc_auth.map(|option| {
        let setting = match option {
            ListOption::Values(users) => RpcAuthSetting::Users(users.into_vec()),
            ListOption::Cleared => RpcAuthSetting::Disabled,
        };
        (setting, OptionSource::Cli)
    });
    let mut rpc_allowip = rpc_allowip.map(|subnets| (subnets, OptionSource::Cli));
    let mut rpc_whitelist = rpc_whitelist.map(|entries| (entries, OptionSource::Cli));
    let mut rpc_whitelist_default = rpc_whitelist_default.map(|flag| (flag, OptionSource::Cli));
    let mut rest = rest.map(|flag| (flag, OptionSource::Cli));
    let mut electrum = electrum.map(|setting| (setting, OptionSource::Cli));
    let mut electrum_tls = electrum_tls.map(|setting| (setting, OptionSource::Cli));
    let mut electrum_tls_cert = electrum_tls_cert.map(|path| (path, OptionSource::Cli));
    let mut electrum_tls_key = electrum_tls_key.map(|path| (path, OptionSource::Cli));
    let mut electrum_ws = electrum_ws.map(|setting| (setting, OptionSource::Cli));
    let mut electrum_wss = electrum_wss.map(|setting| (setting, OptionSource::Cli));
    let mut electrum_wss_cert = electrum_wss_cert.map(|path| (path, OptionSource::Cli));
    let mut electrum_wss_key = electrum_wss_key.map(|path| (path, OptionSource::Cli));
    let mut electrum_public_host = electrum_public_host.map(|setting| (setting, OptionSource::Cli));
    let mut electrum_max_connections_per_ip =
        electrum_max_connections_per_ip.map(|count| (count, OptionSource::Cli));
    let mut electrum_max_subscriptions_per_ip =
        electrum_max_subscriptions_per_ip.map(|count| (count, OptionSource::Cli));
    let mut electrum_limit_exclude =
        electrum_limit_exclude.map(|subnets| (subnets, OptionSource::Cli));
    let zmq_setting_from_cli = |option: ListOption<elo::zmq::EndpointAddress>| match option {
        ListOption::Values(addresses) => ZmqEndpointSetting::Addresses(addresses.into_vec()),
        ListOption::Cleared => ZmqEndpointSetting::Disabled,
    };
    let mut zmqpubrawblock = zmqpubrawblock.map(zmq_setting_from_cli);
    let mut zmqpubhashblock = zmqpubhashblock.map(zmq_setting_from_cli);
    let mut zmqpubrawtx = zmqpubrawtx.map(zmq_setting_from_cli);
    let mut zmqpubhashtx = zmqpubhashtx.map(zmq_setting_from_cli);
    let mut zmqpubsequence = zmqpubsequence.map(zmq_setting_from_cli);
    let mut listen = listen.map(|flag| (flag, OptionSource::Cli));
    let mut listenonion = listenonion.map(|flag| (flag, OptionSource::Cli));
    let mut torcontrol = torcontrol.map(|endpoint| (endpoint, OptionSource::Cli));
    let mut torpassword = torpassword.map(|password| (password, OptionSource::Cli));
    let mut externalip = externalip.map(|entries| (entries, OptionSource::Cli));
    let mut bind = bind.map(|addr| (addr, OptionSource::Cli));
    let mut onion_bind = onion_bind.map(|addr| (addr, OptionSource::Cli));
    let mut whitelist = whitelist.map(|entries| (entries, OptionSource::Cli));
    let mut whitebind = whitebind.map(|entries| (entries, OptionSource::Cli));
    let mut port = port.map(|value| (value, OptionSource::Cli));
    let mut maxconnections = maxconnections.map(|count| (count, OptionSource::Cli));
    let mut onlynet = onlynet.map(|option| {
        let networks = match option {
            OnlyNetOption::Allowed(networks) => networks.get(),
            OnlyNetOption::Cleared => elo::net::AllowedNetworks::ALL,
        };
        (networks, OptionSource::Cli)
    });
    let mut signet_challenge = signet_challenge.map(|signet| (signet, OptionSource::Cli));
    let mut signet_seed_nodes = signet_seed_nodes.map(|seeds| (seeds, OptionSource::Cli));
    let mut config_peers = None;
    if let Some((config, _)) = &loaded {
        let section = config.for_network(network);
        let source = |span| OptionSource::Config(config, span);
        signet_seed_nodes = signet_seed_nodes.or_else(|| {
            match &signet_challenge {
                Some((SignetChallengeOption::Challenge(signet), _)) => {
                    section.seed_nodes_for(Some(signet))
                }
                Some((SignetChallengeOption::Default, _)) => section.seed_nodes_for(None),
                None => section.signet_seed_nodes.clone(),
            }
            .map(|entry| {
                let span = entry.span();
                (ListOption::from_entries(entry.value), source(span))
            })
        });
        signet_challenge = signet_challenge.or_else(|| {
            section.signet.map(|entry| {
                let span = entry.span();
                (SignetChallengeOption::Challenge(entry.value), source(span))
            })
        });
        datadir = datadir.or_else(|| {
            section.datadir.map(|entry| {
                let span = entry.span();
                (entry.value.into(), source(span))
            })
        });
        blockfilterindex = blockfilterindex.or_else(|| {
            section
                .blockfilterindex
                .map(|entry| (entry.value, source(entry.span())))
        });
        txindex = txindex.or_else(|| {
            section
                .txindex
                .map(|entry| (entry.value, source(entry.span())))
        });
        electrumindex = electrumindex.or_else(|| {
            section
                .electrumindex
                .map(|entry| (entry.value, source(entry.span())))
        });
        utreexobridge = utreexobridge.or_else(|| {
            section
                .utreexobridge
                .map(|entry| (entry.value, source(entry.span())))
        });
        utreexoproofsfrom = utreexoproofsfrom.or_else(|| {
            section
                .utreexoproofsfrom
                .map(|entry| (entry.value, source(entry.span())))
        });
        serve_bspent = serve_bspent.or_else(|| {
            section
                .serve_bspent
                .map(|entry| (entry.value, source(entry.span())))
        });
        nursery_bytes = nursery_bytes.or_else(|| {
            section
                .nursery_bytes
                .map(|entry| (entry.value, source(entry.span())))
        });
        prune = prune.or_else(|| {
            section
                .prune
                .map(|entry| (entry.value, source(entry.span())))
        });
        mempool_bytes = mempool_bytes.or_else(|| section.mempool_bytes.map(|entry| entry.value));
        metrics = metrics.or_else(|| section.metrics.map(|entry| entry.value));
        rpc_address =
            rpc_address.or_else(|| section.rpc.map(|entry| (entry.value, source(entry.span()))));
        let cli_rpc_cookie = rpc_cookie.as_ref().map(|(setting, _)| match setting {
            RpcCookieOption::Path(_) => RpcCookieOverride::Path,
            RpcCookieOption::Disabled => RpcCookieOverride::Disabled,
        });
        rpc_cookie = rpc_cookie.or_else(|| {
            section.rpc_cookie.map(|entry| {
                let span = entry.span();
                let setting = match entry.value {
                    RpcCookieSetting::Path(path) => RpcCookieOption::Path(path.into()),
                    RpcCookieSetting::Disabled => RpcCookieOption::Disabled,
                };
                (setting, source(span))
            })
        });
        rpc_whitelist = rpc_whitelist.or_else(|| {
            config
                .rpc_whitelist_for(
                    network,
                    rpc_auth.as_ref().map(|(setting, _)| setting),
                    cli_rpc_cookie,
                )
                .map(|entry| {
                    let span = entry.span();
                    (ListOption::from_entries(entry.value), source(span))
                })
        });
        rpc_auth = rpc_auth.or_else(|| {
            section.rpc_auth.map(|entry| {
                let span = entry.span();
                (entry.value, source(span))
            })
        });
        rpc_allowip = rpc_allowip.or_else(|| {
            section.rpc_allowip.map(|entry| {
                let span = entry.span();
                (ListOption::from_entries(entry.value), source(span))
            })
        });
        rpc_whitelist_default = rpc_whitelist_default.or_else(|| {
            section
                .rpc_whitelist_default
                .map(|entry| (entry.value, source(entry.span())))
        });
        rest = rest.or_else(|| {
            section
                .rest
                .map(|entry| (entry.value, source(entry.span())))
        });
        electrum = electrum.or_else(|| {
            section
                .electrum
                .map(|entry| (entry.value, source(entry.span())))
        });
        electrum_tls = electrum_tls.or_else(|| {
            section
                .electrum_tls
                .map(|entry| (entry.value, source(entry.span())))
        });
        electrum_tls_cert = electrum_tls_cert.or_else(|| {
            section.electrum_tls_cert.map(|entry| {
                let span = entry.span();
                (entry.value.into(), source(span))
            })
        });
        electrum_tls_key = electrum_tls_key.or_else(|| {
            section.electrum_tls_key.map(|entry| {
                let span = entry.span();
                (entry.value.into(), source(span))
            })
        });
        electrum_ws = electrum_ws.or_else(|| {
            section
                .electrum_ws
                .map(|entry| (entry.value, source(entry.span())))
        });
        electrum_wss = electrum_wss.or_else(|| {
            section
                .electrum_wss
                .map(|entry| (entry.value, source(entry.span())))
        });
        electrum_wss_cert = electrum_wss_cert.or_else(|| {
            section.electrum_wss_cert.map(|entry| {
                let span = entry.span();
                (entry.value.into(), source(span))
            })
        });
        electrum_wss_key = electrum_wss_key.or_else(|| {
            section.electrum_wss_key.map(|entry| {
                let span = entry.span();
                (entry.value.into(), source(span))
            })
        });
        electrum_public_host = electrum_public_host.or_else(|| {
            section.electrum_public_host.map(|entry| {
                let span = entry.span();
                (entry.value, source(span))
            })
        });
        electrum_max_connections_per_ip = electrum_max_connections_per_ip.or_else(|| {
            section
                .electrum_max_connections_per_ip
                .map(|entry| (entry.value, source(entry.span())))
        });
        electrum_max_subscriptions_per_ip = electrum_max_subscriptions_per_ip.or_else(|| {
            section
                .electrum_max_subscriptions_per_ip
                .map(|entry| (entry.value, source(entry.span())))
        });
        electrum_limit_exclude = electrum_limit_exclude.or_else(|| {
            section.electrum_limit_exclude.map(|entry| {
                let span = entry.span();
                (ListOption::from_entries(entry.value), source(span))
            })
        });
        zmqpubrawblock = zmqpubrawblock.or_else(|| section.zmqpubrawblock.map(|entry| entry.value));
        zmqpubhashblock =
            zmqpubhashblock.or_else(|| section.zmqpubhashblock.map(|entry| entry.value));
        zmqpubrawtx = zmqpubrawtx.or_else(|| section.zmqpubrawtx.map(|entry| entry.value));
        zmqpubhashtx = zmqpubhashtx.or_else(|| section.zmqpubhashtx.map(|entry| entry.value));
        zmqpubsequence = zmqpubsequence.or_else(|| section.zmqpubsequence.map(|entry| entry.value));
        zmqpubrawblockhwm =
            zmqpubrawblockhwm.or_else(|| section.zmqpubrawblockhwm.map(|entry| entry.value));
        zmqpubhashblockhwm =
            zmqpubhashblockhwm.or_else(|| section.zmqpubhashblockhwm.map(|entry| entry.value));
        zmqpubrawtxhwm = zmqpubrawtxhwm.or_else(|| section.zmqpubrawtxhwm.map(|entry| entry.value));
        zmqpubhashtxhwm =
            zmqpubhashtxhwm.or_else(|| section.zmqpubhashtxhwm.map(|entry| entry.value));
        zmqpubsequencehwm =
            zmqpubsequencehwm.or_else(|| section.zmqpubsequencehwm.map(|entry| entry.value));
        force_v1 = force_v1.or_else(|| section.v1.map(|entry| entry.value));
        blocksonly = blocksonly.or_else(|| section.blocksonly.map(|entry| entry.value));
        listen = listen.or_else(|| {
            section
                .listen
                .map(|entry| (entry.value, source(entry.span())))
        });
        listenonion = listenonion.or_else(|| {
            section
                .listenonion
                .map(|entry| (entry.value, source(entry.span())))
        });
        torcontrol = torcontrol.or_else(|| {
            section.torcontrol.map(|entry| {
                let span = entry.span();
                (entry.value, source(span))
            })
        });
        torpassword = torpassword.or_else(|| {
            section.torpassword.map(|entry| {
                let span = entry.span();
                (entry.value, source(span))
            })
        });
        externalip = externalip.or_else(|| {
            section.externalip.map(|entry| {
                let span = entry.span();
                (ListOption::from_entries(entry.value), source(span))
            })
        });
        if let Some(entry) = section.bind {
            if entry.value.onion {
                onion_bind = onion_bind.or_else(|| Some((entry.value, source(entry.span()))));
            } else {
                bind = bind.or_else(|| Some((entry.value, source(entry.span()))));
            }
        }
        whitelist = whitelist.or_else(|| {
            section.whitelist.map(|entry| {
                let span = entry.span();
                (ListOption::from_entries(entry.value), source(span))
            })
        });
        whitebind = whitebind.or_else(|| {
            section.whitebind.map(|entry| {
                let span = entry.span();
                (ListOption::from_entries(entry.value), source(span))
            })
        });
        port = port.or_else(|| {
            section
                .port
                .map(|entry| (entry.value, source(entry.span())))
        });
        maxconnections = maxconnections.or_else(|| {
            section
                .maxconnections
                .map(|entry| (entry.value, source(entry.span())))
        });
        maxuploadtarget =
            maxuploadtarget.or_else(|| section.maxuploadtarget.map(|entry| entry.value));
        script_threads = script_threads.or_else(|| section.script_threads.map(|entry| entry.value));
        asmap = asmap.or_else(|| {
            section.asmap.map(|entry| match entry.value {
                AsmapConfig::Embedded => AsmapOption::Embedded,
                AsmapConfig::Disabled => AsmapOption::Disabled,
                AsmapConfig::File(path) => AsmapOption::File(path.into()),
            })
        });
        proxy = proxy.or_else(|| section.proxy.map(|entry| entry.value));
        onion = onion.or_else(|| section.onion.map(|entry| entry.value));
        onlynet = onlynet.or_else(|| {
            section
                .onlynet
                .map(|entry| (entry.value, source(entry.span())))
        });
        config_peers = section.peers.map(|entry| (config, entry));
    }
    if network != elo::chainparams::Network::Signet {
        if let Some((option, source)) = signet_challenge {
            let setting = match option {
                SignetChallengeOption::Challenge(_) => "signetchallenge",
                SignetChallengeOption::Default => {
                    assert!(matches!(source, OptionSource::Cli));
                    "no-signetchallenge"
                }
            };
            return Err(source.setting_error(elo::config::SettingError::SignetOnly(setting)));
        }
        if let Some((option, source)) = signet_seed_nodes {
            let setting = match (source.style(), option) {
                (elo::config::ErrorStyle::Cli, ListOption::Cleared) => "no-signetseednode",
                _ => "signetseednode",
            };
            return Err(source.setting_error(elo::config::SettingError::SignetOnly(setting)));
        }
    }
    let network = match signet_challenge {
        Some((SignetChallengeOption::Challenge(signet), _)) => signet.into_network(),
        Some((SignetChallengeOption::Default, _)) | None => network,
    };

    let blockfilterindex = blockfilterindex.and_then(|(enabled, source)| enabled.then_some(source));
    let txindex = txindex.and_then(|(enabled, source)| enabled.then_some(source));
    let electrumindex = electrumindex.and_then(|(enabled, source)| enabled.then_some(source));
    let utreexobridge = utreexobridge.and_then(|(enabled, source)| enabled.then_some(source));
    let serve_bspent = serve_bspent.and_then(|(enabled, source)| enabled.then_some(source));
    let utreexoproofsfrom = match (utreexobridge, utreexoproofsfrom) {
        (Some(_), Some((height, _))) => Some(height),
        (Some(_), None) => Some(0),
        (None, Some((_, source))) => {
            let suppressed =
                utreexobridge_cli_disabled && matches!(source, OptionSource::Config(..));
            if !suppressed {
                return Err(source.setting_error(
                    elo::config::SettingError::RequiresUtreexobridge("utreexoproofsfrom"),
                ));
            }
            None
        }
        (None, None) => None,
    };
    let storage = if let Some((datadir, source)) = datadir {
        let prune_mode = prune.map_or(elo::chain::PruneMode::Disabled, |(mode, _)| mode);
        if prune_mode.is_enabled() {
            if let Some(txindex_source) = txindex {
                return Err(txindex_source
                    .setting_error(elo::config::SettingError::IncompatibleWithPrune("txindex")));
            }
            if let Some(electrum_source) = electrumindex {
                return Err(electrum_source.setting_error(
                    elo::config::SettingError::IncompatibleWithPrune("electrumindex"),
                ));
            }
            if let Some(bridge_source) = utreexobridge {
                return Err(bridge_source.setting_error(
                    elo::config::SettingError::IncompatibleWithPrune("utreexobridge"),
                ));
            }
        }
        if let Some(electrum_source) = electrumindex
            && txindex.is_none()
        {
            return Err(electrum_source
                .setting_error(elo::config::SettingError::RequiresTxindex("electrumindex")));
        }
        Some((
            StorageOptions {
                datadir,
                blockfilterindex: blockfilterindex.is_some(),
                txindex: txindex.is_some(),
                electrumindex: electrumindex.is_some(),
                utreexobridge: utreexoproofsfrom
                    .map(|proofs_from| UtreexoBridgeOptions { proofs_from }),
                serve_bspent: serve_bspent.is_some(),
                swiftsync: swiftsync.map(|(path, _)| path),
                nursery_bytes: nursery_bytes
                    .map_or(elo::chain::DEFAULT_NURSERY_BYTES_BUDGET, |(bytes, _)| bytes),
                prune: prune_mode,
            },
            source,
        ))
    } else {
        if let Some(source) = blockfilterindex {
            return Err(
                source.setting_error(elo::config::SettingError::RequiresDatadir(
                    "blockfilterindex",
                )),
            );
        }
        if let Some(source) = txindex {
            return Err(source.setting_error(elo::config::SettingError::RequiresDatadir("txindex")));
        }
        if let Some(source) = electrumindex {
            return Err(
                source.setting_error(elo::config::SettingError::RequiresDatadir("electrumindex"))
            );
        }
        if let Some(source) = utreexobridge {
            return Err(
                source.setting_error(elo::config::SettingError::RequiresDatadir("utreexobridge"))
            );
        }
        if let Some(source) = serve_bspent {
            return Err(
                source.setting_error(elo::config::SettingError::RequiresDatadir("serve-bspent"))
            );
        }
        if let Some((_, source)) = swiftsync {
            return Err(
                source.setting_error(elo::config::SettingError::RequiresDatadir("swiftsync"))
            );
        }
        if let Some((_, source)) = nursery_bytes {
            return Err(
                source.setting_error(elo::config::SettingError::RequiresDatadir("nursery-bytes"))
            );
        }
        if let Some((_, source)) = prune {
            return Err(source.setting_error(elo::config::SettingError::RequiresDatadir("prune")));
        }
        None
    };
    let rpc_cookie = rpc_cookie.and_then(|(setting, source)| match setting {
        RpcCookieOption::Path(path) => Some((path, source)),
        RpcCookieOption::Disabled => None,
    });
    let rpc_auth = rpc_auth.and_then(|(setting, source)| match setting {
        RpcAuthSetting::Users(users) => Some((users, source)),
        RpcAuthSetting::Disabled => None,
    });
    let cli_disabled_rpc = matches!(rpc_address, Some((RpcSetting::Disabled, OptionSource::Cli)));
    let rpc_address = rpc_address
        .and_then(|(setting, source)| setting.address().map(|address| (address, source)));
    let rpc = match (rpc_address, rpc_cookie, rpc_auth) {
        (Some((address, rpc_source)), cookie, users) => {
            let cookie = match (cookie, &users, &storage) {
                (Some((path, source)), _, _) => Some((path, source, "rpc-cookie")),
                (None, None, Some((storage, source))) => {
                    Some((network.cookie_path(&storage.datadir), *source, "datadir"))
                }
                (None, _, _) => None,
            };
            if let Some((config, _)) = &loaded
                && let Some((cookie, source, key)) = &cookie
            {
                for config_path in config.loaded_paths() {
                    if cookie_overwrites_config(config_path, cookie)? {
                        return Err(match source {
                            OptionSource::Cli => {
                                ParseError::CookieOverwritesConfig(config_path.to_path_buf())
                            }
                            OptionSource::Config(config, span) => ParseError::Config(
                                config.error(*span, ConfigErrorKind::CookieOverwritesConfig(key)),
                            ),
                        });
                    }
                }
            }
            let Some(auth) = elo::rpc::AuthConfig::new(
                cookie.map(|(path, _, _)| path),
                users.map_or_else(Vec::new, |(users, _)| users),
            ) else {
                return Err(
                    rpc_source.setting_error(elo::config::SettingError::RpcRequiresCredentials)
                );
            };
            let allow_list = match rpc_allowip {
                Some((ListOption::Values(subnets), _)) => {
                    let subnets = subnets.into_vec();
                    assert!(!subnets.is_empty());
                    assert!(subnets.len() <= elo::rpc::RPC_ALLOWIP_MAX);
                    elo::rpc::RpcAllowList::new(subnets)
                }
                Some((ListOption::Cleared, _)) | None => elo::rpc::RpcAllowList::loopback(),
            };
            let whitelist_entries = match rpc_whitelist {
                Some((ListOption::Values(entries), source)) => {
                    let entries = entries.into_vec();
                    assert!(!entries.is_empty());
                    assert!(entries.len() <= elo::rpc::RPC_WHITELIST_MAX);
                    if let Some(entry) = entries.iter().find(|entry| !auth.has_user(entry.user())) {
                        return Err(source.setting_error(
                            elo::config::SettingError::UnknownRpcWhitelistUser(
                                entry.user().to_owned(),
                            ),
                        ));
                    }
                    entries
                }
                Some((ListOption::Cleared, _)) | None => Vec::new(),
            };
            let default_allow = rpc_whitelist_default.is_none_or(|(flag, _)| flag);
            let whitelist = elo::rpc::RpcWhitelist::new(&whitelist_entries, default_allow);
            Some(RpcOptions {
                address,
                auth,
                allow_list,
                whitelist,
                rest: rest.is_some_and(|(enabled, _)| enabled),
            })
        }
        (None, cookie, users) => {
            let suppressed = |source: OptionSource<'_>| {
                cli_disabled_rpc && matches!(source, OptionSource::Config(..))
            };
            if let Some((_, source)) = cookie
                && !suppressed(source)
            {
                return Err(source.setting_error(elo::config::SettingError::RpcCookieRequiresRpc));
            }
            if let Some((_, source)) = users
                && !suppressed(source)
            {
                return Err(source.setting_error(elo::config::SettingError::RpcAuthRequiresRpc));
            }
            if let Some((ListOption::Values(_), source)) = rpc_allowip
                && !suppressed(source)
            {
                return Err(source.setting_error(elo::config::SettingError::RpcAllowIpRequiresRpc));
            }
            if let Some((ListOption::Values(_), source)) = rpc_whitelist
                && !suppressed(source)
            {
                return Err(
                    source.setting_error(elo::config::SettingError::RpcWhitelistRequiresRpc)
                );
            }
            if let Some((enabled, source)) = rpc_whitelist_default
                && !suppressed(source)
            {
                return Err(source.setting_error(
                    elo::config::SettingError::RpcWhitelistDefaultRequiresRpc { enabled },
                ));
            }
            if let Some((true, source)) = rest
                && !suppressed(source)
            {
                return Err(source.setting_error(elo::config::SettingError::RestRequiresRpc));
            }
            None
        }
    };
    let storage = storage.map(|(storage, _)| storage);
    let electrum_cli_disabled = matches!(
        electrum,
        Some((ElectrumSetting::Disabled, OptionSource::Cli))
    );
    let electrum = match electrum {
        Some((ElectrumSetting::Address(address), source)) => {
            if !storage.as_ref().is_some_and(|s| s.electrumindex) {
                return Err(source
                    .setting_error(elo::config::SettingError::RequiresElectrumindex("electrum")));
            }
            Some(address)
        }
        Some((ElectrumSetting::Disabled, _)) | None => None,
    };
    let electrum_tls_cli_disabled = matches!(
        electrum_tls,
        Some((ElectrumSetting::Disabled, OptionSource::Cli))
    );
    let electrum_tls =
        match electrum_tls {
            Some((ElectrumSetting::Address(address), source)) => {
                if !storage.as_ref().is_some_and(|s| s.electrumindex) {
                    return Err(source.setting_error(
                        elo::config::SettingError::RequiresElectrumindex("electrum-tls"),
                    ));
                }
                let Some((cert, _)) = electrum_tls_cert else {
                    return Err(source.setting_error(
                        elo::config::SettingError::ElectrumTlsRequires("electrum-tls-cert"),
                    ));
                };
                let Some((key, _)) = electrum_tls_key else {
                    return Err(source.setting_error(
                        elo::config::SettingError::ElectrumTlsRequires("electrum-tls-key"),
                    ));
                };
                Some(ElectrumTlsOptions { address, cert, key })
            }
            Some((ElectrumSetting::Disabled, _)) | None => {
                for (setting, source) in [
                    (
                        "electrum-tls-cert",
                        electrum_tls_cert.map(|(_, source)| source),
                    ),
                    (
                        "electrum-tls-key",
                        electrum_tls_key.map(|(_, source)| source),
                    ),
                ] {
                    if let Some(source) = source {
                        let suppressed =
                            electrum_tls_cli_disabled && matches!(source, OptionSource::Config(..));
                        if !suppressed {
                            return Err(source.setting_error(
                                elo::config::SettingError::RequiresElectrumTls(setting),
                            ));
                        }
                    }
                }
                None
            }
        };
    let electrum_ws_cli_disabled = matches!(
        electrum_ws,
        Some((ElectrumSetting::Disabled, OptionSource::Cli))
    );
    let electrum_ws = match electrum_ws {
        Some((ElectrumSetting::Address(address), source)) => {
            if !storage.as_ref().is_some_and(|s| s.electrumindex) {
                return Err(source.setting_error(
                    elo::config::SettingError::RequiresElectrumindex("electrum-ws"),
                ));
            }
            Some(address)
        }
        Some((ElectrumSetting::Disabled, _)) | None => None,
    };
    let electrum_wss_cli_disabled = matches!(
        electrum_wss,
        Some((ElectrumSetting::Disabled, OptionSource::Cli))
    );
    let electrum_wss =
        match electrum_wss {
            Some((ElectrumSetting::Address(address), source)) => {
                if !storage.as_ref().is_some_and(|s| s.electrumindex) {
                    return Err(source.setting_error(
                        elo::config::SettingError::RequiresElectrumindex("electrum-wss"),
                    ));
                }
                let Some((cert, _)) = electrum_wss_cert else {
                    return Err(source.setting_error(
                        elo::config::SettingError::ElectrumWssRequires("electrum-wss-cert"),
                    ));
                };
                let Some((key, _)) = electrum_wss_key else {
                    return Err(source.setting_error(
                        elo::config::SettingError::ElectrumWssRequires("electrum-wss-key"),
                    ));
                };
                Some(ElectrumTlsOptions { address, cert, key })
            }
            Some((ElectrumSetting::Disabled, _)) | None => {
                for (setting, source) in [
                    (
                        "electrum-wss-cert",
                        electrum_wss_cert.map(|(_, source)| source),
                    ),
                    (
                        "electrum-wss-key",
                        electrum_wss_key.map(|(_, source)| source),
                    ),
                ] {
                    if let Some(source) = source {
                        let suppressed =
                            electrum_wss_cli_disabled && matches!(source, OptionSource::Config(..));
                        if !suppressed {
                            return Err(source.setting_error(
                                elo::config::SettingError::RequiresElectrumWss(setting),
                            ));
                        }
                    }
                }
                None
            }
        };
    let electrum_public_host = match electrum_public_host {
        Some((elo::config::ElectrumPublicHostSetting::Host(host), source)) => {
            if electrum.is_none()
                && electrum_tls.is_none()
                && electrum_ws.is_none()
                && electrum_wss.is_none()
            {
                let suppressed = (electrum_cli_disabled
                    || electrum_tls_cli_disabled
                    || electrum_ws_cli_disabled
                    || electrum_wss_cli_disabled)
                    && matches!(source, OptionSource::Config(..));
                if suppressed {
                    None
                } else {
                    return Err(source.setting_error(
                        elo::config::SettingError::ElectrumPublicHostRequiresElectrum,
                    ));
                }
            } else {
                Some(host)
            }
        }
        Some((elo::config::ElectrumPublicHostSetting::Disabled, _)) | None => None,
    };
    let electrum_per_ip_limits = if electrum.is_some()
        || electrum_tls.is_some()
        || electrum_ws.is_some()
        || electrum_wss.is_some()
    {
        let defaults = elo::electrum::PerIpLimits::default();
        let max_connections_per_ip = electrum_max_connections_per_ip
            .map_or_else(|| defaults.max_connections_per_ip(), |(count, _)| count);
        let max_subscriptions_per_ip = electrum_max_subscriptions_per_ip
            .map_or_else(|| defaults.max_subscriptions_per_ip(), |(count, _)| count);
        let exclude = match electrum_limit_exclude {
            Some((ListOption::Values(subnets), _)) => {
                let subnets = subnets.into_vec();
                assert!(!subnets.is_empty());
                assert!(subnets.len() <= elo::electrum::LIMIT_EXCLUDE_MAX);
                subnets
            }
            Some((ListOption::Cleared, _)) | None => {
                elo::electrum::PerIpLimits::loopback_exclusions()
            }
        };
        elo::electrum::PerIpLimits::new(max_connections_per_ip, max_subscriptions_per_ip, exclude)
    } else {
        let suppressed = |source: OptionSource<'_>| {
            (electrum_cli_disabled
                || electrum_tls_cli_disabled
                || electrum_ws_cli_disabled
                || electrum_wss_cli_disabled)
                && matches!(source, OptionSource::Config(..))
        };
        if let Some((_, source)) = electrum_max_connections_per_ip
            && !suppressed(source)
        {
            return Err(
                source.setting_error(elo::config::SettingError::RequiresElectrum(
                    "electrum-max-connections-per-ip",
                )),
            );
        }
        if let Some((_, source)) = electrum_max_subscriptions_per_ip
            && !suppressed(source)
        {
            return Err(
                source.setting_error(elo::config::SettingError::RequiresElectrum(
                    "electrum-max-subscriptions-per-ip",
                )),
            );
        }
        if let Some((ListOption::Values(_), source)) = electrum_limit_exclude
            && !suppressed(source)
        {
            return Err(
                source.setting_error(elo::config::SettingError::RequiresElectrum(
                    "electrum-limit-exclude",
                )),
            );
        }
        elo::electrum::PerIpLimits::default()
    };
    let (peers, peers_source) = match peer_flag {
        Some(PeerFlagOption::Peer(raw)) => {
            let manual_peers = parse_peer_targets("peer", raw.as_slice(), network)?;
            (
                elo::node::PeerMode::Automatic { manual_peers },
                OptionSource::Cli,
            )
        }
        Some(PeerFlagOption::Connect(raw)) => {
            let peers = parse_peer_targets("connect", raw.as_slice(), network)?;
            (
                elo::node::PeerMode::ConnectOnly { peers },
                OptionSource::Cli,
            )
        }
        Some(PeerFlagOption::NoPeer | PeerFlagOption::NoConnect) => {
            let mode = if network == elo::chainparams::Network::Regtest {
                elo::node::PeerMode::Standalone
            } else {
                elo::node::PeerMode::Automatic {
                    manual_peers: Vec::new(),
                }
            };
            (mode, OptionSource::Cli)
        }
        None => {
            if let Some((config, entry)) = config_peers {
                let span = entry.span();
                let mode = entry
                    .value
                    .into_mode(network)
                    .map_err(|err| ParseError::Config(config.error(err.span(), err.value)))?;
                (mode, OptionSource::Config(config, span))
            } else {
                let mode = if network == elo::chainparams::Network::Regtest {
                    elo::node::PeerMode::Standalone
                } else {
                    elo::node::PeerMode::Automatic {
                        manual_peers: Vec::new(),
                    }
                };
                (mode, OptionSource::Cli)
            }
        }
    };
    let (onlynet, onlynet_source) =
        onlynet.unwrap_or((elo::net::AllowedNetworks::ALL, OptionSource::Cli));
    let proxy_config = elo::net::ProxyConfig {
        proxy: proxy.and_then(ProxySetting::address),
        onion: onion.and_then(ProxySetting::address),
        onlynet,
    };
    validate_peer_proxy_compatibility(&peers, proxy_config, peers_source, onlynet_source)?;
    let signet_seed_nodes = match signet_seed_nodes {
        Some((ListOption::Values(seeds), source)) => {
            let seeds = seeds.into_vec();
            assert!(!seeds.is_empty());
            assert!(seeds.len() <= elo::seeds::SIGNET_SEED_NODES_MAX);
            if peers.is_automatic() {
                validate_seed_proxy_compatibility(&seeds, proxy_config, source, onlynet_source)?;
            }
            seeds
        }
        Some((ListOption::Cleared, _)) | None => Vec::new(),
    };
    if !proxy_config.has_reachable_network() {
        return Err(onlynet_source.setting_error(elo::config::SettingError::NoReachableNetwork));
    }
    let whitelist_entries = match whitelist {
        Some((ListOption::Values(entries), _)) => {
            assert!(entries.len() <= elo::net_permissions::P2P_WHITELIST_MAX);
            entries.into_vec()
        }
        Some((ListOption::Cleared, _)) | None => Vec::new(),
    };
    let whitebind_active = match whitebind {
        Some((ListOption::Values(entries), source)) => {
            assert!(entries.len() <= elo::net_permissions::P2P_WHITEBIND_MAX);
            Some((entries.into_vec(), source))
        }
        Some((ListOption::Cleared, _)) | None => None,
    };
    let listening = match (&listen, &bind, &onion_bind, &whitebind_active) {
        (Some((enabled, OptionSource::Cli)), _, _, _) => *enabled,
        (_, Some((_, OptionSource::Cli)), _, _) => true,
        (_, _, Some((_, OptionSource::Cli)), _) => true,
        (_, _, _, Some((_, OptionSource::Cli))) => true,
        (Some((enabled, OptionSource::Config(..))), _, _, _) => *enabled,
        (None, Some((_, OptionSource::Config(..))), _, _) => true,
        (None, None, Some((_, OptionSource::Config(..))), _) => true,
        (None, None, None, Some((_, OptionSource::Config(..)))) => true,
        (None, None, None, None) => false,
    };
    let resolved_default_port = port.map_or_else(|| network.default_port(), |(value, _)| value);
    let externalip_default_port = bind
        .and_then(|(entry, _)| entry.port)
        .and_then(std::num::NonZeroU16::new)
        .unwrap_or(resolved_default_port);
    let externalip_entries: Vec<elo::net::NetSocketAddr> = match externalip {
        Some((ListOption::Values(entries), _)) => entries
            .into_vec()
            .into_iter()
            .map(|entry| entry.resolve(externalip_default_port))
            .collect(),
        Some((ListOption::Cleared, _)) | None => Vec::new(),
    };
    let mut resolved_onion_bind = None;
    let mut resolved_tor_onion = None;
    let listen_options = if listening {
        let default_port = resolved_default_port;
        let mut seen_addrs = std::collections::BTreeSet::new();
        let explicit_bind = bind.map(|(entry, _)| {
            let addr = entry.resolve(default_port);
            assert!(seen_addrs.insert(addr));
            addr
        });
        if let Some((entry, source)) = onion_bind {
            let addr = entry.resolve(default_port);
            if !seen_addrs.insert(addr) {
                return Err(source.setting_error(elo::config::SettingError::DuplicateBind(addr)));
            }
            resolved_onion_bind = Some(addr);
        }
        let mut whitebinds = Vec::new();
        if let Some((entries, source)) = whitebind_active {
            for entry in entries {
                let (addr, perms) = entry.resolve(default_port);
                if !seen_addrs.insert(addr) {
                    return Err(
                        source.setting_error(elo::config::SettingError::DuplicateWhitebind(addr))
                    );
                }
                whitebinds.push((addr, perms));
            }
        }
        let bindings = match (
            explicit_bind,
            non_empty_vec::NonEmptyVec::from_vec(whitebinds),
            resolved_onion_bind,
        ) {
            (Some(bind), Some(whitebinds), _) => {
                ListenBindings::BindAndWhitebinds { bind, whitebinds }
            }
            (Some(bind), None, _) => ListenBindings::Bind(bind),
            (None, Some(whitebinds), _) => ListenBindings::Whitebinds(whitebinds),
            (None, None, Some(onion)) => ListenBindings::Bind(onion),
            (None, None, None) => ListenBindings::Bind(std::net::SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                default_port.get(),
            )),
        };
        let default_listenonion =
            network != elo::chainparams::Network::Regtest || resolved_onion_bind.is_some();
        let listenonion_enabled = listenonion.map_or(default_listenonion, |(enabled, _)| enabled);
        if listenonion_enabled {
            resolved_tor_onion = Some(TorOnionOptions {
                endpoint: torcontrol.map_or_else(
                    elo::torcontrol::TorControlEndpoint::default_tcp,
                    |(endpoint, _)| endpoint,
                ),
                password: torpassword.map(|(password, _)| password),
                virtual_port: default_port,
            });
        }
        let reserved = peers.reserved_outbound_slots();
        let min_connections = reserved + 1;
        assert!(reserved < elo::peer_manager::PEERS_COUNT_MAX);
        assert!(min_connections <= elo::peer_manager::PEERS_COUNT_MAX);
        let max_connections = match maxconnections {
            Some((count, source)) => {
                if count.get() < min_connections {
                    return Err(source.setting_error(
                        elo::config::SettingError::MaxConnectionsTooLow {
                            value: count.get(),
                            min: min_connections,
                        },
                    ));
                }
                count
            }
            None => std::num::NonZeroUsize::new(elo::peer_manager::PEERS_COUNT_MAX)
                .expect("PEERS_COUNT_MAX is non-zero"),
        };
        assert!(max_connections.get() <= elo::peer_manager::PEERS_COUNT_MAX);
        let inbound_slots = std::num::NonZeroUsize::new(max_connections.get() - reserved)
            .expect("validated max_connections leaves at least one inbound slot");
        assert_eq!(inbound_slots.get() + reserved, max_connections.get());
        Some(ListenOptions {
            bindings,
            max_connections,
            inbound_slots,
        })
    } else {
        let cli_disabled = matches!(listen, Some((false, OptionSource::Cli)));
        if let Some((_, source)) = whitebind_active {
            let suppressed = cli_disabled && matches!(source, OptionSource::Config(..));
            if !suppressed {
                return Err(
                    source.setting_error(elo::config::SettingError::WhitebindRequiresListen)
                );
            }
        }
        for (setting, source) in [
            ("port", port.map(|(_, source)| source)),
            ("maxconnections", maxconnections.map(|(_, source)| source)),
            (
                "listenonion",
                listenonion.and_then(|(enabled, source)| enabled.then_some(source)),
            ),
            ("torcontrol", torcontrol.map(|(_, source)| source)),
            ("torpassword", torpassword.map(|(_, source)| source)),
        ] {
            if let Some(source) = source {
                let suppressed = cli_disabled && matches!(source, OptionSource::Config(..));
                if !suppressed {
                    return Err(
                        source.setting_error(elo::config::SettingError::RequiresListen(setting))
                    );
                }
            }
        }
        None
    };
    if peers.is_standalone() && rpc.is_none() && listen_options.is_none() {
        return Err(peers_source.setting_error(elo::config::SettingError::StandaloneRequiresRpc));
    }
    let config = loaded.map(|(config, source)| ConfigFile {
        path: config.path,
        source,
    });
    let transport = match force_v1 {
        Some(true) => elo::net::Transport::V1Only,
        Some(false) | None => elo::net::Transport::V2FallbackV1,
    };
    let asmap = asmap.unwrap_or(AsmapOption::Embedded);
    Ok(CliAction::Run(Box::new(Options {
        network,
        signet_seed_nodes,
        peers,
        transport,
        blocksonly: blocksonly.unwrap_or(false),
        listen: listen_options,
        onion_bind: resolved_onion_bind,
        tor_onion: resolved_tor_onion,
        externalip: externalip_entries,
        max_upload_target: maxuploadtarget.unwrap_or(elo::peer_control::UploadTarget::Unlimited),
        whitelist: whitelist_entries,
        storage,
        mempool_bytes: mempool_bytes.unwrap_or(elo::chain::DEFAULT_MEMPOOL_BYTES),
        config,
        metrics: metrics.and_then(MetricsSetting::address),
        rpc,
        electrum,
        electrum_tls,
        electrum_ws,
        electrum_wss,
        electrum_public_host,
        electrum_per_ip_limits,
        zmqpubrawblock: zmqpubrawblock
            .map(ZmqEndpointSetting::addresses)
            .unwrap_or_default(),
        zmqpubhashblock: zmqpubhashblock
            .map(ZmqEndpointSetting::addresses)
            .unwrap_or_default(),
        zmqpubrawtx: zmqpubrawtx
            .map(ZmqEndpointSetting::addresses)
            .unwrap_or_default(),
        zmqpubhashtx: zmqpubhashtx
            .map(ZmqEndpointSetting::addresses)
            .unwrap_or_default(),
        zmqpubsequence: zmqpubsequence
            .map(ZmqEndpointSetting::addresses)
            .unwrap_or_default(),
        zmq_hwm: elo::zmq::TopicHwm {
            rawblock: zmqpubrawblockhwm.unwrap_or_default(),
            hashblock: zmqpubhashblockhwm.unwrap_or_default(),
            rawtx: zmqpubrawtxhwm.unwrap_or_default(),
            hashtx: zmqpubhashtxhwm.unwrap_or_default(),
            sequence: zmqpubsequencehwm.unwrap_or_default(),
        },
        script_threads: script_threads
            .unwrap_or_else(elo::script_pool::ScriptThreads::default_count),
        asmap,
        proxy: proxy_config,
    })))
}

#[cfg(test)]
mod tests {
    fn parse_result(args: &[&str]) -> Result<super::CliAction, super::ParseError> {
        let args: Vec<std::ffi::OsString> = args.iter().map(std::ffi::OsString::from).collect();
        super::parse(&args)
    }

    fn parse_options(args: &[&str]) -> Result<super::Options, super::ParseError> {
        match parse_result(args)? {
            super::CliAction::Run(options) => Ok(*options),
            other => panic!("expected Run action for {args:?}, got {other:?}"),
        }
    }

    fn parse(
        args: &[&str],
    ) -> Result<(elo::chainparams::Network, elo::node::PeerMode), super::ParseError> {
        let options = parse_options(args)?;
        assert_eq!(
            options.transport,
            elo::net::Transport::V2FallbackV1,
            "{args:?}"
        );
        assert_eq!(options.storage, None, "{args:?}");
        assert_eq!(options.metrics, None, "{args:?}");
        assert_eq!(options.rpc, None, "{args:?}");
        assert_eq!(options.asmap, super::AsmapOption::Embedded, "{args:?}");
        Ok((options.network, options.peers))
    }

    #[test]
    fn a_fault_of_this_host_exits_with_1() {
        let code = super::exit(&"a test of the exit code");
        assert_eq!(
            format!("{code:?}"),
            format!("{:?}", std::process::ExitCode::FAILURE)
        );
    }

    #[test]
    fn each_network_has_a_name_and_a_default_port() {
        for (name, network, port) in [
            ("mainnet", elo::chainparams::Network::Mainnet, 8333),
            ("testnet4", elo::chainparams::Network::Testnet4, 48333),
            ("signet", elo::chainparams::Network::Signet, 38333),
            ("regtest", elo::chainparams::Network::Regtest, 18444),
        ] {
            let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
            let addr_target =
                elo::node::PeerTarget::Address(elo::net::PeerAddress::new(address).unwrap());
            assert_eq!(
                parse(&[name, "--peer", "127.0.0.1"]),
                Ok((
                    network,
                    elo::node::PeerMode::Automatic {
                        manual_peers: vec![addr_target.clone()],
                    }
                )),
                "{name} --peer"
            );
            assert_eq!(
                parse(&[name, "--connect", "127.0.0.1"]),
                Ok((
                    network,
                    elo::node::PeerMode::ConnectOnly {
                        peers: vec![addr_target],
                    }
                )),
                "{name} --connect"
            );
            let name_target = elo::node::PeerTarget::Name {
                name: elo::net::Name::new("localhost").unwrap(),
                port: std::num::NonZeroU16::new(port).unwrap(),
            };
            assert_eq!(
                parse(&[name, "--peer=localhost"]),
                Ok((
                    network,
                    elo::node::PeerMode::Automatic {
                        manual_peers: vec![name_target],
                    }
                )),
                "{name} name"
            );
        }
    }

    #[test]
    fn peer_and_connect_accept_valid_targets_up_to_eight_and_reject_conflicts_or_duplicates() {
        let localhost_v6 = std::net::Ipv6Addr::LOCALHOST;
        let addr_target = |address| {
            let address = elo::net::PeerAddress::new(address).unwrap();
            Some(elo::node::PeerTarget::Address(address))
        };
        let name_target = |host: &str, port| {
            Some(elo::node::PeerTarget::Name {
                name: elo::net::Name::new(host).unwrap(),
                port: std::num::NonZeroU16::new(port).unwrap(),
            })
        };
        let label = "a".repeat(63);
        let long = [label.as_str(); 4].join(".");
        let longest = &long[..253];
        for (peer, expected) in [
            (
                "127.0.0.1:1",
                addr_target(std::net::SocketAddr::from(([127, 0, 0, 1], 1))),
            ),
            (
                "[::1]",
                addr_target(std::net::SocketAddr::from((localhost_v6, 18444))),
            ),
            (
                "[::1]:1",
                addr_target(std::net::SocketAddr::from((localhost_v6, 1))),
            ),
            ("::1:8333", None),
            ("127.0.0.1:0", None),
            ("0.0.0.0", None),
            ("[::]", None),
            ("[::ffff:0.0.0.0]", None),
            ("[localhost]", None),
            ("localhost", name_target("localhost", 18444)),
            ("localhost:1", name_target("localhost", 1)),
            (
                "seed-1.example.org",
                name_target("seed-1.example.org", 18444),
            ),
            ("x9.Seed.example", name_target("x9.Seed.example", 18444)),
            ("1a", name_target("1a", 18444)),
            (longest, name_target(longest, 18444)),
            (&long[..254], None),
            (&format!("{label}a"), None),
            ("localhost:0", None),
            ("localhost:65536", None),
            ("localhost:", None),
            ("localhost.", name_target("localhost.", 18444)),
            ("localhost..", None),
            (".", None),
            (
                &format!("{longest}."),
                name_target(&format!("{longest}."), 18444),
            ),
            (".localhost", None),
            ("local..host", None),
            ("localhost-", None),
            ("local_host", None),
            ("local host", None),
            ("127.1", None),
            ("999.0.0.1", None),
            ("0x7f000001", None),
            ("0X7F000001", None),
            ("127.0x1", None),
            ("0x0", None),
            ("0x7f000001.", None),
            ("0x7g", name_target("0x7g", 18444)),
            ("0x7f.example", name_target("0x7f.example", 18444)),
            ("", None),
        ] {
            let expected_peer = expected
                .clone()
                .map(|t| elo::node::PeerMode::Automatic {
                    manual_peers: vec![t],
                })
                .ok_or_else(|| {
                    super::ParseError::Setting(elo::config::SettingError::InvalidPeer {
                        setting: "peer",
                        value: peer.to_string(),
                    })
                });
            assert_eq!(
                parse(&["regtest", "--peer", peer]).map(|(_, mode)| mode),
                expected_peer,
                "--peer {peer}"
            );
            let inline = format!("--peer={peer}");
            assert_eq!(
                parse(&["regtest", &inline]).map(|(_, mode)| mode),
                expected_peer,
                "{inline}"
            );
            let expected_connect = expected
                .map(|t| elo::node::PeerMode::ConnectOnly { peers: vec![t] })
                .ok_or_else(|| {
                    super::ParseError::Setting(elo::config::SettingError::InvalidPeer {
                        setting: "connect",
                        value: peer.to_string(),
                    })
                });
            assert_eq!(
                parse(&["regtest", "--connect", peer]).map(|(_, mode)| mode),
                expected_connect,
                "--connect {peer}"
            );
        }
        assert_eq!(
            parse(&["regtest", "--peer", "-localhost"]),
            Err(super::ParseError::MissingValue("--peer"))
        );
        assert_eq!(
            parse(&["regtest", "--peer=-localhost"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidPeer {
                    setting: "peer",
                    value: String::from("-localhost"),
                }
            ))
        );
        assert_eq!(
            parse(&["regtest", "--connect", "-localhost"]),
            Err(super::ParseError::MissingValue("--connect"))
        );
        assert_eq!(
            parse(&["regtest", "--connect=-localhost"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidPeer {
                    setting: "connect",
                    value: String::from("-localhost"),
                }
            ))
        );

        let eight_peer_args: Vec<String> = (1_u8..=8)
            .flat_map(|i| [String::from("--peer"), format!("127.0.0.{i}")])
            .chain(std::iter::once(String::from("regtest")))
            .collect();
        let refs: Vec<&str> = eight_peer_args.iter().map(String::as_str).collect();
        let parsed = parse_options(&refs).unwrap();
        assert_eq!(parsed.peers.targets().len(), 8);
        assert!(!parsed.peers.is_connect_only());

        let mut nine_peer_args = eight_peer_args.clone();
        nine_peer_args.push(String::from("--peer"));
        nine_peer_args.push(String::from("127.0.0.9"));
        let nine_refs: Vec<&str> = nine_peer_args.iter().map(String::as_str).collect();
        assert_eq!(
            parse_options(&nine_refs),
            Err(super::ParseError::Setting(
                elo::config::SettingError::TooManyPeers("peer")
            ))
        );

        let eight_connect_args: Vec<String> = (1_u8..=8)
            .flat_map(|i| [String::from("--connect"), format!("127.0.0.{i}")])
            .chain(std::iter::once(String::from("regtest")))
            .collect();
        let refs: Vec<&str> = eight_connect_args.iter().map(String::as_str).collect();
        let parsed = parse_options(&refs).unwrap();
        assert_eq!(parsed.peers.targets().len(), 8);
        assert!(parsed.peers.is_connect_only());

        let mut nine_connect_args = eight_connect_args.clone();
        nine_connect_args.push(String::from("--connect=127.0.0.9"));
        let nine_refs: Vec<&str> = nine_connect_args.iter().map(String::as_str).collect();
        assert_eq!(
            parse_options(&nine_refs),
            Err(super::ParseError::Setting(
                elo::config::SettingError::TooManyPeers("connect")
            ))
        );

        assert_eq!(
            parse_options(&["--peer", "127.0.0.1", "--connect", "127.0.0.2", "regtest"]),
            Err(super::ParseError::ConflictingFlags("--peer", "--connect"))
        );
        assert_eq!(
            parse_options(&["--connect", "127.0.0.1", "--peer", "127.0.0.2", "regtest"]),
            Err(super::ParseError::ConflictingFlags("--peer", "--connect"))
        );
        assert_eq!(
            parse_options(&[
                "--peer",
                "127.0.0.1",
                "--peer",
                "[::ffff:127.0.0.1]",
                "regtest"
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::DuplicatePeer {
                    setting: "peer",
                    value: String::from("[::ffff:127.0.0.1]"),
                }
            ))
        );
        assert_eq!(
            parse_options(&[
                "--connect",
                "localhost",
                "--connect",
                "localhost:18444",
                "regtest"
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::DuplicatePeer {
                    setting: "connect",
                    value: String::from("localhost:18444"),
                }
            ))
        );
        assert_eq!(
            parse_options(&["--peer"]),
            Err(super::ParseError::MissingValue("--peer"))
        );
        assert_eq!(
            parse_options(&["--connect"]),
            Err(super::ParseError::MissingValue("--connect"))
        );
    }

    #[test]
    fn metrics_flag_takes_a_port_on_localhost_or_an_address_anywhere() {
        let localhost = |port| std::net::SocketAddr::from(([127, 0, 0, 1], port));
        for (address, expected) in [
            ("9332", Some(localhost(9332))),
            ("0", Some(localhost(0))),
            ("127.0.0.1:9332", Some(localhost(9332))),
            (
                "0.0.0.0:9332",
                Some(std::net::SocketAddr::from(([0, 0, 0, 0], 9332))),
            ),
            (
                "[::1]:9332",
                Some(std::net::SocketAddr::from((
                    std::net::Ipv6Addr::LOCALHOST,
                    9332,
                ))),
            ),
            ("65536", None),
            ("-1", None),
            ("127.0.0.1", None),
            ("localhost:9332", Some(localhost(9332))),
            ("LOCALHOST:9332", Some(localhost(9332))),
            ("LocalHost:0", Some(localhost(0))),
            ("localhost:", None),
            ("localhost:65536", None),
            ("localhost:-1", None),
            ("localhost", None),
            ("example.com:9332", None),
            (":9332", None),
            ("", None),
        ] {
            let expected_result = expected.map(Some).ok_or_else(|| {
                super::ParseError::Setting(elo::config::SettingError::InvalidAddress {
                    setting: "metrics",
                    value: address.to_string(),
                })
            });
            let options =
                parse_options(&["--metrics", address, "regtest", "--connect", "127.0.0.1"]);
            assert_eq!(
                options.map(|options| options.metrics),
                expected_result,
                "{address}"
            );
            let inline_flag = format!("--metrics={address}");
            let inline_options =
                parse_options(&[&inline_flag, "regtest", "--connect", "127.0.0.1"]);
            assert_eq!(
                inline_options.map(|options| options.metrics),
                expected_result,
                "{inline_flag}"
            );
        }
        let options =
            parse_options(&["--metrics", "9332", "regtest", "--connect", "127.0.0.1"]).unwrap();
        assert_eq!(options.network, elo::chainparams::Network::Regtest);
        assert_eq!(
            options.peers,
            elo::node::PeerMode::ConnectOnly {
                peers: vec![elo::node::PeerTarget::Address(
                    elo::net::PeerAddress::new(localhost(18444)).unwrap()
                )],
            }
        );
        assert_eq!(
            parse_options(&["regtest", "--connect", "127.0.0.1", "--metrics", "9332"]).unwrap(),
            options
        );
        assert_eq!(
            parse_options(&["regtest", "--metrics=9332", "--connect=127.0.0.1"]).unwrap(),
            options
        );
        assert_eq!(
            parse_options(&["--metrics"]),
            Err(super::ParseError::MissingValue("--metrics"))
        );
        assert_eq!(
            parse_options(&["--metrics", "9332"]),
            Err(super::ParseError::MissingNetwork)
        );
        assert_eq!(
            parse_options(&["--metric", "9332", "regtest", "--connect", "127.0.0.1"]),
            Err(super::ParseError::UnknownFlag(String::from("--metric")))
        );
        assert_eq!(
            parse_options(&[
                "--metrics",
                "9332",
                "--metrics",
                "9333",
                "regtest",
                "--connect",
                "127.0.0.1",
            ]),
            Err(super::ParseError::DuplicateFlag("--metrics"))
        );
    }

    #[test]
    fn datadir_flag_works_alone_or_with_metrics_in_any_position() {
        let localhost = |port| std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let options = parse_options(&[
            "--datadir",
            "/var/lib/elo",
            "regtest",
            "--connect",
            "127.0.0.1",
        ])
        .unwrap();
        assert_eq!(
            options.storage,
            Some(super::StorageOptions {
                datadir: std::path::PathBuf::from("/var/lib/elo"),
                blockfilterindex: false,
                txindex: false,
                electrumindex: false,
                utreexobridge: None,
                serve_bspent: false,
                swiftsync: None,
                nursery_bytes: elo::chain::DEFAULT_NURSERY_BYTES_BUDGET,
                prune: elo::chain::PruneMode::Disabled,
            })
        );
        assert_eq!(options.metrics, None);
        assert_eq!(options.network, elo::chainparams::Network::Regtest);
        assert_eq!(
            parse_options(&[
                "--datadir=/var/lib/elo",
                "regtest",
                "--connect",
                "127.0.0.1"
            ])
            .unwrap(),
            options
        );
        assert_eq!(
            parse_options(&[
                "regtest",
                "--connect",
                "127.0.0.1",
                "--datadir",
                "/var/lib/elo"
            ])
            .unwrap(),
            options
        );

        let first = parse_options(&[
            "--datadir",
            "/tmp/elo",
            "--metrics",
            "9332",
            "regtest",
            "--connect",
            "127.0.0.1",
        ])
        .unwrap();
        let second = parse_options(&[
            "--metrics",
            "9332",
            "--datadir",
            "/tmp/elo",
            "regtest",
            "--connect",
            "127.0.0.1",
        ])
        .unwrap();
        assert_eq!(first, second);
        assert_eq!(
            first.storage,
            Some(super::StorageOptions {
                datadir: std::path::PathBuf::from("/tmp/elo"),
                blockfilterindex: false,
                txindex: false,
                electrumindex: false,
                utreexobridge: None,
                serve_bspent: false,
                swiftsync: None,
                nursery_bytes: elo::chain::DEFAULT_NURSERY_BYTES_BUDGET,
                prune: elo::chain::PruneMode::Disabled,
            })
        );
        assert_eq!(first.metrics, Some(localhost(9332)));

        assert_eq!(
            parse_options(&["--datadir"]),
            Err(super::ParseError::MissingValue("--datadir"))
        );
        assert_eq!(
            parse_options(&["--datadir", ""]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::EmptyPath("datadir")
            ))
        );
        assert_eq!(
            parse_options(&["--datadir=", "regtest", "--connect", "127.0.0.1"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::EmptyPath("datadir")
            ))
        );
        assert_eq!(
            parse_options(&[
                "--datadir",
                "/tmp/a",
                "--datadir",
                "/tmp/b",
                "regtest",
                "--connect",
                "127.0.0.1",
            ]),
            Err(super::ParseError::DuplicateFlag("--datadir"))
        );
    }

    #[test]
    fn no_peer_flag_runs_automatic_mode_for_seeded_networks() {
        for (name, network) in [
            ("mainnet", elo::chainparams::Network::Mainnet),
            ("testnet4", elo::chainparams::Network::Testnet4),
            ("signet", elo::chainparams::Network::Signet),
        ] {
            assert_eq!(
                parse(&[name]),
                Ok((
                    network,
                    elo::node::PeerMode::Automatic {
                        manual_peers: Vec::new(),
                    }
                )),
                "{name}"
            );
        }
    }

    #[test]
    fn positional_peer_is_rejected_and_regtest_runs_standalone() {
        assert_eq!(parse(&[]), Err(super::ParseError::MissingNetwork));
        assert_eq!(
            parse(&["regtest"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::StandaloneRequiresRpc
            ))
        );
        assert_eq!(
            super::ParseError::Setting(elo::config::SettingError::StandaloneRequiresRpc)
                .to_string(),
            "standalone regtest requires '--rpc' (with '--datadir', '--rpc-cookie', or '--rpc-auth'), '--listen'/'--bind', or '--peer'/'--connect' to dial a peer"
        );
        assert_eq!(
            parse_options(&["--datadir", "/tmp/elo-regtest", "--rpc", "0", "regtest"])
                .map(|options| (options.network, options.peers)),
            Ok((
                elo::chainparams::Network::Regtest,
                elo::node::PeerMode::Standalone
            ))
        );
        assert_eq!(
            parse_options(&[
                "--rpc",
                "127.0.0.1:0",
                "--rpc-cookie",
                "/tmp/elo-regtest/.cookie",
                "regtest"
            ])
            .map(|options| (options.network, options.peers)),
            Ok((
                elo::chainparams::Network::Regtest,
                elo::node::PeerMode::Standalone
            ))
        );
        assert_eq!(
            parse(&["testnet3"]),
            Err(super::ParseError::UnknownNetwork(String::from("testnet3")))
        );
        assert_eq!(
            parse(&["regtest", "127.0.0.1"]),
            Err(super::ParseError::UnexpectedPositional(String::from(
                "127.0.0.1"
            )))
        );
        assert_eq!(
            parse(&["mainnet", "127.0.0.1"]),
            Err(super::ParseError::UnexpectedPositional(String::from(
                "127.0.0.1"
            )))
        );
    }

    #[test]
    fn rpc_flag_binds_localhost_by_default_and_requires_datadir_or_cookie_path() {
        let localhost = |port| std::net::SocketAddr::from(([127, 0, 0, 1], port));

        let with_datadir = parse_options(&[
            "--datadir",
            "/tmp/elo",
            "--rpc",
            "18443",
            "regtest",
            "--connect",
            "127.0.0.1",
        ])
        .unwrap();
        assert_eq!(
            with_datadir.rpc,
            Some(super::RpcOptions {
                address: localhost(18443),
                auth: std::path::PathBuf::from("/tmp/elo/regtest/.cookie").into(),
                allow_list: elo::rpc::RpcAllowList::default(),
                whitelist: elo::rpc::RpcWhitelist::default(),
                rest: false,
            })
        );

        let mainnet_with_datadir =
            parse_options(&["--rpc", "8332", "--datadir", "/tmp/elo", "mainnet"]).unwrap();
        assert_eq!(
            mainnet_with_datadir.rpc,
            Some(super::RpcOptions {
                address: localhost(8332),
                auth: std::path::PathBuf::from("/tmp/elo/.cookie").into(),
                allow_list: elo::rpc::RpcAllowList::default(),
                whitelist: elo::rpc::RpcWhitelist::default(),
                rest: false,
            })
        );

        let with_cookie = parse_options(&[
            "--rpc",
            "[::1]:18443",
            "--rpc-cookie",
            "/tmp/custom.cookie",
            "regtest",
            "--connect",
            "127.0.0.1",
        ])
        .unwrap();
        assert_eq!(
            with_cookie.rpc,
            Some(super::RpcOptions {
                address: std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 18443)),
                auth: std::path::PathBuf::from("/tmp/custom.cookie").into(),
                allow_list: elo::rpc::RpcAllowList::default(),
                whitelist: elo::rpc::RpcWhitelist::default(),
                rest: false,
            })
        );

        assert_eq!(
            parse_options(&["--rpc", "18443", "regtest", "--connect", "127.0.0.1"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RpcRequiresCredentials
            ))
        );
        assert_eq!(
            parse_options(&[
                "--rpc",
                "18443",
                "--rpc-cookie",
                "",
                "regtest",
                "--connect",
                "127.0.0.1",
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::EmptyPath("rpc-cookie")
            ))
        );
        assert_eq!(
            parse_options(&[
                "--rpc-cookie",
                "/tmp/c",
                "regtest",
                "--connect",
                "127.0.0.1"
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RpcCookieRequiresRpc
            ))
        );
        assert_eq!(
            parse_options(&[
                "--datadir",
                "/tmp/elo",
                "--rpc",
                "18443",
                "--rpc",
                "18444",
                "regtest",
                "--connect",
                "127.0.0.1",
            ]),
            Err(super::ParseError::DuplicateFlag("--rpc"))
        );
        assert_eq!(
            parse_options(&[
                "--rpc",
                "18443",
                "--rpc-cookie",
                "/tmp/a",
                "--rpc-cookie",
                "/tmp/b",
                "regtest",
                "--connect",
                "127.0.0.1",
            ]),
            Err(super::ParseError::DuplicateFlag("--rpc-cookie"))
        );
        assert_eq!(
            parse_options(&[
                "--datadir",
                "/tmp/elo",
                "--rpc",
                "notaport",
                "regtest",
                "--connect",
                "127.0.0.1",
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidAddress {
                    setting: "rpc",
                    value: String::from("notaport"),
                }
            ))
        );
        assert_eq!(
            parse_options(&["--rpc"]),
            Err(super::ParseError::MissingValue("--rpc"))
        );
        assert_eq!(
            parse_options(&["--rpc-cookie"]),
            Err(super::ParseError::MissingValue("--rpc-cookie"))
        );
    }

    fn rpc_auth_entry(user: &str) -> String {
        format!("{user}:salt${}", "0a".repeat(32))
    }

    fn rpc_auth(cookie: Option<&str>, users: &[&str]) -> elo::rpc::AuthConfig {
        let users = users
            .iter()
            .map(|user| elo::rpc::RpcAuth::parse(&rpc_auth_entry(user)).unwrap())
            .collect();
        elo::rpc::AuthConfig::new(cookie.map(std::path::PathBuf::from), users).unwrap()
    }

    #[test]
    fn rpc_auth_flags_replace_the_default_cookie_and_keep_a_set_cookie() {
        let [alice, bob] = ["alice", "bob"].map(rpc_auth_entry);
        let bob_inline = format!("--rpc-auth={bob}");
        let auth = |args: &[&str]| parse_options(args).map(|options| options.rpc.unwrap().auth);
        let both = ["--rpc", "0", "--rpc-auth", &alice, &bob_inline, "mainnet"];
        assert_eq!(auth(&both), Ok(rpc_auth(None, &["alice", "bob"])));
        assert_eq!(
            auth(&[&["--datadir", "/tmp/elo"], &both[..]].concat()),
            Ok(rpc_auth(None, &["alice", "bob"]))
        );
        assert_eq!(
            auth(&[&["--rpc-cookie", "/tmp/c"], &both[..]].concat()),
            Ok(rpc_auth(Some("/tmp/c"), &["alice", "bob"]))
        );

        let repeated = |count: usize| {
            let mut args = vec!["--rpc", "0"];
            args.extend(std::iter::repeat_n(["--rpc-auth", &alice], count).flatten());
            args.push("mainnet");
            auth(&args)
        };
        assert_eq!(repeated(16), Ok(rpc_auth(None, &["alice"; 16])));
        assert_eq!(
            repeated(17),
            Err(super::ParseError::Setting(
                elo::config::SettingError::TooManyRpcAuth
            ))
        );
        assert_eq!(
            super::ParseError::Setting(elo::config::SettingError::TooManyRpcAuth).to_string(),
            "too many '--rpc-auth' arguments (maximum 16)"
        );

        assert_eq!(
            parse_result(&["--rpc-auth", &alice, "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RpcAuthRequiresRpc
            ))
        );
        assert_eq!(
            super::ParseError::Setting(elo::config::SettingError::RpcAuthRequiresRpc).to_string(),
            "'--rpc-auth' requires '--rpc'"
        );
        assert_eq!(
            parse_result(&["--rpc-auth"]),
            Err(super::ParseError::MissingValue("--rpc-auth"))
        );
        assert_eq!(
            parse_result(&["--rpc", "0", "--rpc-auth", "alice:hunter2", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidRpcAuth
            ))
        );
        assert_eq!(
            super::ParseError::Setting(elo::config::SettingError::InvalidRpcAuth).to_string(),
            "invalid value for '--rpc-auth' (expected <user>:<salt>$<hash>, with the HMAC-SHA256 hash as 64 hex digits)"
        );
        assert_eq!(
            super::ParseError::Setting(elo::config::SettingError::RpcRequiresCredentials)
                .to_string(),
            "'--rpc' requires '--datadir', '--rpc-cookie', or '--rpc-auth'"
        );
    }

    #[test]
    fn rpc_auth_from_the_configuration_yields_to_the_flags() {
        let dir = temp_dir("rpc-auth");
        let conf_path = dir.join("elo.toml");
        let conf_str = conf_path.to_str().unwrap();
        let [alice, bob] = ["alice", "bob"].map(rpc_auth_entry);
        let auth = |args: &[&str]| parse_options(args).map(|options| options.rpc.unwrap().auth);

        std::fs::write(&conf_path, format!("rpc = 0\nrpc-auth = ['{alice}']\n")).unwrap();
        assert_eq!(
            auth(&["--datadir", dir.to_str().unwrap(), "mainnet"]),
            Ok(rpc_auth(None, &["alice"]))
        );
        assert_eq!(
            auth(&["--conf", conf_str, "--rpc-auth", &bob, "mainnet"]),
            Ok(rpc_auth(None, &["bob"]))
        );

        std::fs::write(&conf_path, format!("\nrpc-auth = ['{alice}']\n")).unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            Err(super::ParseError::Config(elo::config::ConfigError {
                path: conf_path.clone(),
                line: Some(2),
                kind: elo::config::ConfigErrorKind::Setting(
                    elo::config::SettingError::RpcAuthRequiresRpc
                ),
            }))
        );
        let cleared = parse_options(&["--conf", conf_str, "--no-rpc-auth", "mainnet"]).unwrap();
        assert_eq!(cleared.rpc, None);

        std::fs::write(
            &conf_path,
            format!(
                "rpc-auth = ['{alice}']\n[testnet4]\nrpc = 0\ndatadir = '{}'\nno-rpc-auth = true\n[signet]\nno-rpc-auth = true\n",
                dir.display()
            ),
        )
        .unwrap();
        assert_eq!(
            auth(&["--conf", conf_str, "testnet4"]),
            Ok(rpc_auth(
                Some(dir.join("testnet4").join(".cookie").to_str().unwrap()),
                &[]
            ))
        );
        assert_eq!(
            parse_options(&["--conf", conf_str, "signet"]).unwrap().rpc,
            None
        );

        std::fs::write(&conf_path, format!("rpc = 0\nrpc-auth = ['{alice}']\n")).unwrap();
        assert_eq!(
            auth(&[
                "--conf",
                conf_str,
                "--datadir",
                dir.to_str().unwrap(),
                "--no-rpc-auth",
                "mainnet",
            ]),
            Ok(rpc_auth(Some(dir.join(".cookie").to_str().unwrap()), &[]))
        );
        assert_eq!(
            parse_result(&["--conf", conf_str, "--no-rpc-auth", "mainnet"]),
            Err(super::ParseError::Config(elo::config::ConfigError {
                path: conf_path.clone(),
                line: Some(1),
                kind: elo::config::ConfigErrorKind::Setting(
                    elo::config::SettingError::RpcRequiresCredentials
                ),
            }))
        );
        assert_eq!(
            parse_options(&["--no-rpc-auth", "mainnet"]).unwrap().rpc,
            None
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rest_needs_rpc_and_yields_to_no_rest() {
        let dir = temp_dir("rest");
        let conf_path = dir.join("elo.toml");
        let conf_str = conf_path.to_str().unwrap();
        let rest = |args: &[&str]| parse_options(args).map(|options| options.rpc.unwrap().rest);
        assert_eq!(
            parse_result(&["--rest", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RestRequiresRpc
            ))
        );
        assert_eq!(
            super::ParseError::Setting(elo::config::SettingError::RestRequiresRpc).to_string(),
            "'--rest' requires '--rpc'"
        );
        assert_eq!(parse_options(&["--no-rest", "mainnet"]).unwrap().rpc, None);
        let rpc = ["--rpc", "0", "--rpc-cookie", "/tmp/c", "mainnet"];
        assert_eq!(rest(&[&rpc[..], &["--rest"]].concat()), Ok(true));
        assert_eq!(rest(&[&rpc[..], &["--no-rest"]].concat()), Ok(false));

        std::fs::write(&conf_path, "\nrest = true\n[testnet4]\nrest = false\n").unwrap();
        let conf = ["--conf", conf_str];
        assert_eq!(rest(&[&conf[..], &rpc].concat()), Ok(true));
        assert_eq!(rest(&[&conf[..], &rpc, &["--no-rest"]].concat()), Ok(false));
        assert_eq!(
            rest(&[&conf[..], &rpc[..4], &["testnet4"]].concat()),
            Ok(false)
        );
        assert_eq!(
            rest(&[&conf[..], &rpc[..4], &["testnet4", "--rest"]].concat()),
            Ok(true)
        );
        assert_eq!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            Err(super::ParseError::Config(elo::config::ConfigError {
                path: conf_path.clone(),
                line: Some(2),
                kind: elo::config::ConfigErrorKind::Setting(
                    elo::config::SettingError::RestRequiresRpc
                ),
            }))
        );
        assert_eq!(
            parse_result(&["--conf", conf_str, "--rest", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RestRequiresRpc
            ))
        );
        assert_eq!(
            parse_options(&["--conf", conf_str, "testnet4"])
                .unwrap()
                .rpc,
            None
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn v1_script_threads_blockfilterindex_nursery_and_asmap_flags_work() {
        let all_flags = parse_options(&[
            "--datadir",
            "/tmp/elo",
            "--blockfilterindex",
            "--nursery-bytes",
            "1048576",
            "--metrics",
            "9332",
            "--rpc",
            "18443",
            "--rpc-cookie",
            "/tmp/cookie",
            "--v1",
            "--script-threads",
            "4",
            "--asmap",
            "/tmp/ip_asn.dat",
            "--peer",
            "127.0.0.1",
            "regtest",
        ])
        .unwrap();
        assert_eq!(all_flags.transport, elo::net::Transport::V1Only);
        assert_eq!(
            all_flags.script_threads,
            elo::script_pool::ScriptThreads::new(4).unwrap()
        );
        assert_eq!(
            all_flags.storage,
            Some(super::StorageOptions {
                datadir: std::path::PathBuf::from("/tmp/elo"),
                blockfilterindex: true,
                txindex: false,
                electrumindex: false,
                utreexobridge: None,
                serve_bspent: false,
                swiftsync: None,
                nursery_bytes: std::num::NonZeroUsize::new(1_048_576).unwrap(),
                prune: elo::chain::PruneMode::Disabled,
            })
        );
        assert_eq!(
            all_flags.asmap,
            super::AsmapOption::File(std::path::PathBuf::from("/tmp/ip_asn.dat"))
        );

        assert_eq!(
            parse_options(&["--v1=1", "mainnet"]),
            Err(super::ParseError::UnexpectedValue("--v1"))
        );
        assert_eq!(
            parse_options(&["--v1", "--v1", "mainnet"]),
            Err(super::ParseError::DuplicateFlag("--v1"))
        );
        assert_eq!(
            parse_options(&["--script-threads"]),
            Err(super::ParseError::MissingValue("--script-threads"))
        );
        assert_eq!(
            parse_options(&["--script-threads", "0", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidScriptThreads(String::from("0"))
            ))
        );
        assert_eq!(
            parse_options(&["--script-threads", "2", "--script-threads", "3", "mainnet"]),
            Err(super::ParseError::DuplicateFlag("--script-threads"))
        );
        assert_eq!(
            parse_options(&["--blockfilterindex", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresDatadir("blockfilterindex")
            ))
        );
        assert_eq!(
            parse_options(&[
                "--datadir",
                "/tmp/elo",
                "--blockfilterindex=true",
                "mainnet"
            ]),
            Err(super::ParseError::UnexpectedValue("--blockfilterindex"))
        );
        assert_eq!(
            parse_options(&[
                "--datadir",
                "/tmp/elo",
                "--blockfilterindex",
                "--blockfilterindex",
                "mainnet"
            ]),
            Err(super::ParseError::DuplicateFlag("--blockfilterindex"))
        );
        assert_eq!(
            parse_options(&["--nursery-bytes"]),
            Err(super::ParseError::MissingValue("--nursery-bytes"))
        );
        assert_eq!(
            parse_options(&["--nursery-bytes", "1024", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresDatadir("nursery-bytes")
            ))
        );
        assert_eq!(
            parse_options(&["--datadir", "/tmp/elo", "--nursery-bytes", "0", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidBytes {
                    setting: "nursery-bytes",
                    value: String::from("0"),
                }
            ))
        );
        assert_eq!(
            parse_options(&[
                "--datadir",
                "/tmp/elo",
                "--nursery-bytes",
                "1024",
                "--nursery-bytes",
                "2048",
                "mainnet"
            ]),
            Err(super::ParseError::DuplicateFlag("--nursery-bytes"))
        );
        assert_eq!(
            parse_options(&["--mempool-bytes", "5000000", "mainnet"])
                .unwrap()
                .mempool_bytes
                .get(),
            5_000_000
        );
        assert_eq!(
            parse_options(&["mainnet"]).unwrap().mempool_bytes.get(),
            300_000_000
        );
        assert_eq!(
            parse_options(&["--mempool-bytes", "0", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidBytes {
                    setting: "mempool-bytes",
                    value: String::from("0"),
                }
            ))
        );
        assert_eq!(
            parse_options(&["--mempool-bytes", "1", "--mempool-bytes=2", "mainnet"]),
            Err(super::ParseError::DuplicateFlag("--mempool-bytes"))
        );
        assert_eq!(
            parse_options(&["--no-asmap", "mainnet"]).unwrap().asmap,
            super::AsmapOption::Disabled
        );
        assert_eq!(
            parse_options(&["--asmap", "/tmp/a", "--no-asmap", "mainnet"]),
            Err(super::ParseError::ConflictingFlags("--asmap", "--no-asmap"))
        );
        assert_eq!(
            parse_options(&["--no-asmap", "--asmap", "/tmp/a", "mainnet"]),
            Err(super::ParseError::ConflictingFlags("--asmap", "--no-asmap"))
        );
        assert_eq!(
            parse_options(&["--no-asmap=1", "mainnet"]),
            Err(super::ParseError::UnexpectedValue("--no-asmap"))
        );
        assert_eq!(
            parse_options(&["--no-asmap", "--no-asmap", "mainnet"]),
            Err(super::ParseError::DuplicateFlag("--no-asmap"))
        );
        assert_eq!(
            parse_options(&["--asmap", "/tmp/a", "--asmap", "/tmp/b", "mainnet"]),
            Err(super::ParseError::DuplicateFlag("--asmap"))
        );
        assert_eq!(
            parse_options(&["--asmap", ""]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::EmptyPath("asmap")
            ))
        );
    }

    #[test]
    fn help_version_and_double_dash_are_handled() {
        for args in [
            &["--help"][..],
            &["-h"],
            &["regtest", "--help"],
            &["--rpc", "18443", "-h"],
        ] {
            assert_eq!(parse_result(args), Ok(super::CliAction::Help), "{args:?}");
        }
        for args in [
            &["--version"][..],
            &["-V"],
            &["regtest", "--version"],
            &["--metrics", "9332", "-V"],
        ] {
            assert_eq!(
                parse_result(args),
                Ok(super::CliAction::Version),
                "{args:?}"
            );
        }

        assert_eq!(
            parse_result(&["--help=1"]),
            Err(super::ParseError::UnexpectedValue("--help"))
        );
        assert_eq!(
            parse_result(&["--version=1"]),
            Err(super::ParseError::UnexpectedValue("--version"))
        );
        assert_eq!(
            parse_result(&["-x", "mainnet"]),
            Err(super::ParseError::UnknownFlag(String::from("-x")))
        );
        assert_eq!(
            parse_result(&["--unknown=val", "mainnet"]),
            Err(super::ParseError::UnknownFlag(String::from(
                "--unknown=val"
            )))
        );
        assert_eq!(
            parse_result(&["-"]),
            Err(super::ParseError::UnknownNetwork(String::from("-")))
        );

        let after_dd = parse_options(&["--v1", "--", "mainnet"]).unwrap();
        assert_eq!(after_dd.transport, elo::net::Transport::V1Only);
        assert_eq!(after_dd.network, elo::chainparams::Network::Mainnet);

        assert_eq!(
            parse_result(&["--", "--version"]),
            Err(super::ParseError::UnknownNetwork(String::from("--version")))
        );
        assert_eq!(
            parse_result(&["--", "--"]),
            Err(super::ParseError::UnknownNetwork(String::from("--")))
        );
    }

    #[test]
    fn flag_like_values_require_inline_syntax() {
        assert_eq!(
            parse_options(&["--datadir", "--help", "regtest", "--connect", "127.0.0.1"]),
            Err(super::ParseError::MissingValue("--datadir"))
        );
        let datadir_is_help =
            parse_options(&["--datadir=--help", "regtest", "--connect", "127.0.0.1"]).unwrap();
        assert_eq!(
            datadir_is_help.storage.unwrap().datadir,
            std::path::PathBuf::from("--help")
        );

        for (args, flag) in [
            (
                &["--datadir", "--v1", "regtest", "--connect", "127.0.0.1"][..],
                "--datadir",
            ),
            (
                &["--datadir", "-h", "regtest", "--connect", "127.0.0.1"][..],
                "--datadir",
            ),
            (
                &["--datadir", "--", "regtest", "--connect", "127.0.0.1"][..],
                "--datadir",
            ),
            (
                &["--asmap", "--no-asmap", "regtest", "--connect", "127.0.0.1"][..],
                "--asmap",
            ),
            (
                &[
                    "--rpc",
                    "--v1",
                    "--datadir",
                    "/tmp/elo",
                    "regtest",
                    "--connect",
                    "127.0.0.1",
                ][..],
                "--rpc",
            ),
            (
                &[
                    "--rpc",
                    "18443",
                    "--rpc-cookie",
                    "-V",
                    "regtest",
                    "--connect",
                    "127.0.0.1",
                ][..],
                "--rpc-cookie",
            ),
            (
                &["--metrics", "--v1", "regtest", "--connect", "127.0.0.1"][..],
                "--metrics",
            ),
            (
                &[
                    "--datadir",
                    "/tmp/elo",
                    "--nursery-bytes",
                    "--v1",
                    "regtest",
                    "--connect",
                    "127.0.0.1",
                ][..],
                "--nursery-bytes",
            ),
            (
                &[
                    "--mempool-bytes",
                    "--v1",
                    "regtest",
                    "--connect",
                    "127.0.0.1",
                ][..],
                "--mempool-bytes",
            ),
            (
                &[
                    "--script-threads",
                    "--v1",
                    "regtest",
                    "--connect",
                    "127.0.0.1",
                ][..],
                "--script-threads",
            ),
            (&["--peer", "--v1", "regtest"][..], "--peer"),
            (&["--connect", "--v1", "regtest"][..], "--connect"),
        ] {
            assert_eq!(
                parse_options(args),
                Err(super::ParseError::MissingValue(flag)),
                "{args:?}"
            );
        }
    }

    #[test]
    fn rpc_localhost_alias_matches_the_ipv4_loopback() {
        let rpc_localhost = parse_options(&[
            "--rpc",
            "localhost:8332",
            "--datadir",
            "/tmp/elo",
            "regtest",
            "--connect",
            "127.0.0.1",
        ])
        .unwrap();
        assert_eq!(
            rpc_localhost.rpc,
            Some(super::RpcOptions {
                address: std::net::SocketAddr::from(([127, 0, 0, 1], 8332)),
                auth: std::path::PathBuf::from("/tmp/elo/regtest/.cookie").into(),
                allow_list: elo::rpc::RpcAllowList::default(),
                whitelist: elo::rpc::RpcWhitelist::default(),
                rest: false,
            })
        );
        assert_eq!(
            parse_options(&[
                "--rpc=LocalHost:8332",
                "--datadir=/tmp/elo",
                "regtest",
                "--connect=127.0.0.1",
            ])
            .unwrap(),
            rpc_localhost
        );
    }

    #[test]
    fn rpc_exposure_warning_requires_non_loopback_address_and_allow_list() {
        let loopback_default = elo::rpc::RpcAllowList::loopback();
        let loopback_subset = elo::rpc::RpcAllowList::new(vec![
            elo::rpc::RpcAllowIp::parse("127.0.0.1/32").unwrap(),
            elo::rpc::RpcAllowIp::parse("::ffff:127.0.0.1").unwrap(),
            elo::rpc::RpcAllowIp::parse("::1/128").unwrap(),
        ]);
        let remote_allow_list = elo::rpc::RpcAllowList::new(vec![
            elo::rpc::RpcAllowIp::parse("127.0.0.1").unwrap(),
            elo::rpc::RpcAllowIp::parse("10.0.0.0/24").unwrap(),
        ]);

        for rest in [false, true] {
            for loopback in ["127.0.0.1:8332", "[::1]:8332", "[::ffff:127.0.0.1]:8332"] {
                let address = loopback.parse().unwrap();
                for allow_list in [&loopback_default, &loopback_subset, &remote_allow_list] {
                    let event = super::rpc_exposed_event(address, allow_list, rest);
                    assert!(event.is_none(), "{loopback}");
                }
            }
            for exposed in [
                "0.0.0.0:8332",
                "[::]:8332",
                "192.0.2.1:8332",
                "[::ffff:192.0.2.1]:8332",
            ] {
                let exposed = exposed.parse().unwrap();
                for allow_list in [&loopback_default, &loopback_subset] {
                    let event = super::rpc_exposed_event(exposed, allow_list, rest);
                    assert!(event.is_none(), "{exposed}");
                }
                let event = super::rpc_exposed_event(exposed, &remote_allow_list, rest);
                let Some(elo::logging::Event::RpcExposed {
                    address,
                    rest: rest_logged,
                }) = event
                else {
                    panic!("no warning for {exposed}");
                };
                assert_eq!((address, rest_logged), (exposed, rest));
            }
        }
    }

    #[test]
    fn zmq_exposure_warning_excludes_loopback_and_deduplicates_bound_addresses() {
        let tcp = |address: &str| elo::zmq::EndpointAddress::Tcp(address.parse().unwrap());
        let loopbacks = [
            tcp("127.0.0.1:28332"),
            tcp("[::1]:28332"),
            tcp("[::ffff:127.0.0.1]:28332"),
            elo::zmq::EndpointAddress::Ipc(elo::zmq::IpcPath::new("/tmp/elo-zmq.sock").unwrap()),
        ];
        assert!(super::zmq_exposed_events(loopbacks.iter()).is_empty());

        let first: std::net::SocketAddr = "0.0.0.0:28332".parse().unwrap();
        let second: std::net::SocketAddr = "[::]:28333".parse().unwrap();
        let mapped: std::net::SocketAddr = "[::ffff:192.0.2.1]:28334".parse().unwrap();
        let first_ep = elo::zmq::EndpointAddress::Tcp(first);
        let second_ep = elo::zmq::EndpointAddress::Tcp(second);
        let mapped_ep = elo::zmq::EndpointAddress::Tcp(mapped);
        let events = super::zmq_exposed_events([
            &loopbacks[0],
            &loopbacks[3],
            &first_ep,
            &first_ep,
            &second_ep,
            &loopbacks[1],
            &mapped_ep,
            &second_ep,
        ]);
        let addresses: Vec<_> = events
            .into_iter()
            .map(|event| match event {
                elo::logging::Event::ZmqExposed { address } => address,
                _ => panic!("expected ZmqExposed event"),
            })
            .collect();
        assert_eq!(addresses, [first, second, mapped]);
    }

    #[test]
    fn electrum_exposure_warning_excludes_loopback_and_warns_non_loopback() {
        for loopback in ["127.0.0.1:50001", "[::1]:50001", "[::ffff:127.0.0.1]:50001"] {
            let address = loopback.parse().unwrap();
            assert!(
                super::electrum_exposed_event(address).is_none(),
                "{loopback}"
            );
        }
        for exposed in [
            "0.0.0.0:50001",
            "[::]:50001",
            "192.0.2.1:50001",
            "[::ffff:192.0.2.1]:50001",
        ] {
            let expected = exposed.parse().unwrap();
            let Some(elo::logging::Event::ElectrumExposed { address }) =
                super::electrum_exposed_event(expected)
            else {
                panic!("no warning for {exposed}");
            };
            assert_eq!(address, expected);
        }
    }

    #[test]
    fn raw_unix_paths_are_handled() {
        use std::os::unix::ffi::OsStrExt;

        let raw_datadir = std::ffi::OsStr::from_bytes(b"/tmp/elo-\xff/data");
        let raw_cookie = std::ffi::OsStr::from_bytes(b"/tmp/elo-\xfe/.cookie");
        let raw_asmap = std::ffi::OsStr::from_bytes(b"/tmp/elo-\xfd/asmap.dat");
        let space_args = vec![
            std::ffi::OsString::from("--datadir"),
            raw_datadir.to_os_string(),
            std::ffi::OsString::from("--rpc"),
            std::ffi::OsString::from("18443"),
            std::ffi::OsString::from("--rpc-cookie"),
            raw_cookie.to_os_string(),
            std::ffi::OsString::from("--asmap"),
            raw_asmap.to_os_string(),
            std::ffi::OsString::from("mainnet"),
        ];
        let inline_args = vec![
            std::ffi::OsStr::from_bytes(b"--datadir=/tmp/elo-\xff/data").to_os_string(),
            std::ffi::OsString::from("--rpc=18443"),
            std::ffi::OsStr::from_bytes(b"--rpc-cookie=/tmp/elo-\xfe/.cookie").to_os_string(),
            std::ffi::OsStr::from_bytes(b"--asmap=/tmp/elo-\xfd/asmap.dat").to_os_string(),
            std::ffi::OsString::from("mainnet"),
        ];
        let space_parsed = super::parse(&space_args).unwrap();
        let inline_parsed = super::parse(&inline_args).unwrap();
        assert_eq!(space_parsed, inline_parsed);

        let non_utf8 = std::ffi::OsStr::from_bytes(b"\xff").to_os_string();
        let lossy = non_utf8.to_string_lossy().into_owned();
        assert_eq!(
            super::parse(&[
                std::ffi::OsString::from("--peer"),
                non_utf8.clone(),
                std::ffi::OsString::from("regtest"),
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidPeer {
                    setting: "peer",
                    value: lossy.clone(),
                }
            ))
        );
        assert_eq!(
            super::parse(std::slice::from_ref(&non_utf8)),
            Err(super::ParseError::UnknownNetwork(lossy))
        );
    }

    #[test]
    fn help_version_and_parse_error_messages_are_clear_and_complete() {
        assert_eq!(super::VERSION, format!("elo {}", env!("CARGO_PKG_VERSION")));
        for needle in [
            "<network>",
            "--datadir",
            "--blockfilterindex",
            "--txindex",
            "--nursery-bytes",
            "--mempool-bytes",
            "--metrics",
            "--rpc",
            "--rpc-cookie",
            "--rpc-auth",
            "--no-rpc-auth",
            "<datadir>/.cookie on mainnet",
            "<datadir>/<network>/.cookie",
            "--v1",
            "--script-threads",
            "--asmap",
            "--no-asmap",
            "--peer",
            "--proxy",
            "--no-proxy",
            "--onion",
            "--no-onion",
            "--onlynet",
            "--connect",
            "-h, --help",
            "-V, --version",
            "Exit codes:",
        ] {
            assert!(super::HELP.contains(needle), "missing {needle} in HELP");
        }
        assert!(super::USAGE.contains("<mainnet|testnet4|signet|regtest>"));

        let errors = [
            super::ParseError::UnknownFlag(String::from("--metric")),
            super::ParseError::UnexpectedValue("--v1"),
            super::ParseError::DuplicateFlag("--metrics"),
            super::ParseError::ConflictingFlags("--peer", "--connect"),
            super::ParseError::MissingValue("--datadir"),
            super::ParseError::Setting(elo::config::SettingError::EmptyPath("datadir")),
            super::ParseError::Setting(elo::config::SettingError::InvalidAddress {
                setting: "rpc",
                value: String::from("bad"),
            }),
            super::ParseError::Setting(elo::config::SettingError::InvalidZmqAddress {
                setting: "zmqpubrawblock",
                value: String::from("ipc:///tmp/elo.sock"),
            }),
            super::ParseError::Setting(elo::config::SettingError::InvalidProxyAddress {
                setting: "proxy",
                value: String::from("bad"),
            }),
            super::ParseError::Setting(elo::config::SettingError::InvalidOnlyNet(String::from(
                "i2p",
            ))),
            super::ParseError::Setting(elo::config::SettingError::InvalidBytes {
                setting: "nursery-bytes",
                value: String::from("0"),
            }),
            super::ParseError::Setting(elo::config::SettingError::InvalidScriptThreads(
                String::from("0"),
            )),
            super::ParseError::MissingNetwork,
            super::ParseError::UnknownNetwork(String::from("testnet3")),
            super::ParseError::UnexpectedPositional(String::from("extra")),
            super::ParseError::Setting(elo::config::SettingError::InvalidPeer {
                setting: "peer",
                value: String::from("::1:8333"),
            }),
            super::ParseError::Setting(elo::config::SettingError::DuplicatePeer {
                setting: "peer",
                value: String::from("127.0.0.1"),
            }),
            super::ParseError::Setting(elo::config::SettingError::TooManyPeers("peer")),
            super::ParseError::Setting(elo::config::SettingError::RpcRequiresCredentials),
            super::ParseError::Setting(elo::config::SettingError::RpcCookieRequiresRpc),
            super::ParseError::Setting(elo::config::SettingError::RestRequiresRpc),
            super::ParseError::Setting(elo::config::SettingError::RequiresDatadir(
                "blockfilterindex",
            )),
        ];
        for error in errors {
            let rendered = error.to_string();
            assert!(!rendered.is_empty(), "{error:?}");
        }
    }

    #[test]
    fn load_asmap_loads_embedded_custom_file_or_disabled() {
        let (embedded, source) = super::load_asmap(&super::AsmapOption::Embedded)
            .unwrap()
            .unwrap();
        assert_eq!(embedded.byte_len(), 1_519_688);
        assert!(matches!(source, elo::logging::AsmapSource::Embedded));

        assert!(
            super::load_asmap(&super::AsmapOption::Disabled)
                .unwrap()
                .is_none()
        );

        let dir = std::env::temp_dir().join(format!("elo-main-asmap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("tiny.dat");
        std::fs::write(&file, [0x00, 0x00, 0x00]).unwrap();
        let file_option = super::AsmapOption::File(file.clone());
        let (loaded, source) = super::load_asmap(&file_option).unwrap().unwrap();
        assert_eq!(loaded.byte_len(), 3);
        assert!(matches!(source, elo::logging::AsmapSource::File(path) if path == file.as_path()));

        let missing = dir.join("missing.dat");
        assert!(super::load_asmap(&super::AsmapOption::File(missing)).is_err());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn anchors_and_network_dirs_follow_datadir_and_peer_mode() {
        let with_seeds = parse_options(&["--datadir", "/tmp/elo", "testnet4"]).unwrap();
        let expected = std::path::PathBuf::from("/tmp/elo")
            .join(elo::chainparams::Network::Testnet4.dir_name());
        assert_eq!(super::anchors_dir(&with_seeds), Some(expected.clone()));
        assert_eq!(super::network_dir(&with_seeds), Some(expected.clone()));

        let with_peer =
            parse_options(&["--datadir", "/tmp/elo", "--peer", "127.0.0.1", "testnet4"]).unwrap();
        assert_eq!(super::anchors_dir(&with_peer), Some(expected.clone()));
        assert_eq!(super::network_dir(&with_peer), Some(expected.clone()));

        let with_connect = parse_options(&[
            "--datadir",
            "/tmp/elo",
            "--connect",
            "127.0.0.1",
            "testnet4",
        ])
        .unwrap();
        assert_eq!(super::anchors_dir(&with_connect), None);
        assert_eq!(super::network_dir(&with_connect), Some(expected));

        let no_datadir = parse_options(&["testnet4"]).unwrap();
        assert_eq!(super::anchors_dir(&no_datadir), None);
        assert_eq!(super::network_dir(&no_datadir), None);
    }

    type Lines = std::rc::Rc<std::cell::RefCell<Vec<String>>>;

    fn stopping_lines() -> (Lines, super::Stopping<impl Fn(&elo::logging::Event<'_>)>) {
        let lines = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let sink = std::rc::Rc::clone(&lines);
        let stopping = super::Stopping::new(move |event: &elo::logging::Event<'_>| {
            let mut line = Vec::new();
            event.write(&mut line).unwrap();
            let line = String::from_utf8(line).unwrap();
            let line = line.strip_prefix("level=info event=stopping ").unwrap();
            sink.borrow_mut().push(line.trim_end().to_owned());
        });
        (lines, stopping)
    }

    #[test]
    fn each_stop_phase_is_logged_once_and_repeat_signals_at_most_once_a_second() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async {
            use elo::logging::StopPhase;

            let (lines, stopping) = stopping_lines();
            let logged = || std::mem::take(&mut *lines.borrow_mut());
            let terminate = super::Stopped::Signal(super::Signal::Terminate);

            stopping.begin(super::Stopped::Rpc, StopPhase::IndexDrain);
            assert_eq!(logged(), ["reason=rpc phase=index_drain"]);
            stopping.begin(super::Stopped::Rpc, StopPhase::IndexDrain);
            stopping.enter(StopPhase::IndexDrain);
            assert!(logged().is_empty());

            stopping.begin(terminate, StopPhase::IndexDrain);
            assert_eq!(logged(), ["signal=SIGTERM phase=index_drain"]);
            stopping.acknowledge(super::Signal::Interrupt);
            assert!(logged().is_empty());
            stopping.enter(StopPhase::UtxoFlush);
            assert_eq!(logged(), ["signal=SIGTERM phase=utxo_flush"]);

            let millisecond = std::time::Duration::from_millis(1);
            tokio::time::advance(super::REPEAT_SIGNAL_INTERVAL - millisecond).await;
            stopping.acknowledge(super::Signal::Interrupt);
            stopping.acknowledge(super::Signal::Terminate);
            assert!(logged().is_empty());
            tokio::time::advance(millisecond).await;
            stopping.acknowledge(super::Signal::Interrupt);
            stopping.acknowledge(super::Signal::Interrupt);
            assert_eq!(logged(), ["signal=SIGINT phase=utxo_flush"]);
        });
    }

    #[test]
    fn cleanup_after_a_fault_logs_no_phase_but_answers_a_signal() {
        let (lines, stopping) = stopping_lines();
        stopping.enter(elo::logging::StopPhase::IndexDrain);
        stopping.enter(elo::logging::StopPhase::UtxoFlush);
        assert!(lines.borrow().is_empty());
        stopping.acknowledge(super::Signal::Interrupt);
        assert_eq!(*lines.borrow(), ["signal=SIGINT phase=utxo_flush"]);
    }

    #[test]
    fn a_signal_during_cleanup_is_logged_and_the_cleanup_finishes() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (lines, stopping) = stopping_lines();
            let mut signals = super::Signals::new().unwrap();
            stopping.begin(
                super::Stopped::Signal(super::Signal::Terminate),
                elo::logging::StopPhase::UtxoFlush,
            );
            let cleanup = async {
                let status = std::process::Command::new("kill")
                    .args(["-s", "INT", &std::process::id().to_string()])
                    .status()
                    .unwrap();
                assert!(status.success());
                while lines.borrow().len() < 2 {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
                "flushed"
            };
            let finished = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                signals.during(&stopping, cleanup),
            );
            assert_eq!(finished.await, Ok("flushed"));
            assert_eq!(
                *lines.borrow(),
                [
                    "signal=SIGTERM phase=utxo_flush",
                    "signal=SIGINT phase=utxo_flush",
                ]
            );
        });
    }

    #[test]
    fn open_async_and_signal_stop_leave_datadir_valid_with_exit_code_zero() {
        let dir = std::env::temp_dir().join(format!("elo-open-async-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let network_dir = dir.join(elo::chainparams::Network::Regtest.dir_name());

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (owner, chain) = elo::chain::ChainOwner::open_with_nursery_bytes(
                elo::chainparams::Network::Regtest,
                network_dir.clone(),
                super::clock(),
                elo::chain::DEFAULT_NURSERY_BYTES_BUDGET,
                elo::script_pool::ScriptPool::new(elo::script_pool::ScriptThreads::new(1).unwrap())
                    .unwrap(),
            )
            .await
            .unwrap();
            let metrics = elo::metrics::Metrics::from_handle(&chain);
            drop(metrics);
            drop(chain);
            owner.shutdown().await.unwrap();

            let (reopened_owner, reopened) = elo::chain::ChainOwner::open_with_nursery_bytes(
                elo::chainparams::Network::Regtest,
                network_dir.clone(),
                super::clock(),
                elo::chain::DEFAULT_NURSERY_BYTES_BUDGET,
                elo::script_pool::ScriptPool::new(elo::script_pool::ScriptThreads::new(1).unwrap())
                    .unwrap(),
            )
            .await
            .unwrap();
            let metrics = elo::metrics::Metrics::from_handle(&reopened);
            drop(metrics);
            drop(reopened);
            reopened_owner.shutdown_without_flush().await.unwrap();
        });
        runtime.shutdown_timeout(std::time::Duration::from_secs(5));

        let code = super::stop(super::Signal::Terminate);
        assert_eq!(
            format!("{code:?}"),
            format!("{:?}", std::process::ExitCode::SUCCESS)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn txindex_flag_requires_datadir_and_rejects_duplicates_or_values() {
        let first = parse_options(&[
            "--datadir",
            "/tmp/elo",
            "--txindex",
            "regtest",
            "--connect",
            "127.0.0.1",
        ])
        .unwrap();
        let second = parse_options(&[
            "--txindex",
            "--datadir",
            "/tmp/elo",
            "regtest",
            "--connect",
            "127.0.0.1",
        ])
        .unwrap();
        assert_eq!(first, second);
        assert_eq!(
            first.storage,
            Some(super::StorageOptions {
                datadir: std::path::PathBuf::from("/tmp/elo"),
                blockfilterindex: false,
                txindex: true,
                electrumindex: false,
                utreexobridge: None,
                serve_bspent: false,
                swiftsync: None,
                nursery_bytes: elo::chain::DEFAULT_NURSERY_BYTES_BUDGET,
                prune: elo::chain::PruneMode::Disabled,
            })
        );
        let both = parse_options(&[
            "--datadir",
            "/tmp/elo",
            "--blockfilterindex",
            "--txindex",
            "regtest",
            "--connect",
            "127.0.0.1",
        ])
        .unwrap();
        assert_eq!(
            both.storage,
            Some(super::StorageOptions {
                datadir: std::path::PathBuf::from("/tmp/elo"),
                blockfilterindex: true,
                txindex: true,
                electrumindex: false,
                utreexobridge: None,
                serve_bspent: false,
                swiftsync: None,
                nursery_bytes: elo::chain::DEFAULT_NURSERY_BYTES_BUDGET,
                prune: elo::chain::PruneMode::Disabled,
            })
        );
        assert_eq!(
            parse_options(&["--txindex", "regtest", "--connect", "127.0.0.1"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresDatadir("txindex")
            ))
        );
        assert_eq!(
            parse_options(&["--txindex", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresDatadir("txindex")
            ))
        );
        assert_eq!(
            parse_options(&[
                "--datadir",
                "/tmp/elo",
                "--txindex=true",
                "regtest",
                "--connect",
                "127.0.0.1",
            ]),
            Err(super::ParseError::UnexpectedValue("--txindex"))
        );
        assert_eq!(
            parse_options(&[
                "--datadir",
                "/tmp/elo",
                "--txindex",
                "--txindex",
                "regtest",
                "--connect",
                "127.0.0.1",
            ]),
            Err(super::ParseError::DuplicateFlag("--txindex"))
        );
        assert_eq!(
            parse_options(&["--txindex"]),
            Err(super::ParseError::MissingNetwork)
        );
    }

    #[test]
    fn proxy_onion_and_onlynet_flags_and_tor_v3_peer_targets_parse_cleanly() {
        let parsed = parse_options(&[
            "--proxy",
            "127.0.0.1:9050",
            "--onion=127.0.0.1:9150",
            "--onlynet",
            "onion",
            "--onlynet=ipv6",
            "mainnet",
        ])
        .unwrap();
        assert_eq!(
            parsed.proxy.proxy,
            Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9050)))
        );
        assert_eq!(
            parsed.proxy.onion,
            Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9150)))
        );
        assert!(!parsed.proxy.onlynet.ipv4);
        assert!(parsed.proxy.onlynet.ipv6);
        assert!(parsed.proxy.onlynet.onion);

        let pubkey = [0x5a_u8; elo::net::TORV3_PUBKEY_LEN];
        let onion_host = elo::net::encode_tor_v3_host(&pubkey);
        let onion_with_port = format!("{onion_host}:9333");
        let with_onion_peers = parse_options(&[
            "--onion",
            "127.0.0.1:9050",
            "mainnet",
            "--peer",
            &onion_host,
            "--peer",
            &onion_with_port,
        ])
        .unwrap();
        assert_eq!(
            with_onion_peers.peers,
            elo::node::PeerMode::Automatic {
                manual_peers: vec![
                    elo::node::PeerTarget::Address(
                        elo::net::PeerAddress::from_tor_v3(pubkey, 8333).unwrap()
                    ),
                    elo::node::PeerTarget::Address(
                        elo::net::PeerAddress::from_tor_v3(pubkey, 9333).unwrap()
                    ),
                ],
            }
        );

        assert_eq!(
            parse_options(&["--proxy", "not-an-addr", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidProxyAddress {
                    setting: "proxy",
                    value: String::from("not-an-addr"),
                }
            ))
        );
        assert_eq!(
            parse_options(&["--proxy", "127.0.0.1:0", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidProxyAddress {
                    setting: "proxy",
                    value: String::from("127.0.0.1:0"),
                }
            ))
        );
        assert_eq!(
            parse_options(&["--proxy", "0.0.0.0:9050", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidProxyAddress {
                    setting: "proxy",
                    value: String::from("0.0.0.0:9050"),
                }
            ))
        );
        assert_eq!(
            parse_options(&["--onion", "[::]:9050", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidProxyAddress {
                    setting: "onion",
                    value: String::from("[::]:9050"),
                }
            ))
        );
        assert_eq!(
            parse_options(&["--proxy", "[::ffff:0.0.0.0]:9050", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidProxyAddress {
                    setting: "proxy",
                    value: String::from("[::ffff:0.0.0.0]:9050"),
                }
            ))
        );
        let utf8_62 = format!("{}éonion", "a".repeat(55));
        assert_eq!(
            parse_options(&["--peer", &utf8_62, "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidPeer {
                    setting: "peer",
                    value: utf8_62,
                }
            ))
        );
        assert_eq!(
            super::parse_onlynet(std::ffi::OsStr::new("i2p"), elo::net::AllowedNetworks::NONE),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidOnlyNet(String::from("i2p"))
            ))
        );
        assert_eq!(
            parse_options(&["--onion", "bad", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidProxyAddress {
                    setting: "onion",
                    value: String::from("bad"),
                }
            ))
        );
        assert_eq!(
            parse_options(&["--onlynet", "i2p", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidOnlyNet(String::from("i2p"))
            ))
        );
        assert_eq!(
            parse_options(&[
                "--proxy",
                "127.0.0.1:9050",
                "--proxy",
                "127.0.0.1:9051",
                "mainnet",
            ]),
            Err(super::ParseError::DuplicateFlag("--proxy"))
        );
        assert_eq!(
            parse_options(&[
                "--onion",
                "127.0.0.1:9050",
                "--onion",
                "127.0.0.1:9051",
                "mainnet",
            ]),
            Err(super::ParseError::DuplicateFlag("--onion"))
        );
        assert_eq!(
            parse_options(&["--onlynet", "onion", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::NoReachableNetwork
            ))
        );
        let no_reachable_msg =
            super::ParseError::Setting(elo::config::SettingError::NoReachableNetwork).to_string();
        assert!(no_reachable_msg.contains("--onlynet"));
        assert!(no_reachable_msg.contains("--proxy"));
        assert!(no_reachable_msg.contains("--onion"));

        let repeated_onlynet = parse_options(&[
            "--onlynet",
            "onion",
            "--onlynet",
            "onion",
            "--onion",
            "127.0.0.1:9050",
            "mainnet",
        ])
        .unwrap();
        assert!(!repeated_onlynet.proxy.onlynet.ipv4);
        assert!(!repeated_onlynet.proxy.onlynet.ipv6);
        assert!(repeated_onlynet.proxy.onlynet.onion);

        let only_ipv4 = parse_options(&["--onlynet", "ipv4", "mainnet"]).unwrap();
        assert!(only_ipv4.proxy.onlynet.ipv4);
        assert!(!only_ipv4.proxy.onlynet.ipv6);
        assert!(!only_ipv4.proxy.onlynet.onion);

        let localhost_proxy = parse_options(&[
            "--proxy",
            "localhost:9050",
            "--onion",
            "LOCALHOST:9150",
            "mainnet",
        ])
        .unwrap();
        assert_eq!(
            localhost_proxy.proxy.proxy,
            Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9050)))
        );
        assert_eq!(
            localhost_proxy.proxy.onion,
            Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9150)))
        );
        assert_eq!(
            parse_options(&["--proxy", "localhost:0", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidProxyAddress {
                    setting: "proxy",
                    value: String::from("localhost:0"),
                }
            ))
        );
        assert_eq!(
            parse_options(&["--proxy", "9050", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidProxyAddress {
                    setting: "proxy",
                    value: String::from("9050"),
                }
            ))
        );

        let ipv4_and_onion_no_proxy =
            parse_options(&["--onlynet", "ipv4", "--onlynet", "onion", "mainnet"]).unwrap();
        assert!(ipv4_and_onion_no_proxy.proxy.onlynet.ipv4);
        assert!(!ipv4_and_onion_no_proxy.proxy.onlynet.ipv6);
        assert!(ipv4_and_onion_no_proxy.proxy.onlynet.onion);

        let tor_host = elo::net::NetAddr::TorV3([7u8; elo::net::TORV3_PUBKEY_LEN]).to_string();
        let tor_peer = format!("{tor_host}:18444");

        let v4_under_onion = parse_options(&[
            "--connect",
            "127.0.0.1:18444",
            "--onlynet",
            "onion",
            "regtest",
        ])
        .unwrap_err();
        assert_eq!(
            v4_under_onion,
            super::ParseError::Setting(elo::config::SettingError::PeerNetworkDisabled {
                setting: "connect",
                peer: String::from("127.0.0.1:18444"),
                onlynet: elo::config::ErrorStyle::Cli,
            })
        );
        assert!(v4_under_onion.to_string().contains("--connect"));
        assert!(v4_under_onion.to_string().contains("--onlynet"));

        let v6_under_v4 =
            parse_options(&["--peer", "[::1]:18444", "--onlynet", "ipv4", "regtest"]).unwrap_err();
        assert_eq!(
            v6_under_v4,
            super::ParseError::Setting(elo::config::SettingError::PeerNetworkDisabled {
                setting: "peer",
                peer: String::from("[::1]:18444"),
                onlynet: elo::config::ErrorStyle::Cli,
            })
        );

        let onion_no_proxy = parse_options(&["--connect", &tor_host, "regtest"]).unwrap_err();
        assert_eq!(
            onion_no_proxy,
            super::ParseError::Setting(elo::config::SettingError::OnionPeerRequiresProxy {
                setting: "connect",
                peer: tor_peer.clone(),
            })
        );
        assert!(onion_no_proxy.to_string().contains("--connect"));
        assert!(onion_no_proxy.to_string().contains("--proxy"));
        assert!(onion_no_proxy.to_string().contains("--onion"));

        let onion_under_v4 = parse_options(&[
            "--connect",
            &tor_host,
            "--onlynet",
            "ipv4",
            "--onion",
            "127.0.0.1:9050",
            "regtest",
        ])
        .unwrap_err();
        assert_eq!(
            onion_under_v4,
            super::ParseError::Setting(elo::config::SettingError::PeerNetworkDisabled {
                setting: "connect",
                peer: tor_peer.clone(),
                onlynet: elo::config::ErrorStyle::Cli,
            })
        );

        let onion_name_no_proxy = parse_options(&["--peer", "foo.onion", "regtest"]).unwrap_err();
        assert_eq!(
            onion_name_no_proxy,
            super::ParseError::Setting(elo::config::SettingError::OnionPeerRequiresProxy {
                setting: "peer",
                peer: String::from("foo.onion:18444"),
            })
        );

        let onion_name_under_v4 = parse_options(&[
            "--peer",
            "foo.onion",
            "--onlynet",
            "ipv4",
            "--onion",
            "127.0.0.1:9050",
            "regtest",
        ])
        .unwrap_err();
        assert_eq!(
            onion_name_under_v4,
            super::ParseError::Setting(elo::config::SettingError::PeerNetworkDisabled {
                setting: "peer",
                peer: String::from("foo.onion:18444"),
                onlynet: elo::config::ErrorStyle::Cli,
            })
        );

        let clearnet_host_under_onion = parse_options(&[
            "--connect",
            "example.com",
            "--onlynet",
            "onion",
            "--onion",
            "127.0.0.1:9050",
            "regtest",
        ])
        .unwrap_err();
        assert_eq!(
            clearnet_host_under_onion,
            super::ParseError::Setting(elo::config::SettingError::PeerNetworkDisabled {
                setting: "connect",
                peer: String::from("example.com:18444"),
                onlynet: elo::config::ErrorStyle::Cli,
            })
        );

        assert!(
            parse_options(&[
                "--connect",
                &tor_host,
                "--onlynet",
                "onion",
                "--onion",
                "127.0.0.1:9050",
                "regtest",
            ])
            .is_ok()
        );
        assert!(
            parse_options(&[
                "--connect",
                &tor_host,
                "--proxy",
                "127.0.0.1:9050",
                "regtest",
            ])
            .is_ok()
        );

        let onion_proxy = elo::net::ProxyConfig {
            proxy: None,
            onion: Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9050))),
            onlynet: elo::net::AllowedNetworks {
                ipv4: false,
                ipv6: false,
                onion: true,
            },
        };
        let auto_empty = elo::node::PeerMode::Automatic {
            manual_peers: Vec::new(),
        };
        let tor_anchor =
            elo::net::PeerAddress::from_tor_v3([7u8; elo::net::TORV3_PUBKEY_LEN], 8333).unwrap();
        let v4_anchor =
            elo::net::PeerAddress::new(std::net::SocketAddr::from(([198, 51, 100, 1], 8333)))
                .unwrap();
        assert_eq!(
            super::bootstrap_warning(
                elo::chainparams::Network::Mainnet,
                &[],
                &auto_empty,
                onion_proxy,
                &[],
                0
            ),
            Some(elo::logging::BootstrapWarning::Onion)
        );
        assert_eq!(
            super::bootstrap_warning(
                elo::chainparams::Network::Mainnet,
                &[],
                &auto_empty,
                onion_proxy,
                &[v4_anchor],
                0
            ),
            Some(elo::logging::BootstrapWarning::Onion)
        );
        assert_eq!(
            super::bootstrap_warning(
                elo::chainparams::Network::Mainnet,
                &[],
                &auto_empty,
                onion_proxy,
                &[tor_anchor],
                0
            ),
            None
        );
        assert_eq!(
            super::bootstrap_warning(
                elo::chainparams::Network::Mainnet,
                &[],
                &auto_empty,
                onion_proxy,
                &[],
                1
            ),
            None
        );
        assert_eq!(
            super::bootstrap_warning(
                elo::chainparams::Network::Mainnet,
                &[],
                &auto_empty,
                elo::net::ProxyConfig::default(),
                &[],
                0
            ),
            None
        );
        let auto_with_manual = elo::node::PeerMode::Automatic {
            manual_peers: vec![elo::node::PeerTarget::Address(tor_anchor)],
        };
        assert_eq!(
            super::bootstrap_warning(
                elo::chainparams::Network::Mainnet,
                &[],
                &auto_with_manual,
                onion_proxy,
                &[],
                0
            ),
            None
        );
        let connect_only = elo::node::PeerMode::ConnectOnly {
            peers: vec![elo::node::PeerTarget::Address(tor_anchor)],
        };
        assert_eq!(
            super::bootstrap_warning(
                elo::chainparams::Network::Mainnet,
                &[],
                &connect_only,
                onion_proxy,
                &[],
                0
            ),
            None
        );
    }

    #[test]
    fn conf_proxy_onion_and_onlynet_merge_with_cli_overrides() {
        let dir = temp_dir("proxy-conf-merge");
        let conf_path = dir.join("elo.toml");
        std::fs::write(
            &conf_path,
            "\
proxy = \"localhost:9050\"
onion = \"127.0.0.1:9150\"
onlynet = [\"ipv4\", \"ipv6\"]

[main]
proxy = \"LOCALHOST:9051\"
onlynet = [\"onion\"]

[regtest]
connect = [\"127.0.0.1:18444\"]
",
        )
        .unwrap();

        let conf_str = conf_path.to_str().unwrap();

        let main_opts = parse_options(&["--conf", conf_str, "mainnet"]).unwrap();
        assert_eq!(
            main_opts.proxy,
            elo::net::ProxyConfig {
                proxy: Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9051))),
                onion: Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9150))),
                onlynet: elo::net::AllowedNetworks {
                    ipv4: false,
                    ipv6: false,
                    onion: true,
                },
            }
        );

        let regtest_opts = parse_options(&["--conf", conf_str, "regtest"]).unwrap();
        assert_eq!(
            regtest_opts.proxy,
            elo::net::ProxyConfig {
                proxy: Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9050))),
                onion: Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9150))),
                onlynet: elo::net::AllowedNetworks {
                    ipv4: true,
                    ipv6: true,
                    onion: false,
                },
            }
        );

        let cli_override = parse_options(&[
            "--conf",
            conf_str,
            "--proxy",
            "localhost:9250",
            "--onion",
            "[::1]:9350",
            "--onlynet",
            "ipv4",
            "mainnet",
        ])
        .unwrap();
        assert_eq!(
            cli_override.proxy,
            elo::net::ProxyConfig {
                proxy: Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9250))),
                onion: Some(std::net::SocketAddr::from((
                    std::net::Ipv6Addr::LOCALHOST,
                    9350
                ))),
                onlynet: elo::net::AllowedNetworks {
                    ipv4: true,
                    ipv6: false,
                    onion: false,
                },
            }
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn no_proxy_and_no_onion_clear_inherited_addresses() {
        let dir = temp_dir("proxy-negation");
        let conf_path = dir.join("elo.toml");
        std::fs::write(
            &conf_path,
            "\
proxy = \"127.0.0.1:9050\"
onion = \"127.0.0.1:9150\"
v1 = true

[testnet4]
no-onion = true

[signet]
proxy = \"127.0.0.1:9250\"
onion = \"127.0.0.1:9350\"

[regtest]
peer = [\"127.0.0.1:18444\"]
no-proxy = true
no-onion = true
",
        )
        .unwrap();
        let conf_str = conf_path.to_str().unwrap();
        let local = |port| Some(std::net::SocketAddr::from(([127, 0, 0, 1], port)));

        for (args, proxy, onion) in [
            (&["mainnet"][..], local(9050), local(9150)),
            (&["testnet4"][..], local(9050), None),
            (&["signet"][..], local(9250), local(9350)),
            (&["regtest"][..], None, None),
            (&["--no-proxy", "mainnet"][..], None, local(9150)),
            (&["--no-onion", "mainnet"][..], local(9050), None),
            (&["--no-proxy", "--no-onion", "mainnet"][..], None, None),
            (&["--no-proxy", "signet"][..], None, local(9350)),
            (&["--no-onion", "signet"][..], local(9250), None),
            (&["--no-proxy", "regtest"][..], None, None),
            (
                &["--proxy", "127.0.0.1:9450", "regtest"][..],
                local(9450),
                None,
            ),
            (
                &["--onion", "127.0.0.1:9450", "regtest"][..],
                None,
                local(9450),
            ),
        ] {
            let options = parse_options(&[&["--conf", conf_str], args].concat()).unwrap();
            assert_eq!(
                options.proxy,
                elo::net::ProxyConfig {
                    proxy,
                    onion,
                    onlynet: elo::net::AllowedNetworks::ALL,
                },
                "{args:?}"
            );
            assert_eq!(options.transport, elo::net::Transport::V1Only, "{args:?}");
        }

        let unset = parse_options(&["--no-proxy", "--no-onion", "mainnet"]).unwrap();
        assert!(!unset.proxy.is_configured());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn clearing_the_proxy_keeps_the_onion_reachability_checks() {
        use elo::config::{ConfigError, ConfigErrorKind};

        let dir = temp_dir("proxy-negation-onlynet");
        let conf_path = dir.join("elo.toml");
        let conf_str = conf_path.to_str().unwrap();
        let config_err = |line, kind| {
            Err(super::ParseError::Config(ConfigError {
                path: conf_path.clone(),
                line: Some(line),
                kind,
            }))
        };

        std::fs::write(
            &conf_path,
            "\
proxy = \"127.0.0.1:9050\"
onlynet = [\"onion\"]
[regtest]
no-proxy = true
",
        )
        .unwrap();
        assert!(parse_options(&["--conf", conf_str, "mainnet"]).is_ok());
        assert!(parse_options(&["--conf", conf_str, "--no-onion", "mainnet"]).is_ok());
        for args in [
            &["--conf", conf_str, "regtest"][..],
            &["--conf", conf_str, "--no-proxy", "mainnet"][..],
        ] {
            assert_eq!(
                parse_options(args),
                config_err(
                    2,
                    ConfigErrorKind::Setting(elo::config::SettingError::NoReachableNetwork)
                ),
                "{args:?}"
            );
        }
        assert_eq!(
            parse_options(&["--no-proxy", "--onlynet", "onion", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::NoReachableNetwork
            ))
        );

        let tor_host = elo::net::encode_tor_v3_host(&[7u8; elo::net::TORV3_PUBKEY_LEN]);
        std::fs::write(
            &conf_path,
            format!("onion = \"127.0.0.1:9050\"\npeer = [\"{tor_host}\"]\n"),
        )
        .unwrap();
        assert!(parse_options(&["--conf", conf_str, "--no-proxy", "mainnet"]).is_ok());
        assert_eq!(
            parse_options(&["--conf", conf_str, "--no-onion", "mainnet"]),
            config_err(
                2,
                ConfigErrorKind::Setting(elo::config::SettingError::OnionPeerRequiresProxy {
                    setting: "peer",
                    peer: format!("{tor_host}:8333"),
                })
            )
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "elo-main-config-test-{}-{}-{name}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn conf_loads_all_runtime_options_and_network_sections() {
        let dir = temp_dir("all-opts");
        let conf_path = dir.join("elo.toml");
        std::fs::write(
            &conf_path,
            "\
datadir = \"/var/lib/elo\"
blockfilterindex = true
txindex = true
nursery-bytes = 1_048_576
mempool-bytes = 20_000_000
metrics = 9090
rpc = \"127.0.0.1:8332\"
rpc-cookie = \"/run/elo/.cookie\"
v1 = true
script-threads = 4
asmap = \"/etc/elo/asmap.dat\"

[testnet4]
datadir = \"/var/lib/elo-t4\"
blockfilterindex = false
txindex = false
v1 = false
no-asmap = true
script-threads = 2
mempool-bytes = 10_000_000

[regtest]
no-asmap = false
",
        )
        .unwrap();

        let conf_str = conf_path.to_str().unwrap();
        let main_opts = parse_options(&["--conf", conf_str, "mainnet"]).unwrap();
        assert_eq!(main_opts.network, elo::chainparams::Network::Mainnet);
        assert_eq!(main_opts.transport, elo::net::Transport::V1Only);
        assert_eq!(
            main_opts.storage,
            Some(super::StorageOptions {
                datadir: std::path::PathBuf::from("/var/lib/elo"),
                blockfilterindex: true,
                txindex: true,
                electrumindex: false,
                utreexobridge: None,
                serve_bspent: false,
                swiftsync: None,
                nursery_bytes: std::num::NonZeroUsize::new(1_048_576).unwrap(),
                prune: elo::chain::PruneMode::Disabled,
            })
        );
        assert_eq!(main_opts.mempool_bytes.get(), 20_000_000);
        assert_eq!(
            main_opts.metrics,
            Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9090)))
        );
        assert_eq!(
            main_opts.rpc,
            Some(super::RpcOptions {
                address: std::net::SocketAddr::from(([127, 0, 0, 1], 8332)),
                auth: std::path::PathBuf::from("/run/elo/.cookie").into(),
                allow_list: elo::rpc::RpcAllowList::default(),
                whitelist: elo::rpc::RpcWhitelist::default(),
                rest: false,
            })
        );
        assert_eq!(
            main_opts.script_threads,
            elo::script_pool::ScriptThreads::new(4).unwrap()
        );
        assert_eq!(
            main_opts.asmap,
            super::AsmapOption::File(std::path::PathBuf::from("/etc/elo/asmap.dat"))
        );

        let t4_opts = parse_options(&["--conf", conf_str, "testnet4"]).unwrap();
        assert_eq!(t4_opts.transport, elo::net::Transport::V2FallbackV1);
        assert_eq!(
            t4_opts.storage.as_ref().unwrap().datadir,
            std::path::PathBuf::from("/var/lib/elo-t4")
        );
        assert!(!t4_opts.storage.as_ref().unwrap().blockfilterindex);
        assert!(!t4_opts.storage.as_ref().unwrap().txindex);
        assert_eq!(
            t4_opts.script_threads,
            elo::script_pool::ScriptThreads::new(2).unwrap()
        );
        assert_eq!(t4_opts.asmap, super::AsmapOption::Disabled);
        assert_eq!(t4_opts.mempool_bytes.get(), 10_000_000);

        let reg_opts = parse_options(&[
            "--conf",
            conf_str,
            "regtest",
            "--connect",
            "127.0.0.1:18444",
        ])
        .unwrap();
        assert_eq!(reg_opts.asmap, super::AsmapOption::Embedded);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn cli_flags_override_config_file_without_conflicts() {
        let dir = temp_dir("cli-override");
        let conf_path = dir.join("elo.toml");
        std::fs::write(
            &conf_path,
            "\
datadir = \"/from/conf\"
blockfilterindex = false
txindex = false
nursery-bytes = 2048
mempool-bytes = 2048
metrics = 9090
rpc = 8332
rpc-cookie = \"/from/conf/.cookie\"
v1 = false
script-threads = 2
asmap = \"/from/conf/asmap.dat\"

[testnet4]
no-asmap = true
",
        )
        .unwrap();

        let conf_str = conf_path.to_str().unwrap();
        let main_opts = parse_options(&[
            "--conf",
            conf_str,
            "--datadir",
            "/from/cli",
            "--blockfilterindex",
            "--txindex",
            "--nursery-bytes",
            "4096",
            "--mempool-bytes",
            "8192",
            "--metrics",
            "9191",
            "--rpc",
            "8442",
            "--rpc-cookie",
            "/from/cli/.cookie",
            "--v1",
            "--script-threads",
            "3",
            "--no-asmap",
            "mainnet",
        ])
        .unwrap();
        assert_eq!(
            main_opts.storage,
            Some(super::StorageOptions {
                datadir: std::path::PathBuf::from("/from/cli"),
                blockfilterindex: true,
                txindex: true,
                electrumindex: false,
                utreexobridge: None,
                serve_bspent: false,
                swiftsync: None,
                nursery_bytes: std::num::NonZeroUsize::new(4096).unwrap(),
                prune: elo::chain::PruneMode::Disabled,
            })
        );
        assert_eq!(main_opts.mempool_bytes.get(), 8192);
        assert_eq!(
            main_opts.metrics,
            Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9191)))
        );
        assert_eq!(
            main_opts.rpc,
            Some(super::RpcOptions {
                address: std::net::SocketAddr::from(([127, 0, 0, 1], 8442)),
                auth: std::path::PathBuf::from("/from/cli/.cookie").into(),
                allow_list: elo::rpc::RpcAllowList::default(),
                whitelist: elo::rpc::RpcWhitelist::default(),
                rest: false,
            })
        );
        assert_eq!(main_opts.transport, elo::net::Transport::V1Only);
        assert_eq!(
            main_opts.script_threads,
            elo::script_pool::ScriptThreads::new(3).unwrap()
        );
        assert_eq!(main_opts.asmap, super::AsmapOption::Disabled);

        let t4_opts = parse_options(&[
            "--conf",
            conf_str,
            "--asmap",
            "/from/cli/asmap.dat",
            "testnet4",
        ])
        .unwrap();
        assert_eq!(
            t4_opts.asmap,
            super::AsmapOption::File(std::path::PathBuf::from("/from/cli/asmap.dat"))
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn datadir_autoloads_elo_toml_when_present_and_ignores_when_absent() {
        let dir = temp_dir("autoload");
        let dir_str = dir.to_str().unwrap();

        let without_file = parse_options(&["--datadir", dir_str, "mainnet"]).unwrap();
        assert_eq!(without_file.transport, elo::net::Transport::V2FallbackV1);
        assert_eq!(without_file.metrics, None);
        assert_eq!(without_file.config, None);

        std::fs::write(dir.join("elo.toml"), "v1 = true\nmetrics = 9095\n").unwrap();
        let with_file = parse_options(&["--datadir", dir_str, "mainnet"]).unwrap();
        assert_eq!(with_file.transport, elo::net::Transport::V1Only);
        assert_eq!(
            with_file.metrics,
            Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9095)))
        );
        assert_eq!(
            with_file.config,
            Some(super::ConfigFile {
                path: dir.join("elo.toml"),
                source: elo::logging::ConfigSource::Auto,
            })
        );

        let explicit = dir.join("custom.toml");
        std::fs::write(&explicit, "metrics = 9099\n").unwrap();
        let with_explicit = parse_options(&[
            "--conf",
            explicit.to_str().unwrap(),
            "--datadir",
            dir_str,
            "mainnet",
        ])
        .unwrap();
        assert_eq!(with_explicit.transport, elo::net::Transport::V2FallbackV1);
        assert_eq!(
            with_explicit.metrics,
            Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9099)))
        );
        assert_eq!(
            with_explicit.config,
            Some(super::ConfigFile {
                path: explicit,
                source: elo::logging::ConfigSource::Cli,
            })
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn config_survives_cookie_and_temporary_path_collisions() {
        let dir = temp_dir("cookie");
        let path = dir.join("elo.toml");
        let alias = dir.join("alias");
        std::os::unix::fs::symlink(&dir, &alias).unwrap();
        let contents = format!(
            "rpc = 0\nrpc-cookie = '{}'\n",
            alias.join("elo.toml").display()
        );
        std::fs::write(&path, &contents).unwrap();
        assert_eq!(
            parse_result(&["--datadir", dir.to_str().unwrap(), "mainnet"]),
            Err(super::ParseError::Config(elo::config::ConfigError {
                path: path.clone(),
                line: Some(2),
                kind: elo::config::ConfigErrorKind::CookieOverwritesConfig("rpc-cookie"),
            }))
        );
        let cookie = dir.join("cookie");
        std::fs::write(&cookie, "stale").unwrap();
        assert_eq!(super::cookie_overwrites_config(&path, &cookie), Ok(false));
        assert!(matches!(
            super::cookie_overwrites_config(&path, &cookie.join("child")),
            Err(super::ParseError::ConfigIo { .. })
        ));
        let temporary = dir.join("elo.toml.tmp");
        std::fs::rename(&path, &temporary).unwrap();
        assert_eq!(
            parse_result(&[
                "--conf",
                temporary.to_str().unwrap(),
                "--rpc-cookie",
                path.to_str().unwrap(),
                "mainnet"
            ]),
            Err(super::ParseError::CookieOverwritesConfig(temporary.clone()))
        );
        assert_eq!(std::fs::read_to_string(&temporary).unwrap(), contents);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn conf_validation_and_error_cases() {
        let dir = temp_dir("errors");
        let conf_path = dir.join("elo.toml");
        let conf_str = conf_path.to_str().unwrap();

        assert_eq!(
            parse_result(&["--conf"]),
            Err(super::ParseError::MissingValue("--conf"))
        );
        assert_eq!(
            parse_result(&["--conf=", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::EmptyPath("conf")
            ))
        );
        assert_eq!(
            parse_result(&["--conf", "a.toml", "--conf", "b.toml", "mainnet"]),
            Err(super::ParseError::DuplicateFlag("--conf"))
        );

        let missing = dir.join("does-not-exist.toml");
        assert!(matches!(
            parse_result(&["--conf", missing.to_str().unwrap(), "mainnet"]),
            Err(super::ParseError::ConfigIo { .. })
        ));

        let config_err = |line, kind| {
            Err(super::ParseError::Config(elo::config::ConfigError {
                path: conf_path.clone(),
                line: Some(line),
                kind,
            }))
        };

        std::fs::write(&conf_path, "blockfilterindex = true\n").unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            config_err(
                1,
                elo::config::ConfigErrorKind::Setting(elo::config::SettingError::RequiresDatadir(
                    "blockfilterindex"
                ))
            )
        );

        std::fs::write(&conf_path, "v1 = true\ntxindex = true\n").unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            config_err(
                2,
                elo::config::ConfigErrorKind::Setting(elo::config::SettingError::RequiresDatadir(
                    "txindex"
                ))
            )
        );
        let merged_txindex =
            parse_options(&["--conf", conf_str, "--datadir", "/var/lib/elo", "mainnet"]).unwrap();
        assert!(merged_txindex.storage.unwrap().txindex);
        assert_eq!(
            parse_result(&["--conf", conf_str, "--txindex", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresDatadir("txindex")
            ))
        );

        std::fs::write(&conf_path, "\nnursery-bytes = 1024\n").unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            config_err(
                2,
                elo::config::ConfigErrorKind::Setting(elo::config::SettingError::RequiresDatadir(
                    "nursery-bytes"
                ))
            )
        );

        std::fs::write(&conf_path, "v1 = true\n").unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "--txindex", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresDatadir("txindex")
            ))
        );

        std::fs::write(&conf_path, "rpc = 8332\n").unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            config_err(
                1,
                elo::config::ConfigErrorKind::Setting(
                    elo::config::SettingError::RpcRequiresCredentials
                )
            )
        );
        let merged_rpc =
            parse_options(&["--conf", conf_str, "--datadir", "/var/lib/elo", "mainnet"]).unwrap();
        assert_eq!(
            merged_rpc.rpc,
            Some(super::RpcOptions {
                address: std::net::SocketAddr::from(([127, 0, 0, 1], 8332)),
                auth: std::path::PathBuf::from("/var/lib/elo/.cookie").into(),
                allow_list: elo::rpc::RpcAllowList::default(),
                whitelist: elo::rpc::RpcWhitelist::default(),
                rest: false,
            })
        );

        std::fs::write(&conf_path, "rpc-cookie = \"/tmp/.cookie\"\n").unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            config_err(
                1,
                elo::config::ConfigErrorKind::Setting(
                    elo::config::SettingError::RpcCookieRequiresRpc
                )
            )
        );

        std::fs::write(&conf_path, "datadir = \"\"\n").unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            config_err(
                1,
                elo::config::ConfigErrorKind::Setting(elo::config::SettingError::EmptyPath(
                    "datadir"
                ))
            )
        );

        std::fs::write(&conf_path, "nursery-bytes = 0\n").unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            config_err(
                1,
                elo::config::ConfigErrorKind::Setting(elo::config::SettingError::InvalidBytes {
                    setting: "nursery-bytes",
                    value: "0".to_owned(),
                })
            )
        );

        std::fs::write(&conf_path, "script-threads = 0\n").unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            config_err(
                1,
                elo::config::ConfigErrorKind::Setting(
                    elo::config::SettingError::InvalidScriptThreads("0".to_owned())
                )
            )
        );

        let too_many_threads = elo::script_pool::SCRIPT_THREADS_MAX + 1;
        std::fs::write(
            &conf_path,
            format!("script-threads = {too_many_threads}\n[main]\nscript-threads = 1\n"),
        )
        .unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "--script-threads", "2", "mainnet"]),
            config_err(
                1,
                elo::config::ConfigErrorKind::Setting(
                    elo::config::SettingError::InvalidScriptThreads(too_many_threads.to_string())
                )
            )
        );

        std::fs::write(&conf_path, "metrics = \"not-an-addr\"\n").unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            config_err(
                1,
                elo::config::ConfigErrorKind::Setting(elo::config::SettingError::InvalidAddress {
                    setting: "metrics",
                    value: "not-an-addr".to_owned(),
                })
            )
        );

        std::fs::write(&conf_path, "rpc = \"not-an-addr\"\n").unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            config_err(
                1,
                elo::config::ConfigErrorKind::Setting(elo::config::SettingError::InvalidAddress {
                    setting: "rpc",
                    value: "not-an-addr".to_owned(),
                })
            )
        );

        std::fs::write(&conf_path, "rpc-cookie = \"\"\n").unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            config_err(
                1,
                elo::config::ConfigErrorKind::Setting(elo::config::SettingError::EmptyPath(
                    "rpc-cookie"
                ))
            )
        );

        std::fs::write(&conf_path, "asmap = \"\"\n").unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            config_err(
                1,
                elo::config::ConfigErrorKind::Setting(elo::config::SettingError::EmptyPath(
                    "asmap"
                ))
            )
        );

        std::fs::write(
            &conf_path,
            "[main]\nv1 = true\n\n[testnet4]\nrpc = \"bad-addr\"\n",
        )
        .unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            config_err(
                5,
                elo::config::ConfigErrorKind::Setting(elo::config::SettingError::InvalidAddress {
                    setting: "rpc",
                    value: "bad-addr".to_owned(),
                })
            )
        );

        std::fs::write(&conf_path, "bogus = true\n").unwrap();
        assert!(matches!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            Err(super::ParseError::Config(_))
        ));

        let bad_dir = temp_dir("bad-autoload");
        std::fs::create_dir(bad_dir.join("elo.toml")).unwrap();
        assert!(matches!(
            parse_result(&["--datadir", bad_dir.to_str().unwrap(), "mainnet"]),
            Err(super::ParseError::ConfigIo { .. })
        ));

        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::remove_dir_all(&bad_dir).unwrap();
    }

    #[test]
    fn cli_negation_and_embedded_asmap_override_config() {
        let dir = temp_dir("cli-negation");
        let conf_path = dir.join("elo.toml");
        std::fs::write(
            &conf_path,
            "\
datadir = \"/from/conf\"
blockfilterindex = true
txindex = true
v1 = true
asmap = \"/from/conf/asmap.dat\"

[testnet4]
no-asmap = true
",
        )
        .unwrap();

        let conf_str = conf_path.to_str().unwrap();
        let main_opts = parse_options(&[
            "--conf",
            conf_str,
            "--no-blockfilterindex",
            "--no-txindex",
            "--no-v1",
            "--embedded-asmap",
            "mainnet",
        ])
        .unwrap();
        assert_eq!(
            main_opts.storage,
            Some(super::StorageOptions {
                datadir: std::path::PathBuf::from("/from/conf"),
                blockfilterindex: false,
                txindex: false,
                electrumindex: false,
                utreexobridge: None,
                serve_bspent: false,
                swiftsync: None,
                nursery_bytes: elo::chain::DEFAULT_NURSERY_BYTES_BUDGET,
                prune: elo::chain::PruneMode::Disabled,
            })
        );
        assert_eq!(main_opts.transport, elo::net::Transport::V2FallbackV1);
        assert_eq!(main_opts.asmap, super::AsmapOption::Embedded);

        let t4_opts = parse_options(&["--conf", conf_str, "--embedded-asmap", "testnet4"]).unwrap();
        assert_eq!(t4_opts.asmap, super::AsmapOption::Embedded);

        let no_datadir_conf = dir.join("no-datadir.toml");
        std::fs::write(
            &no_datadir_conf,
            "blockfilterindex = true\ntxindex = true\nv1 = true\n",
        )
        .unwrap();
        let no_datadir_opts = parse_options(&[
            "--conf",
            no_datadir_conf.to_str().unwrap(),
            "--no-blockfilterindex",
            "--no-txindex",
            "--no-v1",
            "mainnet",
        ])
        .unwrap();
        assert_eq!(no_datadir_opts.storage, None);
        assert_eq!(no_datadir_opts.transport, elo::net::Transport::V2FallbackV1);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn negating_one_index_preserves_the_other_index_and_its_source() {
        let dir = temp_dir("index-overrides");
        let path = dir.join("elo.toml");
        std::fs::write(&path, "txindex = true\n[main]\nblockfilterindex = true\n").unwrap();

        for (flag, blockfilterindex, txindex, key, line) in [
            ("--no-blockfilterindex", false, true, "txindex", 1),
            ("--no-txindex", true, false, "blockfilterindex", 3),
        ] {
            let options =
                parse_options(&["--datadir", dir.to_str().unwrap(), "mainnet", flag]).unwrap();
            let storage = options.storage.unwrap();
            assert_eq!(storage.blockfilterindex, blockfilterindex);
            assert_eq!(storage.txindex, txindex);
            assert_eq!(
                parse_result(&["--conf", path.to_str().unwrap(), "mainnet", flag]),
                Err(super::ParseError::Config(elo::config::ConfigError {
                    path: path.clone(),
                    line: Some(line),
                    kind: elo::config::ConfigErrorKind::Setting(
                        elo::config::SettingError::RequiresDatadir(key)
                    ),
                }))
            );
        }

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn no_conf_skips_datadir_autoload_and_cookie_check() {
        let dir = temp_dir("no-conf");
        let dir_str = dir.to_str().unwrap();
        let conf_path = dir.join("elo.toml");
        std::fs::write(
            &conf_path,
            "\
blockfilterindex = true
txindex = true
v1 = true
metrics = 9095
no-asmap = true
",
        )
        .unwrap();

        let opts = parse_options(&["--no-conf", "--datadir", dir_str, "mainnet"]).unwrap();
        assert_eq!(
            opts.storage,
            Some(super::StorageOptions {
                datadir: dir.clone(),
                blockfilterindex: false,
                txindex: false,
                electrumindex: false,
                utreexobridge: None,
                serve_bspent: false,
                swiftsync: None,
                nursery_bytes: elo::chain::DEFAULT_NURSERY_BYTES_BUDGET,
                prune: elo::chain::PruneMode::Disabled,
            })
        );
        assert_eq!(opts.transport, elo::net::Transport::V2FallbackV1);
        assert_eq!(opts.metrics, None);
        assert_eq!(opts.asmap, super::AsmapOption::Embedded);

        let rpc_opts = parse_options(&[
            "--no-conf",
            "--datadir",
            dir_str,
            "--rpc",
            "8332",
            "--rpc-cookie",
            conf_path.to_str().unwrap(),
            "mainnet",
        ])
        .unwrap();
        assert_eq!(
            rpc_opts.rpc,
            Some(super::RpcOptions {
                address: std::net::SocketAddr::from(([127, 0, 0, 1], 8332)),
                auth: conf_path.clone().into(),
                allow_list: elo::rpc::RpcAllowList::default(),
                whitelist: elo::rpc::RpcWhitelist::default(),
                rest: false,
            })
        );

        std::fs::write(&conf_path, "not valid toml = = =\n").unwrap();
        let invalid_skipped =
            parse_options(&["--no-conf", "--datadir", dir_str, "mainnet"]).unwrap();
        assert_eq!(invalid_skipped.transport, elo::net::Transport::V2FallbackV1);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn negation_embedded_asmap_and_no_conf_validation_errors() {
        for (arg, flag) in [
            ("--no-conf=true", "--no-conf"),
            ("--no-blockfilterindex=true", "--no-blockfilterindex"),
            ("--no-txindex=true", "--no-txindex"),
            ("--rest=true", "--rest"),
            ("--no-rest=true", "--no-rest"),
            ("--no-v1=true", "--no-v1"),
            ("--embedded-asmap=true", "--embedded-asmap"),
            ("--no-proxy=true", "--no-proxy"),
            ("--no-proxy=", "--no-proxy"),
            ("--no-onion=true", "--no-onion"),
            ("--no-onion=", "--no-onion"),
            ("--no-rpc-auth=true", "--no-rpc-auth"),
            ("--no-rpc-auth=", "--no-rpc-auth"),
        ] {
            assert_eq!(
                parse_result(&[arg, "mainnet"]),
                Err(super::ParseError::UnexpectedValue(flag))
            );
        }

        for flag in [
            "--no-conf",
            "--no-blockfilterindex",
            "--no-txindex",
            "--rest",
            "--no-rest",
            "--no-v1",
            "--embedded-asmap",
            "--no-proxy",
            "--no-onion",
            "--no-rpc-auth",
        ] {
            assert_eq!(
                parse_result(&[flag, flag, "mainnet"]),
                Err(super::ParseError::DuplicateFlag(flag))
            );
        }

        for (args, first, second) in [
            (
                &["--conf", "a.toml", "--no-conf", "mainnet"][..],
                "--conf",
                "--no-conf",
            ),
            (
                &["--no-conf", "--conf", "a.toml", "mainnet"][..],
                "--conf",
                "--no-conf",
            ),
            (
                &["--blockfilterindex", "--no-blockfilterindex", "mainnet"][..],
                "--blockfilterindex",
                "--no-blockfilterindex",
            ),
            (
                &["--no-blockfilterindex", "--blockfilterindex", "mainnet"][..],
                "--blockfilterindex",
                "--no-blockfilterindex",
            ),
            (
                &["--txindex", "--no-txindex", "mainnet"][..],
                "--txindex",
                "--no-txindex",
            ),
            (
                &["--no-txindex", "--txindex", "mainnet"][..],
                "--txindex",
                "--no-txindex",
            ),
            (
                &["--rest", "--no-rest", "mainnet"][..],
                "--rest",
                "--no-rest",
            ),
            (
                &["--no-rest", "--rest", "mainnet"][..],
                "--rest",
                "--no-rest",
            ),
            (&["--v1", "--no-v1", "mainnet"][..], "--v1", "--no-v1"),
            (&["--no-v1", "--v1", "mainnet"][..], "--v1", "--no-v1"),
            (
                &["--asmap", "a.dat", "--embedded-asmap", "mainnet"][..],
                "--asmap",
                "--embedded-asmap",
            ),
            (
                &["--embedded-asmap", "--asmap", "a.dat", "mainnet"][..],
                "--asmap",
                "--embedded-asmap",
            ),
            (
                &["--no-asmap", "--embedded-asmap", "mainnet"][..],
                "--no-asmap",
                "--embedded-asmap",
            ),
            (
                &["--embedded-asmap", "--no-asmap", "mainnet"][..],
                "--no-asmap",
                "--embedded-asmap",
            ),
            (
                &["--proxy", "127.0.0.1:9050", "--no-proxy", "mainnet"][..],
                "--proxy",
                "--no-proxy",
            ),
            (
                &["--no-proxy", "--proxy", "127.0.0.1:9050", "mainnet"][..],
                "--proxy",
                "--no-proxy",
            ),
            (
                &["--onion", "127.0.0.1:9050", "--no-onion", "mainnet"][..],
                "--onion",
                "--no-onion",
            ),
            (
                &["--no-onion", "--onion", "127.0.0.1:9050", "mainnet"][..],
                "--onion",
                "--no-onion",
            ),
        ] {
            assert_eq!(
                parse_result(args),
                Err(super::ParseError::ConflictingFlags(first, second))
            );
        }

        let alice = rpc_auth_entry("alice");
        for args in [
            &["--rpc-auth", alice.as_str(), "--no-rpc-auth", "mainnet"][..],
            &["--no-rpc-auth", "--rpc-auth", alice.as_str(), "mainnet"][..],
        ] {
            assert_eq!(
                parse_result(args),
                Err(super::ParseError::ConflictingFlags(
                    "--rpc-auth",
                    "--no-rpc-auth"
                ))
            );
        }
    }

    #[test]
    fn config_peer_and_connect_arrays_and_precedence() {
        let dir = temp_dir("peer-arrays");
        let conf_path = dir.join("elo.toml");
        let conf_str = conf_path.to_str().unwrap();

        std::fs::write(
            &conf_path,
            "\
peer = [
  \"127.0.0.1:8333\",
  '[::1]:8333',
]

[main]
peer = []

[testnet4]
connect = [\"127.0.0.1:48333\"]

[regtest]
connect = [
  \"127.0.0.1:18444\",
  \"127.0.0.2:18444\",
]
",
        )
        .unwrap();

        let main_opts = parse_options(&["--conf", conf_str, "mainnet"]).unwrap();
        assert_eq!(
            main_opts.peers,
            elo::node::PeerMode::Automatic {
                manual_peers: Vec::new(),
            }
        );

        let signet_opts = parse_options(&["--conf", conf_str, "signet"]).unwrap();
        assert_eq!(
            signet_opts.peers,
            elo::node::PeerMode::Automatic {
                manual_peers: vec![
                    super::peer_target("127.0.0.1:8333", elo::chainparams::Network::Signet)
                        .unwrap(),
                    super::peer_target("[::1]:8333", elo::chainparams::Network::Signet).unwrap(),
                ],
            }
        );

        let t4_opts = parse_options(&["--conf", conf_str, "testnet4"]).unwrap();
        assert_eq!(
            t4_opts.peers,
            elo::node::PeerMode::ConnectOnly {
                peers: vec![
                    super::peer_target("127.0.0.1:48333", elo::chainparams::Network::Testnet4)
                        .unwrap(),
                ],
            }
        );

        let reg_opts = parse_options(&["--conf", conf_str, "regtest"]).unwrap();
        assert_eq!(
            reg_opts.peers,
            elo::node::PeerMode::ConnectOnly {
                peers: vec![
                    super::peer_target("127.0.0.1:18444", elo::chainparams::Network::Regtest)
                        .unwrap(),
                    super::peer_target("127.0.0.2:18444", elo::chainparams::Network::Regtest)
                        .unwrap(),
                ],
            }
        );

        let cli_peer_overrides_connect =
            parse_options(&["--conf", conf_str, "--peer", "127.0.0.9:18444", "regtest"]).unwrap();
        assert_eq!(
            cli_peer_overrides_connect.peers,
            elo::node::PeerMode::Automatic {
                manual_peers: vec![
                    super::peer_target("127.0.0.9:18444", elo::chainparams::Network::Regtest)
                        .unwrap(),
                ],
            }
        );

        let cli_connect_overrides_peer =
            parse_options(&["--conf", conf_str, "--connect", "127.0.0.9:38333", "signet"]).unwrap();
        assert_eq!(
            cli_connect_overrides_peer.peers,
            elo::node::PeerMode::ConnectOnly {
                peers: vec![
                    super::peer_target("127.0.0.9:38333", elo::chainparams::Network::Signet)
                        .unwrap(),
                ],
            }
        );

        std::fs::write(
            &conf_path,
            "\
peer = [\"127.0.0.1:18444\"]

[regtest]
peer = []
",
        )
        .unwrap();
        assert_eq!(
            parse_options(&["--conf", conf_str, "regtest"]),
            Err(super::ParseError::Config(elo::config::ConfigError {
                path: conf_path.clone(),
                line: Some(4),
                kind: elo::config::ConfigErrorKind::Setting(
                    elo::config::SettingError::StandaloneRequiresRpc
                ),
            }))
        );
        assert_eq!(
            parse_options(&[
                "--conf",
                conf_str,
                "--datadir",
                "/tmp/elo-regtest",
                "--rpc",
                "127.0.0.1:0",
                "regtest"
            ])
            .map(|options| options.peers),
            Ok(elo::node::PeerMode::Standalone)
        );
        assert_eq!(
            parse_options(&[
                "--conf",
                conf_str,
                "--rpc",
                "127.0.0.1:0",
                "--rpc-cookie",
                "/tmp/elo-regtest/.cookie",
                "regtest"
            ])
            .map(|options| options.peers),
            Ok(elo::node::PeerMode::Standalone)
        );

        let autoload_dir = temp_dir("regtest-autoload");
        std::fs::write(
            autoload_dir.join("elo.toml"),
            "\
[regtest]
peer = [
  \"127.0.0.1:18444\",
]
",
        )
        .unwrap();
        let autoload_reg =
            parse_options(&["--datadir", autoload_dir.to_str().unwrap(), "regtest"]).unwrap();
        assert_eq!(
            autoload_reg.peers,
            elo::node::PeerMode::Automatic {
                manual_peers: vec![
                    super::peer_target("127.0.0.1:18444", elo::chainparams::Network::Regtest)
                        .unwrap(),
                ],
            }
        );

        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::remove_dir_all(&autoload_dir).unwrap();
    }

    #[test]
    fn config_peers_that_routing_flags_block_name_the_file_line_and_key() {
        let dir = temp_dir("config-peer-routing");
        let conf = dir.join("elo.toml");
        let conf_arg = conf.to_str().unwrap();
        let tor_host = elo::net::NetAddr::TorV3([7u8; elo::net::TORV3_PUBKEY_LEN]).to_string();
        for key in ["peer", "connect"] {
            std::fs::write(&conf, format!("[regtest]\n{key} = [\"127.0.0.1:18444\"]\n")).unwrap();
            let blocked = ["--conf", conf_arg, "--onlynet", "onion", "regtest"];
            let error = parse_options(&blocked).unwrap_err();
            assert_eq!(
                error,
                super::ParseError::Config(elo::config::ConfigError {
                    path: conf.clone(),
                    line: Some(2),
                    kind: elo::config::ConfigErrorKind::Setting(
                        elo::config::SettingError::PeerNetworkDisabled {
                            setting: key,
                            peer: String::from("127.0.0.1:18444"),
                            onlynet: elo::config::ErrorStyle::Cli,
                        }
                    ),
                })
            );
            assert_eq!(
                error.to_string(),
                format!(
                    "{conf_arg}:2: peer '127.0.0.1:18444' for '{key}' is disallowed by '--onlynet'"
                )
            );

            std::fs::write(&conf, format!("[regtest]\n{key} = [\"{tor_host}\"]\n")).unwrap();
            let error = parse_options(&["--conf", conf_arg, "regtest"]).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!(
                    "{conf_arg}:2: onion peer '{tor_host}:18444' for '{key}' requires 'proxy' or 'onion'"
                )
            );
            let proxied = ["--conf", conf_arg, "--onion", "127.0.0.1:9050", "regtest"];
            assert!(parse_options(&proxied).is_ok());

            let overridden = [
                "--conf",
                conf_arg,
                "--connect",
                "127.0.0.1:18444",
                "regtest",
            ];
            assert!(parse_options(&overridden).is_ok());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn config_onlynet_errors_name_the_setting_that_blocks() {
        let dir = temp_dir("config-onlynet-routing");
        let conf = dir.join("elo.toml");
        let conf_arg = conf.to_str().unwrap();

        std::fs::write(&conf, "\n[main]\nonlynet = [\"onion\"]\n").unwrap();
        let error = parse_options(&["--conf", conf_arg, "mainnet"]).unwrap_err();
        assert_eq!(
            error,
            super::ParseError::Config(elo::config::ConfigError {
                path: conf.clone(),
                line: Some(3),
                kind: elo::config::ConfigErrorKind::Setting(
                    elo::config::SettingError::NoReachableNetwork
                ),
            })
        );
        assert_eq!(
            parse_options(&["--conf", conf_arg, "--onlynet", "onion", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::NoReachableNetwork
            ))
        );
        for flag in ["--proxy", "--onion"] {
            let proxied = ["--conf", conf_arg, flag, "localhost:9050", "mainnet"];
            assert!(parse_options(&proxied).is_ok());
        }

        let blocked = ["--conf", conf_arg, "--peer", "127.0.0.1", "mainnet"];
        assert_eq!(
            parse_options(&blocked).unwrap_err().to_string(),
            "peer '127.0.0.1:8333' for '--peer' is disallowed by 'onlynet'"
        );

        std::fs::write(&conf, "onlynet = [\"onion\"]\npeer = [\"127.0.0.1\"]\n").unwrap();
        assert_eq!(
            parse_options(&["--conf", conf_arg, "mainnet"])
                .unwrap_err()
                .to_string(),
            format!("{conf_arg}:2: peer '127.0.0.1:8333' for 'peer' is disallowed by 'onlynet'")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn config_peer_validation_errors() {
        let dir = temp_dir("peer-errors");
        let conf_path = dir.join("elo.toml");
        let conf_str = conf_path.to_str().unwrap();

        use elo::config::ConfigErrorKind;
        let config_error = |line, kind| {
            Err(super::ParseError::Config(elo::config::ConfigError {
                path: conf_path.clone(),
                line: Some(line),
                kind,
            }))
        };
        let nine_peers = (1..=9)
            .map(|i| format!("\"127.0.0.{i}:18444\""))
            .collect::<Vec<_>>()
            .join(", ");
        for key in ["peer", "connect"] {
            std::fs::write(&conf_path, format!("{key} = [{nine_peers}]\n")).unwrap();
            assert_eq!(
                parse_result(&["--conf", conf_str, "regtest"]),
                config_error(
                    1,
                    ConfigErrorKind::Setting(elo::config::SettingError::TooManyPeers(key))
                )
            );
        }

        std::fs::write(&conf_path, "peer = [\"127.0.0.1:0\"]\n").unwrap();
        for args in [
            &["--conf", conf_str, "regtest"][..],
            &["--conf", conf_str, "regtest", "--connect", "127.0.0.1"],
        ] {
            assert_eq!(
                parse_result(args),
                config_error(
                    1,
                    ConfigErrorKind::Setting(elo::config::SettingError::InvalidPeer {
                        setting: "peer",
                        value: "127.0.0.1:0".to_owned(),
                    })
                )
            );
        }

        std::fs::write(
            &conf_path,
            "connect = [\"127.0.0.1:18444\",\n \"127.0.0.1\"]\n",
        )
        .unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "regtest"]),
            config_error(
                2,
                ConfigErrorKind::Setting(elo::config::SettingError::DuplicatePeer {
                    setting: "connect",
                    value: "127.0.0.1".to_owned(),
                })
            )
        );
        let options =
            parse_options(&["--conf", conf_str, "regtest", "--peer", "localhost"]).unwrap();
        assert!(!options.peers.is_connect_only());
        assert_eq!(options.peers.targets().len(), 1);

        std::fs::write(&conf_path, "connect = []\n").unwrap();
        let cleared_mainnet = parse_options(&["--conf", conf_str, "mainnet"]).unwrap();
        assert_eq!(
            cleared_mainnet.peers,
            elo::node::PeerMode::Automatic {
                manual_peers: Vec::new(),
            }
        );
        assert!(matches!(
            parse_result(&["--conf", conf_str, "regtest"]),
            Err(super::ParseError::Config(elo::config::ConfigError {
                line: Some(1),
                kind: elo::config::ConfigErrorKind::Setting(
                    elo::config::SettingError::StandaloneRequiresRpc
                ),
                ..
            }))
        ));
        let cleared_regtest = parse_options(&["--conf", conf_str, "--listen", "regtest"]).unwrap();
        assert!(cleared_regtest.peers.is_standalone());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    const CUSTOM_CHALLENGE: &str =
        "512102f7561d208dd9ae99bf497273e16f389bdbd6c4742ddb8e6b216e64fa2928ad8f51ae";
    const DEFAULT_CHALLENGE: &str = "512103ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430210359ef5021964fe22d6f8e05b2463c9540ce96883fe3b278760f048f5189f2e6c452ae";

    #[test]
    fn signet_flags_select_the_network_seeds_and_directories() {
        let options = parse_options(&[
            "signet",
            "--datadir",
            "/tmp/elo-custom",
            "--rpc",
            "38332",
            "--signetchallenge",
            CUSTOM_CHALLENGE,
            "--signetseednode=45.79.52.207",
            "--signetseednode",
            "seed.example.org:39000",
        ])
        .unwrap();
        assert_eq!(options.network.dir_name(), "signet_a5df2dcb");
        let directory = std::path::Path::new("/tmp/elo-custom/signet_a5df2dcb");
        assert_eq!(
            options.rpc.as_ref().unwrap().auth.cookie().unwrap(),
            directory.join(".cookie")
        );
        assert_eq!(super::network_dir(&options).as_deref(), Some(directory));
        assert_eq!(super::anchors_dir(&options).as_deref(), Some(directory));
        let seeds: Vec<String> = options
            .signet_seed_nodes
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(seeds, ["45.79.52.207:38333", "seed.example.org:39000"]);

        let default = parse_options(&["signet", "--signetchallenge", DEFAULT_CHALLENGE]).unwrap();
        assert_eq!(default.network, elo::chainparams::Network::Signet);
        assert_eq!(default, parse_options(&["signet"]).unwrap());
    }

    #[test]
    fn signet_flags_with_bad_values_or_another_network_are_usage_errors() {
        use elo::chainparams::SignetChallengeError;

        for network in ["mainnet", "testnet4", "regtest"] {
            for (flag, setting, value) in [
                ("--signetchallenge", "signetchallenge", CUSTOM_CHALLENGE),
                ("--signetseednode", "signetseednode", "45.79.52.207"),
            ] {
                let error = parse_result(&[network, flag, value]).unwrap_err();
                assert_eq!(
                    error,
                    super::ParseError::Setting(elo::config::SettingError::SignetOnly(setting))
                );
                assert_eq!(
                    error.to_string(),
                    format!("'{flag}' applies only to signet")
                );
            }
        }
        for (args, error) in [
            (
                &["--signetchallenge", "xx"][..],
                super::ParseError::Setting(elo::config::SettingError::InvalidSignetChallenge(
                    SignetChallengeError::Hex,
                )),
            ),
            (
                &["--signetchallenge="],
                super::ParseError::Setting(elo::config::SettingError::InvalidSignetChallenge(
                    SignetChallengeError::Empty,
                )),
            ),
            (
                &["--signetchallenge", "51", "--signetchallenge", "51"],
                super::ParseError::DuplicateFlag("--signetchallenge"),
            ),
            (
                &["--signetseednode", "10.0.0.1"],
                super::ParseError::Setting(elo::config::SettingError::InvalidSeedNode(
                    "10.0.0.1".to_owned(),
                )),
            ),
            (
                &[
                    "--signetseednode",
                    "45.79.52.207",
                    "--signetseednode",
                    "45.79.52.207:38333",
                ],
                super::ParseError::Setting(elo::config::SettingError::DuplicatePeer {
                    setting: "signetseednode",
                    value: "45.79.52.207:38333".to_owned(),
                }),
            ),
            (
                &[
                    "--signetseednode",
                    "seed.example.org",
                    "--proxy",
                    "127.0.0.1:9050",
                ],
                super::ParseError::Setting(elo::config::SettingError::SeedNodeNeedsDns(
                    "seed.example.org:38333".to_owned(),
                )),
            ),
            (
                &["--signetseednode", "45.79.52.207", "--onlynet", "ipv6"],
                super::ParseError::Setting(elo::config::SettingError::PeerNetworkDisabled {
                    setting: "signetseednode",
                    peer: "45.79.52.207:38333".to_owned(),
                    onlynet: elo::config::ErrorStyle::Cli,
                }),
            ),
        ] {
            let args = [&["signet"], args].concat();
            assert_eq!(parse_result(&args), Err(error), "{args:?}");
        }
        let with_address = [
            "signet",
            "--signetseednode",
            "45.79.52.207",
            "--proxy",
            "127.0.0.1:9050",
        ];
        assert!(parse_options(&with_address).is_ok());
        let unused = [
            "signet",
            "--signetseednode",
            "seed.example.org",
            "--proxy",
            "127.0.0.1:9050",
            "--connect",
            "127.0.0.1",
        ];
        assert!(parse_options(&unused).is_ok());

        let eight: Vec<String> = (1..=8)
            .map(|n| format!("--signetseednode=45.79.52.{n}"))
            .collect();
        let mut args: Vec<&str> = eight.iter().map(String::as_str).collect();
        args.push("signet");
        assert_eq!(parse_options(&args).unwrap().signet_seed_nodes.len(), 8);
        args.push("--signetseednode=45.79.52.9");
        assert_eq!(
            parse_result(&args),
            Err(super::ParseError::Setting(
                elo::config::SettingError::TooManySeedNodes
            ))
        );
    }

    #[test]
    fn signet_config_yields_to_flags_and_fails_on_another_network() {
        let dir = temp_dir("signet-config");
        let path = dir.join("elo.toml");
        std::fs::write(
            &path,
            format!("signetchallenge = '{CUSTOM_CHALLENGE}'\nsignetseednode = ['45.79.52.207']\n"),
        )
        .unwrap();
        let conf = path.to_str().unwrap();
        let from_config = parse_options(&["--conf", conf, "signet"]).unwrap();
        assert_eq!(from_config.network.dir_name(), "signet_a5df2dcb");
        assert_eq!(from_config.signet_seed_nodes.len(), 1);
        let from_flags = parse_options(&[
            "--conf",
            conf,
            "signet",
            "--signetchallenge",
            DEFAULT_CHALLENGE,
            "--signetseednode",
            "45.79.52.208",
        ])
        .unwrap();
        assert_eq!(from_flags.network, elo::chainparams::Network::Signet);
        assert_eq!(
            from_flags.signet_seed_nodes[0].to_string(),
            "45.79.52.208:38333"
        );
        for (network, args) in [("mainnet", &[][..]), ("regtest", &["--peer", "127.0.0.1"])] {
            let args = [&["--conf", conf, network], args].concat();
            assert_eq!(
                parse_result(&args),
                Err(super::ParseError::Config(elo::config::ConfigError {
                    path: path.clone(),
                    line: Some(1),
                    kind: elo::config::ConfigErrorKind::Setting(
                        elo::config::SettingError::SignetOnly("signetchallenge")
                    ),
                }))
            );
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_custom_signet_without_a_first_peer_gives_a_bootstrap_warning() {
        let warning = |args: &[&str]| {
            let options =
                parse_options(&[&["signet", "--signetchallenge", CUSTOM_CHALLENGE], args].concat())
                    .unwrap();
            super::bootstrap_warning(
                options.network,
                &options.signet_seed_nodes,
                &options.peers,
                options.proxy,
                &[],
                0,
            )
        };
        assert_eq!(
            warning(&[]),
            Some(elo::logging::BootstrapWarning::CustomSignet)
        );
        assert_eq!(warning(&["--signetseednode", "45.79.52.207"]), None);
        assert_eq!(warning(&["--peer", "127.0.0.1"]), None);
        assert_eq!(warning(&["--connect", "127.0.0.1"]), None);
    }

    #[test]
    fn electrumindex_cli_flags_and_dependencies_are_enforced() {
        let ok = parse_options(&[
            "mainnet",
            "--datadir",
            "/tmp/elo-electrum-test",
            "--txindex",
            "--electrumindex",
        ])
        .unwrap();
        let ok_storage = ok.storage.as_ref().unwrap();
        assert!(ok_storage.txindex);
        assert!(ok_storage.electrumindex);

        let disabled = parse_options(&[
            "mainnet",
            "--datadir",
            "/tmp/elo-electrum-test",
            "--txindex",
            "--no-electrumindex",
        ])
        .unwrap();
        let disabled_storage = disabled.storage.as_ref().unwrap();
        assert!(disabled_storage.txindex);
        assert!(!disabled_storage.electrumindex);

        assert_eq!(
            parse_result(&[
                "mainnet",
                "--datadir",
                "/tmp/elo-electrum-test",
                "--txindex",
                "--electrumindex",
                "--no-electrumindex",
            ]),
            Err(super::ParseError::ConflictingFlags(
                "--electrumindex",
                "--no-electrumindex"
            ))
        );

        assert_eq!(
            parse_result(&["mainnet", "--txindex", "--electrumindex"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresDatadir("txindex")
            ))
        );
        assert_eq!(
            parse_result(&["mainnet", "--electrumindex"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresDatadir("electrumindex")
            ))
        );
        assert_eq!(
            parse_result(&[
                "mainnet",
                "--datadir",
                "/tmp/elo-electrum-test",
                "--electrumindex",
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresTxindex("electrumindex")
            ))
        );

        let with_server = parse_options(&[
            "mainnet",
            "--datadir",
            "/tmp/elo-electrum-test",
            "--txindex",
            "--electrumindex",
            "--electrum",
            "50001",
        ])
        .unwrap();
        assert_eq!(
            with_server.electrum,
            Some("127.0.0.1:50001".parse().unwrap())
        );

        let with_localhost = parse_options(&[
            "mainnet",
            "--datadir",
            "/tmp/elo-electrum-test",
            "--txindex",
            "--electrumindex",
            "--electrum=localhost:50002",
        ])
        .unwrap();
        assert_eq!(
            with_localhost.electrum,
            Some("127.0.0.1:50002".parse().unwrap())
        );

        assert_eq!(
            parse_result(&["mainnet", "--electrum", "50001"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresElectrumindex("electrum")
            ))
        );
        assert_eq!(
            parse_result(&[
                "mainnet",
                "--datadir",
                "/tmp/elo-electrum-test",
                "--txindex",
                "--electrum",
                "50001",
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresElectrumindex("electrum")
            ))
        );
        assert_eq!(
            parse_result(&[
                "mainnet",
                "--datadir",
                "/tmp/elo-electrum-test",
                "--txindex",
                "--electrumindex",
                "--electrum",
                "50001",
                "--electrum",
                "50002",
            ]),
            Err(super::ParseError::DuplicateFlag("--electrum"))
        );

        let no_electrum_alone = parse_options(&["mainnet", "--no-electrum"]).unwrap();
        assert_eq!(no_electrum_alone.electrum, None);

        assert_eq!(
            parse_result(&["mainnet", "--no-electrum", "--no-electrum"]),
            Err(super::ParseError::DuplicateFlag("--no-electrum"))
        );
        assert_eq!(
            parse_result(&["mainnet", "--no-electrum=true"]),
            Err(super::ParseError::UnexpectedValue("--no-electrum"))
        );
        assert_eq!(
            parse_result(&["mainnet", "--no-electrum="]),
            Err(super::ParseError::UnexpectedValue("--no-electrum"))
        );
        assert_eq!(
            parse_result(&["mainnet", "--electrum", "50001", "--no-electrum"]),
            Err(super::ParseError::ConflictingFlags(
                "--electrum",
                "--no-electrum"
            ))
        );
        assert_eq!(
            parse_result(&["mainnet", "--no-electrum", "--electrum", "50001"]),
            Err(super::ParseError::ConflictingFlags(
                "--electrum",
                "--no-electrum"
            ))
        );
        assert_eq!(
            parse_result(&["mainnet", "--no-electrum", "--electrum"]),
            Err(super::ParseError::ConflictingFlags(
                "--electrum",
                "--no-electrum"
            ))
        );
        assert_eq!(
            parse_result(&["mainnet", "--electrum", "--no-electrum"]),
            Err(super::ParseError::MissingValue("--electrum"))
        );
        assert_eq!(
            parse_result(&["mainnet", "--electrum", "50001", "--no-electrum=true"]),
            Err(super::ParseError::UnexpectedValue("--no-electrum"))
        );

        let dir = temp_dir("electrum-cli");
        let conf_path = dir.join("elo.toml");
        std::fs::write(
            &conf_path,
            "datadir = '/tmp/elo-electrum-test'\ntxindex = true\nelectrumindex = true\nelectrum = 50001\n",
        )
        .unwrap();
        let conf = conf_path.to_str().unwrap();

        let from_config = parse_options(&["--conf", conf, "mainnet"]).unwrap();
        assert_eq!(
            from_config.electrum,
            Some("127.0.0.1:50001".parse().unwrap())
        );

        let overridden_by_cli =
            parse_options(&["--conf", conf, "--electrum", "50002", "mainnet"]).unwrap();
        assert_eq!(
            overridden_by_cli.electrum,
            Some("127.0.0.1:50002".parse().unwrap())
        );

        let disabled_with_no_index = parse_options(&[
            "--conf",
            conf,
            "--no-electrumindex",
            "--no-electrum",
            "mainnet",
        ])
        .unwrap();
        assert_eq!(disabled_with_no_index.electrum, None);
        assert!(
            !disabled_with_no_index
                .storage
                .as_ref()
                .unwrap()
                .electrumindex
        );

        let disabled_with_prune = parse_options(&[
            "--conf",
            conf,
            "--no-txindex",
            "--no-electrumindex",
            "--prune",
            "550",
            "--no-electrum",
            "mainnet",
        ])
        .unwrap();
        assert_eq!(disabled_with_prune.electrum, None);
        assert!(
            disabled_with_prune
                .storage
                .as_ref()
                .unwrap()
                .prune
                .is_enabled()
        );

        let section_disabled_path = dir.join("section-disabled.toml");
        std::fs::write(
            &section_disabled_path,
            "electrum = 50001\n\n[main]\nno-electrum = true\n",
        )
        .unwrap();
        let section_disabled = section_disabled_path.to_str().unwrap();

        let cleared_by_section = parse_options(&["--conf", section_disabled, "mainnet"]).unwrap();
        assert_eq!(cleared_by_section.electrum, None);

        let reenabled_by_cli = parse_options(&[
            "--conf",
            section_disabled,
            "--datadir",
            "/tmp/elo-electrum-test",
            "--txindex",
            "--electrumindex",
            "--electrum",
            "50002",
            "mainnet",
        ])
        .unwrap();
        assert_eq!(
            reenabled_by_cli.electrum,
            Some("127.0.0.1:50002".parse().unwrap())
        );

        assert_eq!(
            parse_result(&["--conf", section_disabled, "--electrum", "50002", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresElectrumindex("electrum")
            ))
        );
        assert_eq!(
            parse_result(&["--conf", section_disabled, "testnet4"]),
            Err(super::ParseError::Config(elo::config::ConfigError {
                path: section_disabled_path.clone(),
                line: Some(1),
                kind: elo::config::ConfigErrorKind::Setting(
                    elo::config::SettingError::RequiresElectrumindex("electrum")
                ),
            }))
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn zmq_flags_parse_and_override_config() {
        let parsed = parse_options(&[
            "--zmqpubrawblock",
            "28332",
            "--zmqpubhashblock=localhost:28333",
            "--zmqpubrawtx",
            "28334",
            "--zmqpubhashtx=localhost:28335",
            "--zmqpubsequence=localhost:28336",
            "mainnet",
        ])
        .unwrap();
        let tcp = |address: &str| elo::zmq::EndpointAddress::Tcp(address.parse().unwrap());
        assert_eq!(parsed.zmqpubrawblock, vec![tcp("127.0.0.1:28332")]);
        assert_eq!(parsed.zmqpubhashblock, vec![tcp("127.0.0.1:28333")]);
        assert_eq!(parsed.zmqpubrawtx, vec![tcp("127.0.0.1:28334")]);
        assert_eq!(parsed.zmqpubhashtx, vec![tcp("127.0.0.1:28335")]);
        assert_eq!(parsed.zmqpubsequence, vec![tcp("127.0.0.1:28336")]);

        for flag in [
            "--zmqpubrawblock",
            "--zmqpubhashblock",
            "--zmqpubrawtx",
            "--zmqpubhashtx",
            "--zmqpubsequence",
        ] {
            let repeated = parse_options(&[flag, "28332", flag, "28334", "mainnet"]).unwrap();
            let actual = match flag {
                "--zmqpubrawblock" => &repeated.zmqpubrawblock,
                "--zmqpubhashblock" => &repeated.zmqpubhashblock,
                "--zmqpubrawtx" => &repeated.zmqpubrawtx,
                "--zmqpubhashtx" => &repeated.zmqpubhashtx,
                "--zmqpubsequence" => &repeated.zmqpubsequence,
                _ => unreachable!(),
            };
            assert_eq!(
                actual.as_slice(),
                [tcp("127.0.0.1:28332"), tcp("127.0.0.1:28334")].as_slice()
            );
        }

        let dir = temp_dir("zmq-config");
        let path = dir.join("elo.toml");
        std::fs::write(
            &path,
            "zmqpubrawblock = 28332\nzmqpubhashblock = '127.0.0.1:28333'\nzmqpubrawtx = 28334\nzmqpubhashtx = '127.0.0.1:28335'\nzmqpubsequence = 28336\n",
        )
        .unwrap();
        let conf = path.to_str().unwrap();
        let from_config = parse_options(&["--conf", conf, "mainnet"]).unwrap();
        assert_eq!(from_config.zmqpubrawblock, vec![tcp("127.0.0.1:28332")]);
        assert_eq!(from_config.zmqpubhashblock, vec![tcp("127.0.0.1:28333")]);
        assert_eq!(from_config.zmqpubrawtx, vec![tcp("127.0.0.1:28334")]);
        assert_eq!(from_config.zmqpubhashtx, vec![tcp("127.0.0.1:28335")]);
        assert_eq!(from_config.zmqpubsequence, vec![tcp("127.0.0.1:28336")]);

        let overridden = parse_options(&[
            "--conf",
            conf,
            "--zmqpubrawblock",
            "[::1]:29332",
            "--zmqpubrawtx",
            "[::1]:29334",
            "--zmqpubsequence",
            "[::1]:29336",
            "mainnet",
        ])
        .unwrap();
        assert_eq!(overridden.zmqpubrawblock, vec![tcp("[::1]:29332")]);
        assert_eq!(overridden.zmqpubhashblock, vec![tcp("127.0.0.1:28333")]);
        assert_eq!(overridden.zmqpubrawtx, vec![tcp("[::1]:29334")]);
        assert_eq!(overridden.zmqpubhashtx, vec![tcp("127.0.0.1:28335")]);
        assert_eq!(overridden.zmqpubsequence, vec![tcp("[::1]:29336")]);

        let cleared = parse_options(&[
            "--conf",
            conf,
            "--no-zmqpubrawblock",
            "--no-zmqpubhashblock",
            "--no-zmqpubrawtx",
            "--no-zmqpubhashtx",
            "--no-zmqpubsequence",
            "mainnet",
        ])
        .unwrap();
        assert!(cleared.zmqpubrawblock.is_empty());
        assert!(cleared.zmqpubhashblock.is_empty());
        assert!(cleared.zmqpubrawtx.is_empty());
        assert!(cleared.zmqpubhashtx.is_empty());
        assert!(cleared.zmqpubsequence.is_empty());

        let disabled_conf = dir.join("disabled.toml");
        std::fs::write(
            &disabled_conf,
            "zmqpubrawblock = 28332\n[main]\nno-zmqpubrawblock = true\n",
        )
        .unwrap();
        let disabled_conf_str = disabled_conf.to_str().unwrap();
        let cleared_by_section = parse_options(&["--conf", disabled_conf_str, "mainnet"]).unwrap();
        assert!(cleared_by_section.zmqpubrawblock.is_empty());
        let reenabled_by_cli = parse_options(&[
            "--conf",
            disabled_conf_str,
            "--zmqpubrawblock",
            "tcp://127.0.0.1:29332",
            "mainnet",
        ])
        .unwrap();
        assert_eq!(
            reenabled_by_cli.zmqpubrawblock,
            vec![tcp("127.0.0.1:29332")]
        );

        let tcp_shared = parse_options(&[
            "--zmqpubrawblock",
            "tcp://[::1]:28332",
            "--zmqpubhashblock=[::1]:28332",
            "--zmqpubrawtx",
            "tcp://[::1]:28332",
            "--zmqpubhashtx=[::1]:28332",
            "--zmqpubsequence=tcp://[::1]:28332",
            "mainnet",
        ])
        .unwrap();
        assert_eq!(tcp_shared.zmqpubrawblock, vec![tcp("[::1]:28332")]);
        assert_eq!(tcp_shared.zmqpubrawblock, tcp_shared.zmqpubhashblock);
        assert_eq!(tcp_shared.zmqpubrawblock, tcp_shared.zmqpubrawtx);
        assert_eq!(tcp_shared.zmqpubrawblock, tcp_shared.zmqpubhashtx);
        assert_eq!(tcp_shared.zmqpubrawblock, tcp_shared.zmqpubsequence);

        let tcp_local = parse_options(&[
            "--zmqpubrawblock",
            "tcp://127.0.0.1:28332",
            "--zmqpubhashblock",
            "tcp://localhost:28333",
            "--zmqpubrawtx",
            "tcp://127.0.0.1:28334",
            "--zmqpubhashtx",
            "tcp://localhost:28335",
            "--zmqpubsequence",
            "tcp://localhost:28336",
            "mainnet",
        ])
        .unwrap();
        assert_eq!(tcp_local.zmqpubrawblock, vec![tcp("127.0.0.1:28332")]);
        assert_eq!(tcp_local.zmqpubhashblock, vec![tcp("127.0.0.1:28333")]);
        assert_eq!(tcp_local.zmqpubrawtx, vec![tcp("127.0.0.1:28334")]);
        assert_eq!(tcp_local.zmqpubhashtx, vec![tcp("127.0.0.1:28335")]);
        assert_eq!(tcp_local.zmqpubsequence, vec![tcp("127.0.0.1:28336")]);

        for (flag, neg_flag) in [
            ("--zmqpubrawblock", "--no-zmqpubrawblock"),
            ("--zmqpubhashblock", "--no-zmqpubhashblock"),
            ("--zmqpubrawtx", "--no-zmqpubrawtx"),
            ("--zmqpubhashtx", "--no-zmqpubhashtx"),
            ("--zmqpubsequence", "--no-zmqpubsequence"),
        ] {
            assert_eq!(
                parse_result(&[neg_flag, neg_flag, "mainnet"]),
                Err(super::ParseError::DuplicateFlag(neg_flag))
            );
            assert_eq!(
                parse_result(&[&format!("{neg_flag}=true"), "mainnet"]),
                Err(super::ParseError::UnexpectedValue(neg_flag))
            );
            assert_eq!(
                parse_result(&[&format!("{neg_flag}="), "mainnet"]),
                Err(super::ParseError::UnexpectedValue(neg_flag))
            );
            assert_eq!(
                parse_result(&[flag, "28332", neg_flag, "mainnet"]),
                Err(super::ParseError::ConflictingFlags(flag, neg_flag))
            );
            assert_eq!(
                parse_result(&[neg_flag, flag, "28332", "mainnet"]),
                Err(super::ParseError::ConflictingFlags(flag, neg_flag))
            );
        }
        for bad in [
            "tcp://28332",
            "tcp://",
            "tcp://:28332",
            "tcp://tcp://127.0.0.1:28332",
            "TCP://127.0.0.1:28332",
            "tcp://127.0.0.1",
            "tcp://*:28332",
            "tcp://127.0.0.1:28332/",
            "inproc://elo",
        ] {
            assert_eq!(
                parse_result(&["--zmqpubrawblock", bad, "mainnet"]),
                Err(super::ParseError::Setting(
                    elo::config::SettingError::InvalidZmqAddress {
                        setting: "zmqpubrawblock",
                        value: bad.to_owned(),
                    }
                )),
                "{bad}"
            );
        }
        for (flag, setting, value) in [
            ("--metrics", "metrics", "tcp://127.0.0.1:9090"),
            ("--rpc", "rpc", "tcp://127.0.0.1:8332"),
            ("--electrum", "electrum", "tcp://127.0.0.1:50001"),
        ] {
            assert_eq!(
                parse_result(&[flag, value, "mainnet"]),
                Err(super::ParseError::Setting(
                    elo::config::SettingError::InvalidAddress {
                        setting,
                        value: value.to_owned(),
                    }
                )),
                "{flag}"
            );
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn zmq_ipc_repeatable_endpoints_and_hwm_cli() {
        let tcp = |address: &str| elo::zmq::EndpointAddress::Tcp(address.parse().unwrap());
        let ipc =
            |path: &str| elo::zmq::EndpointAddress::Ipc(elo::zmq::IpcPath::new(path).unwrap());

        let parsed = parse_options(&[
            "--zmqpubrawblock",
            "tcp://127.0.0.1:28332",
            "--zmqpubrawblock",
            "ipc:///tmp/elo-a.sock",
            "--zmqpubrawblock=unix:/tmp/elo-b.sock",
            "--zmqpubrawblockhwm",
            "2500",
            "--zmqpubhashblockhwm=1",
            "--zmqpubrawtxhwm",
            "100000",
            "--zmqpubhashtxhwm=500",
            "--zmqpubsequencehwm",
            "750",
            "mainnet",
        ])
        .unwrap();
        assert_eq!(
            parsed.zmqpubrawblock,
            vec![
                tcp("127.0.0.1:28332"),
                ipc("/tmp/elo-a.sock"),
                ipc("/tmp/elo-b.sock"),
            ]
        );
        assert_eq!(parsed.zmq_hwm.rawblock.get(), 2500);
        assert_eq!(parsed.zmq_hwm.hashblock.get(), 1);
        assert_eq!(parsed.zmq_hwm.rawtx.get(), 100_000);
        assert_eq!(parsed.zmq_hwm.hashtx.get(), 500);
        assert_eq!(parsed.zmq_hwm.sequence.get(), 750);

        let defaults = parse_options(&["mainnet"]).unwrap();
        assert_eq!(defaults.zmq_hwm, elo::zmq::TopicHwm::default());

        let dir = temp_dir("zmq-ipc-hwm-cli");
        let conf_path = dir.join("elo.toml");
        std::fs::write(
            &conf_path,
            concat!(
                "zmqpubrawblock = ['127.0.0.1:28332', 'ipc:///tmp/from-conf.sock']\n",
                "zmqpubrawblockhwm = 42\n",
                "zmqpubhashblockhwm = 99\n",
            ),
        )
        .unwrap();
        let conf = conf_path.to_str().unwrap();

        let inherited = parse_options(&["--conf", conf, "mainnet"]).unwrap();
        assert_eq!(
            inherited.zmqpubrawblock,
            vec![tcp("127.0.0.1:28332"), ipc("/tmp/from-conf.sock")]
        );
        assert_eq!(inherited.zmq_hwm.rawblock.get(), 42);
        assert_eq!(inherited.zmq_hwm.hashblock.get(), 99);
        assert_eq!(inherited.zmq_hwm.rawtx, elo::zmq::HighWaterMark::DEFAULT);

        let overridden = parse_options(&[
            "--conf",
            conf,
            "--zmqpubrawblock",
            "unix:/tmp/cli-only.sock",
            "--zmqpubrawblockhwm",
            "333",
            "mainnet",
        ])
        .unwrap();
        assert_eq!(overridden.zmqpubrawblock, vec![ipc("/tmp/cli-only.sock")]);
        assert_eq!(overridden.zmq_hwm.rawblock.get(), 333);
        assert_eq!(overridden.zmq_hwm.hashblock.get(), 99);

        let cleared = parse_options(&["--conf", conf, "--no-zmqpubrawblock", "mainnet"]).unwrap();
        assert!(cleared.zmqpubrawblock.is_empty());

        assert_eq!(
            parse_result(&[
                "--zmqpubrawblock",
                "ipc:///tmp/a.sock",
                "--no-zmqpubrawblock",
                "mainnet"
            ]),
            Err(super::ParseError::ConflictingFlags(
                "--zmqpubrawblock",
                "--no-zmqpubrawblock"
            ))
        );

        let mut too_many_args = Vec::new();
        for i in 0..=elo::zmq::ENDPOINTS_PER_TOPIC_MAX {
            too_many_args.push("--zmqpubrawblock".to_owned());
            too_many_args.push(format!("127.0.0.1:{}", 28500 + i));
        }
        too_many_args.push("mainnet".to_owned());
        let too_many_refs: Vec<&str> = too_many_args.iter().map(String::as_str).collect();
        assert_eq!(
            parse_result(&too_many_refs),
            Err(super::ParseError::Setting(
                elo::config::SettingError::TooManyZmqEndpoints("zmqpubrawblock")
            ))
        );

        for (flag, setting) in [
            ("--zmqpubrawblockhwm", "zmqpubrawblockhwm"),
            ("--zmqpubhashblockhwm", "zmqpubhashblockhwm"),
            ("--zmqpubrawtxhwm", "zmqpubrawtxhwm"),
            ("--zmqpubhashtxhwm", "zmqpubhashtxhwm"),
            ("--zmqpubsequencehwm", "zmqpubsequencehwm"),
        ] {
            for bad in ["0", "100001", "abc", "-5"] {
                assert_eq!(
                    parse_result(&[flag, bad, "mainnet"]),
                    Err(super::ParseError::Setting(
                        elo::config::SettingError::InvalidZmqHwm {
                            setting,
                            value: bad.to_owned(),
                        }
                    )),
                    "{flag} {bad}"
                );
            }
            assert_eq!(
                parse_result(&[flag, "10", flag, "20", "mainnet"]),
                Err(super::ParseError::DuplicateFlag(flag))
            );
        }

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn signet_seed_inheritance_is_scoped_to_challenge_and_reset_flags_work() {
        let dir = temp_dir("signet-scope-and-reset");
        let custom_conf = dir.join("custom.toml");
        std::fs::write(
            &custom_conf,
            format!(
                "[signet]\nsignetchallenge = '{CUSTOM_CHALLENGE}'\nsignetseednode = ['45.79.52.207']\n"
            ),
        )
        .unwrap();
        let custom_conf_str = custom_conf.to_str().unwrap();

        let switched_custom = parse_options(&[
            "--conf",
            custom_conf_str,
            "signet",
            "--signetchallenge",
            "51",
        ])
        .unwrap();
        assert_ne!(switched_custom.network, elo::chainparams::Network::Signet);
        assert_ne!(switched_custom.network.dir_name(), "signet_a5df2dcb");
        assert!(switched_custom.signet_seed_nodes.is_empty());
        assert_eq!(
            super::bootstrap_warning(
                switched_custom.network,
                &switched_custom.signet_seed_nodes,
                &switched_custom.peers,
                switched_custom.proxy,
                &[],
                0,
            ),
            Some(elo::logging::BootstrapWarning::CustomSignet)
        );

        let same_custom = parse_options(&[
            "--conf",
            custom_conf_str,
            "signet",
            "--signetchallenge",
            CUSTOM_CHALLENGE,
        ])
        .unwrap();
        assert_eq!(same_custom.network.dir_name(), "signet_a5df2dcb");
        assert_eq!(same_custom.signet_seed_nodes.len(), 1);
        assert_eq!(
            same_custom.signet_seed_nodes[0].to_string(),
            "45.79.52.207:38333"
        );

        let via_no_challenge =
            parse_options(&["--conf", custom_conf_str, "signet", "--no-signetchallenge"]).unwrap();
        assert_eq!(via_no_challenge.network, elo::chainparams::Network::Signet);
        assert!(via_no_challenge.signet_seed_nodes.is_empty());
        assert_eq!(
            super::bootstrap_warning(
                via_no_challenge.network,
                &via_no_challenge.signet_seed_nodes,
                &via_no_challenge.peers,
                via_no_challenge.proxy,
                &[],
                0,
            ),
            None
        );

        let via_default_challenge = parse_options(&[
            "--conf",
            custom_conf_str,
            "signet",
            "--signetchallenge",
            DEFAULT_CHALLENGE,
        ])
        .unwrap();
        assert_eq!(
            via_default_challenge.network,
            elo::chainparams::Network::Signet
        );
        assert!(via_default_challenge.signet_seed_nodes.is_empty());

        let reset_with_cli_seed = parse_options(&[
            "--conf",
            custom_conf_str,
            "signet",
            "--no-signetchallenge",
            "--signetseednode",
            "45.79.52.208",
        ])
        .unwrap();
        assert_eq!(
            reset_with_cli_seed.network,
            elo::chainparams::Network::Signet
        );
        assert_eq!(reset_with_cli_seed.signet_seed_nodes.len(), 1);
        assert_eq!(
            reset_with_cli_seed.signet_seed_nodes[0].to_string(),
            "45.79.52.208:38333"
        );

        let cleared_seeds =
            parse_options(&["--conf", custom_conf_str, "signet", "--no-signetseednode"]).unwrap();
        assert_eq!(cleared_seeds.network.dir_name(), "signet_a5df2dcb");
        assert!(cleared_seeds.signet_seed_nodes.is_empty());
        assert_eq!(
            super::bootstrap_warning(
                cleared_seeds.network,
                &cleared_seeds.signet_seed_nodes,
                &cleared_seeds.peers,
                cleared_seeds.proxy,
                &[],
                0,
            ),
            Some(elo::logging::BootstrapWarning::CustomSignet)
        );

        let global_conf = dir.join("global.toml");
        std::fs::write(
            &global_conf,
            "[signet]\nsignetseednode = ['45.79.52.207']\n",
        )
        .unwrap();
        let global_conf_str = global_conf.to_str().unwrap();

        let global_same_default = parse_options(&[
            "--conf",
            global_conf_str,
            "signet",
            "--signetchallenge",
            DEFAULT_CHALLENGE,
        ])
        .unwrap();
        assert_eq!(
            global_same_default.network,
            elo::chainparams::Network::Signet
        );
        assert_eq!(global_same_default.signet_seed_nodes.len(), 1);

        let global_cleared =
            parse_options(&["--conf", global_conf_str, "signet", "--no-signetseednode"]).unwrap();
        assert_eq!(global_cleared.network, elo::chainparams::Network::Signet);
        assert!(global_cleared.signet_seed_nodes.is_empty());

        let toml_empty_conf = dir.join("toml-empty.toml");
        std::fs::write(
            &toml_empty_conf,
            format!(
                "signetchallenge = '{CUSTOM_CHALLENGE}'\nsignetseednode = ['45.79.52.207']\n[signet]\nsignetseednode = []\n"
            ),
        )
        .unwrap();
        let toml_cleared =
            parse_options(&["--conf", toml_empty_conf.to_str().unwrap(), "signet"]).unwrap();
        assert_eq!(toml_cleared.network.dir_name(), "signet_a5df2dcb");
        assert!(toml_cleared.signet_seed_nodes.is_empty());

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn signet_reset_flags_reject_invalid_combinations_and_non_signet_networks() {
        for network in ["mainnet", "testnet4", "regtest"] {
            for (flag, setting) in [
                ("--no-signetchallenge", "no-signetchallenge"),
                ("--no-signetseednode", "no-signetseednode"),
            ] {
                let error = parse_result(&[network, flag]).unwrap_err();
                assert_eq!(
                    error,
                    super::ParseError::Setting(elo::config::SettingError::SignetOnly(setting))
                );
                assert_eq!(
                    error.to_string(),
                    format!("'{flag}' applies only to signet")
                );
            }
        }
        for (args, error) in [
            (
                &["--no-signetchallenge=1"][..],
                super::ParseError::UnexpectedValue("--no-signetchallenge"),
            ),
            (
                &["--no-signetseednode=1"],
                super::ParseError::UnexpectedValue("--no-signetseednode"),
            ),
            (
                &["--no-signetchallenge", "--no-signetchallenge"],
                super::ParseError::DuplicateFlag("--no-signetchallenge"),
            ),
            (
                &["--no-signetseednode", "--no-signetseednode"],
                super::ParseError::DuplicateFlag("--no-signetseednode"),
            ),
            (
                &["--signetchallenge", "51", "--no-signetchallenge"],
                super::ParseError::ConflictingFlags("--signetchallenge", "--no-signetchallenge"),
            ),
            (
                &["--no-signetchallenge", "--signetchallenge", "51"],
                super::ParseError::ConflictingFlags("--signetchallenge", "--no-signetchallenge"),
            ),
            (
                &["--signetseednode", "45.79.52.207", "--no-signetseednode"],
                super::ParseError::ConflictingFlags("--signetseednode", "--no-signetseednode"),
            ),
            (
                &["--no-signetseednode", "--signetseednode", "45.79.52.207"],
                super::ParseError::ConflictingFlags("--signetseednode", "--no-signetseednode"),
            ),
        ] {
            let args = [&["signet"], args].concat();
            assert_eq!(parse_result(&args), Err(error), "{args:?}");
        }
    }

    #[test]
    fn rpc_allowip_and_whitelist_flags_and_config_precedence() {
        let alice = "alice:salt$6dcbfd927b54a01434d4c56e91fd0ea6e9a9f3122d6cbab322f9858bddd5210e";
        let options = parse_options(&[
            "--rpc",
            "0.0.0.0:8332",
            "--rpc-auth",
            alice,
            "--rpc-allowip",
            "10.0.0.0/24",
            "--rpc-allowip=::1",
            "--rpc-whitelist",
            "alice:getblockcount,getblockchaininfo",
            "--no-rpc-whitelist-default",
            "mainnet",
        ])
        .unwrap();
        let rpc = options.rpc.unwrap();
        assert_eq!(
            rpc.allow_list,
            elo::rpc::RpcAllowList::new(vec![
                elo::rpc::RpcAllowIp::parse("10.0.0.0/24").unwrap(),
                elo::rpc::RpcAllowIp::parse("::1").unwrap(),
            ])
        );
        assert_eq!(
            rpc.whitelist,
            elo::rpc::RpcWhitelist::new(
                &[
                    elo::rpc::RpcWhitelistEntry::parse("alice:getblockcount,getblockchaininfo")
                        .unwrap()
                ],
                false
            )
        );

        assert_eq!(
            parse_result(&["--rpc-allowip", "10.0.0.0/24", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RpcAllowIpRequiresRpc
            ))
        );
        assert_eq!(
            parse_result(&["--rpc-whitelist", "alice:getblockcount", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RpcWhitelistRequiresRpc
            ))
        );
        assert_eq!(
            parse_result(&["--no-rpc-whitelist-default", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RpcWhitelistDefaultRequiresRpc { enabled: false }
            ))
        );
        assert_eq!(
            parse_result(&["--rpc-whitelist-default", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RpcWhitelistDefaultRequiresRpc { enabled: true }
            ))
        );
        assert_eq!(
            parse_result(&[
                "--rpc",
                "0",
                "--rpc-auth",
                alice,
                "--rpc-allowip",
                "bad-cidr",
                "mainnet"
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidRpcAllowIp(String::from("bad-cidr"))
            ))
        );
        assert_eq!(
            parse_result(&[
                "--rpc",
                "0",
                "--rpc-auth",
                alice,
                "--rpc-whitelist",
                "alice:bogus",
                "mainnet"
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::UnknownRpcWhitelistMethod(String::from("bogus"))
            ))
        );
        assert_eq!(
            parse_result(&[
                "--rpc",
                "0",
                "--rpc-auth",
                alice,
                "--rpc-whitelist-default",
                "--no-rpc-whitelist-default",
                "mainnet"
            ]),
            Err(super::ParseError::ConflictingFlags(
                "--rpc-whitelist-default",
                "--no-rpc-whitelist-default"
            ))
        );

        let dir = temp_dir("rpc-allowip-whitelist-precedence");
        let conf_path = dir.join("elo.toml");
        std::fs::write(
            &conf_path,
            format!(
                "\
rpc = 8332
rpc-auth = ['{alice}']
rpc-allowip = ['10.0.0.0/24']
rpc-whitelist = ['alice:getblockcount']
rpc-whitelist-default = false

[main]
rpc-allowip = ['192.168.1.0/24']
rpc-whitelist = ['alice:getblockchaininfo']
rpc-whitelist-default = true
"
            ),
        )
        .unwrap();
        let conf = conf_path.to_str().unwrap();

        let from_global = parse_options(&["--conf", conf, "testnet4"]).unwrap();
        assert_eq!(
            from_global.rpc.as_ref().unwrap().allow_list,
            elo::rpc::RpcAllowList::new(vec![elo::rpc::RpcAllowIp::parse("10.0.0.0/24").unwrap()])
        );
        assert_eq!(
            from_global.rpc.as_ref().unwrap().whitelist,
            elo::rpc::RpcWhitelist::new(
                &[elo::rpc::RpcWhitelistEntry::parse("alice:getblockcount").unwrap()],
                false
            )
        );

        let from_section = parse_options(&["--conf", conf, "mainnet"]).unwrap();
        assert_eq!(
            from_section.rpc.as_ref().unwrap().allow_list,
            elo::rpc::RpcAllowList::new(vec![
                elo::rpc::RpcAllowIp::parse("192.168.1.0/24").unwrap()
            ])
        );
        assert_eq!(
            from_section.rpc.as_ref().unwrap().whitelist,
            elo::rpc::RpcWhitelist::new(
                &[elo::rpc::RpcWhitelistEntry::parse("alice:getblockchaininfo").unwrap()],
                true
            )
        );

        let from_cli = parse_options(&[
            "--conf",
            conf,
            "--rpc-allowip",
            "172.16.0.0/16",
            "--rpc-whitelist",
            "alice:uptime",
            "--no-rpc-whitelist-default",
            "mainnet",
        ])
        .unwrap();
        assert_eq!(
            from_cli.rpc.as_ref().unwrap().allow_list,
            elo::rpc::RpcAllowList::new(vec![
                elo::rpc::RpcAllowIp::parse("172.16.0.0/16").unwrap()
            ])
        );
        assert_eq!(
            from_cli.rpc.as_ref().unwrap().whitelist,
            elo::rpc::RpcWhitelist::new(
                &[elo::rpc::RpcWhitelistEntry::parse("alice:uptime").unwrap()],
                false
            )
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_whitelist_rule_needs_a_user_with_credentials() {
        let alice = "alice:salt$6dcbfd927b54a01434d4c56e91fd0ea6e9a9f3122d6cbab322f9858bddd5210e";
        let unknown = |user: &str| {
            Err(super::ParseError::Setting(
                elo::config::SettingError::UnknownRpcWhitelistUser(String::from(user)),
            ))
        };
        assert_eq!(
            parse_result(&[
                "--rpc=0",
                "--rpc-auth",
                alice,
                "--rpc-whitelist=alice:getblockcount",
                "--rpc-whitelist=alcie:uptime",
                "mainnet",
            ]),
            unknown("alcie")
        );
        assert_eq!(
            parse_result(&[
                "--rpc=0",
                "--rpc-auth",
                alice,
                "--rpc-whitelist=__cookie__:uptime",
                "mainnet",
            ]),
            unknown("__cookie__")
        );
        assert_eq!(
            parse_result(&[
                "--rpc=0",
                "--rpc-cookie=/tmp/elo/.cookie",
                "--rpc-whitelist=alice:uptime",
                "mainnet",
            ]),
            unknown("alice")
        );
        for args in [
            &[
                "--rpc=0",
                "--datadir=/tmp/elo",
                "--no-conf",
                "--rpc-whitelist=__cookie__:uptime",
                "mainnet",
            ][..],
            &[
                "--rpc=0",
                "--rpc-cookie=/tmp/elo/.cookie",
                "--rpc-auth",
                alice,
                "--rpc-whitelist=__cookie__:uptime",
                "--rpc-whitelist=alice:getblockcount",
                "mainnet",
            ][..],
        ] {
            assert!(parse_result(args).is_ok(), "{args:?}");
        }

        let dir = temp_dir("rpc-whitelist-unknown-user");
        let conf_path = dir.join("elo.toml");
        std::fs::write(
            &conf_path,
            format!("rpc = 8332\nrpc-auth = ['{alice}']\nrpc-whitelist = ['alcie:uptime']\n"),
        )
        .unwrap();
        let conf = conf_path.to_str().unwrap();
        let error = parse_result(&["--conf", conf, "mainnet"]).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "{conf}:3: unknown RPC user 'alcie' for 'rpc-whitelist' (expected a user of 'rpc-auth', or __cookie__ with a cookie file)"
            )
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn listen_bind_port_and_maxconnections_cli_and_config_precedence() {
        let default_opts = parse_options(&["mainnet"]).unwrap();
        assert_eq!(default_opts.listen, None);

        let listen_mainnet = parse_options(&["--listen", "mainnet"]).unwrap();
        assert_eq!(
            listen_mainnet.listen,
            Some(super::ListenOptions {
                bindings: super::ListenBindings::Bind("0.0.0.0:8333".parse().unwrap()),
                max_connections: std::num::NonZeroUsize::new(elo::peer_manager::PEERS_COUNT_MAX)
                    .unwrap(),
                inbound_slots: std::num::NonZeroUsize::new(elo::peer_manager::INBOUND_PEERS_MAX)
                    .unwrap(),
            })
        );

        let bind_only = parse_options(&["--bind=127.0.0.1", "testnet4"]).unwrap();
        assert_eq!(
            bind_only.listen,
            Some(super::ListenOptions {
                bindings: super::ListenBindings::Bind("127.0.0.1:48333".parse().unwrap()),
                max_connections: std::num::NonZeroUsize::new(elo::peer_manager::PEERS_COUNT_MAX)
                    .unwrap(),
                inbound_slots: std::num::NonZeroUsize::new(elo::peer_manager::INBOUND_PEERS_MAX)
                    .unwrap(),
            })
        );

        let regtest_listen = parse_options(&[
            "--datadir=/tmp/elo-regtest-listen",
            "--no-conf",
            "--listen",
            "--port=19444",
            "--maxconnections=32",
            "regtest",
        ])
        .unwrap();
        assert!(regtest_listen.peers.is_standalone());
        assert_eq!(regtest_listen.rpc, None);
        assert_eq!(
            regtest_listen.listen,
            Some(super::ListenOptions {
                bindings: super::ListenBindings::Bind("0.0.0.0:19444".parse().unwrap()),
                max_connections: std::num::NonZeroUsize::new(32).unwrap(),
                inbound_slots: std::num::NonZeroUsize::new(24).unwrap(),
            })
        );

        assert_eq!(
            parse_result(&["--maxconnections=0", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidMaxConnections(String::from("0"))
            ))
        );
        assert_eq!(
            parse_result(&["--maxconnections=136", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidMaxConnections(String::from("136"))
            ))
        );
        assert_eq!(
            parse_result(&["--listen", "--no-listen", "mainnet"]),
            Err(super::ParseError::ConflictingFlags(
                "--listen",
                "--no-listen"
            ))
        );

        let dir = temp_dir("listen-config");
        let conf_path = dir.join("elo.toml");
        std::fs::write(
            &conf_path,
            "listen = true\nbind = \"127.0.0.1:18445\"\nmaxconnections = 40\n",
        )
        .unwrap();
        let conf = conf_path.to_str().unwrap();
        let from_conf = parse_options(&["--conf", conf, "regtest"]).unwrap();
        assert_eq!(
            from_conf.listen,
            Some(super::ListenOptions {
                bindings: super::ListenBindings::Bind("127.0.0.1:18445".parse().unwrap()),
                max_connections: std::num::NonZeroUsize::new(40).unwrap(),
                inbound_slots: std::num::NonZeroUsize::new(32).unwrap(),
            })
        );
        let overridden = parse_options(&["--conf", conf, "--no-listen", "mainnet"]).unwrap();
        assert_eq!(overridden.listen, None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn listen_validation_rejects_zero_inbound_and_orphan_flags_while_no_listen_suppresses_config() {
        assert_eq!(
            parse_result(&["--listen", "--maxconnections", "19", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::MaxConnectionsTooLow { value: 19, min: 20 }
            ))
        );
        assert!(parse_options(&["--listen", "--maxconnections", "20", "mainnet"]).is_ok());

        assert_eq!(
            parse_result(&["--bind", "127.0.0.1:0", "--maxconnections", "19", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::MaxConnectionsTooLow { value: 19, min: 20 }
            ))
        );

        assert_eq!(
            parse_result(&[
                "--listen",
                "--maxconnections",
                "8",
                "--connect",
                "127.0.0.1:8333",
                "mainnet",
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::MaxConnectionsTooLow { value: 8, min: 9 }
            ))
        );
        assert!(
            parse_options(&[
                "--listen",
                "--maxconnections",
                "9",
                "--connect",
                "127.0.0.1:8333",
                "mainnet",
            ])
            .is_ok()
        );

        assert_eq!(
            parse_result(&["--listen", "--maxconnections", "8", "regtest"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::MaxConnectionsTooLow { value: 8, min: 9 }
            ))
        );
        assert!(parse_options(&["--listen", "--maxconnections", "9", "regtest"]).is_ok());

        assert_eq!(
            parse_result(&["--port", "8333", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresListen("port")
            ))
        );
        assert_eq!(
            parse_result(&["--maxconnections", "50", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresListen("maxconnections")
            ))
        );
        assert_eq!(
            parse_result(&["--no-listen", "--port", "8333", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresListen("port")
            ))
        );
        assert_eq!(
            parse_result(&["--no-listen", "--maxconnections", "50", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresListen("maxconnections")
            ))
        );

        let dir = temp_dir("listen-validation");

        let global_listen = dir.join("global-listen.toml");
        std::fs::write(
            &global_listen,
            "listen = true\nbind = \"127.0.0.1:8333\"\nport = 8333\nmaxconnections = 64\n\n[regtest]\nlisten = false\n",
        )
        .unwrap();
        let global_conf = global_listen.to_str().unwrap();

        let no_listen_override =
            parse_options(&["--conf", global_conf, "--no-listen", "mainnet"]).unwrap();
        assert_eq!(no_listen_override.listen, None);

        let cli_reenable_regtest =
            parse_options(&["--conf", global_conf, "--listen", "regtest"]).unwrap();
        assert_eq!(
            cli_reenable_regtest.listen,
            Some(super::ListenOptions {
                bindings: super::ListenBindings::Bind("0.0.0.0:18444".parse().unwrap()),
                max_connections: std::num::NonZeroUsize::new(elo::peer_manager::PEERS_COUNT_MAX)
                    .unwrap(),
                inbound_slots: std::num::NonZeroUsize::new(
                    elo::peer_manager::PEERS_COUNT_MAX - elo::peer_manager::MANUAL_PEERS_MAX,
                )
                .unwrap(),
            })
        );

        let cli_bind_over_section_false = parse_options(&[
            "--conf",
            global_conf,
            "--bind",
            "127.0.0.1:18445",
            "--maxconnections",
            "40",
            "regtest",
        ])
        .unwrap();
        assert_eq!(
            cli_bind_over_section_false.listen,
            Some(super::ListenOptions {
                bindings: super::ListenBindings::Bind("127.0.0.1:18445".parse().unwrap()),
                max_connections: std::num::NonZeroUsize::new(40).unwrap(),
                inbound_slots: std::num::NonZeroUsize::new(32).unwrap(),
            })
        );

        let global_false_section_bind = dir.join("global-false-section-bind.toml");
        std::fs::write(
            &global_false_section_bind,
            "listen = false\n\n[testnet4]\nbind = \"127.0.0.1:48333\"\nmaxconnections = 40\n",
        )
        .unwrap();
        let section_bind_enabled = parse_options(&[
            "--conf",
            global_false_section_bind.to_str().unwrap(),
            "testnet4",
        ])
        .unwrap();
        assert_eq!(
            section_bind_enabled.listen,
            Some(super::ListenOptions {
                bindings: super::ListenBindings::Bind("127.0.0.1:48333".parse().unwrap()),
                max_connections: std::num::NonZeroUsize::new(40).unwrap(),
                inbound_slots: std::num::NonZeroUsize::new(21).unwrap(),
            })
        );

        assert_eq!(
            parse_result(&[
                "--conf",
                global_conf,
                "--no-listen",
                "--port",
                "9999",
                "mainnet",
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresListen("port")
            ))
        );
        assert_eq!(
            parse_result(&[
                "--conf",
                global_conf,
                "--no-listen",
                "--maxconnections",
                "50",
                "mainnet",
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresListen("maxconnections")
            ))
        );

        let section_disabled = parse_options(&[
            "--conf",
            global_conf,
            "--rpc",
            "127.0.0.1:0",
            "--rpc-cookie",
            "/tmp/elo-cookie",
            "regtest",
        ])
        .unwrap();
        assert_eq!(section_disabled.listen, None);

        let bad_toml = dir.join("bad-listen.toml");
        std::fs::write(&bad_toml, "listen = true\nmaxconnections = 19\n").unwrap();
        let err = parse_result(&["--conf", bad_toml.to_str().unwrap(), "mainnet"]).unwrap_err();
        let message = err.to_string();
        assert!(message.contains(":2:"), "{message}");
        assert!(
            message
                .contains("'maxconnections' value 19 leaves no inbound slots (expected 20..=135)"),
            "{message}"
        );

        let orphan_port_toml = dir.join("orphan-port.toml");
        std::fs::write(&orphan_port_toml, "port = 8333\n").unwrap();
        let err =
            parse_result(&["--conf", orphan_port_toml.to_str().unwrap(), "mainnet"]).unwrap_err();
        let message = err.to_string();
        assert!(message.contains(":1:"), "{message}");
        assert!(
            message.contains("'port' requires 'listen' or 'bind'"),
            "{message}"
        );

        let same_section_conflict = dir.join("same-section.toml");
        std::fs::write(
            &same_section_conflict,
            "[regtest]\nlisten = false\nmaxconnections = 32\n",
        )
        .unwrap();
        let err = parse_result(&["--conf", same_section_conflict.to_str().unwrap(), "regtest"])
            .unwrap_err();
        let message = err.to_string();
        assert!(message.contains(":3:"), "{message}");
        assert!(
            message.contains("'maxconnections' requires 'listen' or 'bind'"),
            "{message}"
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn prune_cli_and_config_flags_validate_and_override() {
        let disabled = parse_options(&[
            "--no-conf",
            "--datadir",
            "/tmp/elo",
            "--prune",
            "0",
            "mainnet",
        ])
        .unwrap();
        assert_eq!(
            disabled.storage.as_ref().map(|s| s.prune),
            Some(elo::chain::PruneMode::Disabled)
        );

        let manual = parse_options(&[
            "--no-conf",
            "--datadir",
            "/tmp/elo",
            "--prune",
            "1",
            "mainnet",
        ])
        .unwrap();
        assert_eq!(
            manual.storage.as_ref().map(|s| s.prune),
            Some(elo::chain::PruneMode::Manual)
        );

        let auto = parse_options(&[
            "--no-conf",
            "--datadir",
            "/tmp/elo",
            "--prune=550",
            "mainnet",
        ])
        .unwrap();
        assert_eq!(
            auto.storage.as_ref().map(|s| s.prune),
            Some(elo::chain::PruneMode::from_mib(550).unwrap())
        );

        assert_eq!(
            parse_options(&[
                "--no-conf",
                "--datadir",
                "/tmp/elo",
                "--prune",
                "100",
                "mainnet"
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidPrune(String::from("100"))
            ))
        );
        assert_eq!(
            parse_options(&[
                "--no-conf",
                "--datadir",
                "/tmp/elo",
                "--prune",
                "549",
                "mainnet"
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidPrune(String::from("549"))
            ))
        );
        assert_eq!(
            parse_options(&["--no-conf", "--prune", "550", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresDatadir("prune")
            ))
        );
        assert_eq!(
            parse_options(&[
                "--no-conf",
                "--datadir",
                "/tmp/elo",
                "--prune",
                "1",
                "--prune",
                "550",
                "mainnet",
            ]),
            Err(super::ParseError::DuplicateFlag("--prune"))
        );

        let dir = temp_dir("prune-conf-override");
        let conf_path = dir.join("elo.toml");
        std::fs::write(&conf_path, "datadir = '/tmp/elo'\nprune = 600\n").unwrap();
        let conf = conf_path.to_str().unwrap();

        let from_conf = parse_options(&["--conf", conf, "mainnet"]).unwrap();
        assert_eq!(
            from_conf.storage.as_ref().map(|s| s.prune),
            Some(elo::chain::PruneMode::from_mib(600).unwrap())
        );

        let overridden = parse_options(&["--conf", conf, "--prune", "0", "mainnet"]).unwrap();
        assert_eq!(
            overridden.storage.as_ref().map(|s| s.prune),
            Some(elo::chain::PruneMode::Disabled)
        );

        let no_datadir_conf = dir.join("no-datadir.toml");
        std::fs::write(&no_datadir_conf, "prune = 550\n").unwrap();
        let no_datadir_str = no_datadir_conf.to_str().unwrap();
        assert!(parse_result(&["--conf", no_datadir_str, "mainnet"]).is_err());

        assert_eq!(
            parse_options(&[
                "--no-conf",
                "--datadir",
                "/tmp/elo",
                "--prune",
                "550",
                "--txindex",
                "mainnet",
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::IncompatibleWithPrune("txindex")
            ))
        );
        assert_eq!(
            parse_options(&[
                "--no-conf",
                "--datadir",
                "/tmp/elo",
                "--prune",
                "1",
                "--txindex",
                "mainnet",
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::IncompatibleWithPrune("txindex")
            ))
        );
        assert_eq!(
            parse_options(&[
                "--no-conf",
                "--datadir",
                "/tmp/elo",
                "--prune",
                "550",
                "--electrumindex",
                "mainnet",
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::IncompatibleWithPrune("electrumindex")
            ))
        );
        assert_eq!(
            parse_options(&[
                "--no-conf",
                "--datadir",
                "/tmp/elo",
                "--prune",
                "1",
                "--electrumindex",
                "mainnet",
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::IncompatibleWithPrune("electrumindex")
            ))
        );
        assert_eq!(
            parse_options(&[
                "--no-conf",
                "--datadir",
                "/tmp/elo",
                "--prune",
                "550",
                "--txindex",
                "--electrumindex",
                "mainnet",
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::IncompatibleWithPrune("txindex")
            ))
        );
        assert_eq!(
            parse_options(&[
                "--no-conf",
                "--datadir",
                "/tmp/elo",
                "--prune",
                "0",
                "--electrumindex",
                "mainnet",
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresTxindex("electrumindex")
            ))
        );
        let prune_electrum_conf = dir.join("prune-electrum.toml");
        std::fs::write(
            &prune_electrum_conf,
            "datadir = '/tmp/elo'\nprune = 550\nelectrumindex = true\n",
        )
        .unwrap();
        let prune_electrum_str = prune_electrum_conf.to_str().unwrap();
        let conf_err = parse_options(&["--conf", prune_electrum_str, "mainnet"]).unwrap_err();
        assert_eq!(
            conf_err.to_string(),
            format!("{prune_electrum_str}:3: 'electrumindex' cannot be used with 'prune'")
        );
        assert!(
            parse_options(&[
                "--no-conf",
                "--datadir",
                "/tmp/elo",
                "--prune",
                "0",
                "--txindex",
                "mainnet",
            ])
            .is_ok()
        );
        assert!(
            parse_options(&[
                "--no-conf",
                "--datadir",
                "/tmp/elo",
                "--prune",
                "550",
                "--blockfilterindex",
                "mainnet",
            ])
            .is_ok()
        );

        let txindex_prune_conf = dir.join("txindex-prune.toml");
        std::fs::write(
            &txindex_prune_conf,
            "datadir = '/tmp/elo'\ntxindex = true\nprune = 550\n",
        )
        .unwrap();
        let txindex_prune_str = txindex_prune_conf.to_str().unwrap();
        assert!(parse_result(&["--conf", txindex_prune_str, "mainnet"]).is_err());
        assert!(parse_options(&["--conf", txindex_prune_str, "--prune", "0", "mainnet"]).is_ok());
        assert!(parse_options(&["--conf", txindex_prune_str, "--no-txindex", "mainnet"]).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rpc_allowip_and_whitelist_reset_via_cli_and_empty_toml_arrays() {
        let alice = "alice:salt$6dcbfd927b54a01434d4c56e91fd0ea6e9a9f3122d6cbab322f9858bddd5210e";

        for (flag, arg) in [
            ("--no-rpc-allowip", "--no-rpc-allowip=true"),
            ("--no-rpc-allowip", "--no-rpc-allowip="),
            ("--no-rpc-whitelist", "--no-rpc-whitelist=true"),
            ("--no-rpc-whitelist", "--no-rpc-whitelist="),
        ] {
            assert_eq!(
                parse_result(&[arg, "mainnet"]),
                Err(super::ParseError::UnexpectedValue(flag))
            );
        }
        for flag in ["--no-rpc-allowip", "--no-rpc-whitelist"] {
            assert_eq!(
                parse_result(&[flag, flag, "mainnet"]),
                Err(super::ParseError::DuplicateFlag(flag))
            );
            assert_eq!(parse_options(&[flag, "mainnet"]).unwrap().rpc, None);
        }
        for args in [
            &[
                "--rpc-allowip",
                "10.0.0.0/24",
                "--no-rpc-allowip",
                "mainnet",
            ][..],
            &[
                "--no-rpc-allowip",
                "--rpc-allowip",
                "10.0.0.0/24",
                "mainnet",
            ][..],
        ] {
            assert_eq!(
                parse_result(args),
                Err(super::ParseError::ConflictingFlags(
                    "--rpc-allowip",
                    "--no-rpc-allowip"
                ))
            );
        }
        for args in [
            &[
                "--rpc-whitelist",
                "alice:getblockcount",
                "--no-rpc-whitelist",
                "mainnet",
            ][..],
            &[
                "--no-rpc-whitelist",
                "--rpc-whitelist",
                "alice:getblockcount",
                "mainnet",
            ][..],
        ] {
            assert_eq!(
                parse_result(args),
                Err(super::ParseError::ConflictingFlags(
                    "--rpc-whitelist",
                    "--no-rpc-whitelist"
                ))
            );
        }

        let dir = temp_dir("rpc-allowip-whitelist-resets");
        let conf_path = dir.join("elo.toml");
        std::fs::write(
            &conf_path,
            format!(
                "\
rpc = 8332
rpc-auth = ['{alice}']
rpc-allowip = ['10.0.0.0/24']
rpc-whitelist = ['alice:getblockcount']
rpc-whitelist-default = false

[regtest]
rpc-allowip = []
rpc-whitelist = []
"
            ),
        )
        .unwrap();
        let conf = conf_path.to_str().unwrap();

        let from_toml_reset = parse_options(&["--conf", conf, "regtest"]).unwrap();
        let rpc = from_toml_reset.rpc.unwrap();
        assert_eq!(rpc.allow_list, elo::rpc::RpcAllowList::loopback());
        assert_eq!(rpc.whitelist, elo::rpc::RpcWhitelist::new(&[], false));

        let from_cli_reset = parse_options(&[
            "--conf",
            conf,
            "--no-rpc-allowip",
            "--no-rpc-whitelist",
            "mainnet",
        ])
        .unwrap();
        let rpc = from_cli_reset.rpc.unwrap();
        assert_eq!(rpc.allow_list, elo::rpc::RpcAllowList::loopback());
        assert_eq!(rpc.whitelist, elo::rpc::RpcWhitelist::new(&[], false));

        std::fs::write(
            &conf_path,
            format!(
                "\
rpc-auth = ['{alice}']
rpc-allowip = ['10.0.0.0/24']
rpc-whitelist = ['alice:getblockcount']

[signet]
no-rpc-auth = true
rpc-allowip = []
rpc-whitelist = []
"
            ),
        )
        .unwrap();
        assert_eq!(
            parse_options(&["--conf", conf, "signet"]).unwrap().rpc,
            None
        );
        assert_eq!(
            parse_options(&[
                "--conf",
                conf,
                "--no-rpc-auth",
                "--no-rpc-allowip",
                "--no-rpc-whitelist",
                "mainnet",
            ])
            .unwrap()
            .rpc,
            None
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn no_rpc_auth_prunes_inherited_non_cookie_whitelist_and_keeps_cookie() {
        let alice = "alice:salt$6dcbfd927b54a01434d4c56e91fd0ea6e9a9f3122d6cbab322f9858bddd5210e";
        let dir = temp_dir("rpc-auth-whitelist-pruning");
        let conf_path = dir.join("elo.toml");
        std::fs::write(
            &conf_path,
            format!(
                "\
datadir = '{}'
rpc = 8332
rpc-auth = ['{alice}']
rpc-whitelist = ['alice:getblockcount', '__cookie__:uptime']
rpc-whitelist-default = true

[regtest]
no-rpc-auth = true

[testnet4]
no-rpc-auth = true
rpc-whitelist = ['alice:uptime']

[signet]
rpc-whitelist = ['alice:uptime']
",
                dir.display()
            ),
        )
        .unwrap();
        let conf = conf_path.to_str().unwrap();

        let from_section = parse_options(&["--conf", conf, "regtest"]).unwrap();
        let rpc = from_section.rpc.unwrap();
        assert_eq!(
            rpc.auth,
            elo::rpc::AuthConfig::new(Some(dir.join("regtest").join(".cookie")), Vec::new())
                .unwrap()
        );
        assert_eq!(
            rpc.whitelist,
            elo::rpc::RpcWhitelist::new(
                &[elo::rpc::RpcWhitelistEntry::parse("__cookie__:uptime").unwrap()],
                true
            )
        );

        let from_cli = parse_options(&["--conf", conf, "--no-rpc-auth", "mainnet"]).unwrap();
        let rpc = from_cli.rpc.unwrap();
        assert_eq!(
            rpc.auth,
            elo::rpc::AuthConfig::new(Some(dir.join(".cookie")), Vec::new()).unwrap()
        );
        assert_eq!(
            rpc.whitelist,
            elo::rpc::RpcWhitelist::new(
                &[elo::rpc::RpcWhitelistEntry::parse("__cookie__:uptime").unwrap()],
                true
            )
        );

        let cookie_path = dir.join("custom.cookie");
        let cli_reenables_user = parse_options(&[
            "--conf",
            conf,
            "--rpc-auth",
            alice,
            "--rpc-cookie",
            cookie_path.to_str().unwrap(),
            "regtest",
        ])
        .unwrap();
        let rpc = cli_reenables_user.rpc.unwrap();
        assert_eq!(
            rpc.auth,
            elo::rpc::AuthConfig::new(
                Some(cookie_path),
                vec![elo::rpc::RpcAuth::parse(alice).unwrap()]
            )
            .unwrap()
        );
        assert_eq!(
            rpc.whitelist,
            elo::rpc::RpcWhitelist::new(
                &[
                    elo::rpc::RpcWhitelistEntry::parse("alice:getblockcount").unwrap(),
                    elo::rpc::RpcWhitelistEntry::parse("__cookie__:uptime").unwrap(),
                ],
                true
            )
        );

        assert_eq!(
            parse_result(&["--conf", conf, "testnet4"]),
            Err(super::ParseError::Config(elo::config::ConfigError {
                path: conf_path.clone(),
                line: Some(12),
                kind: elo::config::ConfigErrorKind::Setting(
                    elo::config::SettingError::UnknownRpcWhitelistUser(String::from("alice"))
                ),
            }))
        );
        assert_eq!(
            parse_result(&["--conf", conf, "--no-rpc-auth", "signet"]),
            Err(super::ParseError::Config(elo::config::ConfigError {
                path: conf_path.clone(),
                line: Some(15),
                kind: elo::config::ConfigErrorKind::Setting(
                    elo::config::SettingError::UnknownRpcWhitelistUser(String::from("alice"))
                ),
            }))
        );
        assert_eq!(
            parse_result(&[
                "--conf",
                conf,
                "--no-rpc-auth",
                "--rpc-whitelist=alice:uptime",
                "mainnet",
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::UnknownRpcWhitelistUser(String::from("alice"))
            ))
        );

        std::fs::write(
            &conf_path,
            format!(
                "\
datadir = '{}'
rpc = 8332
rpc-auth = ['{alice}']
rpc-whitelist = ['alice:getblockcount']

[regtest]
no-rpc-auth = true
",
                dir.display()
            ),
        )
        .unwrap();
        let pruned_empty = parse_options(&["--conf", conf, "regtest"]).unwrap();
        assert_eq!(
            pruned_empty.rpc.unwrap().whitelist,
            elo::rpc::RpcWhitelist::new(&[], true)
        );

        std::fs::write(
            &conf_path,
            format!(
                "\
datadir = '{}'
rpc = 8332
no-rpc-auth = true
rpc-whitelist = ['alice:getblockcount']
",
                dir.display()
            ),
        )
        .unwrap();
        assert_eq!(
            parse_result(&["--conf", conf, "mainnet"]),
            Err(super::ParseError::Config(elo::config::ConfigError {
                path: conf_path.clone(),
                line: Some(4),
                kind: elo::config::ConfigErrorKind::Setting(
                    elo::config::SettingError::UnknownRpcWhitelistUser(String::from("alice"))
                ),
            }))
        );

        std::fs::write(
            &conf_path,
            format!(
                "\
rpc-auth = ['{alice}']
rpc-whitelist = ['alice:getblockcount', '__cookie__:uptime']

[regtest]
no-rpc-auth = true
"
            ),
        )
        .unwrap();
        assert_eq!(
            parse_result(&["--conf", conf, "regtest"]),
            Err(super::ParseError::Config(elo::config::ConfigError {
                path: conf_path.clone(),
                line: Some(2),
                kind: elo::config::ConfigErrorKind::Setting(
                    elo::config::SettingError::RpcWhitelistRequiresRpc
                ),
            }))
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn drain_prune_events_logs_queued_handles_lag_and_propagates_io_errors() {
        let (tx, mut rx) = tokio::sync::broadcast::channel(elo::chain::PRUNE_EVENTS_CAPACITY);
        let first = elo::chain::PruneEvent {
            mode: elo::chain::PruneTrigger::Auto,
            prune_height: std::num::NonZeroU64::new(10).unwrap(),
            size_on_disk_bytes: 1_024,
        };
        let second = elo::chain::PruneEvent {
            mode: elo::chain::PruneTrigger::Manual,
            prune_height: std::num::NonZeroU64::new(20).unwrap(),
            size_on_disk_bytes: 512,
        };
        tx.send(first).unwrap();
        tx.send(second).unwrap();

        let mut logged = Vec::new();
        super::drain_prune_events(&mut rx, |event| {
            let mut buf = Vec::new();
            event.write(&mut buf)?;
            logged.push(String::from_utf8(buf).unwrap());
            Ok(())
        })
        .unwrap();
        assert_eq!(
            logged,
            vec![
                "level=info event=prune mode=auto prune_height=10 size_on_disk_bytes=1024\n",
                "level=info event=prune mode=manual prune_height=20 size_on_disk_bytes=512\n",
            ]
        );

        let overflow_count = elo::chain::PRUNE_EVENTS_CAPACITY + 3;
        for height in 1..=overflow_count {
            tx.send(elo::chain::PruneEvent {
                mode: elo::chain::PruneTrigger::Auto,
                prune_height: std::num::NonZeroU64::new(u64::try_from(height).unwrap()).unwrap(),
                size_on_disk_bytes: 256,
            })
            .unwrap();
        }
        let mut drained = Vec::new();
        super::drain_prune_events(&mut rx, |event| {
            let mut buf = Vec::new();
            event.write(&mut buf)?;
            drained.push(String::from_utf8(buf).unwrap());
            Ok(())
        })
        .unwrap();
        assert_eq!(drained.len(), elo::chain::PRUNE_EVENTS_CAPACITY);
        assert_eq!(
            drained.first().unwrap(),
            "level=info event=prune mode=auto prune_height=4 size_on_disk_bytes=256\n"
        );
        assert_eq!(
            drained.last().unwrap(),
            &format!(
                "level=info event=prune mode=auto prune_height={overflow_count} size_on_disk_bytes=256\n"
            )
        );

        tx.send(first).unwrap();
        let err = super::drain_prune_events(&mut rx, |_| {
            Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pipe"))
        })
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn whitelist_and_whitebind_cli_flags_and_config_validation() {
        let opts = parse_options(&[
            "--whitelist=noban,download@127.0.0.1",
            "--whitelist=10.0.0.0/8",
            "--whitebind=relay,addr@127.0.0.1:18445",
            "regtest",
        ])
        .unwrap();
        assert_eq!(opts.whitelist.len(), 2);
        let listen = opts.listen.expect("whitebind implies listen");
        let super::ListenBindings::Whitebinds(ref whitebinds) = listen.bindings else {
            panic!("expected whitebinds only");
        };
        assert_eq!(whitebinds.len(), 1);
        assert_eq!(
            whitebinds.as_slice()[0].0,
            "127.0.0.1:18445".parse::<std::net::SocketAddr>().unwrap()
        );
        assert!(
            whitebinds.as_slice()[0]
                .1
                .has(elo::net_permissions::NetPermissions::RELAY)
        );
        assert!(
            whitebinds.as_slice()[0]
                .1
                .has(elo::net_permissions::NetPermissions::ADDR)
        );
        assert!(
            !whitebinds.as_slice()[0]
                .1
                .has(elo::net_permissions::NetPermissions::NO_BAN)
        );

        let with_bind = parse_options(&[
            "--bind=127.0.0.1:18444",
            "--whitebind=127.0.0.1:18446",
            "regtest",
        ])
        .unwrap();
        let listen_both = with_bind.listen.unwrap();
        let super::ListenBindings::BindAndWhitebinds {
            bind,
            ref whitebinds,
        } = listen_both.bindings
        else {
            panic!("expected bind and whitebinds");
        };
        assert_eq!(
            bind,
            "127.0.0.1:18444".parse::<std::net::SocketAddr>().unwrap()
        );
        assert_eq!(whitebinds.len(), 1);
        assert_eq!(
            whitebinds.as_slice()[0].1,
            elo::net_permissions::NetPermissions::IMPLICIT_DEFAULT
        );

        assert!(matches!(
            parse_result(&["--whitebind=127.0.0.1:18445", "--no-listen", "regtest"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::WhitebindRequiresListen
            ))
        ));
        assert!(matches!(
            parse_result(&[
                "--whitebind=127.0.0.1:18445",
                "--whitebind=noban@127.0.0.1:18445",
                "regtest"
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::DuplicateWhitebind(_)
            ))
        ));
        assert!(matches!(
            parse_result(&[
                "--bind=127.0.0.1:18445",
                "--whitebind=noban@127.0.0.1:18445",
                "regtest"
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::DuplicateWhitebind(_)
            ))
        ));
        assert!(matches!(
            parse_result(&["--whitelist=unknown@127.0.0.1", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidWhitelist { .. }
            ))
        ));
        assert!(matches!(
            parse_result(&["--whitelist", "127.0.0.1", "--no-whitelist", "mainnet"]),
            Err(super::ParseError::ConflictingFlags(
                "--whitelist",
                "--no-whitelist"
            ))
        ));
        assert!(matches!(
            parse_result(&["--whitebind", "127.0.0.1:8335", "--no-whitebind", "mainnet"]),
            Err(super::ParseError::ConflictingFlags(
                "--whitebind",
                "--no-whitebind"
            ))
        ));

        let dir = temp_dir("whitelist-cli-override");
        let conf_path = dir.join("elo.toml");
        std::fs::write(
            &conf_path,
            "whitelist = [\"noban@127.0.0.1\"]\nwhitebind = [\"download@127.0.0.1:18447\"]\n",
        )
        .unwrap();
        let conf_arg = format!("--conf={}", conf_path.display());
        let cleared = parse_options(&[
            &conf_arg,
            "--no-whitelist",
            "--no-whitebind",
            "--listen",
            "regtest",
        ])
        .unwrap();
        assert!(cleared.whitelist.is_empty());
        assert!(matches!(
            cleared.listen.unwrap().bindings,
            super::ListenBindings::Bind(_)
        ));

        let bind_conf_path = dir.join("bind-collision.toml");
        std::fs::write(&bind_conf_path, "bind = \"127.0.0.1:18448\"\n").unwrap();
        let bind_conf_arg = format!("--conf={}", bind_conf_path.display());
        assert!(matches!(
            parse_result(&[
                &bind_conf_arg,
                "--whitebind=noban@127.0.0.1:18448",
                "regtest"
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::DuplicateWhitebind(_)
            ))
        ));
    }

    #[test]
    fn utreexobridge_cli_flags_and_dependencies_are_enforced() {
        let ok = parse_options(&[
            "mainnet",
            "--datadir",
            "/tmp/elo-utreexo-test",
            "--utreexobridge",
        ])
        .unwrap();
        let ok_storage = ok.storage.as_ref().unwrap();
        assert_eq!(
            ok_storage.utreexobridge,
            Some(super::UtreexoBridgeOptions { proofs_from: 0 })
        );

        let default_off =
            parse_options(&["mainnet", "--datadir", "/tmp/elo-utreexo-test"]).unwrap();
        assert_eq!(default_off.storage.as_ref().unwrap().utreexobridge, None);

        let disabled = parse_options(&[
            "mainnet",
            "--datadir",
            "/tmp/elo-utreexo-test",
            "--no-utreexobridge",
        ])
        .unwrap();
        assert_eq!(disabled.storage.as_ref().unwrap().utreexobridge, None);

        let prune_zero = parse_options(&[
            "mainnet",
            "--datadir",
            "/tmp/elo-utreexo-test",
            "--utreexobridge",
            "--prune",
            "0",
        ])
        .unwrap();
        assert_eq!(
            prune_zero.storage.as_ref().unwrap().utreexobridge,
            Some(super::UtreexoBridgeOptions { proofs_from: 0 })
        );

        let with_from = parse_options(&[
            "mainnet",
            "--datadir",
            "/tmp/elo-utreexo-test",
            "--utreexobridge",
            "--utreexoproofsfrom",
            "850000",
        ])
        .unwrap();
        assert_eq!(
            with_from.storage.as_ref().unwrap().utreexobridge,
            Some(super::UtreexoBridgeOptions {
                proofs_from: 850_000
            })
        );

        assert_eq!(
            parse_result(&[
                "mainnet",
                "--datadir",
                "/tmp/elo-utreexo-test",
                "--utreexoproofsfrom",
                "100",
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresUtreexobridge("utreexoproofsfrom")
            ))
        );

        assert_eq!(
            parse_result(&[
                "mainnet",
                "--datadir",
                "/tmp/elo-utreexo-test",
                "--utreexobridge",
                "--utreexoproofsfrom",
                "-1",
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidUtreexoProofsFrom("-1".to_owned())
            ))
        );

        assert_eq!(
            parse_result(&[
                "mainnet",
                "--datadir",
                "/tmp/elo-utreexo-test",
                "--utreexobridge",
                "--utreexoproofsfrom",
                "4294967296",
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidUtreexoProofsFrom("4294967296".to_owned())
            ))
        );

        assert_eq!(
            parse_result(&[
                "mainnet",
                "--datadir",
                "/tmp/elo-utreexo-test",
                "--utreexobridge",
                "--no-utreexobridge",
            ]),
            Err(super::ParseError::ConflictingFlags(
                "--utreexobridge",
                "--no-utreexobridge"
            ))
        );

        assert_eq!(
            parse_result(&["mainnet", "--utreexobridge"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresDatadir("utreexobridge")
            ))
        );

        assert_eq!(
            parse_result(&[
                "mainnet",
                "--datadir",
                "/tmp/elo-utreexo-test",
                "--utreexobridge",
                "--prune",
                "1",
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::IncompatibleWithPrune("utreexobridge")
            ))
        );

        assert_eq!(
            parse_result(&[
                "mainnet",
                "--datadir",
                "/tmp/elo-utreexo-test",
                "--utreexobridge",
                "--prune",
                "550",
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::IncompatibleWithPrune("utreexobridge")
            ))
        );

        let dir = std::env::temp_dir().join(format!(
            "elo-utreexobridge-toml-override-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let conf = dir.join("elo.toml");
        std::fs::write(
            &conf,
            "datadir = \"/tmp/elo-utreexo-test\"\nutreexobridge = true\nutreexoproofsfrom = 42000\n",
        )
        .unwrap();
        let conf_str = conf.to_str().unwrap();
        let from_conf = parse_options(&["mainnet", "--conf", conf_str]).unwrap();
        assert_eq!(
            from_conf.storage.as_ref().unwrap().utreexobridge,
            Some(super::UtreexoBridgeOptions {
                proofs_from: 42_000
            })
        );
        let cli_override =
            parse_options(&["mainnet", "--conf", conf_str, "--utreexoproofsfrom=90000"]).unwrap();
        assert_eq!(
            cli_override.storage.as_ref().unwrap().utreexobridge,
            Some(super::UtreexoBridgeOptions {
                proofs_from: 90_000
            })
        );
        let cli_off =
            parse_options(&["mainnet", "--conf", conf_str, "--no-utreexobridge"]).unwrap();
        assert_eq!(cli_off.storage.as_ref().unwrap().utreexobridge, None);

        std::fs::write(
            &conf,
            "datadir = \"/tmp/elo-utreexo-test\"\nutreexobridge = true\nutreexoproofsfrom = 42000\n[regtest]\nutreexobridge = false\n",
        )
        .unwrap();
        let section_off =
            parse_options(&["regtest", "--rpc", "127.0.0.1:0", "--conf", conf_str]).unwrap();
        assert_eq!(section_off.storage.as_ref().unwrap().utreexobridge, None);

        std::fs::write(
            &conf,
            "datadir = \"/tmp/elo-utreexo-test\"\nutreexobridge = true\n[regtest]\nutreexobridge = false\nutreexoproofsfrom = 10\n",
        )
        .unwrap();
        assert!(matches!(
            parse_result(&["regtest", "--rpc", "127.0.0.1:0", "--conf", conf_str]),
            Err(super::ParseError::Config(error))
                if error.kind
                    == elo::config::ConfigErrorKind::Setting(
                        elo::config::SettingError::RequiresUtreexobridge("utreexoproofsfrom")
                    )
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn negatable_list_flags_preserve_error_ordering() {
        let alice = rpc_auth_entry("alice");
        let seed_values: Vec<String> = (1..=elo::seeds::SIGNET_SEED_NODES_MAX)
            .map(|n| format!("45.79.52.{n}"))
            .collect();
        let allowip_values = vec![String::from("10.0.0.0/24"); elo::rpc::RPC_ALLOWIP_MAX];
        let whitelist_values =
            vec![String::from("alice:getblockcount"); elo::rpc::RPC_WHITELIST_MAX];
        let auth_values = vec![alice; elo::rpc::RPC_AUTH_MAX];

        let cases = [
            (
                "--rpc-auth",
                "--no-rpc-auth",
                auth_values,
                "invalid",
                elo::config::SettingError::TooManyRpcAuth,
                "mainnet",
            ),
            (
                "--rpc-allowip",
                "--no-rpc-allowip",
                allowip_values,
                "not-an-ip",
                elo::config::SettingError::TooManyRpcAllowIp,
                "mainnet",
            ),
            (
                "--rpc-whitelist",
                "--no-rpc-whitelist",
                whitelist_values,
                "alice:notamethod",
                elo::config::SettingError::TooManyRpcWhitelist,
                "mainnet",
            ),
            (
                "--signetseednode",
                "--no-signetseednode",
                seed_values,
                "not a seed!",
                elo::config::SettingError::TooManySeedNodes,
                "signet",
            ),
        ];

        for (positive, negative, valid_values, invalid_value, too_many, network) in cases {
            assert_eq!(
                parse_result(&[negative, positive]),
                Err(super::ParseError::ConflictingFlags(positive, negative))
            );
            assert_eq!(
                parse_result(&[negative, positive, network]),
                Err(super::ParseError::ConflictingFlags(positive, negative))
            );
            assert_eq!(
                parse_result(&[positive, valid_values[0].as_str(), negative, network]),
                Err(super::ParseError::ConflictingFlags(positive, negative))
            );
            for inline in ["=true", "="] {
                let arg = format!("{negative}{inline}");
                assert_eq!(
                    parse_result(&[&arg, network]),
                    Err(super::ParseError::UnexpectedValue(negative))
                );
                assert_eq!(
                    parse_result(&[positive, valid_values[0].as_str(), &arg, network]),
                    Err(super::ParseError::UnexpectedValue(negative))
                );
                assert_eq!(
                    parse_result(&[negative, &arg, network]),
                    Err(super::ParseError::UnexpectedValue(negative))
                );
            }
            assert_eq!(
                parse_result(&[negative, negative, network]),
                Err(super::ParseError::DuplicateFlag(negative))
            );

            let mut args: Vec<&str> = Vec::with_capacity(valid_values.len() * 2 + 3);
            for value in &valid_values {
                args.push(positive);
                args.push(value.as_str());
            }
            args.push(positive);
            assert_eq!(
                parse_result(&args),
                Err(super::ParseError::MissingValue(positive))
            );
            args.push(invalid_value);
            args.push(network);
            assert_eq!(
                parse_result(&args),
                Err(super::ParseError::Setting(too_many))
            );
        }
    }

    #[test]
    fn run_failure_utxo_flush_classification_skips_startup_errors() {
        let broken_pipe = || std::io::Error::from(std::io::ErrorKind::BrokenPipe);
        assert!(!super::RunFailure::Startup(String::from("rpc: denied")).needs_utxo_flush());
        assert!(!super::RunFailure::StartupStdout(broken_pipe()).needs_utxo_flush());
        assert!(!super::RunFailure::Storage(String::from("storage: io")).needs_utxo_flush());
        assert!(
            !super::RunFailure::Shutdown(elo::node::ShutdownError::Stdout(broken_pipe()))
                .needs_utxo_flush()
        );
        assert!(super::RunFailure::Fatal(String::from("node: fatal")).needs_utxo_flush());
        assert!(super::RunFailure::Stdout(broken_pipe()).needs_utxo_flush());
        assert_eq!(
            super::RunFailure::StartupStdout(broken_pipe()).to_string(),
            super::RunFailure::Stdout(broken_pipe()).to_string()
        );
    }

    #[test]
    fn no_metrics_no_rpc_and_no_rpc_cookie_cli_and_config_overrides() {
        let dir = temp_dir("negate-metrics-rpc-cookie");
        let datadir = dir.join("data");
        let datadir_str = datadir.to_str().unwrap();
        let custom_cookie = dir.join("custom.cookie");
        let custom_cookie_str = custom_cookie.to_str().unwrap();
        let alice = "alice:salt$6dcbfd927b54a01434d4c56e91fd0ea6e9a9f3122d6cbab322f9858bddd5210e";
        let conf_path = dir.join("elo.toml");
        let conf_str = conf_path.to_str().unwrap();

        let alone =
            parse_options(&["--no-metrics", "--no-rpc", "--no-rpc-cookie", "mainnet"]).unwrap();
        assert_eq!(alone.metrics, None);
        assert_eq!(alone.rpc, None);

        for (flag, pos, val) in [
            ("--no-metrics", "--metrics", "9090"),
            ("--no-rpc", "--rpc", "8332"),
            ("--no-rpc-cookie", "--rpc-cookie", custom_cookie_str),
        ] {
            assert_eq!(
                parse_result(&[flag, flag, "mainnet"]),
                Err(super::ParseError::DuplicateFlag(flag))
            );
            assert_eq!(
                parse_result(&[&format!("{flag}=true"), "mainnet"]),
                Err(super::ParseError::UnexpectedValue(flag))
            );
            assert_eq!(
                parse_result(&[&format!("{flag}="), "mainnet"]),
                Err(super::ParseError::UnexpectedValue(flag))
            );
            assert_eq!(
                parse_result(&[pos, val, flag, "mainnet"]),
                Err(super::ParseError::ConflictingFlags(pos, flag))
            );
            assert_eq!(
                parse_result(&[flag, pos, val, "mainnet"]),
                Err(super::ParseError::ConflictingFlags(pos, flag))
            );
            assert_eq!(
                parse_result(&[flag, pos, "mainnet"]),
                Err(super::ParseError::ConflictingFlags(pos, flag))
            );
        }

        std::fs::write(
            &conf_path,
            format!(
                "datadir = \"{datadir_str}\"\nmetrics = 9090\nrpc = 8332\nrpc-cookie = \"{custom_cookie_str}\"\nrpc-auth = [\"{alice}\"]\nrpc-allowip = [\"10.0.0.1\"]\nrpc-whitelist = [\"alice:getblockcount\"]\nrpc-whitelist-default = false\nrest = true\n\n[testnet4]\nno-metrics = true\nno-rpc = true\n\n[signet]\nno-rpc-cookie = true\nno-rpc-auth = true\n"
            ),
        )
        .unwrap();

        let t4 = parse_options(&["--conf", conf_str, "testnet4"]).unwrap();
        assert_eq!(t4.metrics, None);
        assert_eq!(t4.rpc, None);

        let cli_disabled =
            parse_options(&["--conf", conf_str, "--no-metrics", "--no-rpc", "mainnet"]).unwrap();
        assert_eq!(cli_disabled.metrics, None);
        assert_eq!(cli_disabled.rpc, None);

        let cli_reenabled = parse_options(&[
            "--conf",
            conf_str,
            "--metrics",
            "9091",
            "--rpc",
            "48332",
            "testnet4",
        ])
        .unwrap();
        assert_eq!(
            cli_reenabled.metrics,
            Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9091)))
        );
        let t4_rpc = cli_reenabled.rpc.unwrap();
        assert_eq!(
            t4_rpc.address,
            std::net::SocketAddr::from(([127, 0, 0, 1], 48332))
        );
        assert_eq!(
            t4_rpc.auth.cookie(),
            Some(
                elo::chainparams::Network::Testnet4
                    .cookie_path(&datadir)
                    .as_path()
            )
        );
        assert!(!t4_rpc.rest);

        let signet = parse_options(&["--conf", conf_str, "signet"]).unwrap();
        let signet_rpc = signet.rpc.unwrap();
        assert_eq!(
            signet_rpc.auth.cookie(),
            Some(
                elo::chainparams::Network::Signet
                    .cookie_path(&datadir)
                    .as_path()
            )
        );

        let cli_no_cookie_only =
            parse_options(&["--conf", conf_str, "--no-rpc-cookie", "mainnet"]).unwrap();
        assert_eq!(cli_no_cookie_only.rpc.unwrap().auth.cookie(), None);

        let cli_no_cookie_no_auth = parse_options(&[
            "--conf",
            conf_str,
            "--no-rpc-cookie",
            "--no-rpc-auth",
            "mainnet",
        ])
        .unwrap();
        assert_eq!(
            cli_no_cookie_no_auth.rpc.unwrap().auth.cookie(),
            Some(
                elo::chainparams::Network::Mainnet
                    .cookie_path(&datadir)
                    .as_path()
            )
        );

        for (args, expected) in [
            (
                vec![
                    "--conf",
                    conf_str,
                    "--no-rpc",
                    "--rpc-cookie",
                    custom_cookie_str,
                    "mainnet",
                ],
                elo::config::SettingError::RpcCookieRequiresRpc,
            ),
            (
                vec![
                    "--conf",
                    conf_str,
                    "--no-rpc",
                    "--rpc-auth",
                    alice,
                    "mainnet",
                ],
                elo::config::SettingError::RpcAuthRequiresRpc,
            ),
            (
                vec![
                    "--conf",
                    conf_str,
                    "--no-rpc",
                    "--rpc-allowip",
                    "10.0.0.1",
                    "mainnet",
                ],
                elo::config::SettingError::RpcAllowIpRequiresRpc,
            ),
            (
                vec![
                    "--conf",
                    conf_str,
                    "--no-rpc",
                    "--rpc-whitelist",
                    "alice:getblockcount",
                    "mainnet",
                ],
                elo::config::SettingError::RpcWhitelistRequiresRpc,
            ),
            (
                vec![
                    "--conf",
                    conf_str,
                    "--no-rpc",
                    "--no-rpc-whitelist-default",
                    "mainnet",
                ],
                elo::config::SettingError::RpcWhitelistDefaultRequiresRpc { enabled: false },
            ),
            (
                vec!["--conf", conf_str, "--no-rpc", "--rest", "mainnet"],
                elo::config::SettingError::RestRequiresRpc,
            ),
        ] {
            assert_eq!(
                parse_result(&args),
                Err(super::ParseError::Setting(expected)),
                "{args:?}"
            );
        }

        assert_eq!(
            parse_result(&["--conf", conf_str, "--no-rpc", "regtest"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::StandaloneRequiresRpc
            ))
        );
        let regtest_listen =
            parse_options(&["--conf", conf_str, "--no-rpc", "--listen", "regtest"]).unwrap();
        assert_eq!(regtest_listen.rpc, None);
        assert!(regtest_listen.listen.is_some());

        std::fs::write(
            &conf_path,
            format!(
                "rpc = 8332\nrpc-cookie = \"{custom_cookie_str}\"\n\n[main]\nno-rpc = true\nrest = true\n\n[regtest]\nno-rpc = true\n"
            ),
        )
        .unwrap();
        assert!(matches!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            Err(super::ParseError::Config(elo::config::ConfigError {
                line: Some(6),
                kind: elo::config::ConfigErrorKind::Setting(
                    elo::config::SettingError::RestRequiresRpc
                ),
                ..
            }))
        ));
        assert_eq!(
            parse_result(&["--conf", conf_str, "regtest"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::StandaloneRequiresRpc
            ))
        );

        std::fs::write(
            &conf_path,
            format!("rpc = 8332\nrpc-cookie = \"{custom_cookie_str}\"\n"),
        )
        .unwrap();
        assert!(matches!(
            parse_result(&["--conf", conf_str, "--no-rpc-cookie", "mainnet"]),
            Err(super::ParseError::Config(elo::config::ConfigError {
                line: Some(1),
                kind: elo::config::ConfigErrorKind::Setting(
                    elo::config::SettingError::RpcRequiresCredentials
                ),
                ..
            }))
        ));

        let alt_cookie = dir.join("alt.cookie");
        let alt_cookie_str = alt_cookie.to_str().unwrap();
        std::fs::write(
            &conf_path,
            format!(
                "datadir = \"{datadir_str}\"\nrpc = 8332\nrpc-cookie = \"{custom_cookie_str}\"\nrpc-auth = [\"{alice}\"]\nrpc-whitelist = [\"alice:getblockcount\", \"__cookie__:uptime\"]\n\n[testnet4]\nno-rpc-cookie = true\n\n[signet]\nno-rpc-cookie = true\nrpc-whitelist = [\"__cookie__:uptime\"]\n"
            ),
        )
        .unwrap();

        let t4_pruned = parse_options(&["--conf", conf_str, "testnet4"])
            .unwrap()
            .rpc
            .unwrap();
        assert_eq!(t4_pruned.auth.cookie(), None);
        assert_eq!(
            t4_pruned.whitelist,
            elo::rpc::RpcWhitelist::new(
                &[elo::rpc::RpcWhitelistEntry::parse("alice:getblockcount").unwrap()],
                true
            )
        );

        let cli_pruned = parse_options(&["--conf", conf_str, "--no-rpc-cookie", "mainnet"])
            .unwrap()
            .rpc
            .unwrap();
        assert_eq!(cli_pruned.auth.cookie(), None);
        assert_eq!(
            cli_pruned.whitelist,
            elo::rpc::RpcWhitelist::new(
                &[elo::rpc::RpcWhitelistEntry::parse("alice:getblockcount").unwrap()],
                true
            )
        );

        let cli_both_cleared = parse_options(&[
            "--conf",
            conf_str,
            "--no-rpc-cookie",
            "--no-rpc-auth",
            "mainnet",
        ])
        .unwrap()
        .rpc
        .unwrap();
        assert_eq!(
            cli_both_cleared.auth.cookie(),
            Some(
                elo::chainparams::Network::Mainnet
                    .cookie_path(&datadir)
                    .as_path()
            )
        );
        assert_eq!(
            cli_both_cleared.whitelist,
            elo::rpc::RpcWhitelist::new(
                &[elo::rpc::RpcWhitelistEntry::parse("__cookie__:uptime").unwrap()],
                true
            )
        );

        let cli_cookie_reenabled = parse_options(&[
            "--conf",
            conf_str,
            "--rpc-cookie",
            alt_cookie_str,
            "testnet4",
        ])
        .unwrap()
        .rpc
        .unwrap();
        assert_eq!(
            cli_cookie_reenabled.auth.cookie(),
            Some(alt_cookie.as_path())
        );
        assert_eq!(
            cli_cookie_reenabled.whitelist,
            elo::rpc::RpcWhitelist::new(
                &[
                    elo::rpc::RpcWhitelistEntry::parse("alice:getblockcount").unwrap(),
                    elo::rpc::RpcWhitelistEntry::parse("__cookie__:uptime").unwrap(),
                ],
                true
            )
        );

        assert!(matches!(
            parse_result(&["--conf", conf_str, "signet"]),
            Err(super::ParseError::Config(elo::config::ConfigError {
                line: Some(12),
                kind: elo::config::ConfigErrorKind::Setting(
                    elo::config::SettingError::UnknownRpcWhitelistUser(ref user)
                ),
                ..
            })) if user == "__cookie__"
        ));
        assert_eq!(
            parse_result(&[
                "--conf",
                conf_str,
                "--no-rpc-cookie",
                "--rpc-whitelist",
                "__cookie__:uptime",
                "mainnet",
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::UnknownRpcWhitelistUser(String::from("__cookie__"))
            ))
        );

        std::fs::write(
            &conf_path,
            format!(
                "datadir = \"{datadir_str}\"\nrpc = 8332\nrpc-cookie = \"{custom_cookie_str}\"\nrpc-whitelist = [\"__cookie__:uptime\"]\n\n[testnet4]\nno-rpc-cookie = true\n"
            ),
        )
        .unwrap();
        let default_cookie_keeps_whitelist = parse_options(&["--conf", conf_str, "testnet4"])
            .unwrap()
            .rpc
            .unwrap();
        assert_eq!(
            default_cookie_keeps_whitelist.auth.cookie(),
            Some(
                elo::chainparams::Network::Testnet4
                    .cookie_path(&datadir)
                    .as_path()
            )
        );
        assert_eq!(
            default_cookie_keeps_whitelist.whitelist,
            elo::rpc::RpcWhitelist::new(
                &[elo::rpc::RpcWhitelistEntry::parse("__cookie__:uptime").unwrap()],
                true
            )
        );
        let cli_default_cookie = parse_options(&["--conf", conf_str, "--no-rpc-cookie", "mainnet"])
            .unwrap()
            .rpc
            .unwrap();
        assert_eq!(
            cli_default_cookie.auth.cookie(),
            Some(
                elo::chainparams::Network::Mainnet
                    .cookie_path(&datadir)
                    .as_path()
            )
        );

        std::fs::write(&conf_path, "no-rpc-cookie = true\n").unwrap();
        let toml_no_cookie_without_rpc = parse_options(&["--conf", conf_str, "mainnet"]).unwrap();
        assert_eq!(toml_no_cookie_without_rpc.rpc, None);

        std::fs::write(
            &conf_path,
            format!(
                "datadir = \"{datadir_str}\"\nrpc = 8332\nno-rpc-cookie = true\nrpc-auth = [\"{alice}\"]\nrpc-whitelist = [\"__cookie__:uptime\"]\n"
            ),
        )
        .unwrap();
        assert!(matches!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            Err(super::ParseError::Config(elo::config::ConfigError {
                line: Some(5),
                kind: elo::config::ConfigErrorKind::Setting(
                    elo::config::SettingError::UnknownRpcWhitelistUser(ref user)
                ),
                ..
            })) if user == "__cookie__"
        ));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn no_onlynet_no_peer_and_no_connect_cli_and_toml_clearing() {
        let dir = temp_dir("clear-onlynet-peers");
        let conf_path = dir.join("elo.toml");
        let conf_str = conf_path.to_str().unwrap();

        for flag in ["--no-onlynet", "--no-peer", "--no-connect"] {
            assert_eq!(
                parse_result(&[flag, flag, "mainnet"]),
                Err(super::ParseError::DuplicateFlag(flag))
            );
            assert_eq!(
                parse_result(&[&format!("{flag}=true"), "mainnet"]),
                Err(super::ParseError::UnexpectedValue(flag))
            );
            assert_eq!(
                parse_result(&[&format!("{flag}="), "mainnet"]),
                Err(super::ParseError::UnexpectedValue(flag))
            );
        }

        for (args, expected) in [
            (
                vec!["--onlynet", "ipv4", "--no-onlynet", "mainnet"],
                super::ParseError::ConflictingFlags("--onlynet", "--no-onlynet"),
            ),
            (
                vec!["--no-onlynet", "--onlynet", "ipv4", "mainnet"],
                super::ParseError::ConflictingFlags("--onlynet", "--no-onlynet"),
            ),
            (
                vec!["--peer", "127.0.0.1:8333", "--no-peer", "mainnet"],
                super::ParseError::ConflictingFlags("--peer", "--no-peer"),
            ),
            (
                vec!["--no-peer", "--peer", "127.0.0.1:8333", "mainnet"],
                super::ParseError::ConflictingFlags("--peer", "--no-peer"),
            ),
            (
                vec!["--peer", "127.0.0.1:8333", "--no-connect", "mainnet"],
                super::ParseError::ConflictingFlags("--peer", "--no-connect"),
            ),
            (
                vec!["--no-connect", "--peer", "127.0.0.1:8333", "mainnet"],
                super::ParseError::ConflictingFlags("--peer", "--no-connect"),
            ),
            (
                vec!["--connect", "127.0.0.1:8333", "--no-peer", "mainnet"],
                super::ParseError::ConflictingFlags("--connect", "--no-peer"),
            ),
            (
                vec!["--no-peer", "--connect", "127.0.0.1:8333", "mainnet"],
                super::ParseError::ConflictingFlags("--connect", "--no-peer"),
            ),
            (
                vec!["--connect", "127.0.0.1:8333", "--no-connect", "mainnet"],
                super::ParseError::ConflictingFlags("--connect", "--no-connect"),
            ),
            (
                vec!["--no-connect", "--connect", "127.0.0.1:8333", "mainnet"],
                super::ParseError::ConflictingFlags("--connect", "--no-connect"),
            ),
            (
                vec!["--no-peer", "--no-connect", "mainnet"],
                super::ParseError::ConflictingFlags("--no-peer", "--no-connect"),
            ),
            (
                vec!["--no-connect", "--no-peer", "mainnet"],
                super::ParseError::ConflictingFlags("--no-peer", "--no-connect"),
            ),
        ] {
            assert_eq!(parse_result(&args), Err(expected), "{args:?}");
        }

        std::fs::write(
            &conf_path,
            "proxy = \"127.0.0.1:9050\"\nonlynet = [\"onion\"]\nconnect = [\"127.0.0.1:8333\"]\n\n[testnet4]\nonlynet = []\nconnect = []\n\n[regtest]\nonlynet = []\nconnect = []\n",
        )
        .unwrap();

        let t4 = parse_options(&["--conf", conf_str, "testnet4"]).unwrap();
        assert_eq!(t4.proxy.onlynet, elo::net::AllowedNetworks::ALL);
        assert_eq!(
            t4.peers,
            elo::node::PeerMode::Automatic {
                manual_peers: Vec::new(),
            }
        );

        let cli_cleared_connect = parse_options(&[
            "--conf",
            conf_str,
            "--no-onlynet",
            "--no-connect",
            "mainnet",
        ])
        .unwrap();
        assert_eq!(
            cli_cleared_connect.proxy.onlynet,
            elo::net::AllowedNetworks::ALL
        );
        assert_eq!(
            cli_cleared_connect.peers,
            elo::node::PeerMode::Automatic {
                manual_peers: Vec::new(),
            }
        );

        let cli_cleared_peer =
            parse_options(&["--conf", conf_str, "--no-onlynet", "--no-peer", "mainnet"]).unwrap();
        assert_eq!(
            cli_cleared_peer.proxy.onlynet,
            elo::net::AllowedNetworks::ALL
        );
        assert_eq!(
            cli_cleared_peer.peers,
            elo::node::PeerMode::Automatic {
                manual_peers: Vec::new(),
            }
        );

        for flag in ["--no-peer", "--no-connect"] {
            assert_eq!(
                parse_result(&["--conf", conf_str, "--no-onlynet", flag, "regtest"]),
                Err(super::ParseError::Setting(
                    elo::config::SettingError::StandaloneRequiresRpc
                )),
                "{flag}"
            );
        }
        let regtest_standalone = parse_options(&[
            "--conf",
            conf_str,
            "--no-onlynet",
            "--no-connect",
            "--listen",
            "regtest",
        ])
        .unwrap();
        assert!(regtest_standalone.peers.is_standalone());
        assert_eq!(
            regtest_standalone.proxy.onlynet,
            elo::net::AllowedNetworks::ALL
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn electrum_tls_and_public_host_cli_validation() {
        assert_eq!(
            parse_result(&[
                "--datadir",
                "/tmp/elo-tls-test",
                "--txindex",
                "--electrum-tls",
                "127.0.0.1:50002",
                "--electrum-tls-cert",
                "/tmp/a.crt",
                "--electrum-tls-key",
                "/tmp/a.key",
                "mainnet",
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresElectrumindex("electrum-tls")
            ))
        );

        assert_eq!(
            parse_result(&[
                "--datadir",
                "/tmp/elo-tls-test",
                "--txindex",
                "--electrumindex",
                "--electrum-tls",
                "127.0.0.1:50002",
                "--electrum-tls-key",
                "/tmp/a.key",
                "mainnet",
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::ElectrumTlsRequires("electrum-tls-cert")
            ))
        );

        assert_eq!(
            parse_result(&[
                "--datadir",
                "/tmp/elo-tls-test",
                "--txindex",
                "--electrumindex",
                "--electrum-tls",
                "127.0.0.1:50002",
                "--electrum-tls-cert",
                "/tmp/a.crt",
                "mainnet",
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::ElectrumTlsRequires("electrum-tls-key")
            ))
        );

        assert_eq!(
            parse_result(&["--electrum-tls-cert", "/tmp/a.crt", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresElectrumTls("electrum-tls-cert")
            ))
        );

        assert_eq!(
            parse_result(&["--electrum-tls-key", "/tmp/a.key", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresElectrumTls("electrum-tls-key")
            ))
        );

        assert_eq!(
            parse_result(&["--electrum-public-host", "example.org", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::ElectrumPublicHostRequiresElectrum
            ))
        );

        let options = parse_options(&[
            "--datadir",
            "/tmp/elo-tls-test",
            "--txindex",
            "--electrumindex",
            "--electrum",
            "127.0.0.1:50001",
            "--electrum-tls",
            "0.0.0.0:50002",
            "--electrum-tls-cert",
            "/tmp/a.crt",
            "--electrum-tls-key",
            "/tmp/a.key",
            "--electrum-public-host",
            "example.org",
            "mainnet",
        ])
        .unwrap();
        assert_eq!(options.electrum, Some("127.0.0.1:50001".parse().unwrap()));
        assert_eq!(
            options.electrum_tls,
            Some(super::ElectrumTlsOptions {
                address: "0.0.0.0:50002".parse().unwrap(),
                cert: std::path::PathBuf::from("/tmp/a.crt"),
                key: std::path::PathBuf::from("/tmp/a.key"),
            })
        );
        assert_eq!(
            options.electrum_public_host,
            elo::config::ElectrumPublicHost::new("example.org")
        );
    }

    #[test]
    fn electrum_per_ip_limit_flags_and_config_precedence() {
        assert_eq!(
            parse_result(&["--electrum-max-connections-per-ip", "8", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresElectrum("electrum-max-connections-per-ip")
            ))
        );
        assert_eq!(
            parse_result(&["--electrum-max-subscriptions-per-ip", "1000", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresElectrum("electrum-max-subscriptions-per-ip")
            ))
        );
        assert_eq!(
            parse_result(&["--electrum-limit-exclude", "10.0.0.0/24", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresElectrum("electrum-limit-exclude")
            ))
        );
        assert!(parse_options(&["--no-electrum-limit-exclude", "mainnet"]).is_ok());
        assert_eq!(
            parse_result(&[
                "--electrum-limit-exclude",
                "10.0.0.0/24",
                "--no-electrum-limit-exclude",
                "mainnet",
            ]),
            Err(super::ParseError::ConflictingFlags(
                "--electrum-limit-exclude",
                "--no-electrum-limit-exclude",
            ))
        );
        assert_eq!(
            parse_result(&["--electrum-max-connections-per-ip=0", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidElectrumMaxConnectionsPerIp("0".to_owned())
            ))
        );
        assert_eq!(
            parse_result(&["--electrum-max-connections-per-ip=65", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidElectrumMaxConnectionsPerIp("65".to_owned())
            ))
        );
        assert_eq!(
            parse_result(&["--electrum-max-subscriptions-per-ip=0", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::InvalidElectrumMaxSubscriptionsPerIp("0".to_owned())
            ))
        );

        let options = parse_options(&[
            "--datadir",
            "/tmp/elo-per-ip-test",
            "--txindex",
            "--electrumindex",
            "--electrum",
            "127.0.0.1:50001",
            "--electrum-max-connections-per-ip",
            "6",
            "--electrum-max-subscriptions-per-ip",
            "8192",
            "--electrum-limit-exclude",
            "10.0.0.0/24",
            "--electrum-limit-exclude=127.0.0.1",
            "mainnet",
        ])
        .unwrap();
        assert_eq!(
            options
                .electrum_per_ip_limits
                .max_connections_per_ip()
                .get(),
            6
        );
        assert_eq!(
            options
                .electrum_per_ip_limits
                .max_subscriptions_per_ip()
                .get(),
            8_192
        );
        assert!(
            options
                .electrum_per_ip_limits
                .is_excluded("10.0.0.42".parse().unwrap())
        );
        assert!(
            options
                .electrum_per_ip_limits
                .is_excluded("127.0.0.1".parse().unwrap())
        );
        assert!(
            !options
                .electrum_per_ip_limits
                .is_excluded("::1".parse().unwrap())
        );

        let ws_limits = parse_options(&[
            "--datadir",
            "/tmp/elo-per-ip-ws-test",
            "--txindex",
            "--electrumindex",
            "--electrum-ws",
            "50003",
            "--electrum-max-connections-per-ip",
            "7",
            "mainnet",
        ])
        .unwrap();
        assert_eq!(
            ws_limits
                .electrum_per_ip_limits
                .max_connections_per_ip()
                .get(),
            7
        );

        let dir = temp_dir("electrum-per-ip-precedence");
        let conf = dir.join("elo.toml");
        std::fs::write(
            &conf,
            "\
datadir = '/tmp/elo-per-ip-conf'
txindex = true
electrumindex = true
electrum = 50001
electrum-max-connections-per-ip = 5
electrum-max-subscriptions-per-ip = 5000
electrum-limit-exclude = ['10.0.0.0/24']
",
        )
        .unwrap();
        let conf_str = conf.to_str().unwrap();

        let from_conf = parse_options(&["--conf", conf_str, "mainnet"]).unwrap();
        assert_eq!(
            from_conf
                .electrum_per_ip_limits
                .max_connections_per_ip()
                .get(),
            5
        );
        assert_eq!(
            from_conf
                .electrum_per_ip_limits
                .max_subscriptions_per_ip()
                .get(),
            5_000
        );
        assert!(
            from_conf
                .electrum_per_ip_limits
                .is_excluded("10.0.0.1".parse().unwrap())
        );
        assert!(
            !from_conf
                .electrum_per_ip_limits
                .is_excluded("127.0.0.1".parse().unwrap())
        );

        let cleared =
            parse_options(&["--conf", conf_str, "--no-electrum-limit-exclude", "mainnet"]).unwrap();
        assert!(
            cleared
                .electrum_per_ip_limits
                .is_excluded("127.0.0.1".parse().unwrap())
        );
        assert!(
            cleared
                .electrum_per_ip_limits
                .is_excluded("::1".parse().unwrap())
        );
        assert!(
            !cleared
                .electrum_per_ip_limits
                .is_excluded("10.0.0.1".parse().unwrap())
        );

        let disabled = parse_options(&["--conf", conf_str, "--no-electrum", "mainnet"]).unwrap();
        assert_eq!(disabled.electrum, None);
        assert_eq!(
            disabled.electrum_per_ip_limits,
            elo::electrum::PerIpLimits::default()
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn blocksonly_cli_flags_and_config_overrides_work() {
        let default_opts = parse_options(&["mainnet"]).unwrap();
        assert!(!default_opts.blocksonly);

        let enabled = parse_options(&["--blocksonly", "mainnet"]).unwrap();
        assert!(enabled.blocksonly);

        let disabled = parse_options(&["--no-blocksonly", "mainnet"]).unwrap();
        assert!(!disabled.blocksonly);

        assert_eq!(
            parse_result(&["--blocksonly", "--blocksonly", "mainnet"]),
            Err(super::ParseError::DuplicateFlag("--blocksonly"))
        );
        assert_eq!(
            parse_result(&["--no-blocksonly", "--no-blocksonly", "mainnet"]),
            Err(super::ParseError::DuplicateFlag("--no-blocksonly"))
        );
        assert_eq!(
            parse_result(&["--blocksonly", "--no-blocksonly", "mainnet"]),
            Err(super::ParseError::ConflictingFlags(
                "--blocksonly",
                "--no-blocksonly"
            ))
        );
        assert_eq!(
            parse_result(&["--blocksonly=true", "mainnet"]),
            Err(super::ParseError::UnexpectedValue("--blocksonly"))
        );
        assert_eq!(
            parse_result(&["--no-blocksonly=true", "mainnet"]),
            Err(super::ParseError::UnexpectedValue("--no-blocksonly"))
        );

        let dir = temp_dir("blocksonly-conf");
        let conf_path = dir.join("elo.toml");
        std::fs::write(
            &conf_path,
            "blocksonly = true\n[testnet4]\nblocksonly = false\n",
        )
        .unwrap();
        let conf = conf_path.to_str().unwrap();

        let from_conf = parse_options(&["--conf", conf, "mainnet"]).unwrap();
        assert!(from_conf.blocksonly);

        let cli_disables = parse_options(&["--conf", conf, "--no-blocksonly", "mainnet"]).unwrap();
        assert!(!cli_disables.blocksonly);

        let section_disables = parse_options(&["--conf", conf, "testnet4"]).unwrap();
        assert!(!section_disables.blocksonly);

        let cli_enables = parse_options(&["--conf", conf, "--blocksonly", "testnet4"]).unwrap();
        assert!(cli_enables.blocksonly);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn electrum_ws_and_wss_cli_validation() {
        assert_eq!(
            parse_result(&[
                "--datadir",
                "/tmp/elo-ws-test",
                "--txindex",
                "--electrum-ws",
                "50003",
                "mainnet",
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresElectrumindex("electrum-ws")
            ))
        );

        assert_eq!(
            parse_result(&[
                "--datadir",
                "/tmp/elo-ws-test",
                "--txindex",
                "--electrum-wss",
                "50004",
                "--electrum-wss-cert",
                "/tmp/a.crt",
                "--electrum-wss-key",
                "/tmp/a.key",
                "mainnet",
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresElectrumindex("electrum-wss")
            ))
        );

        assert_eq!(
            parse_result(&[
                "--datadir",
                "/tmp/elo-ws-test",
                "--txindex",
                "--electrumindex",
                "--electrum-wss",
                "127.0.0.1:50004",
                "--electrum-wss-key",
                "/tmp/a.key",
                "mainnet",
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::ElectrumWssRequires("electrum-wss-cert")
            ))
        );

        assert_eq!(
            parse_result(&[
                "--datadir",
                "/tmp/elo-ws-test",
                "--txindex",
                "--electrumindex",
                "--electrum-wss",
                "127.0.0.1:50004",
                "--electrum-wss-cert",
                "/tmp/a.crt",
                "mainnet",
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::ElectrumWssRequires("electrum-wss-key")
            ))
        );

        assert_eq!(
            parse_result(&["--electrum-wss-cert", "/tmp/a.crt", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresElectrumWss("electrum-wss-cert")
            ))
        );

        assert_eq!(
            parse_result(&["--electrum-wss-key", "/tmp/a.key", "mainnet"]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::RequiresElectrumWss("electrum-wss-key")
            ))
        );

        assert_eq!(
            parse_result(&["--electrum-ws", "50003", "--no-electrum-ws", "mainnet"]),
            Err(super::ParseError::ConflictingFlags(
                "--electrum-ws",
                "--no-electrum-ws"
            ))
        );

        assert_eq!(
            parse_result(&["--electrum-wss", "50004", "--no-electrum-wss", "mainnet"]),
            Err(super::ParseError::ConflictingFlags(
                "--electrum-wss",
                "--no-electrum-wss"
            ))
        );

        let ws_only = parse_options(&[
            "--datadir",
            "/tmp/elo-ws-test",
            "--txindex",
            "--electrumindex",
            "--electrum-ws",
            "50003",
            "--electrum-public-host",
            "example.org",
            "mainnet",
        ])
        .unwrap();
        assert_eq!(
            ws_only.electrum_ws,
            Some("127.0.0.1:50003".parse().unwrap())
        );
        assert_eq!(ws_only.electrum_wss, None);
        assert_eq!(
            ws_only.electrum_public_host,
            elo::config::ElectrumPublicHost::new("example.org")
        );

        let wss_only = parse_options(&[
            "--datadir",
            "/tmp/elo-ws-test",
            "--txindex",
            "--electrumindex",
            "--electrum-wss",
            "50004",
            "--electrum-wss-cert",
            "/tmp/a.crt",
            "--electrum-wss-key",
            "/tmp/a.key",
            "--electrum-public-host",
            "example.org",
            "mainnet",
        ])
        .unwrap();
        assert_eq!(wss_only.electrum_ws, None);
        assert_eq!(
            wss_only.electrum_wss,
            Some(super::ElectrumTlsOptions {
                address: "127.0.0.1:50004".parse().unwrap(),
                cert: std::path::PathBuf::from("/tmp/a.crt"),
                key: std::path::PathBuf::from("/tmp/a.key"),
            })
        );
    }

    #[test]
    fn cli_tor_control_externalip_and_onion_bind_parsing() {
        let onion_host = elo::net::encode_tor_v3_host(&[0x44u8; elo::net::TORV3_PUBKEY_LEN]);
        let options = parse_options(&[
            "--listen",
            "--bind",
            "0.0.0.0:8333",
            "--bind",
            "127.0.0.1:8334=onion",
            "--torcontrol",
            "127.0.0.1:9051",
            "--torpassword",
            "my-secret",
            "--externalip",
            "8.8.8.8",
            "--externalip",
            &onion_host,
            "mainnet",
        ])
        .unwrap();
        assert_eq!(options.onion_bind, Some("127.0.0.1:8334".parse().unwrap()));
        let tor = options.tor_onion.unwrap();
        assert_eq!(
            tor.endpoint,
            elo::torcontrol::TorControlEndpoint::Tcp("127.0.0.1:9051".parse().unwrap())
        );
        assert_eq!(tor.password.as_ref().map(|p| p.as_str()), Some("my-secret"));
        assert_eq!(tor.virtual_port.get(), 8333);
        assert_eq!(options.externalip.len(), 2);

        let disabled = parse_options(&[
            "--bind",
            "127.0.0.1:8334=onion",
            "--no-listenonion",
            "--externalip",
            &onion_host,
            "mainnet",
        ])
        .unwrap();
        assert!(disabled.listen.is_some());
        assert_eq!(disabled.onion_bind, Some("127.0.0.1:8334".parse().unwrap()));
        assert_eq!(disabled.tor_onion, None);
        assert_eq!(disabled.externalip.len(), 1);

        assert!(parse_options(&["--listenonion", "--no-listenonion", "mainnet"]).is_err());
        assert!(parse_options(&["--torcontrol", "bad", "mainnet"]).is_err());
        for unroutable in ["0.0.0.0", "10.0.0.1", "127.0.0.1:8333", "[fe80::1]"] {
            assert!(parse_options(&["--externalip", unroutable, "mainnet"]).is_err());
        }
    }

    #[test]
    fn externalip_without_a_port_advertises_the_port_that_accepts_connections() {
        for (args, expected) in [
            (vec!["--listen"], "8.8.8.8:8333"),
            (vec!["--listen", "--port=9000"], "8.8.8.8:9000"),
            (vec!["--bind=0.0.0.0:9001", "--port=9000"], "8.8.8.8:9001"),
            (vec!["--bind=0.0.0.0", "--port=9000"], "8.8.8.8:9000"),
            (vec!["--bind=127.0.0.1:9002=onion"], "8.8.8.8:8333"),
        ] {
            let args: Vec<&str> = args
                .into_iter()
                .chain(["--externalip=8.8.8.8", "mainnet"])
                .collect();
            let options = parse_options(&args).unwrap();
            assert_eq!(
                options.externalip,
                [expected.parse::<elo::net::NetSocketAddr>().unwrap()],
                "{args:?}"
            );
        }
    }

    #[test]
    fn onion_settings_need_a_listener_and_an_address_of_their_own() {
        for (args, setting) in [
            (["--listenonion", "mainnet"].as_slice(), "listenonion"),
            (&["--torcontrol=127.0.0.1:9051", "mainnet"], "torcontrol"),
            (&["--torpassword=secret", "mainnet"], "torpassword"),
            (&["--no-listen", "--listenonion", "mainnet"], "listenonion"),
        ] {
            assert_eq!(
                parse_result(args),
                Err(super::ParseError::Setting(
                    elo::config::SettingError::RequiresListen(setting)
                )),
                "{args:?}"
            );
        }
        assert!(parse_options(&["--no-listenonion", "mainnet"]).is_ok());

        let address: std::net::SocketAddr = "127.0.0.1:8334".parse().unwrap();
        assert_eq!(
            parse_result(&[
                "--bind=127.0.0.1:8334",
                "--bind=127.0.0.1:8334=onion",
                "mainnet"
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::DuplicateBind(address)
            ))
        );
        assert_eq!(
            parse_result(&[
                "--whitebind=noban@127.0.0.1:8334",
                "--bind=127.0.0.1:8334=onion",
                "mainnet"
            ]),
            Err(super::ParseError::Setting(
                elo::config::SettingError::DuplicateWhitebind(address)
            ))
        );
    }

    #[test]
    fn automatic_onion_listener_leaves_configured_ports_alone() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        runtime.block_on(async {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let metrics = probe.local_addr().unwrap();
            drop(probe);
            let port = metrics.port() - 1;
            let options = parse_options(&[
                "--bind=127.0.0.1:0",
                &format!("--port={port}"),
                &format!("--metrics={metrics}"),
                "mainnet",
            ])
            .unwrap();
            let bound = super::bind_listeners(&options).unwrap();
            assert_eq!(bound.metrics.unwrap().address, metrics);
            let origins: Vec<_> = bound.p2p.iter().map(|bound| bound.origin).collect();
            assert_eq!(
                origins,
                [
                    elo::net_permissions::NetPermissions::NONE.into(),
                    elo::net_permissions::InboundOrigin::Onion,
                ]
            );
            let onion = bound.p2p[1].tcp.address;
            assert!(onion.ip().is_loopback());
            assert_ne!(onion.port(), metrics.port());
        });
    }

    #[test]
    fn explicit_onion_bind_is_the_only_onion_listener() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        runtime.block_on(async {
            for (args, origins) in [
                (
                    ["--bind=127.0.0.1:0=onion", "mainnet"].as_slice(),
                    vec![elo::net_permissions::InboundOrigin::Onion],
                ),
                (
                    &[
                        "--whitebind=noban@127.0.0.1:0",
                        "--bind=127.0.0.2:0=onion",
                        "--no-listenonion",
                        "mainnet",
                    ],
                    vec![
                        elo::net_permissions::NetPermissions::NO_BAN.into(),
                        elo::net_permissions::InboundOrigin::Onion,
                    ],
                ),
            ] {
                let options = parse_options(args).unwrap();
                let bound = super::bind_listeners(&options).unwrap();
                let bound: Vec<_> = bound.p2p.iter().map(|bound| bound.origin).collect();
                assert_eq!(bound, origins, "{args:?}");
            }
        });
    }

    #[test]
    fn maxuploadtarget_cli_and_config_precedence() {
        let default_options = parse_options(&["mainnet"]).unwrap();
        assert_eq!(
            default_options.max_upload_target,
            elo::peer_control::UploadTarget::Unlimited
        );

        let cli_options = parse_options(&["--maxuploadtarget", "5000", "mainnet"]).unwrap();
        assert_eq!(
            cli_options.max_upload_target,
            elo::peer_control::UploadTarget::from_mib(5000).unwrap()
        );

        let inline_options = parse_options(&["--maxuploadtarget=144", "mainnet"]).unwrap();
        assert_eq!(
            inline_options.max_upload_target,
            elo::peer_control::UploadTarget::from_mib(144).unwrap()
        );

        let zero_options = parse_options(&["--maxuploadtarget=0", "mainnet"]).unwrap();
        assert_eq!(
            zero_options.max_upload_target,
            elo::peer_control::UploadTarget::Unlimited
        );

        for invalid in ["-1", "1", "143", "abc", "17592186044416"] {
            assert_eq!(
                parse_result(&["--maxuploadtarget", invalid, "mainnet"]),
                Err(super::ParseError::Setting(
                    elo::config::SettingError::InvalidMaxUploadTarget(invalid.to_owned())
                ))
            );
        }

        assert_eq!(
            parse_result(&[
                "--maxuploadtarget",
                "144",
                "--maxuploadtarget",
                "5000",
                "mainnet"
            ]),
            Err(super::ParseError::DuplicateFlag("--maxuploadtarget"))
        );

        let dir =
            std::env::temp_dir().join(format!("elo-maxuploadtarget-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let conf_path = dir.join("elo.toml");
        std::fs::write(
            &conf_path,
            "maxuploadtarget = 5000\n\n[testnet4]\nmaxuploadtarget = 1000\n\n[signet]\nmaxuploadtarget = 0\n",
        )
        .unwrap();
        let conf_str = conf_path.to_str().unwrap();

        let mainnet_conf = parse_options(&["--conf", conf_str, "mainnet"]).unwrap();
        assert_eq!(
            mainnet_conf.max_upload_target,
            elo::peer_control::UploadTarget::from_mib(5000).unwrap()
        );

        let testnet4_conf = parse_options(&["--conf", conf_str, "testnet4"]).unwrap();
        assert_eq!(
            testnet4_conf.max_upload_target,
            elo::peer_control::UploadTarget::from_mib(1000).unwrap()
        );

        let signet_conf = parse_options(&["--conf", conf_str, "signet"]).unwrap();
        assert_eq!(
            signet_conf.max_upload_target,
            elo::peer_control::UploadTarget::Unlimited
        );

        let cli_override =
            parse_options(&["--conf", conf_str, "--maxuploadtarget", "0", "testnet4"]).unwrap();
        assert_eq!(
            cli_override.max_upload_target,
            elo::peer_control::UploadTarget::Unlimited
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn includeconf_reports_included_file_spans_and_protects_cookie_overwrites() {
        let dir = temp_dir("includeconf-cli");
        let primary = dir.join("elo.toml");
        let included = dir.join("included.toml");

        std::fs::write(&included, "v1 = true\nblocksonly = true\ntxindex = true\n").unwrap();
        std::fs::write(&primary, "includeconf = \"included.toml\"\n").unwrap();
        assert_eq!(
            parse_result(&["--conf", primary.to_str().unwrap(), "mainnet"]),
            Err(super::ParseError::Config(elo::config::ConfigError {
                path: included.clone(),
                line: Some(3),
                kind: elo::config::ConfigErrorKind::Setting(
                    elo::config::SettingError::RequiresDatadir("txindex")
                ),
            }))
        );

        std::fs::write(
            &included,
            "v1 = true\npeer = [\n  \"1.2.3.4:8333\",\n  \"1.2.3.4\",\n]\n",
        )
        .unwrap();
        assert_eq!(
            parse_result(&["--conf", primary.to_str().unwrap(), "mainnet"]),
            Err(super::ParseError::Config(elo::config::ConfigError {
                path: included.clone(),
                line: Some(4),
                kind: elo::config::ConfigErrorKind::Setting(
                    elo::config::SettingError::DuplicatePeer {
                        setting: "peer",
                        value: String::from("1.2.3.4"),
                    }
                ),
            }))
        );

        let secrets = dir.join("secrets.toml");
        std::fs::write(
            &secrets,
            "rpc = 8332\nrpc-auth = [\"alice:0011223344556677$0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"]\nrest = true\n",
        )
        .unwrap();
        std::fs::write(&primary, "includeconf = \"secrets.toml\"\n").unwrap();
        assert_eq!(
            parse_result(&[
                "--conf",
                primary.to_str().unwrap(),
                "--rpc-cookie",
                secrets.to_str().unwrap(),
                "mainnet",
            ]),
            Err(super::ParseError::CookieOverwritesConfig(secrets.clone()))
        );

        std::fs::write(
            &secrets,
            format!("rpc = 8332\nrpc-cookie = \"{}\"\n", secrets.display()),
        )
        .unwrap();
        assert_eq!(
            parse_result(&["--conf", primary.to_str().unwrap(), "mainnet"]),
            Err(super::ParseError::Config(elo::config::ConfigError {
                path: secrets.clone(),
                line: Some(2),
                kind: elo::config::ConfigErrorKind::CookieOverwritesConfig("rpc-cookie"),
            }))
        );

        std::fs::write(
            &secrets,
            "rpc = 8332\nrpc-auth = [\"alice:0011223344556677$0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"]\nrest = true\n",
        )
        .unwrap();
        std::fs::write(&primary, "includeconf = \"secrets.toml\"\nno-rpc = true\n").unwrap();
        let disabled = parse_options(&["--conf", primary.to_str().unwrap(), "mainnet"]).unwrap();
        assert!(disabled.rpc.is_none());

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
