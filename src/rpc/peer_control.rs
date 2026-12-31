use crate::peer_control::{
    AddNodeError, AddNodeMode, Command, NodeAddressLimit, NotFound, PeerSelector,
};

const RPC_INVALID_PARAMS: i64 = -32602;
const RPC_CLIENT_NODE_ALREADY_ADDED: i64 = -23;
const RPC_CLIENT_NODE_NOT_ADDED: i64 = -24;
const RPC_CLIENT_NODE_NOT_CONNECTED: i64 = -29;
const RPC_CLIENT_INVALID_IP_OR_SUBNET: i64 = -30;
const RPC_CLIENT_NODE_CAPACITY_REACHED: i64 = -34;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NodeAddressFilter {
    All,
    Only(crate::addr_relay::AddrNetwork),
    Unsupported,
}

const ADD_NODE_ARGS: [super::HelpArg; 3] = [
    super::HelpArg {
        name: "node",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Required,
        description: "The IP address or name of the peer, with an optional :port",
    },
    super::HelpArg {
        name: "command",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Required,
        description: "\"add\" to keep a connection to the peer, \"remove\" to take the peer off the list, or \"onetry\" to dial the peer once",
    },
    super::HelpArg {
        name: "v2transport",
        aliases: &[],
        arg_type: "boolean",
        requirement: super::Requirement::Optional {
            default: "true without --v1",
        },
        description: "Try the BIP324 v2 transport first. Ignored for \"remove\"",
    },
];

const GET_ADDED_NODE_INFO_ARGS: [super::HelpArg; 1] = [super::HelpArg {
    name: "node",
    aliases: &[],
    arg_type: "string",
    requirement: super::Requirement::Optional {
        default: "all added peers",
    },
    description: "Return only this added peer",
}];

const DISCONNECT_NODE_ARGS: [super::HelpArg; 2] = [
    super::HelpArg {
        name: "address",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Optional { default: "\"\"" },
        description: "The address of the peer, as in addr of getpeerinfo",
    },
    super::HelpArg {
        name: "nodeid",
        aliases: &[],
        arg_type: "numeric",
        requirement: super::Requirement::Optional {
            default: "the peer at address",
        },
        description: "The id of the peer, as in id of getpeerinfo. Leave address out or empty",
    },
];

const SET_BAN_ARGS: [super::HelpArg; 4] = [
    super::HelpArg {
        name: "subnet",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Required,
        description: "An IP address, an onion address, or a subnet with a prefix length or a netmask",
    },
    super::HelpArg {
        name: "command",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Required,
        description: "\"add\" to ban the subnet, or \"remove\" to lift its ban and the discouragement of its addresses",
    },
    super::HelpArg {
        name: "bantime",
        aliases: &[],
        arg_type: "numeric",
        requirement: super::Requirement::Optional { default: "0" },
        description: "How many seconds the ban lasts, or its end in UNIX epoch seconds with absolute. 0 bans for 24 h",
    },
    super::HelpArg {
        name: "absolute",
        aliases: &[],
        arg_type: "boolean",
        requirement: super::Requirement::Optional { default: "false" },
        description: "Whether bantime is a time in UNIX epoch seconds",
    },
];

pub(super) const ADD_NODE_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Network,
    name: "addnode",
    synopsis: "addnode \"node\" \"command\" ( v2transport )",
    description: "Adds a manual peer, removes one, or dials a peer once. At most 8 manual peers exist at a time, with those of --peer, --connect and onetry.",
    args: &ADD_NODE_ARGS,
    result: "null",
};

pub(super) const GET_ADDED_NODE_INFO_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Network,
    name: "getaddednodeinfo",
    synopsis: "getaddednodeinfo ( \"node\" )",
    description: "Returns the manual peers from addnode, --peer and --connect. A onetry peer is not in the list.",
    args: &GET_ADDED_NODE_INFO_ARGS,
    result: "\
[
  {
    \"addednode\": \"str\",       (string) The address or name of the peer, with its port
    \"connected\": bool,        (boolean) Whether elo is connected to the peer
    \"addresses\": [            (json array) Empty when connected is false
      {
        \"address\": \"str\",     (string) The address and port of the connection
        \"connected\": \"str\"    (string) The direction of the connection, always outbound
      }
    ]
  },
  ...
]",
};

pub(super) const DISCONNECT_NODE_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Network,
    name: "disconnectnode",
    synopsis: "disconnectnode ( \"address\" nodeid )",
    description: "Disconnects a peer at once. Give either its address or its nodeid.",
    args: &DISCONNECT_NODE_ARGS,
    result: "null",
};

pub(super) const SET_BAN_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Network,
    name: "setban",
    synopsis: "setban \"subnet\" \"command\" ( bantime absolute )",
    description: "Bans an address or a subnet, or lifts the ban. A ban disconnects the peers in the subnet and stops all dials to it. With --datadir, bans persist in banlist.json across restarts.",
    args: &SET_BAN_ARGS,
    result: "null",
};

pub(super) const LIST_BANNED_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Network,
    name: "listbanned",
    synopsis: "listbanned",
    description: "Returns the bans of setban. The addresses that elo discourages for misbehavior are not in the list.",
    args: &[],
    result: "\
[
  {
    \"address\": \"str\",         (string) The banned address or subnet
    \"ban_created\": n,         (numeric) The start of the ban in UNIX epoch seconds
    \"banned_until\": n,        (numeric) The end of the ban in UNIX epoch seconds
    \"ban_duration\": n,        (numeric) The length of the ban in seconds
    \"time_remaining\": n       (numeric) The seconds until the ban ends
  },
  ...
]",
};

const SET_NETWORK_ACTIVE_ARGS: [super::HelpArg; 1] = [super::HelpArg {
    name: "state",
    aliases: &[],
    arg_type: "boolean",
    requirement: super::Requirement::Required,
    description: "true to enable networking, false to disable",
}];

const GET_NODE_ADDRESSES_ARGS: [super::HelpArg; 2] = [
    super::HelpArg {
        name: "count",
        aliases: &[],
        arg_type: "numeric",
        requirement: super::Requirement::Optional { default: "1" },
        description: "The maximum number of addresses to return. Specify 0 to return all known addresses.",
    },
    super::HelpArg {
        name: "network",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Optional {
            default: "all networks",
        },
        description: "Return only addresses of the specified network (ipv4, ipv6, onion, i2p, cjdns)",
    },
];

pub(super) const CLEAR_BANNED_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Network,
    name: "clearbanned",
    synopsis: "clearbanned",
    description: "Lifts all bans and forgets all discouraged addresses.",
    args: &[],
    result: "null",
};

pub(super) const SET_NETWORK_ACTIVE_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Network,
    name: "setnetworkactive",
    synopsis: "setnetworkactive state",
    description: "Disable/enable all p2p network activity.",
    args: &SET_NETWORK_ACTIVE_ARGS,
    result: "true|false    (boolean) The value that was passed in",
};

pub(super) const GET_NET_TOTALS_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Network,
    name: "getnettotals",
    synopsis: "getnettotals",
    description: "Returns information about network traffic, including bytes in, bytes out, and current time.",
    args: &[],
    result: "\
{
  \"totalbytesrecv\": n,        (numeric) Total bytes received
  \"totalbytessent\": n,        (numeric) Total bytes sent
  \"timemillis\": n,            (numeric) Current UNIX epoch time in milliseconds
  \"uploadtarget\": {           (json object)
    \"timeframe\": n,           (numeric) Length of the measuring timeframe in seconds
    \"target\": n,              (numeric) Target in bytes
    \"target_reached\": bool,   (boolean) True if target is reached
    \"serve_historical_blocks\": bool, (boolean) True if serving historical blocks
    \"bytes_left_in_cycle\": n, (numeric) Bytes left in current time cycle
    \"time_left_in_cycle\": n   (numeric) Seconds left in current time cycle
  }
}",
};

pub(super) const GET_NODE_ADDRESSES_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Network,
    name: "getnodeaddresses",
    synopsis: "getnodeaddresses ( count \"network\" )",
    description: "Return known addresses, after filtering for quality and recency. These can potentially be used to find new peers in the network.",
    args: &GET_NODE_ADDRESSES_ARGS,
    result: "\
[
  {
    \"time\": n,                (numeric) The UNIX epoch time when the node was last seen
    \"services\": n,            (numeric) The services offered by the node
    \"address\": \"str\",         (string) The address of the node
    \"port\": n,                (numeric) The port number of the node
    \"network\": \"str\"          (string) The network (ipv4, ipv6, onion) the node connected through
  },
  ...
]",
};

pub(super) const GET_ADDR_MAN_INFO_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Network,
    name: "getaddrmaninfo",
    synopsis: "getaddrmaninfo",
    description: "Provides information about the node's address manager by returning the number of addresses in the `new` and `tried` tables and their sum for all networks.",
    args: &[],
    result: "\
{
  \"network\": {                (json object) The network (ipv4, ipv6, onion, i2p, cjdns, all_networks)
    \"new\": n,                 (numeric) Number of addresses in the new table
    \"tried\": n,               (numeric) Number of addresses in the tried table
    \"total\": n                (numeric) Total number of addresses in both new/tried tables
  },
  ...
}",
};

pub(super) const PING_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Network,
    name: "ping",
    synopsis: "ping",
    description: "Requests that a ping be sent to all other nodes, to measure ping time.",
    args: &[],
    result: "null",
};

fn optional_integer_param(
    value: Option<&crate::json::Value>,
) -> Result<Option<i64>, super::RpcError> {
    value
        .filter(|value| !value.is_null())
        .map(|value| {
            value.as_i64().ok_or_else(|| {
                super::RpcError::new(
                    super::RPC_TYPE_ERROR,
                    "JSON value is not an integer as expected",
                )
            })
        })
        .transpose()
}

fn ban_time_param(bantime: i64, is_absolute: bool) -> Result<crate::ban::BanTime, super::RpcError> {
    if is_absolute {
        return u64::try_from(bantime)
            .map(crate::ban::BanTime::Until)
            .map_err(|_| ban_error(crate::ban::BanError::InThePast));
    }
    Ok(u64::try_from(bantime)
        .ok()
        .and_then(std::num::NonZeroU64::new)
        .map_or_else(crate::ban::BanTime::default, crate::ban::BanTime::Lasts))
}

fn add_node_error(error: AddNodeError) -> super::RpcError {
    match error {
        AddNodeError::AlreadyAdded => {
            super::RpcError::new(RPC_CLIENT_NODE_ALREADY_ADDED, "Error: Node already added")
        }
        AddNodeError::SlotsFull => super::RpcError::new(
            RPC_CLIENT_NODE_CAPACITY_REACHED,
            format!(
                "Error: All {} manual peer slots are in use",
                crate::peer_manager::MANUAL_PEERS_MAX
            ),
        ),
        AddNodeError::Banned => {
            super::RpcError::new(super::RPC_INVALID_PARAMETER, "Error: Address is banned")
        }
        AddNodeError::V2Disabled => super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            "Error: v2transport requested but not enabled (see --v1)",
        ),
    }
}

fn ban_error(error: crate::ban::BanError) -> super::RpcError {
    match error {
        crate::ban::BanError::AlreadyBanned => super::RpcError::new(
            RPC_CLIENT_NODE_ALREADY_ADDED,
            "Error: IP/Subnet already banned",
        ),
        crate::ban::BanError::InThePast => super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            "Error: Absolute timestamp is in the past",
        ),
        crate::ban::BanError::ListFull => super::RpcError::new(
            super::RPC_MISC_ERROR,
            format!(
                "Error: The ban list is full ({} entries)",
                crate::ban::BANNED_MAX
            ),
        ),
    }
}

fn added_node_json(node: &crate::peer_control::AddedNode) -> crate::json::Value {
    let addresses = node
        .address
        .iter()
        .map(|address| {
            super::object([
                ("address", crate::json::Value::String(address.to_string())),
                (
                    "connected",
                    crate::json::Value::String(String::from("outbound")),
                ),
            ])
        })
        .collect();
    super::object([
        (
            "addednode",
            crate::json::Value::String(node.target.to_string()),
        ),
        (
            "connected",
            crate::json::Value::Bool(node.address.is_some()),
        ),
        ("addresses", crate::json::Value::Array(addresses)),
    ])
}

fn require_bool_param(
    value: Option<&crate::json::Value>,
    name: &str,
) -> Result<bool, super::RpcError> {
    assert!(!name.is_empty());
    let value = value.ok_or_else(|| {
        super::RpcError::new(super::RPC_MISC_ERROR, format!("Missing parameter: {name}"))
    })?;
    value.as_bool().ok_or_else(|| {
        super::RpcError::new(
            super::RPC_TYPE_ERROR,
            "JSON value is not a boolean as expected",
        )
    })
}

fn parse_node_address_limit(raw_count: i64) -> Result<NodeAddressLimit, super::RpcError> {
    let count_i32 = i32::try_from(raw_count)
        .map_err(|_| super::RpcError::new(super::RPC_MISC_ERROR, "JSON integer out of range"))?;
    let count_u32 = u32::try_from(count_i32).map_err(|_| {
        super::RpcError::new(super::RPC_INVALID_PARAMETER, "Address count out of range")
    })?;
    Ok(std::num::NonZeroU32::new(count_u32).map_or(NodeAddressLimit::All, NodeAddressLimit::Max))
}

fn parse_node_address_network(network: Option<&str>) -> Result<NodeAddressFilter, super::RpcError> {
    match network {
        None => Ok(NodeAddressFilter::All),
        Some("ipv4") => Ok(NodeAddressFilter::Only(
            crate::addr_relay::AddrNetwork::Ipv4,
        )),
        Some("ipv6") => Ok(NodeAddressFilter::Only(
            crate::addr_relay::AddrNetwork::Ipv6,
        )),
        Some("onion") => Ok(NodeAddressFilter::Only(
            crate::addr_relay::AddrNetwork::Onion,
        )),
        Some("i2p" | "cjdns") => Ok(NodeAddressFilter::Unsupported),
        Some(other) => Err(super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            format!("Network not recognized: {other}"),
        )),
    }
}

fn addr_network_name(network: crate::addr_relay::AddrNetwork) -> &'static str {
    match network {
        crate::addr_relay::AddrNetwork::Ipv4 => "ipv4",
        crate::addr_relay::AddrNetwork::Ipv6 => "ipv6",
        crate::addr_relay::AddrNetwork::Onion => "onion",
    }
}

fn node_address_json(entry: &crate::addr_relay::WireAddr) -> crate::json::Value {
    let addr = entry.addr.addr().to_canonical();
    let network = addr_network_name(crate::addr_relay::AddrNetwork::from_net_addr(addr));
    super::object([
        ("time", crate::json::Value::unsigned(u64::from(entry.time))),
        ("services", crate::json::Value::unsigned(entry.services)),
        ("address", crate::json::Value::String(addr.to_string())),
        (
            "port",
            crate::json::Value::unsigned(u64::from(entry.addr.port())),
        ),
        ("network", crate::json::Value::String(String::from(network))),
    ])
}

fn addrman_counts_json(counts: crate::peer_control::NetworkCounts) -> crate::json::Value {
    assert!(usize::try_from(counts.new).is_ok_and(|value| value <= crate::addrman::NEW_CAPACITY));
    assert!(
        usize::try_from(counts.tried).is_ok_and(|value| value <= crate::addrman::TRIED_CAPACITY)
    );
    let new = u64::from(counts.new);
    let tried = u64::from(counts.tried);
    super::object([
        ("new", crate::json::Value::unsigned(new)),
        ("tried", crate::json::Value::unsigned(tried)),
        ("total", crate::json::Value::unsigned(new + tried)),
    ])
}

fn ban_json(ban: &crate::ban::Ban, now_secs: u64) -> crate::json::Value {
    assert!(ban.created_secs < ban.until_secs);
    assert!(now_secs < ban.until_secs);
    super::object([
        (
            "address",
            crate::json::Value::String(ban.subnet.to_string()),
        ),
        (
            "ban_created",
            crate::json::Value::unsigned(ban.created_secs),
        ),
        ("banned_until", crate::json::Value::unsigned(ban.until_secs)),
        (
            "ban_duration",
            crate::json::Value::unsigned(ban.until_secs - ban.created_secs),
        ),
        (
            "time_remaining",
            crate::json::Value::unsigned(ban.until_secs - now_secs),
        ),
    ])
}

impl super::Server {
    async fn control<T>(
        &self,
        command: impl FnOnce(crate::peer_control::Reply<T>) -> Command,
    ) -> Result<T, super::RpcError> {
        let unavailable =
            || super::RpcError::new(super::RPC_INTERNAL_ERROR, "Peer control is unavailable");
        let controller = self.peer_controller.as_ref().ok_or_else(unavailable)?;
        controller.call(command).await.ok_or_else(unavailable)
    }

    fn peer_target(&self, text: &str) -> Option<crate::node::PeerTarget> {
        crate::config::peer_target(text, self.chain.network())
    }

    fn dial_target(&self, text: &str) -> Result<crate::node::PeerTarget, super::RpcError> {
        let target = self.peer_target(text).ok_or_else(|| {
            super::RpcError::new(
                RPC_CLIENT_INVALID_IP_OR_SUBNET,
                "Error: Invalid node address",
            )
        })?;
        target.check_route(self.proxy).map_err(|error| {
            let reason = match error {
                crate::node::RouteError::NetworkDisabled => {
                    "Error: onlynet blocks the network of this node"
                }
                crate::node::RouteError::OnionNeedsProxy => {
                    "Error: An onion node needs --proxy or --onion"
                }
            };
            super::RpcError::new(super::RPC_INVALID_PARAMETER, reason)
        })?;
        Ok(target)
    }

    pub(super) async fn add_node(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [node_value, command_value, v2_value] = super::take_params(params, &ADD_NODE_ARGS)?;
        let node = super::require_str_param(node_value.as_ref(), "node")?;
        let command = super::require_str_param(command_value.as_ref(), "command")?;
        let v2 = super::optional_bool_param(v2_value.as_ref())?;
        let mode = match command {
            "add" => AddNodeMode::Keep,
            "onetry" => AddNodeMode::Once,
            "remove" => {
                let not_added = || {
                    super::RpcError::new(
                        RPC_CLIENT_NODE_NOT_ADDED,
                        "Error: Node could not be removed. It has not been added previously.",
                    )
                };
                let target = self.peer_target(node).ok_or_else(not_added)?;
                self.control(|reply| Command::RemoveNode { target, reply })
                    .await?
                    .map_err(|NotFound| not_added())?;
                return Ok(crate::json::Value::Null);
            }
            _ => {
                return Err(super::RpcError::new(
                    super::RPC_INVALID_PARAMETER,
                    "Error: command must be \"add\", \"remove\" or \"onetry\"",
                ));
            }
        };
        let target = self.dial_target(node)?;
        self.control(|reply| Command::AddNode {
            target,
            mode,
            v2,
            reply,
        })
        .await?
        .map_err(add_node_error)?;
        Ok(crate::json::Value::Null)
    }

    pub(super) async fn get_added_node_info(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [node_value] = super::take_params(params, &GET_ADDED_NODE_INFO_ARGS)?;
        let node = super::optional_str_param(node_value.as_ref())?;
        let mut added = self.control(|reply| Command::AddedNodes { reply }).await?;
        if let Some(node) = node {
            let target = self.peer_target(node);
            added.retain(|added| Some(&added.target) == target.as_ref());
            if added.is_empty() {
                return Err(super::RpcError::new(
                    RPC_CLIENT_NODE_NOT_ADDED,
                    "Error: Node has not been added.",
                ));
            }
        }
        Ok(crate::json::Value::Array(
            added.iter().map(added_node_json).collect(),
        ))
    }

    pub(super) async fn disconnect_node(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [address_value, id_value] = super::take_params(params, &DISCONNECT_NODE_ARGS)?;
        let address = super::optional_str_param(address_value.as_ref())?;
        let id = optional_integer_param(id_value.as_ref())?;
        let not_connected = || {
            super::RpcError::new(
                RPC_CLIENT_NODE_NOT_CONNECTED,
                "Node not found in connected nodes",
            )
        };
        let peer = match (address, id) {
            (Some(address), None) => self.peer_target(address).map(PeerSelector::Target),
            (None | Some(""), Some(id)) => u64::try_from(id)
                .ok()
                .map(|id| PeerSelector::Id(crate::peer_manager::PeerId::new(id))),
            (Some(_), Some(_)) | (None, None) => {
                return Err(super::RpcError::new(
                    RPC_INVALID_PARAMS,
                    "Only one of address and nodeid should be provided.",
                ));
            }
        }
        .ok_or_else(not_connected)?;
        self.control(|reply| Command::Disconnect { peer, reply })
            .await?
            .map_err(|NotFound| not_connected())?;
        Ok(crate::json::Value::Null)
    }

    pub(super) async fn set_ban(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [subnet_value, command_value, time_value, absolute_value] =
            super::take_params(params, &SET_BAN_ARGS)?;
        let subnet = super::require_str_param(subnet_value.as_ref(), "subnet")?;
        let command = super::require_str_param(command_value.as_ref(), "command")?;
        let bantime = optional_integer_param(time_value.as_ref())?.unwrap_or(0);
        let is_absolute = super::optional_bool_param(absolute_value.as_ref())?.unwrap_or(false);
        let is_add = match command {
            "add" => true,
            "remove" => false,
            _ => {
                return Err(super::RpcError::new(
                    super::RPC_INVALID_PARAMETER,
                    "Error: command must be \"add\" or \"remove\"",
                ));
            }
        };
        let target = crate::ban::BanTarget::parse(subnet).ok_or_else(|| {
            super::RpcError::new(RPC_CLIENT_INVALID_IP_OR_SUBNET, "Error: Invalid IP/Subnet")
        })?;
        if is_add {
            let time = ban_time_param(bantime, is_absolute)?;
            self.control(|reply| Command::Ban {
                target,
                time,
                reply,
            })
            .await?
            .map_err(ban_error)?;
        } else {
            self.control(|reply| Command::Unban { target, reply })
                .await?
                .map_err(|NotFound| {
                    super::RpcError::new(
                        RPC_CLIENT_INVALID_IP_OR_SUBNET,
                        "Error: Unban failed. Requested address/subnet was not previously manually banned.",
                    )
                })?;
        }
        Ok(crate::json::Value::Null)
    }

    pub(super) async fn list_banned(&self) -> Result<crate::json::Value, super::RpcError> {
        let listed = self.control(|reply| Command::ListBans { reply }).await?;
        Ok(crate::json::Value::Array(
            listed
                .bans
                .iter()
                .map(|ban| ban_json(ban, listed.now_secs))
                .collect(),
        ))
    }

    pub(super) async fn clear_banned(&self) -> Result<crate::json::Value, super::RpcError> {
        self.control(|reply| Command::ClearBans { reply }).await?;
        Ok(crate::json::Value::Null)
    }

    fn require_peer_controller_available(&self) -> Result<(), super::RpcError> {
        let available = self
            .peer_controller
            .as_ref()
            .is_some_and(crate::peer_control::PeerController::is_available);
        if available {
            Ok(())
        } else {
            Err(super::RpcError::new(
                super::RPC_INTERNAL_ERROR,
                "Peer control is unavailable",
            ))
        }
    }

    pub(super) async fn set_network_active(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [state_value] = super::take_params(params, &SET_NETWORK_ACTIVE_ARGS)?;
        let active = require_bool_param(state_value.as_ref(), "state")?;
        let state = self
            .control(|reply| Command::SetNetworkActive { active, reply })
            .await?;
        assert_eq!(state, active);
        Ok(crate::json::Value::Bool(state))
    }

    pub(super) async fn get_net_totals(&self) -> Result<crate::json::Value, super::RpcError> {
        let totals = self.control(|reply| Command::NetTotals { reply }).await?;
        let upload_target = super::object([
            (
                "timeframe",
                crate::json::Value::unsigned(totals.upload_target.timeframe),
            ),
            (
                "target",
                crate::json::Value::unsigned(totals.upload_target.target),
            ),
            (
                "target_reached",
                crate::json::Value::Bool(totals.upload_target.target_reached),
            ),
            (
                "serve_historical_blocks",
                crate::json::Value::Bool(totals.upload_target.serve_historical_blocks),
            ),
            (
                "bytes_left_in_cycle",
                crate::json::Value::unsigned(totals.upload_target.bytes_left_in_cycle),
            ),
            (
                "time_left_in_cycle",
                crate::json::Value::unsigned(totals.upload_target.time_left_in_cycle),
            ),
        ]);
        Ok(super::object([
            (
                "totalbytesrecv",
                crate::json::Value::unsigned(totals.total_bytes_recv),
            ),
            (
                "totalbytessent",
                crate::json::Value::unsigned(totals.total_bytes_sent),
            ),
            (
                "timemillis",
                crate::json::Value::unsigned(totals.time_millis),
            ),
            ("uploadtarget", upload_target),
        ]))
    }

    pub(super) async fn get_node_addresses(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [count_value, network_value] = super::take_params(params, &GET_NODE_ADDRESSES_ARGS)?;
        let raw_count = optional_integer_param(count_value.as_ref())?.unwrap_or(1);
        let limit = parse_node_address_limit(raw_count)?;
        let network =
            match parse_node_address_network(super::optional_str_param(network_value.as_ref())?)? {
                NodeAddressFilter::All => None,
                NodeAddressFilter::Only(addr_network) => Some(addr_network),
                NodeAddressFilter::Unsupported => {
                    self.require_peer_controller_available()?;
                    return Ok(crate::json::Value::Array(Vec::new()));
                }
            };
        let addresses = self
            .control(|reply| Command::NodeAddresses {
                limit,
                network,
                reply,
            })
            .await?;
        Ok(crate::json::Value::Array(
            addresses.iter().map(node_address_json).collect(),
        ))
    }

    pub(super) async fn get_addrman_info(&self) -> Result<crate::json::Value, super::RpcError> {
        let info = self.control(|reply| Command::AddrManInfo { reply }).await?;
        let empty = crate::peer_control::NetworkCounts { new: 0, tried: 0 };
        let all = crate::peer_control::NetworkCounts {
            new: info
                .ipv4
                .new
                .checked_add(info.ipv6.new)
                .and_then(|sum| sum.checked_add(info.onion.new))
                .expect("addrman new counts fit in u32"),
            tried: info
                .ipv4
                .tried
                .checked_add(info.ipv6.tried)
                .and_then(|sum| sum.checked_add(info.onion.tried))
                .expect("addrman tried counts fit in u32"),
        };
        Ok(super::object([
            ("ipv4", addrman_counts_json(info.ipv4)),
            ("ipv6", addrman_counts_json(info.ipv6)),
            ("onion", addrman_counts_json(info.onion)),
            ("i2p", addrman_counts_json(empty)),
            ("cjdns", addrman_counts_json(empty)),
            ("all_networks", addrman_counts_json(all)),
        ]))
    }

    pub(super) async fn ping(&self) -> Result<crate::json::Value, super::RpcError> {
        self.control(|reply| Command::Ping { reply }).await?;
        Ok(crate::json::Value::Null)
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{basic_auth, field, ok_json, start_server, temp_cookie};
    use crate::peer_control::Command;

    const PROXY: &str = "127.0.0.1:9050";

    struct Rpc {
        chain: crate::chain_owner::test_support::TestChain,
        proxy: crate::net::ProxyConfig,
        runtime: tokio::runtime::Runtime,
    }

    impl Rpc {
        fn new(proxy: crate::net::ProxyConfig) -> Rpc {
            Rpc {
                chain: crate::chain_owner::test_support::TestChain::new(
                    crate::chainparams::Network::Regtest,
                ),
                proxy,
                runtime: tokio::runtime::Builder::new_current_thread()
                    .build()
                    .unwrap(),
            }
        }

        fn call(
            &self,
            method: &str,
            params: &str,
            node: Option<&dyn Fn(Command)>,
        ) -> crate::json::Value {
            let mut server = start_server(&self.chain, temp_cookie("peer-control")).unwrap();
            server.proxy = self.proxy;
            let (controller, mut commands) = crate::peer_control::channel();
            let server = server.with_peer_controller(controller);
            let auth = basic_auth(&server);
            let body =
                format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
            let request = crate::http::Request {
                method: "POST",
                target: "/",
                authorization: Some(&auth),
                body: body.as_bytes(),
            };
            let mut answer = std::pin::pin!(server.answer(request));
            let answer = self.runtime.block_on(std::future::poll_fn(|context| {
                if let std::task::Poll::Ready(command) = commands.poll_next(context) {
                    let node = node.expect("the request reaches no node");
                    node(command.unwrap());
                }
                answer.as_mut().poll(context)
            }));
            match answer {
                crate::http::Answer::Reply(response) => ok_json(response),
                crate::http::Answer::Wait(_) => panic!("the request waits"),
            }
        }

        fn result(&self, method: &str, params: &str, node: &dyn Fn(Command)) -> String {
            let reply = self.call(method, params, Some(node));
            field(&reply, "result").to_json()
        }

        fn error(
            &self,
            method: &str,
            params: &str,
            node: Option<&dyn Fn(Command)>,
        ) -> (i64, String) {
            let reply = self.call(method, params, node);
            let error = field(&reply, "error");
            (
                field(error, "code").as_i64().unwrap(),
                String::from(field(error, "message").as_str().unwrap()),
            )
        }
    }

    #[test]
    fn addnode_sends_the_target_mode_and_transport_to_the_node() {
        use crate::peer_control::{AddNodeError, AddNodeMode};
        let rpc = Rpc::new(crate::net::ProxyConfig::default());
        for (params, shown, expected_mode, expected_v2) in [
            (
                r#"["1.2.3.4","add"]"#,
                "1.2.3.4:18444",
                AddNodeMode::Keep,
                None,
            ),
            (
                r#"{"node":"[::1]:5","command":"onetry","v2transport":false}"#,
                "[::1]:5",
                AddNodeMode::Once,
                Some(false),
            ),
            (
                r#"["name.test:7","add",true]"#,
                "name.test:7",
                AddNodeMode::Keep,
                Some(true),
            ),
        ] {
            let result = rpc.result("addnode", params, &|command| {
                let Command::AddNode {
                    target,
                    mode,
                    v2,
                    reply,
                } = command
                else {
                    panic!("{command:?}");
                };
                assert_eq!(target.to_string(), shown);
                assert_eq!(mode, expected_mode);
                assert_eq!(v2, expected_v2);
                reply.send(Ok(()));
            });
            assert_eq!(result, "null");
        }
        for (error, code, message) in [
            (AddNodeError::AlreadyAdded, -23, "Error: Node already added"),
            (
                AddNodeError::SlotsFull,
                -34,
                "Error: All 8 manual peer slots are in use",
            ),
            (AddNodeError::Banned, -8, "Error: Address is banned"),
            (
                AddNodeError::V2Disabled,
                -8,
                "Error: v2transport requested but not enabled (see --v1)",
            ),
        ] {
            let refused = rpc.error(
                "addnode",
                r#"["1.2.3.4","add"]"#,
                Some(&|command| {
                    let Command::AddNode { reply, .. } = command else {
                        panic!("{command:?}");
                    };
                    reply.send(Err(error));
                }),
            );
            assert_eq!(refused, (code, String::from(message)));
        }
    }

    #[test]
    fn a_missing_node_gets_the_error_of_each_method() {
        use crate::peer_control::NotFound;
        let rpc = Rpc::new(crate::net::ProxyConfig::default());
        let refuse = |command| match command {
            Command::RemoveNode { reply, .. }
            | Command::Disconnect { reply, .. }
            | Command::Unban { reply, .. } => reply.send(Err(NotFound)),
            Command::AddedNodes { reply } => reply.send(Vec::new()),
            other => panic!("{other:?}"),
        };
        for (method, params, code) in [
            ("addnode", r#"["1.2.3.4","remove"]"#, -24),
            ("getaddednodeinfo", r#"["1.2.3.4"]"#, -24),
            ("getaddednodeinfo", r#"["bad name"]"#, -24),
            ("disconnectnode", r#"["1.2.3.4:1"]"#, -29),
            ("disconnectnode", r#"["",7]"#, -29),
            ("setban", r#"["1.2.3.4","remove"]"#, -30),
        ] {
            assert_eq!(
                rpc.error(method, params, Some(&refuse)).0,
                code,
                "{method} {params}"
            );
        }
        assert_eq!(rpc.result("getaddednodeinfo", "[]", &refuse), "[]");
    }

    #[test]
    fn bad_parameters_do_not_reach_the_node() {
        let rpc = Rpc::new(crate::net::ProxyConfig::default());
        for (method, params, code) in [
            ("addnode", "[]", -1),
            ("addnode", r#"["1.2.3.4"]"#, -1),
            ("addnode", r#"["1.2.3.4","ADD"]"#, -8),
            ("addnode", r#"["1.2.3.4","add",1]"#, -3),
            ("addnode", r#"["1.2.3.4:0","add"]"#, -30),
            ("addnode", r#"["bad name","onetry"]"#, -30),
            ("addnode", r#"["bad name","remove"]"#, -24),
            ("disconnectnode", "[]", -32602),
            ("disconnectnode", r#"["1.2.3.4:1",1]"#, -32602),
            ("disconnectnode", r#"["bad name"]"#, -29),
            ("disconnectnode", r#"[""]"#, -29),
            ("disconnectnode", r#"["",-1]"#, -29),
            ("disconnectnode", r#"["","1"]"#, -3),
            ("setban", r#"["1.2.3.4"]"#, -1),
            ("setban", r#"["1.2.3.4","ban"]"#, -8),
            ("setban", r#"["1.2.3.4/33","add"]"#, -30),
            ("setban", r#"["name.test","remove"]"#, -30),
            ("setban", r#"["1.2.3.4","add","1"]"#, -3),
            ("setban", r#"["1.2.3.4","add",1,1]"#, -3),
            ("setban", r#"["1.2.3.4","add",-1,true]"#, -8),
            ("listbanned", "[1]", -1),
            ("clearbanned", "[1]", -1),
            ("setnetworkactive", "[]", -1),
            ("setnetworkactive", "[1]", -3),
            ("setnetworkactive", r#"["true"]"#, -3),
            ("setnetworkactive", "[null]", -3),
            ("setnetworkactive", "[true,false]", -1),
            ("getnettotals", "[1]", -1),
            ("getaddrmaninfo", "[1]", -1),
            ("ping", "[1]", -1),
            ("getnodeaddresses", r#"["1"]"#, -3),
            ("getnodeaddresses", "[-1]", -8),
            ("getnodeaddresses", "[2147483648]", -1),
            ("getnodeaddresses", "[-2147483649]", -1),
            ("getnodeaddresses", "[1,2]", -3),
            ("getnodeaddresses", r#"[1,"unknown"]"#, -8),
            ("getnodeaddresses", r#"[1,""]"#, -8),
            ("getnodeaddresses", r#"[1,"ipv4",true]"#, -1),
        ] {
            assert_eq!(rpc.error(method, params, None).0, code, "{method} {params}");
        }
    }

    #[test]
    fn addnode_refuses_a_node_on_a_network_that_elo_does_not_dial() {
        let onion = crate::net::NetAddr::TorV3([7; 32]);
        let blocked = "Error: onlynet blocks the network of this node";
        let no_proxy = "Error: An onion node needs --proxy or --onion";
        let params = |node: &str| format!(r#"["{node}","add"]"#);
        let direct = Rpc::new(crate::net::ProxyConfig::default());
        assert_eq!(
            direct.error("addnode", &params(&onion.to_string()), None),
            (-8, String::from(no_proxy))
        );
        let onion_only = Rpc::new(crate::net::ProxyConfig {
            proxy: Some(PROXY.parse().unwrap()),
            onion: None,
            onlynet: crate::net::AllowedNetworks {
                ipv4: false,
                ipv6: false,
                onion: true,
            },
        });
        for node in ["1.2.3.4", "name.test"] {
            assert_eq!(
                onion_only.error("addnode", &params(node), None),
                (-8, String::from(blocked))
            );
        }
        let accept = |command| {
            let Command::AddNode { reply, .. } = command else {
                panic!("{command:?}");
            };
            reply.send(Ok(()));
        };
        assert_eq!(
            onion_only.result("addnode", &params(&onion.to_string()), &accept),
            "null"
        );
    }

    #[test]
    fn getaddednodeinfo_shows_each_connection_or_one_node() {
        let rpc = Rpc::new(crate::net::ProxyConfig::default());
        let target =
            |text| crate::config::peer_target(text, crate::chainparams::Network::Regtest).unwrap();
        let socket: std::net::SocketAddr = "1.2.3.4:18444".parse().unwrap();
        let added = |command| {
            let Command::AddedNodes { reply } = command else {
                panic!("{command:?}");
            };
            reply.send(vec![
                crate::peer_control::AddedNode {
                    target: target("name.test"),
                    address: Some(socket.into()),
                },
                crate::peer_control::AddedNode {
                    target: target("5.6.7.8:9"),
                    address: None,
                },
            ]);
        };
        let first = r#"{"addednode":"name.test:18444","connected":true,"addresses":[{"address":"1.2.3.4:18444","connected":"outbound"}]}"#;
        let second = r#"{"addednode":"5.6.7.8:9","connected":false,"addresses":[]}"#;
        assert_eq!(
            rpc.result("getaddednodeinfo", "[]", &added),
            format!("[{first},{second}]")
        );
        assert_eq!(
            rpc.result("getaddednodeinfo", r#"["5.6.7.8:9"]"#, &added),
            format!("[{second}]")
        );
    }

    #[test]
    fn disconnectnode_selects_by_address_or_id() {
        use crate::peer_control::PeerSelector;
        let rpc = Rpc::new(crate::net::ProxyConfig::default());
        let target =
            crate::config::peer_target("1.2.3.4:5", crate::chainparams::Network::Regtest).unwrap();
        let id = PeerSelector::Id(crate::peer_manager::PeerId::new(7));
        for (params, expected) in [
            (r#"["1.2.3.4:5"]"#, PeerSelector::Target(target)),
            (r#"["",7]"#, id.clone()),
            (r#"{"nodeid":7}"#, id),
        ] {
            let result = rpc.result("disconnectnode", params, &|command| {
                let Command::Disconnect { peer, reply } = command else {
                    panic!("{command:?}");
                };
                assert_eq!(peer, expected);
                reply.send(Ok(()));
            });
            assert_eq!(result, "null");
        }
    }

    #[test]
    fn setban_listbanned_and_clearbanned_convert_times_and_errors() {
        use crate::ban::{BanError, BanTarget, BanTime};
        let rpc = Rpc::new(crate::net::ProxyConfig::default());
        let lasts = |secs: u64| BanTime::Lasts(secs.try_into().unwrap());
        for (rest, expected) in [
            ("", lasts(86_400)),
            (",0", lasts(86_400)),
            (",-5", lasts(86_400)),
            (",60", lasts(60)),
            (",60,false", lasts(60)),
            (",60,true", BanTime::Until(60)),
        ] {
            let params = format!(r#"["1.2.3.4/8","add"{rest}]"#);
            let result = rpc.result("setban", &params, &|command| {
                let Command::Ban {
                    target,
                    time,
                    reply,
                } = command
                else {
                    panic!("{command:?}");
                };
                assert_eq!(target.subnet().to_string(), "1.0.0.0/8");
                assert_eq!(time, expected);
                reply.send(Ok(()));
            });
            assert_eq!(result, "null");
        }
        for (error, code) in [
            (BanError::AlreadyBanned, -23),
            (BanError::InThePast, -8),
            (BanError::ListFull, -1),
        ] {
            let refused = rpc.error(
                "setban",
                r#"["1.2.3.4","add"]"#,
                Some(&|command| {
                    let Command::Ban { reply, .. } = command else {
                        panic!("{command:?}");
                    };
                    reply.send(Err(error));
                }),
            );
            assert_eq!(refused.0, code);
        }
        let unbanned = rpc.result("setban", r#"["1.2.3.4","remove"]"#, &|command| {
            let Command::Unban { target, reply } = command else {
                panic!("{command:?}");
            };
            assert_eq!(target.subnet().to_string(), "1.2.3.4/32");
            reply.send(Ok(()));
        });
        assert_eq!(unbanned, "null");
        let listed = rpc.result("listbanned", "[]", &|command| {
            let Command::ListBans { reply } = command else {
                panic!("{command:?}");
            };
            reply.send(crate::peer_control::Bans {
                now_secs: 130,
                bans: vec![crate::ban::Ban {
                    subnet: BanTarget::parse("1.2.3.4").unwrap().subnet(),
                    created_secs: 100,
                    until_secs: 160,
                }],
            });
        });
        assert_eq!(
            listed,
            r#"[{"address":"1.2.3.4/32","ban_created":100,"banned_until":160,"ban_duration":60,"time_remaining":30}]"#
        );
        let cleared = rpc.result("clearbanned", "[]", &|command| {
            let Command::ClearBans { reply } = command else {
                panic!("{command:?}");
            };
            reply.send(());
        });
        assert_eq!(cleared, "null");
    }

    #[test]
    fn setnetworkactive_getnettotals_getnodeaddresses_getaddrmaninfo_and_ping_format_responses() {
        use crate::peer_control::{AddrManInfo, NetTotals, NetworkCounts, NodeAddressLimit};
        let rpc = Rpc::new(crate::net::ProxyConfig::default());

        for (params, expected) in [
            ("[false]", false),
            ("[true]", true),
            (r#"{"state":false}"#, false),
        ] {
            let result = rpc.result("setnetworkactive", params, &|command| {
                let Command::SetNetworkActive { active, reply } = command else {
                    panic!("{command:?}");
                };
                assert_eq!(active, expected);
                reply.send(active);
            });
            assert_eq!(result, expected.to_string());
        }

        let totals = rpc.result("getnettotals", "[]", &|command| {
            let Command::NetTotals { reply } = command else {
                panic!("{command:?}");
            };
            reply.send(NetTotals {
                total_bytes_recv: 1234,
                total_bytes_sent: 5678,
                time_millis: 1_700_000_000_123,
                upload_target: crate::peer_control::UploadTargetStats::unlimited(),
            });
        });
        assert_eq!(
            totals,
            r#"{"totalbytesrecv":1234,"totalbytessent":5678,"timemillis":1700000000123,"uploadtarget":{"timeframe":86400,"target":0,"target_reached":false,"serve_historical_blocks":true,"bytes_left_in_cycle":0,"time_left_in_cycle":0}}"#
        );

        let capped_totals = rpc.result("getnettotals", "[]", &|command| {
            let Command::NetTotals { reply } = command else {
                panic!("{command:?}");
            };
            reply.send(NetTotals {
                total_bytes_recv: 4321,
                total_bytes_sent: 8765,
                time_millis: 1_700_000_001_000,
                upload_target: crate::peer_control::UploadTargetStats {
                    timeframe: crate::peer_control::UPLOAD_TARGET_TIMEFRAME_SECS,
                    target: 5_242_880_000,
                    target_reached: true,
                    serve_historical_blocks: false,
                    bytes_left_in_cycle: 0,
                    time_left_in_cycle: 12_345,
                },
            });
        });
        assert_eq!(
            capped_totals,
            r#"{"totalbytesrecv":4321,"totalbytessent":8765,"timemillis":1700000001000,"uploadtarget":{"timeframe":86400,"target":5242880000,"target_reached":true,"serve_historical_blocks":false,"bytes_left_in_cycle":0,"time_left_in_cycle":12345}}"#
        );

        let onion = crate::net::NetAddr::TorV3([7_u8; 32]);
        let onion_str = onion.to_string();
        let nonzero = |n| std::num::NonZeroU32::new(n).unwrap();
        for (params, expected_limit, expected_network) in [
            ("[]", NodeAddressLimit::Max(nonzero(1)), None),
            ("[0]", NodeAddressLimit::All, None),
            ("[null,null]", NodeAddressLimit::Max(nonzero(1)), None),
            (
                r#"[5,"ipv4"]"#,
                NodeAddressLimit::Max(nonzero(5)),
                Some(crate::addr_relay::AddrNetwork::Ipv4),
            ),
            (
                r#"{"count":2,"network":"ipv6"}"#,
                NodeAddressLimit::Max(nonzero(2)),
                Some(crate::addr_relay::AddrNetwork::Ipv6),
            ),
            (
                r#"[0,"onion"]"#,
                NodeAddressLimit::All,
                Some(crate::addr_relay::AddrNetwork::Onion),
            ),
        ] {
            let addresses = rpc.result("getnodeaddresses", params, &|command| {
                let Command::NodeAddresses {
                    limit,
                    network,
                    reply,
                } = command
                else {
                    panic!("{command:?}");
                };
                assert_eq!(limit, expected_limit);
                assert_eq!(network, expected_network);
                reply.send(vec![
                    crate::addr_relay::WireAddr {
                        addr: crate::net::NetSocketAddr::from(
                            "1.2.3.4:8333".parse::<std::net::SocketAddr>().unwrap(),
                        ),
                        services: 1033,
                        time: 1_700_000_001,
                    },
                    crate::addr_relay::WireAddr {
                        addr: crate::net::NetSocketAddr::new(onion, 8333),
                        services: 9,
                        time: 1_700_000_002,
                    },
                ]);
            });
            assert_eq!(
                addresses,
                format!(
                    r#"[{{"time":1700000001,"services":1033,"address":"1.2.3.4","port":8333,"network":"ipv4"}},{{"time":1700000002,"services":9,"address":"{onion_str}","port":8333,"network":"onion"}}]"#
                )
            );
        }
        for params in [r#"[3,"i2p"]"#, r#"[3,"cjdns"]"#] {
            let reply = rpc.call("getnodeaddresses", params, None);
            assert_eq!(field(&reply, "result").to_json(), "[]");
        }

        let info = rpc.result("getaddrmaninfo", "[]", &|command| {
            let Command::AddrManInfo { reply } = command else {
                panic!("{command:?}");
            };
            reply.send(AddrManInfo {
                ipv4: NetworkCounts { new: 10, tried: 3 },
                ipv6: NetworkCounts { new: 4, tried: 1 },
                onion: NetworkCounts { new: 2, tried: 5 },
            });
        });
        assert_eq!(
            info,
            r#"{"ipv4":{"new":10,"tried":3,"total":13},"ipv6":{"new":4,"tried":1,"total":5},"onion":{"new":2,"tried":5,"total":7},"i2p":{"new":0,"tried":0,"total":0},"cjdns":{"new":0,"tried":0,"total":0},"all_networks":{"new":16,"tried":9,"total":25}}"#
        );

        let pinged = rpc.result("ping", "[]", &|command| {
            let Command::Ping { reply } = command else {
                panic!("{command:?}");
            };
            reply.send(());
        });
        assert_eq!(pinged, "null");
    }

    #[test]
    fn getnetworkinfo_reflects_peer_controller_network_active_flag() {
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let standalone = start_server(&chain, temp_cookie("net-active-standalone")).unwrap();
        let auth = basic_auth(&standalone);
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"getnetworkinfo"}"#;
        let reply = ok_json(super::super::tests::post(&standalone, Some(&auth), body));
        assert_eq!(
            field(field(&reply, "result"), "networkactive").as_bool(),
            Some(true)
        );

        let (controller, commands) = crate::peer_control::channel();
        let server = start_server(&chain, temp_cookie("net-active-controlled"))
            .unwrap()
            .with_peer_controller(controller);
        let auth = basic_auth(&server);
        let reply = ok_json(super::super::tests::post(&server, Some(&auth), body));
        assert_eq!(
            field(field(&reply, "result"), "networkactive").as_bool(),
            Some(true)
        );

        commands.set_network_active(false);
        let reply = ok_json(super::super::tests::post(&server, Some(&auth), body));
        assert_eq!(
            field(field(&reply, "result"), "networkactive").as_bool(),
            Some(false)
        );

        commands.set_network_active(true);
        let reply = ok_json(super::super::tests::post(&server, Some(&auth), body));
        assert_eq!(
            field(field(&reply, "result"), "networkactive").as_bool(),
            Some(true)
        );
    }

    #[test]
    fn a_server_without_a_node_refuses_peer_control() {
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let server = start_server(&chain, temp_cookie("no-control")).unwrap();
        let auth = basic_auth(&server);
        for body in [
            r#"{"jsonrpc":"2.0","id":1,"method":"listbanned"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"getnodeaddresses","params":[1,"i2p"]}"#,
        ] {
            let reply = ok_json(super::super::tests::post(&server, Some(&auth), body));
            assert_eq!(
                field(field(&reply, "error"), "code").as_i64(),
                Some(super::super::RPC_INTERNAL_ERROR)
            );
        }
    }
}
