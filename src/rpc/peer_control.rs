use crate::peer_control::{AddNodeError, AddNodeMode, Command, NotFound, PeerSelector};

const RPC_INVALID_PARAMS: i64 = -32602;
const RPC_CLIENT_NODE_ALREADY_ADDED: i64 = -23;
const RPC_CLIENT_NODE_NOT_ADDED: i64 = -24;
const RPC_CLIENT_NODE_NOT_CONNECTED: i64 = -29;
const RPC_CLIENT_INVALID_IP_OR_SUBNET: i64 = -30;
const RPC_CLIENT_NODE_CAPACITY_REACHED: i64 = -34;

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
    description: "Bans an address or a subnet, or lifts the ban. A ban disconnects the peers in the subnet and stops all dials to it. Bans are lost on a restart.",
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

pub(super) const CLEAR_BANNED_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Network,
    name: "clearbanned",
    synopsis: "clearbanned",
    description: "Lifts all bans and forgets all discouraged addresses.",
    args: &[],
    result: "null",
};

fn optional_bool_param(
    value: Option<&crate::json::Value>,
) -> Result<Option<bool>, super::RpcError> {
    value
        .filter(|value| !value.is_null())
        .map(|value| {
            value.as_bool().ok_or_else(|| {
                super::RpcError::new(
                    super::RPC_TYPE_ERROR,
                    "JSON value is not a boolean as expected",
                )
            })
        })
        .transpose()
}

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
        let v2 = optional_bool_param(v2_value.as_ref())?;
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
        let is_absolute = optional_bool_param(absolute_value.as_ref())?.unwrap_or(false);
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
    fn a_server_without_a_node_refuses_peer_control() {
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let server = start_server(&chain, temp_cookie("no-control")).unwrap();
        let auth = basic_auth(&server);
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"listbanned"}"#;
        let reply = ok_json(super::super::tests::post(&server, Some(&auth), body));
        assert_eq!(
            field(field(&reply, "error"), "code").as_i64(),
            Some(super::super::RPC_INTERNAL_ERROR)
        );
    }
}
