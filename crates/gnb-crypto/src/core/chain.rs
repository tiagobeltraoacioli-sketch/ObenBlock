//! Chain identity and network parameters (docs/DESIGN-obenblock.md §2).
//!
//! One code base runs two chains:
//!
//! | chain | networks | chain ids |
//! | --- | --- | --- |
//! | GnB ([`Chain::Gnb`]) | mainnet, testnet | `0x474E_0001`, `0x474E_0002` |
//! | ObenBlock ([`Chain::ObenBlock`]) | mainnet, regtest, testnet | `0x4F42_0001`, `0x4F42_0002`, `0x4F42_0003` |
//!
//! The chain id ([`ChainId`]) is folded into every sighash (v2 and v3), every
//! signed message and every PoWit message, so no transaction, attestation or
//! signed message is valid on more than one of the five networks. GnB keeps
//! every identifier it has always used. ObenBlock has a local regtest and a
//! public test network (test coins, mainnet's rules under its own chain id).
//!
//! A network is selected once per process, at start-up, from the binary's
//! flags (`--chain gnb|obenblock`, then `--testnet` for the public test
//! network of either chain or `--regtest` for ObenBlock's local one;
//! [`select_flags`]):
//!
//! - a node calls [`super::set_node_chain_id`], which also fixes the
//!   process [`Chain`] and, for a test network, the test network of the
//!   process;
//! - a wallet or CLI process, which may handle the main network and one
//!   test network of its chain (the keystore states which family), calls
//!   [`set_process_network`]. [`ChainId::for_network`] then maps an address
//!   network (`Mainnet`, or `Testnet` for the test family) to a chain id of
//!   the process chain, so a key signs for ObenBlock exactly when the
//!   process was started for ObenBlock. ObenBlock has two networks of the
//!   test family: a key of that family signs for the public test network
//!   exactly when the process was started with `--testnet`, and for regtest
//!   otherwise, as before the test network existed.
//!
//! Without either call the process is GnB, as before this module existed
//! (unit tests, older tools, the browser wallet).
//!
//! [`ChainParams`] collects the network-level defaults that are not
//! consensus: default ports, the DNS seeds, the P2P protocol ids and the
//! default data directory.

use std::sync::OnceLock;

use crate::address::Network;

use super::ChainId;

/// The chain a process runs. Selects the chain ids and every network-level
/// default; the consensus regime of each network is still read from its
/// [`ChainId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Chain {
    /// The GnB chain (GnB-SMH proof of work), mainnet and testnet.
    Gnb,
    /// The ObenBlock relaunch (docs/DESIGN-obenblock.md): mainnet, regtest
    /// and the public test network.
    ObenBlock,
}

impl Chain {
    /// The name `--chain` takes and `getnetworkinfo` reports.
    pub const fn name(self) -> &'static str {
        match self {
            Chain::Gnb => "gnb",
            Chain::ObenBlock => "obenblock",
        }
    }

    /// Parse a `--chain` value (ASCII case-insensitive).
    pub fn parse(s: &str) -> Result<Chain, String> {
        match s.to_ascii_lowercase().as_str() {
            "gnb" => Ok(Chain::Gnb),
            "obenblock" | "obb" => Ok(Chain::ObenBlock),
            other => Err(format!("unknown chain {other:?} (expected gnb or obenblock)")),
        }
    }

    /// The address family of this chain (prefixes and HRPs it shows).
    pub const fn address_family(self) -> crate::address::AddressFamily {
        match self {
            Chain::Gnb => crate::address::AddressFamily::Gnb,
            Chain::ObenBlock => crate::address::AddressFamily::ObenBlock,
        }
    }

    /// The chain whose address family is `family`.
    pub const fn of_family(family: crate::address::AddressFamily) -> Chain {
        match family {
            crate::address::AddressFamily::Gnb => Chain::Gnb,
            crate::address::AddressFamily::ObenBlock => Chain::ObenBlock,
        }
    }

    /// The name of this chain's default test network: GnB's public testnet,
    /// or ObenBlock's local regtest (its public test network is named
    /// "testnet" and is selected with `--testnet` only).
    pub const fn test_network_name(self) -> &'static str {
        match self {
            Chain::Gnb => "testnet",
            Chain::ObenBlock => "regtest",
        }
    }
}

/// Network-level parameters of one network. Nothing here is consensus except
/// `chain_id`, which is the [`ChainId`] the node validates under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainParams {
    pub chain: Chain,
    pub chain_id: ChainId,
    /// The address network: `Mainnet` for a main network, `Testnet` for a
    /// test network of either chain (GnB testnet, ObenBlock regtest and
    /// ObenBlock testnet). It selects the address prefix family and the
    /// keystore `network` field.
    pub network: Network,
    /// `"mainnet"`, `"testnet"` or `"regtest"`: what `getnetworkinfo`
    /// `network` and the metrics report.
    pub network_name: &'static str,
    /// Default P2P listen port.
    pub p2p_port: u16,
    /// Default RPC port.
    pub rpc_port: u16,
    /// Default Prometheus metrics port.
    pub metrics_port: u16,
    /// DNS seeds dialed at start when the operator names none (`--dns-seed`).
    pub dns_seeds: &'static [&'static str],
    /// multistream-select id of the post-quantum transport upgrade
    /// (`node/src/transport/upgrade.rs`): two networks with different ids
    /// never complete a connection.
    pub transport_protocol: &'static str,
    /// Default data directory.
    pub data_dir: &'static str,
}

/// GnB mainnet: the identifiers every released GnB node uses.
pub const GNB_MAINNET: ChainParams = ChainParams {
    chain: Chain::Gnb,
    chain_id: ChainId::Mainnet,
    network: Network::Mainnet,
    network_name: "mainnet",
    p2p_port: 17110,
    rpc_port: 17210,
    metrics_port: 17310,
    dns_seeds: &[],
    transport_protocol: "/gnb/pq/2.0.0",
    data_dir: "./gnb-data",
};

/// GnB testnet: the same ports and transport as GnB mainnet (testnet nodes
/// are told apart by the chain marker, the identify version and the topics;
/// `node/src/network/chain_separation.rs`).
pub const GNB_TESTNET: ChainParams = ChainParams {
    chain: Chain::Gnb,
    chain_id: ChainId::Testnet,
    network: Network::Testnet,
    network_name: "testnet",
    ..GNB_MAINNET
};

/// ObenBlock mainnet (§2): its own ports, so one host can run both chains.
pub const OBENBLOCK_MAINNET: ChainParams = ChainParams {
    chain: Chain::ObenBlock,
    chain_id: ChainId::ObenBlockMainnet,
    network: Network::Mainnet,
    network_name: "mainnet",
    p2p_port: 18110,
    rpc_port: 18210,
    metrics_port: 18310,
    dns_seeds: &["seed.obenblock.xyz"],
    transport_protocol: "/obenblock/pq/1.0.0",
    data_dir: "./obenblock-data",
};

/// ObenBlock regtest: local development only. No DNS seed, and every
/// protocol id names the network.
pub const OBENBLOCK_REGTEST: ChainParams = ChainParams {
    chain: Chain::ObenBlock,
    chain_id: ChainId::ObenBlockRegtest,
    network: Network::Testnet,
    network_name: "regtest",
    p2p_port: 18111,
    rpc_port: 18211,
    metrics_port: 18311,
    dns_seeds: &[],
    transport_protocol: "/obenblock-regtest/pq/1.0.0",
    data_dir: "./obenblock-regtest-data",
};

/// The ObenBlock public test network (test coins, ticker tOBB): its own
/// chain id, ports, protocol ids and data directory, so it is never taken
/// for mainnet; addresses of the test family; no DNS seed.
pub const OBENBLOCK_TESTNET: ChainParams = ChainParams {
    chain: Chain::ObenBlock,
    chain_id: ChainId::ObenBlockTestnet,
    network: Network::Testnet,
    network_name: "testnet",
    p2p_port: 18112,
    rpc_port: 18212,
    metrics_port: 18312,
    dns_seeds: &[],
    transport_protocol: "/obenblock-testnet/pq/1.0.0",
    data_dir: "./obenblock-testnet-data",
};

/// Every network, for tests and registries.
pub const ALL: [ChainParams; 5] =
    [GNB_MAINNET, GNB_TESTNET, OBENBLOCK_MAINNET, OBENBLOCK_REGTEST, OBENBLOCK_TESTNET];

/// The parameters of the network `id` names.
pub const fn params(id: ChainId) -> &'static ChainParams {
    match id {
        ChainId::Mainnet => &GNB_MAINNET,
        ChainId::Testnet => &GNB_TESTNET,
        ChainId::ObenBlockMainnet => &OBENBLOCK_MAINNET,
        ChainId::ObenBlockRegtest => &OBENBLOCK_REGTEST,
        ChainId::ObenBlockTestnet => &OBENBLOCK_TESTNET,
    }
}

/// The network of `chain` that a node names `name` in `getnetworkinfo`
/// ([`ChainParams::network_name`]), if `chain` has a network of that name.
///
/// The names are each chain's own: GnB has "mainnet" and "testnet",
/// ObenBlock "mainnet", "regtest" and "testnet". They are not the two names
/// of the address networks ([`Network`]): an ObenBlock regtest node says
/// "regtest" and its addresses are of the test family, as are those of an
/// ObenBlock testnet node, which is another network with another chain id. A client that checks which
/// network its node is on reads the node's answer through this table and
/// compares chain ids; a name the chain does not have is `None`.
pub fn network_named(chain: Chain, name: &str) -> Option<&'static ChainParams> {
    ChainId::ALL.into_iter().map(params).find(|p| p.chain == chain && p.network_name == name)
}

/// The main network of `chain`, or with `test` its default test network:
/// GnB's testnet, ObenBlock's regtest. ObenBlock's public test network is
/// not reached through this function: [`select_flags`] selects it.
pub const fn select(chain: Chain, test: bool) -> &'static ChainParams {
    match (chain, test) {
        (Chain::Gnb, false) => &GNB_MAINNET,
        (Chain::Gnb, true) => &GNB_TESTNET,
        (Chain::ObenBlock, false) => &OBENBLOCK_MAINNET,
        (Chain::ObenBlock, true) => &OBENBLOCK_REGTEST,
    }
}

/// Resolve a binary's network flags: `--chain` (default GnB), `--testnet`
/// and `--regtest`. `--testnet` names the public test network of the chain
/// (GnB's testnet, ObenBlock's testnet) and `--regtest` ObenBlock's local
/// regtest; GnB has no regtest chain id, and giving both flags is refused.
pub fn select_flags(chain: Option<Chain>, testnet: bool, regtest: bool) -> Result<&'static ChainParams, String> {
    let chain = chain.unwrap_or(Chain::Gnb);
    match (chain, testnet, regtest) {
        (_, true, true) => Err("--testnet and --regtest are mutually exclusive".into()),
        (Chain::ObenBlock, true, false) => Ok(&OBENBLOCK_TESTNET),
        (Chain::Gnb, false, true) => {
            Err("GnB has no regtest network: use --testnet (or --chain obenblock --regtest)".into())
        }
        (c, t, r) => Ok(select(c, t || r)),
    }
}

impl ChainId {
    /// Every chain id, in registry order.
    pub const ALL: [ChainId; 5] = [
        ChainId::Mainnet,
        ChainId::Testnet,
        ChainId::ObenBlockMainnet,
        ChainId::ObenBlockRegtest,
        ChainId::ObenBlockTestnet,
    ];

    /// The chain id with the value `v`, if it is registered.
    pub const fn from_u32(v: u32) -> Option<ChainId> {
        match v {
            0x474E_0001 => Some(ChainId::Mainnet),
            0x474E_0002 => Some(ChainId::Testnet),
            0x4F42_0001 => Some(ChainId::ObenBlockMainnet),
            0x4F42_0002 => Some(ChainId::ObenBlockRegtest),
            0x4F42_0003 => Some(ChainId::ObenBlockTestnet),
            _ => None,
        }
    }

    /// The chain this id belongs to.
    pub const fn chain(self) -> Chain {
        match self {
            ChainId::Mainnet | ChainId::Testnet => Chain::Gnb,
            ChainId::ObenBlockMainnet | ChainId::ObenBlockRegtest | ChainId::ObenBlockTestnet => Chain::ObenBlock,
        }
    }

    /// The address network of this id (`Testnet` for every test network).
    pub const fn network(self) -> Network {
        match self {
            ChainId::Mainnet | ChainId::ObenBlockMainnet => Network::Mainnet,
            ChainId::Testnet | ChainId::ObenBlockRegtest | ChainId::ObenBlockTestnet => Network::Testnet,
        }
    }

    /// `true` for a test network (GnB testnet, ObenBlock regtest, ObenBlock
    /// testnet): its addresses are of the test family.
    pub const fn is_test_network(self) -> bool {
        matches!(self.network(), Network::Testnet)
    }

    /// The chain id of the address network `net` on `chain`: its main
    /// network, or its default test network (GnB testnet, ObenBlock
    /// regtest). ObenBlock's public test network is of the test family too
    /// and is never the answer here: a process reaches it by selecting it
    /// ([`set_process_network`], [`ChainId::for_network`]).
    pub const fn for_chain(chain: Chain, net: Network) -> ChainId {
        match (chain, net) {
            (Chain::Gnb, Network::Mainnet) => ChainId::Mainnet,
            (Chain::Gnb, Network::Testnet) => ChainId::Testnet,
            (Chain::ObenBlock, Network::Mainnet) => ChainId::ObenBlockMainnet,
            (Chain::ObenBlock, Network::Testnet) => ChainId::ObenBlockRegtest,
        }
    }

    /// The chain id of the address network `net` on the process chain
    /// ([`process_chain`]): what a wallet signs for. GnB unless the process
    /// selected ObenBlock at start-up. For the test family it is the test
    /// network the process selected ([`set_process_network`]), otherwise
    /// the default test network of the chain ([`ChainId::for_chain`]).
    pub fn for_network(net: Network) -> ChainId {
        let chain = process_chain();
        match (net, PROCESS_TEST_NETWORK.get()) {
            (Network::Testnet, Some(id)) if id.chain() == chain => *id,
            _ => ChainId::for_chain(chain, net),
        }
    }

    /// This network's parameters.
    pub const fn params(self) -> &'static ChainParams {
        params(self)
    }
}

// The chain of this process. Set once at start-up (directly by wallets and
// CLIs, through `set_node_chain_id` by a node); GnB if never set.
static PROCESS_CHAIN: OnceLock<Chain> = OnceLock::new();

/// Fix the process chain (idempotent for the same value). Returns
/// `Err(existing)` if it is already set to the other chain.
///
/// It also binds the process address family to the chain's
/// ([`Chain::address_family`]): on ObenBlock every RPC, CLI and explorer
/// answer shows `obb1…` and still parses `gnb1…`/`bloch1…` as aliases. If
/// the other family was already fixed (`address::set_process_family`), the
/// chain of that family is returned as the error.
pub fn set_process_chain(chain: Chain) -> Result<(), Chain> {
    match PROCESS_CHAIN.set(chain) {
        Ok(()) => {}
        Err(_) => {
            let cur = *PROCESS_CHAIN.get().expect("OnceLock set");
            if cur != chain {
                return Err(cur);
            }
        }
    }
    crate::address::set_process_family(chain.address_family()).map_err(Chain::of_family)
}

// The test network of this process, when it selected one at start-up
// (`set_process_network`): what a key of the test address family signs for.
static PROCESS_TEST_NETWORK: OnceLock<ChainId> = OnceLock::new();

/// Fix the network a process was started for: its chain
/// ([`set_process_chain`]) and, when `p` is a test network, the test network
/// that keys of the test address family sign for ([`ChainId::for_network`]).
/// A process started for a main network fixes the chain only, and a key of
/// the test family then signs for the chain's default test network.
///
/// Idempotent for the same network. `Err` names what was already fixed:
/// the other chain, or another test network of this chain.
pub fn set_process_network(p: &ChainParams) -> Result<(), String> {
    set_process_chain(p.chain).map_err(|cur| format!("the process chain is already {}", cur.name()))?;
    if p.chain_id.is_test_network() {
        let cur = *PROCESS_TEST_NETWORK.get_or_init(|| p.chain_id);
        if cur != p.chain_id {
            return Err(format!("the process test network is already {} {}", cur.chain().name(), cur.params().network_name));
        }
    }
    Ok(())
}

/// The test network the process selected, if it selected one.
pub fn process_test_network() -> Option<ChainId> {
    PROCESS_TEST_NETWORK.get().copied()
}

/// The process chain: the one set at start-up, otherwise GnB.
pub fn process_chain() -> Chain {
    PROCESS_CHAIN.get().copied().unwrap_or(Chain::Gnb)
}

/// The parameters of the node's network ([`super::node_chain_id`]).
pub fn node_params() -> &'static ChainParams {
    params(super::node_chain_id())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_node_network_name_is_read_through_its_chain() {
        // Every network is found under its own chain by the name its node reports.
        for id in ChainId::ALL {
            let p = params(id);
            assert_eq!(network_named(p.chain, p.network_name), Some(p), "{id:?}");
        }
        // The name an ObenBlock regtest node reports is a network of the test
        // address family: `gnb-cli policysign` refused it as "unknown network"
        // while it read the name as an address network.
        assert_eq!(
            network_named(Chain::ObenBlock, "regtest").map(|p| (p.chain_id, p.network)),
            Some((ChainId::ObenBlockRegtest, Network::Testnet))
        );
        assert_eq!(network_named(Chain::Gnb, "testnet").map(|p| p.chain_id), Some(ChainId::Testnet));
        assert_eq!(network_named(Chain::Gnb, "mainnet").map(|p| p.chain_id), Some(ChainId::Mainnet));
        assert_eq!(network_named(Chain::ObenBlock, "mainnet").map(|p| p.chain_id), Some(ChainId::ObenBlockMainnet));
        // Names are per chain and exact.
        assert_eq!(network_named(Chain::Gnb, "regtest"), None, "GnB has no regtest");
        for chain in [Chain::Gnb, Chain::ObenBlock] {
            for name in ["", "Mainnet", "REGTEST", "regtest ", " mainnet", "main", "signet", "obenblock", "gnb"] {
                assert_eq!(network_named(chain, name), None, "{chain:?} {name:?}");
            }
        }
        // No chain has two networks of one name, so the answer is one network.
        for a in ChainId::ALL {
            for b in ChainId::ALL {
                let (pa, pb) = (params(a), params(b));
                assert!(a == b || pa.chain != pb.chain || pa.network_name != pb.network_name, "{a:?} {b:?}");
            }
        }
    }

    #[test]
    fn chain_ids_are_the_registered_values() {
        assert_eq!(ChainId::Mainnet.to_u32(), 0x474E_0001);
        assert_eq!(ChainId::Testnet.to_u32(), 0x474E_0002);
        assert_eq!(ChainId::ObenBlockMainnet.to_u32(), 0x4F42_0001);
        assert_eq!(ChainId::ObenBlockRegtest.to_u32(), 0x4F42_0002);
        assert_eq!(ChainId::ObenBlockTestnet.to_u32(), 0x4F42_0003);
        assert_eq!(ChainId::ALL.len(), 5);
        // "OB" in the high half, little-endian on the wire.
        assert_eq!(ChainId::ObenBlockMainnet.to_le_bytes(), [0x01, 0x00, 0x42, 0x4F]);
        assert_eq!(&0x4F42u16.to_be_bytes(), b"OB");
        for id in ChainId::ALL {
            assert_eq!(ChainId::from_u32(id.to_u32()), Some(id));
        }
        // 0x4F42_0003 left this list when the public test network took it.
        for v in [0, 0x474E_0000, 0x474E_0003, 0x4F42_0000, 0x4F42_0004, u32::MAX] {
            assert_eq!(ChainId::from_u32(v), None);
        }
    }

    #[test]
    fn params_table_is_consistent() {
        for p in ALL {
            assert_eq!(params(p.chain_id), &p);
            assert_eq!(p.chain_id.chain(), p.chain);
            assert_eq!(p.chain_id.network(), p.network);
            // ObenBlock has two networks of the test address family. The
            // chain's default one (what a process that selected no test
            // network signs for, and what the two-valued `select` returns)
            // is regtest; the public test network is reached by its own
            // flag and by `set_process_network` only.
            let default_id =
                if p.chain_id == ChainId::ObenBlockTestnet { ChainId::ObenBlockRegtest } else { p.chain_id };
            assert_eq!(ChainId::for_chain(p.chain, p.network), default_id);
            assert_eq!(select(p.chain, p.chain_id.is_test_network()), params(default_id));
            assert_eq!(p.network_name == "mainnet", !p.chain_id.is_test_network());
            // Every network is selected by exactly its own flags.
            let (testnet, regtest) = match p.chain_id {
                ChainId::Mainnet | ChainId::ObenBlockMainnet => (false, false),
                ChainId::Testnet | ChainId::ObenBlockTestnet => (true, false),
                ChainId::ObenBlockRegtest => (false, true),
            };
            assert_eq!(select_flags(Some(p.chain), testnet, regtest), Ok(params(p.chain_id)));
        }
        // ObenBlock's ports never collide with GnB's, so one host runs both;
        // nor with each other, so one host runs the three ObenBlock networks.
        let gnb = [GNB_MAINNET.p2p_port, GNB_MAINNET.rpc_port, GNB_MAINNET.metrics_port];
        let mut obb_ports = Vec::new();
        for p in [OBENBLOCK_MAINNET, OBENBLOCK_REGTEST, OBENBLOCK_TESTNET] {
            for port in [p.p2p_port, p.rpc_port, p.metrics_port] {
                assert!(!gnb.contains(&port), "{port}");
                assert!(!obb_ports.contains(&port), "{port} is used twice");
                obb_ports.push(port);
            }
        }
        assert_eq!(obb_ports.len(), 9);
        let mut transports: Vec<_> = [GNB_MAINNET, OBENBLOCK_MAINNET, OBENBLOCK_REGTEST, OBENBLOCK_TESTNET]
            .iter().map(|p| p.transport_protocol).collect();
        transports.sort_unstable();
        transports.dedup();
        assert_eq!(transports.len(), 4);
        // No two ObenBlock networks share a default data directory, and
        // none uses GnB's (GnB keeps the one directory it shipped for both
        // its networks).
        assert_eq!(GNB_MAINNET.data_dir, GNB_TESTNET.data_dir);
        let mut dirs: Vec<_> = [GNB_MAINNET, OBENBLOCK_MAINNET, OBENBLOCK_REGTEST, OBENBLOCK_TESTNET]
            .iter().map(|p| p.data_dir).collect();
        dirs.sort_unstable();
        dirs.dedup();
        assert_eq!(dirs.len(), 4);
    }

    /// The public test network, as decided for the relaunch round of
    /// 2026-12-22: its own identity, everything else as mainnet.
    #[test]
    fn the_public_test_network_is_these_values() {
        let p = OBENBLOCK_TESTNET;
        assert_eq!(p.chain_id.to_u32(), 0x4F42_0003);
        assert_eq!(p.chain_id.to_le_bytes(), [0x03, 0x00, 0x42, 0x4F]);
        assert_eq!((p.chain, p.network, p.network_name), (Chain::ObenBlock, Network::Testnet, "testnet"));
        assert_eq!((p.p2p_port, p.rpc_port, p.metrics_port), (18112, 18212, 18312));
        assert_eq!(p.transport_protocol, "/obenblock-testnet/pq/1.0.0");
        assert_eq!(p.data_dir, "./obenblock-testnet-data");
        assert!(p.dns_seeds.is_empty(), "no seed name until one answers");
        assert!(p.chain_id.is_test_network());
        assert_eq!(network_named(Chain::ObenBlock, "testnet"), Some(&OBENBLOCK_TESTNET));
        assert_eq!(network_named(Chain::Gnb, "testnet"), Some(&GNB_TESTNET));
        // The chain, the hash and the address family are mainnet's and
        // regtest's; only the identity differs.
        for other in [OBENBLOCK_MAINNET, OBENBLOCK_REGTEST] {
            assert_eq!(p.chain, other.chain);
            assert_ne!(p.chain_id, other.chain_id);
            assert_ne!(p.transport_protocol, other.transport_protocol);
            assert_ne!(p.data_dir, other.data_dir);
            assert_ne!(p.network_name, other.network_name);
        }
    }

    #[test]
    fn design_values() {
        // docs/DESIGN-obenblock.md §2.
        assert_eq!(OBENBLOCK_MAINNET.transport_protocol, "/obenblock/pq/1.0.0");
        assert_eq!((OBENBLOCK_MAINNET.p2p_port, OBENBLOCK_MAINNET.rpc_port), (18110, 18210));
        assert_eq!(OBENBLOCK_MAINNET.dns_seeds, &["seed.obenblock.xyz"]);
        // GnB keeps what it shipped.
        assert_eq!((GNB_MAINNET.p2p_port, GNB_MAINNET.rpc_port, GNB_MAINNET.metrics_port), (17110, 17210, 17310));
        assert_eq!(GNB_MAINNET.transport_protocol, "/gnb/pq/2.0.0");
        assert_eq!(GNB_TESTNET.transport_protocol, "/gnb/pq/2.0.0");
        assert!(GNB_MAINNET.dns_seeds.is_empty() && GNB_TESTNET.dns_seeds.is_empty());
    }

    #[test]
    fn flags_select_one_network() {
        assert_eq!(select_flags(None, false, false), Ok(&GNB_MAINNET));
        assert_eq!(select_flags(None, true, false), Ok(&GNB_TESTNET));
        assert_eq!(select_flags(Some(Chain::Gnb), true, false), Ok(&GNB_TESTNET));
        assert_eq!(select_flags(Some(Chain::ObenBlock), false, false), Ok(&OBENBLOCK_MAINNET));
        assert_eq!(select_flags(Some(Chain::ObenBlock), false, true), Ok(&OBENBLOCK_REGTEST));
        // Until the public test network existed this was refused ("no public
        // testnet"); it now selects that network, and never regtest.
        assert_eq!(select_flags(Some(Chain::ObenBlock), true, false), Ok(&OBENBLOCK_TESTNET));
        assert_ne!(select_flags(Some(Chain::ObenBlock), true, false), Ok(&OBENBLOCK_REGTEST));
        assert!(select_flags(None, false, true).unwrap_err().contains("no regtest"));
        assert!(select_flags(Some(Chain::ObenBlock), true, true).is_err());
        assert_eq!(Chain::parse("ObenBlock"), Ok(Chain::ObenBlock));
        assert_eq!(Chain::parse("obb"), Ok(Chain::ObenBlock));
        assert_eq!(Chain::parse("gnb"), Ok(Chain::Gnb));
        assert!(Chain::parse("bloch").is_err());
    }

    /// Unit tests never select a chain: the process is GnB and a wallet
    /// signs for GnB's ids, as before the ObenBlock ids existed.
    #[test]
    fn unset_process_is_gnb() {
        assert_eq!(process_chain(), Chain::Gnb);
        assert_eq!(ChainId::for_network(Network::Mainnet), ChainId::Mainnet);
        assert_eq!(ChainId::for_network(Network::Testnet), ChainId::Testnet);
        assert_eq!(process_test_network(), None);
        assert_eq!(node_params(), &GNB_MAINNET);
    }
}
