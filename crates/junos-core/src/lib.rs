#![forbid(unsafe_code)]

pub mod engine;
pub mod host;
pub mod junos;
pub mod labs;
pub mod model;
pub mod packet;
pub mod protocols;
pub mod storage;
pub mod wireless;

pub use engine::{
    format_forwarding_table_with_options, HttpProbeResult, InFlightPacket, PacketTraceRecord,
    PingOptionsV6, PingResult, PingResultV6, SimEngine, SimMode, TracerouteHop, TracerouteHopV6,
    TracerouteResult, TracerouteResultV6,
};
pub use host::{
    browser_fetch, evaluate_ipv4_firewall, evaluate_ipv6_firewall, execute_pc_command,
    execute_pc_command_full, list_remote_files, receive_emails, resolve_hostname,
    resolve_hostname_v6, send_email, snmp_mib_query, transfer_file, BrowserFetchResult,
    DhcpServerConfig, DnsRecord, EmailConfig, EmailMessage, FirewallAction, FirewallProto,
    FirewallRule, HostState, HostStaticRoute, Ipv4ConfigMode, Ipv6ConfigMode, LocalServices,
    PcCommandOutcome, RemoteSessionTarget, WirelessProfile,
};
pub use junos::{
    apply_junos_config, complete_cli, complete_cli_with_trigger, execute_cli_line, help_cli,
    CliOutput, CliSession, CompletionResult, CompletionTrigger, ConfigNode, JunosConfigState,
    RollbackEntry,
};
pub use model::{
    ArpEntry, Device, DeviceId, DeviceKind, Interface, Ipv4Cidr, Ipv6Cidr, Link, LinkId, MacAddr,
    MacTableEntry, RouteNextHop, StaticRoute, SwitchOsMode, SwitchPortMode, Topology, VlanConfig,
};
pub use packet::{
    ArpOp, ArpPacket, DhcpOp, DhcpPacket, DnsOp, DnsPacket, Dot1QTag, EmbeddedFlowV4,
    EmbeddedFlowV6, EspHeader, EthernetFrame, IcmpPacket, Ipv4Packet, Ipv6Packet, L2Payload,
    L3Payload, MplsLabel, ServiceProto, TcpFlags,
};
pub use protocols::{
    advance_commit_confirmed_timers, recompute_control_plane, BfdSessionState, BgpPeerState,
    CommunityAction, DhcpRelayConfig, Dot1xPortState, DynamicRoute, DynamicRouteV6,
    FirewallActionKind, FirewallFilter, FirewallMatchProto, FirewallPolicer, FirewallTerm,
    InstanceType, IsisAdjacency, JunosDhcpPool, LldpNeighbor, MplsAction, MplsLfibEntry, NatKind,
    NatMatchScope, NatRule, Ospf3Neighbor, OspfNeighbor, PolicyOptions, PolicyStatement,
    PolicyTerm,
    PortSecurityConfig, RipNeighbor, RouteFilterMatchExt, RouteNextHopV6, RoutingInstance,
    RoutingProtocol, RsvpLspState, StaticRouteV6, StpPortState, StpRole, StpState, VrrpGroupState,
};
pub use storage::{load_from_string, save_to_string, ProjectFile};
pub use wireless::{
    scan_visible_ssids, sync_ap_adoptions, AcControllerState, AcStyle, ApState, WirelessSecurity,
    WlanProfile,
};
