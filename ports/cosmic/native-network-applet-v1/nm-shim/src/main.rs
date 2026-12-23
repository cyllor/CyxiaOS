// SPDX-License-Identifier: GPL-3.0-or-later
//
// CyxiaOS minimal NetworkManager D-Bus shim -- PROTOTYPE ONLY.
//
// NOT a workspace member. It answers the nmrs 3.5.5 NetworkManager::snapshot()
// / network_events() read surface used by cosmic-applet-network @ 406d1b7.
// Every connection action answers org.freedesktop.DBus.Error.NotSupported.
//
// The only mutable state is two VOLATILE, SOFTWARE-ONLY radio preference flags
// (WirelessEnabled / WwanEnabled). They create no radio, no device and no
// connection: nmrs still derives `present` from the device list, which has no
// Wi-Fi/modem device. They exist so the applet's Wi-Fi toggle is a harmless
// local preference instead of an error, and reset when the shim restarts.
// See ports/cosmic/native-network-applet-v1/nm-shim-actions.md and
// ports/cosmic/native-network-applet-v1/nm-shim-design.md for the full inventory.
//
// State source (agreed with the network-backend-state lane):
//   /proc/cyxia/network, CYXIA_NET v1 single ASCII line.
//   A missing or malformed file is treated exactly like `stack=absent`:
//   no NetworkManager devices at all. It never invents a connection.
//
// --state-file PATH (or CYXIA_NM_SHIM_STATE) replaces /proc/cyxia/network for
// local tests. The file is re-read on every D-Bus property/method answer, so
// a fresh nmrs snapshot() observes the current state without a restart. The
// shim emits no change signals yet: the applet refreshes its snapshot when
// the popup opens and on Message::Refresh.

use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use zbus::connection::Builder;
use zbus::fdo;
use zbus::interface;
use zbus::object_server::SignalEmitter;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Str};

const BUS_NAME: &str = "org.freedesktop.NetworkManager";
const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const SETTINGS_PATH: &str = "/org/freedesktop/NetworkManager/Settings";
const AGENT_MANAGER_PATH: &str = "/org/freedesktop/NetworkManager/AgentManager";
const DEVICE_PATH: &str = "/org/freedesktop/NetworkManager/Devices/1";
const ACTIVE_PATH: &str = "/org/freedesktop/NetworkManager/ActiveConnection/1";
const IP4_PATH: &str = "/org/freedesktop/NetworkManager/IP4Config/1";

const DEFAULT_STATE_FILE: &str = "/proc/cyxia/network";

/// Stable synthetic identifiers for the single wired connection. They are not
/// secrets and are not derived from host data.
const CONNECTION_ID: &str = "cyxia-wired";
const CONNECTION_UUID: &str = "c42b2b2e-6d47-4a8e-9b75-0a0b0c0d0e0f";

fn path(value: &str) -> OwnedObjectPath {
    OwnedObjectPath::try_from(value).expect("static D-Bus object path")
}

fn not_supported(what: &str) -> fdo::Error {
    fdo::Error::NotSupported(format!(
        "cyxia-nm-shim: {what} is not supported (no network data-plane action)"
    ))
}

/// Parsed projection of the single-line `/proc/cyxia/network` v1 contract.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Backend {
    stack_ready: bool,
    device: Option<String>,
    ipv4: Option<String>,
    prefix: Option<u32>,
    gateway: Option<String>,
}

impl Backend {
    /// A device object is exposed only when the stack is ready AND a real
    /// device name is reported. `device=absent` is never turned into a device.
    fn has_device(&self) -> bool {
        self.stack_ready && self.device.is_some()
    }

    /// Wired connected is reported only with a device, an IPv4 address and a
    /// prefix. Nothing else is inferred.
    fn connected(&self) -> bool {
        self.has_device() && self.ipv4.is_some() && self.prefix.is_some()
    }
}

/// Parse one CYXIA_NET v1 line. Anything malformed is `stack=absent`.
fn parse(text: &str) -> Backend {
    let mut tokens = text.split_whitespace();
    if tokens.next() != Some("CYXIA_NET") || tokens.next() != Some("v1") {
        eprintln!("cyxia-nm-shim: state: not a CYXIA_NET v1 line -> stack=absent");
        return Backend::default();
    }

    let mut fields: HashMap<&str, &str> = HashMap::new();
    for token in tokens {
        match token.split_once('=') {
            Some((key, value)) if !key.is_empty() => {
                fields.insert(key, value);
            }
            _ => {
                eprintln!("cyxia-nm-shim: state: malformed token -> stack=absent");
                return Backend::default();
            }
        }
    }

    let stack_ready = fields.get("stack") == Some(&"ready");
    let device = match fields.get("device") {
        None | Some(&"absent") | Some(&"none") | Some(&"") => None,
        Some(value) => Some((*value).to_string()),
    };
    let ipv4 = fields
        .get("ipv4")
        .filter(|value| **value != "none")
        .and_then(|value| value.parse::<Ipv4Addr>().ok())
        .map(|address| address.to_string());
    let prefix = fields
        .get("prefix")
        .and_then(|value| value.parse::<u32>().ok())
        .filter(|value| *value <= 32);
    let gateway = fields
        .get("gateway")
        .filter(|value| **value != "none")
        .map(|value| (*value).to_string());

    Backend {
        stack_ready,
        device,
        ipv4,
        prefix,
        gateway,
    }
}

fn read_state(path: &Path) -> Backend {
    match fs::read_to_string(path) {
        Ok(text) => parse(&text),
        Err(error) => {
            if error.kind() != ErrorKind::NotFound {
                eprintln!(
                    "cyxia-nm-shim: state: cannot read {}: {error} -> stack=absent",
                    path.display()
                );
            }
            Backend::default()
        }
    }
}

/// Volatile, process-local radio preference flags. These are NOT a data-plane
/// state: no Wi-Fi/modem device exists (GetDevices has no type 2 / type 8), so
/// nmrs reports wifi.present == false, wwan.present == false and
/// airplane_mode == false regardless of these values. Never persisted.
#[derive(Default)]
struct RadioPrefs {
    wireless_enabled: AtomicBool,
    wwan_enabled: AtomicBool,
}

#[derive(Clone)]
struct Source {
    path: Arc<PathBuf>,
    radio: Arc<RadioPrefs>,
}

impl Source {
    fn new(path: PathBuf) -> Self {
        Self {
            path: Arc::new(path),
            radio: Arc::new(RadioPrefs::default()),
        }
    }

    fn read(&self) -> Backend {
        read_state(&self.path)
    }

    fn wireless_enabled(&self) -> bool {
        self.radio.wireless_enabled.load(Ordering::SeqCst)
    }

    fn set_wireless_enabled(&self, enabled: bool) {
        if self.radio.wireless_enabled.swap(enabled, Ordering::SeqCst) != enabled {
            eprintln!(
                "cyxia-nm-shim: software Wi-Fi preference WirelessEnabled={enabled} \
                 (no Wi-Fi radio; no connection is created or destroyed; volatile)"
            );
        }
    }

    fn wwan_enabled(&self) -> bool {
        self.radio.wwan_enabled.load(Ordering::SeqCst)
    }

    fn set_wwan_enabled(&self, enabled: bool) {
        if self.radio.wwan_enabled.swap(enabled, Ordering::SeqCst) != enabled {
            eprintln!(
                "cyxia-nm-shim: software WWAN preference WwanEnabled={enabled} \
                 (no modem radio; no connection is created or destroyed; volatile)"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// org.freedesktop.NetworkManager  at /org/freedesktop/NetworkManager
// ---------------------------------------------------------------------------

struct NetworkManagerIface {
    source: Source,
}

#[interface(name = "org.freedesktop.NetworkManager")]
impl NetworkManagerIface {
    fn get_devices(&self) -> Vec<OwnedObjectPath> {
        if self.source.read().has_device() {
            vec![path(DEVICE_PATH)]
        } else {
            Vec::new()
        }
    }

    // Read-only shim: every mutating manager method is an explicit refusal.
    fn activate_connection(
        &self,
        _connection: OwnedObjectPath,
        _device: OwnedObjectPath,
        _specific_object: OwnedObjectPath,
    ) -> fdo::Result<OwnedObjectPath> {
        Err(not_supported("ActivateConnection"))
    }

    fn add_and_activate_connection(
        &self,
        _connection: HashMap<String, HashMap<String, OwnedValue>>,
        _device: OwnedObjectPath,
        _specific_object: OwnedObjectPath,
    ) -> fdo::Result<(OwnedObjectPath, OwnedObjectPath)> {
        Err(not_supported("AddAndActivateConnection"))
    }

    fn deactivate_connection(&self, _active_connection: OwnedObjectPath) -> fdo::Result<()> {
        Err(not_supported("DeactivateConnection"))
    }

    fn check_connectivity(&self) -> fdo::Result<u32> {
        Err(not_supported("CheckConnectivity"))
    }

    /// Volatile software radio preference, not a connection action. nmrs
    /// derives `wifi.present` from the device list (DeviceType == 2), which is
    /// empty here, so this value never implies Wi-Fi hardware or connectivity.
    #[zbus(property)]
    fn wireless_enabled(&self) -> bool {
        self.source.wireless_enabled()
    }

    #[zbus(property)]
    fn set_wireless_enabled(&self, value: bool) -> fdo::Result<()> {
        self.source.set_wireless_enabled(value);
        Ok(())
    }

    #[zbus(property)]
    fn wireless_hardware_enabled(&self) -> bool {
        false
    }

    /// See `wireless_enabled`: software-only, volatile, no modem device.
    #[zbus(property)]
    fn wwan_enabled(&self) -> bool {
        self.source.wwan_enabled()
    }

    #[zbus(property)]
    fn set_wwan_enabled(&self, value: bool) -> fdo::Result<()> {
        self.source.set_wwan_enabled(value);
        Ok(())
    }

    #[zbus(property)]
    fn wwan_hardware_enabled(&self) -> bool {
        false
    }

    #[zbus(property)]
    fn active_connections(&self) -> Vec<OwnedObjectPath> {
        if self.source.read().connected() {
            vec![path(ACTIVE_PATH)]
        } else {
            Vec::new()
        }
    }

    #[zbus(property)]
    fn connectivity(&self) -> u32 {
        // NM_CONNECTIVITY_UNKNOWN: the shim does not probe the internet.
        0
    }

    #[zbus(property)]
    fn connectivity_check_enabled(&self) -> bool {
        false
    }

    #[zbus(property)]
    fn connectivity_check_uri(&self) -> String {
        String::new()
    }

    #[zbus(signal)]
    async fn device_added(
        emitter: &SignalEmitter<'_>,
        device: OwnedObjectPath,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn device_removed(
        emitter: &SignalEmitter<'_>,
        device: OwnedObjectPath,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn state_changed(emitter: &SignalEmitter<'_>, state: u32) -> zbus::Result<()>;
}

// ---------------------------------------------------------------------------
// org.freedesktop.NetworkManager.Settings at .../Settings
// ---------------------------------------------------------------------------

struct SettingsIface;

#[interface(name = "org.freedesktop.NetworkManager.Settings")]
impl SettingsIface {
    fn list_connections(&self) -> Vec<OwnedObjectPath> {
        // v1 has no saved-profile store: never invent a profile.
        Vec::new()
    }

    fn get_connection_by_uuid(&self, _uuid: &str) -> fdo::Result<OwnedObjectPath> {
        Err(not_supported("Settings.GetConnectionByUuid"))
    }

    fn reload_connections(&self) -> fdo::Result<bool> {
        Err(not_supported("Settings.ReloadConnections"))
    }

    #[zbus(property)]
    fn connections(&self) -> Vec<OwnedObjectPath> {
        Vec::new()
    }

    #[zbus(signal)]
    async fn new_connection(
        emitter: &SignalEmitter<'_>,
        connection: OwnedObjectPath,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn connection_removed(
        emitter: &SignalEmitter<'_>,
        connection: OwnedObjectPath,
    ) -> zbus::Result<()>;
}

// ---------------------------------------------------------------------------
// org.freedesktop.NetworkManager.AgentManager at .../AgentManager
// ---------------------------------------------------------------------------

struct AgentManagerIface;

#[interface(name = "org.freedesktop.NetworkManager.AgentManager")]
impl AgentManagerIface {
    /// cosmic-applet-network always registers a VPN_HINTS secret agent at
    /// start-up. The shim has no secrets and no connection flow, so it refuses
    /// registration explicitly. The applet only logs NmAgentEvent::Failed.
    fn register_with_capabilities(
        &self,
        _identifier: &str,
        _capabilities: u32,
    ) -> fdo::Result<()> {
        Err(not_supported("AgentManager.RegisterWithCapabilities"))
    }

    fn unregister(&self) -> fdo::Result<()> {
        Err(not_supported("AgentManager.Unregister"))
    }
}

// ---------------------------------------------------------------------------
// org.freedesktop.NetworkManager.Device at .../Devices/1 (wired only)
// ---------------------------------------------------------------------------

struct DeviceIface {
    source: Source,
}

#[interface(name = "org.freedesktop.NetworkManager.Device")]
impl DeviceIface {
    #[zbus(property)]
    fn interface(&self) -> String {
        self.source.read().device.unwrap_or_default()
    }

    #[zbus(property)]
    fn device_type(&self) -> u32 {
        // NM_DEVICE_TYPE_ETHERNET. The CyxiaOS read-only state does not model
        // a device class; Ethernet is the only class the applet renders as a
        // wired connection (nmrs is_wired(1) == true).
        1
    }

    #[zbus(property)]
    fn state(&self) -> u32 {
        if self.source.read().connected() {
            // NM_DEVICE_STATE_ACTIVATED
            100
        } else {
            // NM_DEVICE_STATE_DISCONNECTED
            30
        }
    }

    #[zbus(property)]
    fn managed(&self) -> bool {
        true
    }

    #[zbus(property)]
    fn set_managed(&self, _value: bool) -> fdo::Result<()> {
        Err(not_supported("setting Device.Managed"))
    }

    #[zbus(property)]
    fn autoconnect(&self) -> bool {
        // There is no saved profile and no activation path in v1.
        false
    }

    #[zbus(property)]
    fn set_autoconnect(&self, _value: bool) -> fdo::Result<()> {
        Err(not_supported("setting Device.Autoconnect"))
    }

    #[zbus(property)]
    fn active_connection(&self) -> OwnedObjectPath {
        if self.source.read().connected() {
            path(ACTIVE_PATH)
        } else {
            path("/")
        }
    }

    fn disconnect(&self) -> fdo::Result<()> {
        Err(not_supported("Device.Disconnect"))
    }

    // Rust helper name differs from the property's generated `state_changed`
    // emitter; the wire signal name must remain "StateChanged".
    #[zbus(signal, name = "StateChanged")]
    async fn device_state_changed(
        emitter: &SignalEmitter<'_>,
        new_state: u32,
        old_state: u32,
        reason: u32,
    ) -> zbus::Result<()>;
}

// ---------------------------------------------------------------------------
// org.freedesktop.NetworkManager.Connection.Active at .../ActiveConnection/1
// ---------------------------------------------------------------------------

struct ActiveConnectionIface {
    source: Source,
}

#[interface(name = "org.freedesktop.NetworkManager.Connection.Active")]
impl ActiveConnectionIface {
    #[zbus(property)]
    fn id(&self) -> String {
        CONNECTION_ID.to_string()
    }

    #[zbus(property)]
    fn uuid(&self) -> String {
        CONNECTION_UUID.to_string()
    }

    #[zbus(property)]
    fn state(&self) -> u32 {
        if self.source.read().connected() {
            // NM_ACTIVE_CONNECTION_STATE_ACTIVATED
            2
        } else {
            // NM_ACTIVE_CONNECTION_STATE_DEACTIVATED
            4
        }
    }

    #[zbus(property)]
    fn devices(&self) -> Vec<OwnedObjectPath> {
        if self.source.read().connected() {
            vec![path(DEVICE_PATH)]
        } else {
            Vec::new()
        }
    }

    #[zbus(property)]
    fn specific_object(&self) -> OwnedObjectPath {
        path("/")
    }

    #[zbus(property)]
    fn connection(&self) -> OwnedObjectPath {
        // "/" instead of a Settings.Connection: v1 has no settings store.
        // nmrs then classifies by DeviceType (Ethernet -> Wired) without
        // calling Settings.Connection.GetSettings.
        path("/")
    }

    #[zbus(property)]
    fn ip4_config(&self) -> OwnedObjectPath {
        if self.source.read().connected() {
            path(IP4_PATH)
        } else {
            path("/")
        }
    }

    #[zbus(property)]
    fn ip6_config(&self) -> OwnedObjectPath {
        // CyxiaOS has no IPv6 state (backend-state v1 carries IPv4 only).
        path("/")
    }

    // See DeviceIface: avoid the generated `state_changed` helper collision.
    #[zbus(signal, name = "StateChanged")]
    async fn active_state_changed(
        emitter: &SignalEmitter<'_>,
        state: u32,
        reason: u32,
    ) -> zbus::Result<()>;
}

// ---------------------------------------------------------------------------
// org.freedesktop.NetworkManager.IP4Config at .../IP4Config/1
// ---------------------------------------------------------------------------

struct Ip4ConfigIface {
    source: Source,
}

#[interface(name = "org.freedesktop.NetworkManager.IP4Config")]
impl Ip4ConfigIface {
    /// nmrs reads AddressData: aa{sv}, and only entry 0's "address" (s) and
    /// "prefix" (u32). It formats "<address>/<prefix>".
    #[zbus(property)]
    fn address_data(&self) -> Vec<HashMap<String, OwnedValue>> {
        let backend = self.source.read();
        let (Some(address), Some(prefix)) = (backend.ipv4, backend.prefix) else {
            return Vec::new();
        };
        let mut entry: HashMap<String, OwnedValue> = HashMap::new();
        entry.insert(
            "address".to_string(),
            OwnedValue::from(Str::from(address.as_str())),
        );
        entry.insert("prefix".to_string(), OwnedValue::from(prefix));
        vec![entry]
    }

    #[zbus(property)]
    fn gateway(&self) -> String {
        self.source.read().gateway.unwrap_or_default()
    }
}

// ---------------------------------------------------------------------------
// Wiring
// ---------------------------------------------------------------------------

fn state_path_from_args() -> PathBuf {
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--state-file" => match args.next() {
                Some(value) => return PathBuf::from(value),
                None => {
                    eprintln!("usage: cyxia-nm-shim [--state-file PATH]");
                    std::process::exit(2);
                }
            },
            "--help" | "-h" => {
                println!("usage: cyxia-nm-shim [--state-file PATH]");
                println!("  reads DBUS_SYSTEM_BUS_ADDRESS (zbus Address::system)");
                println!("  defaults to /proc/cyxia/network (CYXIA_NET v1)");
                std::process::exit(0);
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }
    match env::var("CYXIA_NM_SHIM_STATE") {
        Ok(value) if !value.is_empty() => PathBuf::from(value),
        _ => PathBuf::from(DEFAULT_STATE_FILE),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = state_path_from_args();
    let source = Source::new(path.clone());
    let initial = source.read();
    eprintln!(
        "cyxia-nm-shim: state={} ready={} device={:?} ipv4={:?}/{:?} (PROTOTYPE: read-only state + software-only radio preferences)",
        path.display(),
        initial.stack_ready,
        initial.device,
        initial.ipv4,
        initial.prefix
    );

    let _connection = Builder::system()?
        .name(BUS_NAME)?
        .serve_at(
            NM_PATH,
            NetworkManagerIface {
                source: source.clone(),
            },
        )?
        .serve_at(SETTINGS_PATH, SettingsIface)?
        .serve_at(AGENT_MANAGER_PATH, AgentManagerIface)?
        .serve_at(
            DEVICE_PATH,
            DeviceIface {
                source: source.clone(),
            },
        )?
        .serve_at(
            ACTIVE_PATH,
            ActiveConnectionIface {
                source: source.clone(),
            },
        )?
        .serve_at(
            IP4_PATH,
            Ip4ConfigIface {
                source: source.clone(),
            },
        )?
        .build()
        .await?;

    eprintln!("cyxia-nm-shim: own name {BUS_NAME} on the bus named by DBUS_SYSTEM_BUS_ADDRESS");
    std::future::pending::<()>().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABSENT: &str = "CYXIA_NET v1 stack=absent device=absent ipv4=none prefix=none gateway=none source=none dhcp=none endpoints=0 active=0 pending=0 draining=0 denied=0";
    const READY_NO_DEVICE: &str = "CYXIA_NET v1 stack=ready device=absent ipv4=none prefix=none gateway=none source=static dhcp=none endpoints=0 active=0 pending=0 draining=0 denied=0";
    const WIRED_DOWN: &str = "CYXIA_NET v1 stack=ready device=virtio-net ipv4=none prefix=none gateway=none source=static dhcp=none endpoints=0 active=0 pending=0 draining=0 denied=0";
    const WIRED_UP: &str = "CYXIA_NET v1 stack=ready device=virtio-net ipv4=10.0.2.15 prefix=24 gateway=10.0.2.2 source=static dhcp=none endpoints=0 active=0 pending=0 draining=0 denied=0";

    #[test]
    fn absent_never_exposes_a_device() {
        let state = parse(ABSENT);
        assert!(!state.has_device());
        assert!(!state.connected());
    }

    #[test]
    fn ready_without_device_is_still_no_device() {
        let state = parse(READY_NO_DEVICE);
        assert!(state.stack_ready);
        assert!(!state.has_device());
        assert!(!state.connected());
    }

    #[test]
    fn wired_without_ipv4_is_disconnected_not_connected() {
        let state = parse(WIRED_DOWN);
        assert!(state.has_device());
        assert!(!state.connected());
        assert_eq!(state.device.as_deref(), Some("virtio-net"));
    }

    #[test]
    fn wired_up_maps_to_device_and_ipv4_config() {
        let state = parse(WIRED_UP);
        assert!(state.has_device());
        assert!(state.connected());
        assert_eq!(state.ipv4.as_deref(), Some("10.0.2.15"));
        assert_eq!(state.prefix, Some(24));
        assert_eq!(state.gateway.as_deref(), Some("10.0.2.2"));
    }

    #[test]
    fn malformed_header_or_token_is_absent() {
        assert_eq!(parse("CYXIA_NET v2 stack=ready device=x").has_device(), false);
        assert_eq!(parse("garbage").has_device(), false);
        assert_eq!(parse("CYXIA_NET v1 stack=ready device=virtio-net junk").has_device(), false);
    }

    #[test]
    fn invalid_address_or_prefix_does_not_make_a_connection() {
        let bad_ip = WIRED_UP.replace("ipv4=10.0.2.15", "ipv4=999.1.1.1");
        assert!(parse(&bad_ip).has_device());
        assert!(!parse(&bad_ip).connected());

        let bad_prefix = WIRED_UP.replace("prefix=24", "prefix=99");
        assert!(!parse(&bad_prefix).connected());
    }

    #[test]
    fn unknown_keys_are_ignored_for_v1_forward_reading() {
        let state = parse(&format!("{WIRED_UP} future_field=whatever"));
        assert!(state.connected());
    }
}


#[cfg(test)]
mod interface_tests {
    use super::*;
    use zbus::object_server::Interface;

    fn fixture(name: &str) -> Source {
        Source::new(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("fixtures")
                .join(name),
        )
    }

    fn xml<T: Interface>(value: &T) -> String {
        let mut out = String::new();
        value.introspect_to_writer(&mut out, 0);
        out
    }

    #[test]
    fn introspection_names_match_what_nmrs_proxies_subscribe_to() {
        let source = fixture("state-wired-up.txt");
        let nm = xml(&NetworkManagerIface {
            source: source.clone(),
        });
        for expected in [
            "<method name=\"GetDevices\">",
            "<signal name=\"StateChanged\">",
            "<signal name=\"DeviceAdded\">",
            "<property name=\"WirelessEnabled\" type=\"b\" access=\"readwrite\"/>",
            "<property name=\"ActiveConnections\" type=\"ao\" access=\"read\"/>",
            "<property name=\"Connectivity\" type=\"u\" access=\"read\"/>",
        ] {
            assert!(nm.contains(expected), "NetworkManager XML misses {expected}");
        }

        let settings = xml(&SettingsIface);
        assert!(settings.contains("<method name=\"ListConnections\">"));
        assert!(settings.contains("<property name=\"Connections\" type=\"ao\""));
        assert!(settings.contains("<signal name=\"NewConnection\">"));

        let device = xml(&DeviceIface {
            source: source.clone(),
        });
        assert!(device.contains("<signal name=\"StateChanged\">"));
        assert!(device.contains("<property name=\"DeviceType\" type=\"u\" access=\"read\"/>"));
        assert!(device.contains("<property name=\"Interface\" type=\"s\" access=\"read\"/>"));

        let active = xml(&ActiveConnectionIface {
            source: source.clone(),
        });
        assert!(active.contains("<signal name=\"StateChanged\">"));
        assert!(active.contains("<property name=\"Ip4Config\" type=\"o\" access=\"read\"/>"));

        let ip4 = xml(&Ip4ConfigIface { source });
        assert!(ip4.contains("<property name=\"AddressData\" type=\"aa{sv}\""));

        let agent = xml(&AgentManagerIface);
        assert!(agent.contains("<method name=\"RegisterWithCapabilities\">"));
    }

    #[test]
    fn absent_state_exposes_no_devices_or_connections() {
        let source = fixture("state-absent.txt");
        let nm = NetworkManagerIface {
            source: source.clone(),
        };
        assert!(nm.get_devices().is_empty());
        assert!(nm.active_connections().is_empty());
        assert_eq!(nm.connectivity(), 0);
        assert!(!nm.wireless_enabled());
        assert!(!nm.wireless_hardware_enabled());
        assert_eq!(nm.connectivity_check_uri(), "");

        let device = DeviceIface { source };
        assert_eq!(device.interface(), "");
        assert_eq!(device.state(), 30);
        assert_eq!(device.active_connection(), path("/"));
    }

    #[test]
    fn wired_up_maps_to_device_active_connection_and_ip4config() {
        let source = fixture("state-wired-up.txt");
        let nm = NetworkManagerIface {
            source: source.clone(),
        };
        assert_eq!(nm.get_devices(), vec![path(DEVICE_PATH)]);
        assert_eq!(nm.active_connections(), vec![path(ACTIVE_PATH)]);

        let device = DeviceIface {
            source: source.clone(),
        };
        assert_eq!(device.interface(), "virtio-net");
        assert_eq!(device.device_type(), 1);
        assert_eq!(device.state(), 100);
        assert_eq!(device.active_connection(), path(ACTIVE_PATH));

        let active = ActiveConnectionIface {
            source: source.clone(),
        };
        assert_eq!(active.state(), 2);
        assert_eq!(active.devices(), vec![path(DEVICE_PATH)]);
        assert_eq!(active.ip4_config(), path(IP4_PATH));
        assert_eq!(active.ip6_config(), path("/"));
        assert_eq!(active.connection(), path("/"));
        assert_eq!(active.id(), CONNECTION_ID);
        assert_eq!(active.uuid(), CONNECTION_UUID);
    }

    #[test]
    fn wired_down_is_a_device_but_not_a_connection() {
        let source = fixture("state-wired-down.txt");
        let nm = NetworkManagerIface {
            source: source.clone(),
        };
        assert_eq!(nm.get_devices(), vec![path(DEVICE_PATH)]);
        assert!(nm.active_connections().is_empty());

        let device = DeviceIface { source };
        assert_eq!(device.state(), 30);
        assert_eq!(device.active_connection(), path("/"));
    }

    #[test]
    fn ip4_address_data_is_aa_sv_with_address_and_prefix() {
        let source = fixture("state-wired-up.txt");
        let ip4 = Ip4ConfigIface { source };
        let data = ip4.address_data();
        assert_eq!(data.len(), 1);
        assert_eq!(data[0]["address"].value_signature().to_string(), "s");
        assert_eq!(data[0]["prefix"].value_signature().to_string(), "u");
        assert_eq!(ip4.gateway(), "10.0.2.2");
    }

    #[test]
    fn software_radio_preferences_are_volatile_per_source_and_invent_no_device() {
        let source = fixture("state-wired-up.txt");
        let nm = NetworkManagerIface {
            source: source.clone(),
        };
        assert!(!nm.wireless_enabled());
        assert!(!nm.wwan_enabled());

        // The two globals NM exposes as software radio switches are accepted
        // as volatile per-source preferences (they reset on shim restart).
        nm.set_wireless_enabled(true).expect("software preference accepted");
        nm.set_wwan_enabled(true).expect("software preference accepted");
        assert!(nm.wireless_enabled());
        assert!(nm.wwan_enabled());

        // Nothing else changes: still the wired-only snapshot, still no
        // Wi-Fi/WWAN device (so nmrs derives present=false), no connectivity.
        assert_eq!(nm.get_devices(), vec![path(DEVICE_PATH)]);
        assert_eq!(nm.active_connections(), vec![path(ACTIVE_PATH)]);
        assert_eq!(nm.connectivity(), 0);
        assert!(!nm.wireless_hardware_enabled());
        assert!(!nm.wwan_hardware_enabled());

        nm.set_wireless_enabled(false).unwrap();
        assert!(!nm.wireless_enabled());
        // A second Source is an independent shim instance: no global statics.
        let other = NetworkManagerIface {
            source: fixture("state-wired-up.txt"),
        };
        assert!(!other.wireless_enabled());
        assert!(!other.wwan_enabled());
    }

    #[test]
    fn software_radio_preference_is_shared_by_handles_of_one_source() {
        let source = fixture("state-wired-up.txt");
        let nm = NetworkManagerIface {
            source: source.clone(),
        };
        let device = DeviceIface { source };
        nm.set_wireless_enabled(true).unwrap();
        assert!(nm.wireless_enabled());
        assert_eq!(device.device_type(), 1);
        assert_eq!(device.state(), 100);
        assert_eq!(device.active_connection(), path(ACTIVE_PATH));
    }

    #[test]
    fn connection_actions_still_answer_not_supported() {
        let source = fixture("state-wired-up.txt");
        let nm = NetworkManagerIface {
            source: source.clone(),
        };
        assert!(matches!(
            nm.activate_connection(path(DEVICE_PATH), path(DEVICE_PATH), path("/")),
            Err(fdo::Error::NotSupported(_))
        ));
        assert!(matches!(
            nm.deactivate_connection(path(ACTIVE_PATH)),
            Err(fdo::Error::NotSupported(_))
        ));
        assert!(matches!(nm.check_connectivity(), Err(fdo::Error::NotSupported(_))));

        let device = DeviceIface { source };
        assert!(matches!(device.disconnect(), Err(fdo::Error::NotSupported(_))));
        assert!(matches!(
            device.set_managed(false),
            Err(fdo::Error::NotSupported(_))
        ));
        assert!(matches!(
            device.set_autoconnect(true),
            Err(fdo::Error::NotSupported(_))
        ));
    }
}
