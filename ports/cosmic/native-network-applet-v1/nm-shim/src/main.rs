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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

mod control;

use control::{
    ActivationReply, ActivationRequest, AddActivationRequest, ControlClient, ControlError,
    NetcfgControl,
};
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
/// The single Settings.Connection path returned by AddAndActivateConnection.
/// There is no Settings.Connection object/served profile store yet (see
/// nm-shim-control-api.md); nmrs's wired path discards this value.
const WIRED_CONNECTION_PATH: &str = "/org/freedesktop/NetworkManager/Settings/1";

const DEFAULT_STATE_FILE: &str = "/proc/cyxia/network";
/// lane1's CYXIA_NETCFG v1 proposal path (sibling of /proc/cyxia/network).
/// Only a Runner launched as cyxia-nm-shim (ConfigAuthority::NmShim) may write.
const NETCFG_CONTROL_PATH: &str = "/proc/cyxia/network-config";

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

/// Map the control-plane error classes onto stable D-Bus errors.
fn map_control_error(error: ControlError) -> fdo::Error {
    match error {
        ControlError::Unavailable(message) => fdo::Error::NotSupported(message),
        ControlError::Denied(message) => fdo::Error::AccessDenied(message),
        ControlError::NotFound(message) => fdo::Error::UnknownObject(message),
        ControlError::Invalid(message) => fdo::Error::InvalidArgs(message),
        ControlError::Busy(message) => fdo::Error::Failed(format!("busy: {message}")),
        ControlError::Failed(message) => fdo::Error::Failed(message),
    }
}

/// Validate an object path returned by the control plane. The reply is only
/// an identifier of an object this shim serves; it never asserts connected.
fn control_object_path(kind: &str, value: &str) -> fdo::Result<OwnedObjectPath> {
    OwnedObjectPath::try_from(value.to_string()).map_err(|error| {
        fdo::Error::Failed(format!(
            "cyxia-nm-shim: control returned an invalid {kind} object path {value:?}: {error}"
        ))
    })
}

fn activation_reply_path(reply: &ActivationReply) -> fdo::Result<OwnedObjectPath> {
    control_object_path("active connection", &reply.active_connection)
}

/// Parsed projection of the single-line `/proc/cyxia/network` v1 contract.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Backend {
    stack_ready: bool,
    device: Option<String>,
    ipv4: Option<String>,
    prefix: Option<u32>,
    gateway: Option<String>,
    /// CYXIA_NET v1 `dhcp=` spelling: pending/assigned/failed (None for none).
    dhcp: Option<String>,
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
    let dhcp = fields
        .get("dhcp")
        .filter(|value| **value != "none")
        .map(|value| (*value).to_string());

    Backend {
        stack_ready,
        device,
        ipv4,
        prefix,
        gateway,
        dhcp,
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
    control: Arc<dyn ControlClient>,
    /// True after a control activation was accepted and until /proc reports
    /// connected or dhcp=failed (or a clear is accepted). Volatile.
    activation: Arc<AtomicBool>,
}

impl Source {
    fn new(path: PathBuf) -> Self {
        // The real minimal control path: write one canonical CYXIA_NETCFG v1
        // line to /proc/cyxia/network-config. If that virtual file is absent
        // (feature not built) or the shim lacks ConfigAuthority::NmShim, the
        // NetcfgControl error maps to NotSupported / AccessDenied.
        Self::with_control(
            path,
            Arc::new(NetcfgControl::new(
                PathBuf::from(NETCFG_CONTROL_PATH),
                DEVICE_PATH,
                ACTIVE_PATH,
                WIRED_CONNECTION_PATH,
            )),
        )
    }

    /// Test/transport seam: the same state projection with a supplied
    /// control-plane client. Production main() uses Source::new() with the
    /// file-backed NetcfgControl (or UnavailableControl in tests).
    fn with_control(path: PathBuf, control: Arc<dyn ControlClient>) -> Self {
        Self {
            path: Arc::new(path),
            radio: Arc::new(RadioPrefs::default()),
            control,
            activation: Arc::new(AtomicBool::new(false)),
        }
    }

    fn read(&self) -> Backend {
        read_state(&self.path)
    }

    fn activation_pending(&self) -> bool {
        self.activation.load(Ordering::SeqCst)
    }

    /// Call only after ControlClient accepted an activation. This is an
    /// "activating" hint for nmrs' wait loop; it is never "connected".
    fn note_activation_accepted(&self) {
        self.activation.store(true, Ordering::SeqCst);
    }

    fn note_deactivated(&self) {
        self.activation.store(false, Ordering::SeqCst);
    }

    /// Clear the volatile activating hint once the authoritative state has
    /// spoken (connected, or DHCP explicitly failed).
    fn settle_activation(&self, backend: &Backend) {
        if self.activation_pending()
            && (backend.connected() || backend.dhcp.as_deref() == Some("failed"))
        {
            self.activation.store(false, Ordering::SeqCst);
        }
    }

    /// 2 activated (ipv4+prefix from /proc), 1 activating (accepted request
    /// or CYXIA_NET dhcp=pending), else 4 deactivated. Never claims 2 unless
    /// the real state file says connected.
    fn active_connection_state(&self, backend: &Backend) -> u32 {
        if backend.connected() {
            2
        } else if self.activation_pending() || backend.dhcp.as_deref() == Some("pending") {
            1
        } else {
            4
        }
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

    // Write actions are forwarded to the control-plane boundary; the shim
    // itself never performs a connection. With the default UnavailableControl
    // they remain org.freedesktop.DBus.Error.NotSupported. A successful reply
    // only means the request was accepted for lane1/lane2; connected/IP/state
    // still comes exclusively from /proc/cyxia/network.
    fn activate_connection(
        &self,
        connection: OwnedObjectPath,
        device: OwnedObjectPath,
        specific_object: OwnedObjectPath,
    ) -> fdo::Result<OwnedObjectPath> {
        let request = ActivationRequest {
            connection: connection.as_str().to_string(),
            device: device.as_str().to_string(),
            specific_object: specific_object.as_str().to_string(),
        };
        eprintln!(
            "cyxia-nm-shim: ActivateConnection connection={} device={} specific_object={}",
            request.connection, request.device, request.specific_object
        );
        let reply = self
            .source
            .control
            .activate_connection(&request)
            .map_err(map_control_error)?;
        self.source.note_activation_accepted();
        activation_reply_path(&reply)
    }

    fn add_and_activate_connection(
        &self,
        connection: HashMap<String, HashMap<String, OwnedValue>>,
        device: OwnedObjectPath,
        specific_object: OwnedObjectPath,
    ) -> fdo::Result<(OwnedObjectPath, OwnedObjectPath)> {
        let request = AddActivationRequest {
            settings: connection,
            device: device.as_str().to_string(),
            specific_object: specific_object.as_str().to_string(),
        };
        eprintln!(
            "cyxia-nm-shim: AddAndActivateConnection sections={} device={} specific_object={}",
            request.settings.len(),
            request.device,
            request.specific_object
        );
        let reply = self
            .source
            .control
            .add_and_activate_connection(&request)
            .map_err(map_control_error)?;
        let connection = reply.connection.as_deref().ok_or_else(|| {
            fdo::Error::Failed(
                "cyxia-nm-shim: control reply lacks the Settings.Connection path".to_string(),
            )
        })?;
        let connection = control_object_path("settings connection", connection)?;
        let active = activation_reply_path(&reply)?;
        self.source.note_activation_accepted();
        Ok((connection, active))
    }

    fn deactivate_connection(&self, active_connection: OwnedObjectPath) -> fdo::Result<()> {
        self.source
            .control
            .deactivate_connection(active_connection.as_str())
            .map_err(map_control_error)?;
        self.source.note_deactivated();
        Ok(())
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
    async fn device_added(emitter: &SignalEmitter<'_>, device: OwnedObjectPath)
        -> zbus::Result<()>;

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

/// The one synthetic saved wired profile. It is a fixed, non-persistent
/// description of what the shim's actuator can do (wired DHCP); it is not a
/// claim that any link is up. See WiredConnectionIface below.
fn wired_connection_settings() -> HashMap<String, HashMap<String, OwnedValue>> {
    use zbus::zvariant::Str;

    let mut connection = HashMap::new();
    connection.insert("id".to_string(), OwnedValue::from(Str::from(CONNECTION_ID)));
    connection.insert(
        "uuid".to_string(),
        OwnedValue::from(Str::from(CONNECTION_UUID)),
    );
    connection.insert(
        "type".to_string(),
        OwnedValue::from(Str::from("802-3-ethernet")),
    );
    connection.insert("autoconnect".to_string(), OwnedValue::from(true));

    let mut ipv4 = HashMap::new();
    ipv4.insert("method".to_string(), OwnedValue::from(Str::from("auto")));
    let mut ipv6 = HashMap::new();
    ipv6.insert("method".to_string(), OwnedValue::from(Str::from("auto")));

    let mut settings = HashMap::new();
    settings.insert("connection".to_string(), connection);
    settings.insert("802-3-ethernet".to_string(), HashMap::new());
    settings.insert("ipv4".to_string(), ipv4);
    settings.insert("ipv6".to_string(), ipv6);
    settings
}

#[interface(name = "org.freedesktop.NetworkManager.Settings")]
impl SettingsIface {
    fn list_connections(&self) -> Vec<OwnedObjectPath> {
        // One stable synthetic wired profile (no WiFi/VPN profiles).
        vec![path(WIRED_CONNECTION_PATH)]
    }

    fn get_connection_by_uuid(&self, uuid: &str) -> fdo::Result<OwnedObjectPath> {
        if uuid == CONNECTION_UUID {
            Ok(path(WIRED_CONNECTION_PATH))
        } else {
            Err(fdo::Error::UnknownObject(format!(
                "no saved connection with UUID {uuid}"
            )))
        }
    }

    fn reload_connections(&self) -> fdo::Result<bool> {
        Err(not_supported("Settings.ReloadConnections"))
    }

    #[zbus(property)]
    fn connections(&self) -> Vec<OwnedObjectPath> {
        vec![path(WIRED_CONNECTION_PATH)]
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
// org.freedesktop.NetworkManager.Settings.Connection at .../Settings/1
// ---------------------------------------------------------------------------

struct WiredConnectionIface;

#[interface(name = "org.freedesktop.NetworkManager.Settings.Connection")]
impl WiredConnectionIface {
    fn get_settings(&self) -> HashMap<String, HashMap<String, OwnedValue>> {
        wired_connection_settings()
    }

    fn update(&self, _settings: HashMap<String, HashMap<String, OwnedValue>>) -> fdo::Result<()> {
        Err(not_supported("Settings.Connection.Update"))
    }

    #[zbus(name = "UpdateUnsaved")]
    fn update_unsaved(
        &self,
        _settings: HashMap<String, HashMap<String, OwnedValue>>,
    ) -> fdo::Result<()> {
        Err(not_supported("Settings.Connection.UpdateUnsaved"))
    }

    fn delete(&self) -> fdo::Result<()> {
        Err(not_supported("Settings.Connection.Delete"))
    }

    #[zbus(property)]
    fn unsaved(&self) -> bool {
        false
    }

    #[zbus(property)]
    fn filename(&self) -> String {
        String::new()
    }

    #[zbus(property)]
    fn flags(&self) -> u32 {
        0
    }

    #[zbus(signal)]
    async fn updated(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn removed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;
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
    fn register_with_capabilities(&self, _identifier: &str, _capabilities: u32) -> fdo::Result<()> {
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
        // Same control-plane boundary as NM.DeactivateConnection; the shim
        // never mutates Device.State itself.
        self.source
            .control
            .disconnect_device(DEVICE_PATH)
            .map_err(map_control_error)?;
        self.source.note_deactivated();
        Ok(())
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
        // 2 only from /proc state (ipv4+prefix). 1 is the accepted-request /
        // dhcp=pending "activating" hint; otherwise 4.
        self.source.active_connection_state(&self.source.read())
    }

    #[zbus(property)]
    fn devices(&self) -> Vec<OwnedObjectPath> {
        if self.state() == 2 || self.state() == 1 {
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
        // The synthetic wired profile served by WiredConnectionIface.
        path(WIRED_CONNECTION_PATH)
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

    let connection = Builder::system()?
        .name(BUS_NAME)?
        .serve_at(
            NM_PATH,
            NetworkManagerIface {
                source: source.clone(),
            },
        )?
        .serve_at(SETTINGS_PATH, SettingsIface)?
        .serve_at(WIRED_CONNECTION_PATH, WiredConnectionIface)?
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

    {
        let connection = connection.clone();
        let source = source.clone();
        tokio::spawn(async move {
            state_signal_loop(connection, source).await;
        });
    }

    std::future::pending::<()>().await;
    Ok(())
}

/// Observed values computed only from the authoritative /proc state plus the
/// volatile accepted-activation hint. Used to diff poll ticks and emit the
/// exact D-Bus signals nmrs is waiting for.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ObservedState {
    device_present: bool,
    device_state: u32,
    active_state: u32,
    active_connections: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StateEvent {
    DeviceAdded,
    DeviceRemoved,
    DeviceStateChanged { new: u32, old: u32 },
    ActiveConnectionStateChanged { new: u32, old: u32 },
    ActiveConnectionsChanged,
}

fn observe(source: &Source) -> ObservedState {
    let backend = source.read();
    ObservedState {
        device_present: backend.has_device(),
        device_state: if backend.connected() { 100 } else { 30 },
        active_state: source.active_connection_state(&backend),
        active_connections: if backend.connected() {
            vec![ACTIVE_PATH.to_string()]
        } else {
            Vec::new()
        },
    }
}

fn state_events(previous: &ObservedState, current: &ObservedState) -> Vec<StateEvent> {
    let mut events = Vec::new();
    if previous.device_present != current.device_present {
        events.push(if current.device_present {
            StateEvent::DeviceAdded
        } else {
            StateEvent::DeviceRemoved
        });
    }
    if previous.device_state != current.device_state {
        events.push(StateEvent::DeviceStateChanged {
            new: current.device_state,
            old: previous.device_state,
        });
    }
    if previous.active_state != current.active_state {
        events.push(StateEvent::ActiveConnectionStateChanged {
            new: current.active_state,
            old: previous.active_state,
        });
    }
    if previous.active_connections != current.active_connections {
        events.push(StateEvent::ActiveConnectionsChanged);
    }
    events
}

/// Poll the state file (250ms, bounded by the test clock) and emit:
/// NM.DeviceAdded/Removed, Device.StateChanged (wire StateChanged + the
/// State property's PropertiesChanged), Connection.Active.StateChanged and
/// NM.ActiveConnections PropertiesChanged. The values come only from
/// `observe()` (i.e. /proc state); no connection is invented here.
async fn state_signal_loop(connection: zbus::Connection, source: Source) {
    let mut ticker = tokio::time::interval(std::time::Duration::from_millis(250));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut previous = observe(&source);
    loop {
        ticker.tick().await;
        source.settle_activation(&source.read());
        let current = observe(&source);
        if current == previous {
            continue;
        }
        for event in state_events(&previous, &current) {
            if let Err(error) = emit_state_event(&connection, &event).await {
                eprintln!("cyxia-nm-shim: state signal emission failed: {error}");
            }
        }
        previous = current;
    }
}

async fn emit_state_event(connection: &zbus::Connection, event: &StateEvent) -> zbus::Result<()> {
    match event {
        StateEvent::DeviceAdded => {
            let emitter = SignalEmitter::new(connection, NM_PATH)?;
            emitter
                .emit(
                    "org.freedesktop.NetworkManager",
                    "DeviceAdded",
                    &path(DEVICE_PATH),
                )
                .await?;
        }
        StateEvent::DeviceRemoved => {
            let emitter = SignalEmitter::new(connection, NM_PATH)?;
            emitter
                .emit(
                    "org.freedesktop.NetworkManager",
                    "DeviceRemoved",
                    &path(DEVICE_PATH),
                )
                .await?;
        }
        StateEvent::DeviceStateChanged { new, old } => {
            let device_ref = connection
                .object_server()
                .interface::<_, DeviceIface>(DEVICE_PATH)
                .await?;
            {
                let iface = device_ref.get().await;
                iface.state_changed(device_ref.signal_emitter()).await?;
            }
            let emitter = SignalEmitter::new(connection, DEVICE_PATH)?;
            emitter
                .emit(
                    "org.freedesktop.NetworkManager.Device",
                    "StateChanged",
                    &(*new, *old, 1u32),
                )
                .await?;
        }
        StateEvent::ActiveConnectionStateChanged { new, .. } => {
            let active_ref = connection
                .object_server()
                .interface::<_, ActiveConnectionIface>(ACTIVE_PATH)
                .await?;
            {
                let iface = active_ref.get().await;
                iface.state_changed(active_ref.signal_emitter()).await?;
            }
            let emitter = SignalEmitter::new(connection, ACTIVE_PATH)?;
            emitter
                .emit(
                    "org.freedesktop.NetworkManager.Connection.Active",
                    "StateChanged",
                    &(*new, 1u32),
                )
                .await?;
        }
        StateEvent::ActiveConnectionsChanged => {
            let nm_ref = connection
                .object_server()
                .interface::<_, NetworkManagerIface>(NM_PATH)
                .await?;
            let iface = nm_ref.get().await;
            iface
                .active_connections_changed(nm_ref.signal_emitter())
                .await?;
        }
    }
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
        assert_eq!(
            parse("CYXIA_NET v2 stack=ready device=x").has_device(),
            false
        );
        assert_eq!(parse("garbage").has_device(), false);
        assert_eq!(
            parse("CYXIA_NET v1 stack=ready device=virtio-net junk").has_device(),
            false
        );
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
            assert!(
                nm.contains(expected),
                "NetworkManager XML misses {expected}"
            );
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
        assert_eq!(active.connection(), path(WIRED_CONNECTION_PATH));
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
        nm.set_wireless_enabled(true)
            .expect("software preference accepted");
        nm.set_wwan_enabled(true)
            .expect("software preference accepted");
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
        assert!(matches!(
            nm.check_connectivity(),
            Err(fdo::Error::NotSupported(_))
        ));

        let device = DeviceIface { source };
        assert!(matches!(
            device.disconnect(),
            Err(fdo::Error::NotSupported(_))
        ));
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

#[cfg(test)]
mod control_tests {
    use super::*;
    use crate::control::UnavailableControl;
    use std::sync::Mutex;

    fn fixture_path(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join(name)
    }

    #[derive(Default)]
    struct MockControl {
        calls: Mutex<Vec<String>>,
        error: Option<ControlError>,
    }

    impl MockControl {
        fn new() -> Self {
            Self::default()
        }

        fn with_error(error: ControlError) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                error: Some(error),
            }
        }

        fn record(&self, entry: String) {
            self.calls.lock().unwrap().push(entry);
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }

        fn fail(&self) -> Option<ControlError> {
            self.error.clone()
        }
    }

    impl ControlClient for MockControl {
        fn activate_connection(
            &self,
            request: &ActivationRequest,
        ) -> Result<ActivationReply, ControlError> {
            self.record(format!(
                "activate {} {} {}",
                request.connection, request.device, request.specific_object
            ));
            if let Some(error) = self.fail() {
                return Err(error);
            }
            Ok(ActivationReply {
                active_connection: ACTIVE_PATH.to_string(),
                connection: None,
            })
        }

        fn add_and_activate_connection(
            &self,
            request: &AddActivationRequest,
        ) -> Result<ActivationReply, ControlError> {
            self.record(format!(
                "add_and_activate {} {} sections={}",
                request.device,
                request.specific_object,
                request.settings.len()
            ));
            if let Some(error) = self.fail() {
                return Err(error);
            }
            Ok(ActivationReply {
                active_connection: ACTIVE_PATH.to_string(),
                connection: Some("/org/freedesktop/NetworkManager/Settings/1".to_string()),
            })
        }

        fn deactivate_connection(&self, active_connection: &str) -> Result<(), ControlError> {
            self.record(format!("deactivate {active_connection}"));
            match self.fail() {
                Some(error) => Err(error),
                None => Ok(()),
            }
        }

        fn disconnect_device(&self, device: &str) -> Result<(), ControlError> {
            self.record(format!("disconnect {device}"));
            match self.fail() {
                Some(error) => Err(error),
                None => Ok(()),
            }
        }
    }

    fn mock_source(mock: &Arc<MockControl>) -> Source {
        Source::with_control(fixture_path("state-wired-up.txt"), mock.clone())
    }

    #[test]
    fn unavailable_control_keeps_every_connection_action_not_supported() {
        let source = Source::with_control(
            fixture_path("state-wired-up.txt"),
            Arc::new(UnavailableControl),
        );
        let nm = NetworkManagerIface {
            source: source.clone(),
        };
        match nm.activate_connection(path(DEVICE_PATH), path(DEVICE_PATH), path("/")) {
            Err(fdo::Error::NotSupported(message)) => {
                assert!(message.contains("no kernel network control channel"))
            }
            other => panic!("unexpected ActivateConnection result: {other:?}"),
        }
        assert!(matches!(
            nm.deactivate_connection(path(ACTIVE_PATH)),
            Err(fdo::Error::NotSupported(_))
        ));
        assert!(matches!(
            nm.add_and_activate_connection(HashMap::new(), path(DEVICE_PATH), path("/")),
            Err(fdo::Error::NotSupported(_))
        ));
        let device = DeviceIface { source };
        assert!(matches!(
            device.disconnect(),
            Err(fdo::Error::NotSupported(_))
        ));
    }

    #[test]
    fn control_client_receives_original_paths_and_reply_is_returned() {
        let mock = Arc::new(MockControl::new());
        let source = mock_source(&mock);
        let nm = NetworkManagerIface {
            source: source.clone(),
        };
        let connection = path("/org/freedesktop/NetworkManager/Settings/7");
        assert_eq!(
            nm.activate_connection(connection, path(DEVICE_PATH), path("/"))
                .unwrap(),
            path(ACTIVE_PATH)
        );
        let (settings_path, active) = nm
            .add_and_activate_connection(HashMap::new(), path(DEVICE_PATH), path("/"))
            .unwrap();
        assert_eq!(
            settings_path,
            path("/org/freedesktop/NetworkManager/Settings/1")
        );
        assert_eq!(active, path(ACTIVE_PATH));
        nm.deactivate_connection(path(ACTIVE_PATH)).unwrap();
        let device = DeviceIface { source };
        device.disconnect().unwrap();

        assert_eq!(
            mock.calls(),
            vec![
                format!("activate /org/freedesktop/NetworkManager/Settings/7 {DEVICE_PATH} /"),
                format!("add_and_activate {DEVICE_PATH} / sections=0"),
                format!("deactivate {ACTIVE_PATH}"),
                format!("disconnect {DEVICE_PATH}"),
            ]
        );
    }

    #[test]
    fn control_error_classes_map_to_stable_dbus_errors() {
        assert!(matches!(
            map_control_error(ControlError::Unavailable("no channel".into())),
            fdo::Error::NotSupported(_)
        ));
        assert!(matches!(
            map_control_error(ControlError::Denied("policy".into())),
            fdo::Error::AccessDenied(_)
        ));
        assert!(matches!(
            map_control_error(ControlError::NotFound("profile".into())),
            fdo::Error::UnknownObject(_)
        ));
        assert!(matches!(
            map_control_error(ControlError::Invalid("path".into())),
            fdo::Error::InvalidArgs(_)
        ));
        assert!(matches!(
            map_control_error(ControlError::Failed("backend".into())),
            fdo::Error::Failed(_)
        ));
        match map_control_error(ControlError::Busy("queue".into())) {
            fdo::Error::Failed(message) => assert!(message.starts_with("busy: ")),
            other => panic!("unexpected Busy mapping: {other:?}"),
        }
    }

    #[test]
    fn accepted_activation_does_not_fabricate_state_from_the_reply() {
        let mock = Arc::new(MockControl::new());
        let source = Source::with_control(fixture_path("state-wired-down.txt"), mock.clone());
        let nm = NetworkManagerIface {
            source: source.clone(),
        };
        assert!(nm.active_connections().is_empty());
        assert_eq!(
            nm.activate_connection(path(DEVICE_PATH), path(DEVICE_PATH), path("/"))
                .unwrap(),
            path(ACTIVE_PATH)
        );
        // The reply is only an accepted request. The state file still says
        // "device present, no IPv4": nothing became connected, no IP is shown.
        assert!(nm.active_connections().is_empty());
        let device = DeviceIface { source };
        assert_eq!(device.state(), 30);
        assert_eq!(device.active_connection(), path("/"));
    }

    #[test]
    fn control_denied_error_is_propagated_as_dbus_access_denied() {
        let mock = Arc::new(MockControl::with_error(ControlError::Denied(
            "write authority required".into(),
        )));
        let source = mock_source(&mock);
        let nm = NetworkManagerIface {
            source: source.clone(),
        };
        assert!(matches!(
            nm.activate_connection(path(DEVICE_PATH), path(DEVICE_PATH), path("/")),
            Err(fdo::Error::AccessDenied(_))
        ));
        let device = DeviceIface { source };
        assert!(matches!(
            device.disconnect(),
            Err(fdo::Error::AccessDenied(_))
        ));
    }
}

#[cfg(test)]
mod netcfg_transport_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    const DEVICE: &str = "/org/freedesktop/NetworkManager/Devices/1";
    const ACTIVE: &str = "/org/freedesktop/NetworkManager/ActiveConnection/1";
    const CONNECTION: &str = "/org/freedesktop/NetworkManager/Settings/1";

    static NEXT: AtomicU64 = AtomicU64::new(1);

    struct TempConfig {
        path: PathBuf,
    }

    impl TempConfig {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "cyxia-netcfg-transport-{}-{}.txt",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::write(&path, "CYXIA_NETCFG v1 mode=none\n").unwrap();
            Self { path }
        }
    }

    impl Drop for TempConfig {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    fn fixture_path(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join(name)
    }

    fn temp_source(config: &TempConfig, state: &str) -> Source {
        Source::with_control(
            fixture_path(state),
            Arc::new(NetcfgControl::new(
                config.path.clone(),
                DEVICE,
                ACTIVE,
                CONNECTION,
            )),
        )
    }

    #[test]
    fn default_source_uses_the_netcfg_file_and_reports_unavailable_on_the_host() {
        let source = Source::new(fixture_path("state-wired-up.txt"));
        let nm = NetworkManagerIface { source };
        match nm.activate_connection(path(DEVICE), path(DEVICE), path("/")) {
            Err(fdo::Error::NotSupported(message)) => {
                assert!(message.contains("network-config"), "{message}")
            }
            other => panic!("unexpected result: {other:?}"),
        }
    }

    #[test]
    fn netcfg_file_activation_is_only_accepted_and_never_fabricates_state() {
        let config = TempConfig::new();
        let source = temp_source(&config, "state-wired-down.txt");
        let nm = NetworkManagerIface {
            source: source.clone(),
        };
        assert!(nm.active_connections().is_empty());

        assert_eq!(
            nm.activate_connection(path(CONNECTION), path(DEVICE), path("/"))
                .unwrap(),
            path(ACTIVE)
        );
        assert_eq!(
            std::fs::read_to_string(&config.path).unwrap(),
            "CYXIA_NETCFG v1 mode=dhcp\n"
        );
        // Accepted != activated. The wired-down state file still decides:
        // no ActiveConnection, Device.State=30, no IP may be invented.
        assert!(nm.active_connections().is_empty());
        let device = DeviceIface { source };
        assert_eq!(device.state(), 30);
        assert_eq!(device.active_connection(), path("/"));
        assert_eq!(device.interface(), "virtio-net");
    }

    #[test]
    fn netcfg_file_deactivate_and_disconnect_write_clear_and_keep_state_honest() {
        let config = TempConfig::new();
        let source = temp_source(&config, "state-wired-down.txt");
        let nm = NetworkManagerIface {
            source: source.clone(),
        };
        nm.deactivate_connection(path(ACTIVE)).unwrap();
        assert_eq!(
            std::fs::read_to_string(&config.path).unwrap(),
            "CYXIA_NETCFG v1 mode=none\n"
        );
        let device = DeviceIface { source };
        device.disconnect().unwrap();
        assert_eq!(device.state(), 30);
        assert_eq!(device.active_connection(), path("/"));
        assert_eq!(device.device_type(), 1);
    }
}

#[cfg(test)]
mod wired_profile_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use zbus::object_server::Interface;

    const DOWN: &str = "CYXIA_NET v1 stack=ready device=virtio-net ipv4=none prefix=none gateway=none source=static dhcp=none endpoints=0 active=0 pending=0 draining=0 denied=0\n";
    const UP: &str = "CYXIA_NET v1 stack=ready device=virtio-net ipv4=10.0.2.15 prefix=24 gateway=10.0.2.2 source=static dhcp=none endpoints=0 active=0 pending=0 draining=0 denied=0\n";
    const DHCP_PENDING: &str = "CYXIA_NET v1 stack=ready device=virtio-net ipv4=none prefix=none gateway=none source=dhcp dhcp=pending endpoints=0 active=0 pending=0 draining=0 denied=0\n";
    const DHCP_FAILED: &str = "CYXIA_NET v1 stack=ready device=virtio-net ipv4=none prefix=none gateway=none source=dhcp dhcp=failed endpoints=0 active=0 pending=0 draining=0 denied=0\n";

    static NEXT: AtomicU64 = AtomicU64::new(1);

    struct TempState {
        path: PathBuf,
    }

    impl TempState {
        fn new(text: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "cyxia-netstate-wire-{}-{}.txt",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::write(&path, text).unwrap();
            Self { path }
        }

        fn write(&self, text: &str) {
            std::fs::write(&self.path, text).unwrap();
        }
    }

    impl Drop for TempState {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    fn xml<T: Interface>(value: &T) -> String {
        let mut out = String::new();
        value.introspect_to_writer(&mut out, 0);
        out
    }

    fn settings_text(
        settings: &HashMap<String, HashMap<String, OwnedValue>>,
        section: &str,
        key: &str,
    ) -> String {
        String::try_from(settings[section][key].clone()).unwrap()
    }

    #[test]
    fn settings_exposes_the_stable_wired_profile_and_uuid_lookup() {
        let settings = SettingsIface;
        assert_eq!(
            settings.list_connections(),
            vec![path(WIRED_CONNECTION_PATH)]
        );
        assert_eq!(settings.connections(), vec![path(WIRED_CONNECTION_PATH)]);
        assert_eq!(
            settings.get_connection_by_uuid(CONNECTION_UUID).unwrap(),
            path(WIRED_CONNECTION_PATH)
        );
        assert!(matches!(
            settings.get_connection_by_uuid("not-a-uuid"),
            Err(fdo::Error::UnknownObject(_))
        ));
        assert!(matches!(
            settings.reload_connections(),
            Err(fdo::Error::NotSupported(_))
        ));
    }

    #[test]
    fn wired_connection_get_settings_has_nmrs_required_wired_fields() {
        let settings = wired_connection_settings();
        assert_eq!(
            settings_text(&settings, "connection", "uuid"),
            CONNECTION_UUID
        );
        assert_eq!(settings_text(&settings, "connection", "id"), CONNECTION_ID);
        assert_eq!(
            settings_text(&settings, "connection", "type"),
            "802-3-ethernet"
        );
        assert_eq!(settings_text(&settings, "ipv4", "method"), "auto");
        assert!(settings.contains_key("802-3-ethernet"));

        let iface = WiredConnectionIface;
        assert_eq!(iface.get_settings(), settings);
        assert!(!iface.unsaved());
        assert_eq!(iface.filename(), "");
        assert_eq!(iface.flags(), 0);
        assert!(matches!(iface.delete(), Err(fdo::Error::NotSupported(_))));

        let text = xml(&WiredConnectionIface);
        assert!(text.contains("<method name=\"GetSettings\">"));
        assert!(text.contains("<property name=\"Unsaved\" type=\"b\" access=\"read\"/>"));
        assert!(text.contains("<property name=\"Filename\" type=\"s\" access=\"read\"/>"));
        assert!(text.contains("<property name=\"Flags\" type=\"u\" access=\"read\"/>"));
    }

    #[test]
    fn activation_pending_shows_state_1_but_not_in_active_connections() {
        let source = Source::new(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("fixtures")
                .join("state-wired-down.txt"),
        );
        assert_eq!(source.active_connection_state(&source.read()), 4);
        source.note_activation_accepted();
        assert_eq!(source.active_connection_state(&source.read()), 1);

        let nm = NetworkManagerIface {
            source: source.clone(),
        };
        let ac = ActiveConnectionIface {
            source: source.clone(),
        };
        let device = DeviceIface { source };
        assert_eq!(ac.state(), 1);
        assert_eq!(ac.devices(), vec![path(DEVICE_PATH)]);
        assert_eq!(ac.ip4_config(), path("/"));
        assert_eq!(device.state(), 30);
        // The applet's Wired row has no state field: do NOT list the pending
        // object in ActiveConnections (it would render as connected).
        assert!(nm.active_connections().is_empty());
    }

    #[test]
    fn dhcp_pending_in_v1_is_activating_and_failed_settles_the_hint() {
        let source = Source::new(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("fixtures")
                .join("state-wired-down.txt"),
        );
        assert_eq!(source.active_connection_state(&parse(DHCP_PENDING)), 1);
        source.note_activation_accepted();
        source.settle_activation(&parse(DHCP_PENDING));
        assert!(
            source.activation_pending(),
            "pending is not a terminal state"
        );
        source.settle_activation(&parse(DHCP_FAILED));
        assert!(!source.activation_pending());
        assert_eq!(source.active_connection_state(&parse(DHCP_FAILED)), 4);
    }

    #[test]
    fn poll_diff_reports_30_to_100_and_active_connection_transitions() {
        let state = TempState::new(DOWN);
        let source = Source::new(state.path.clone());
        let before = observe(&source);
        state.write(UP);
        let after = observe(&source);
        let events = state_events(&before, &after);
        assert!(events.contains(&StateEvent::DeviceStateChanged { new: 100, old: 30 }));
        assert!(events.contains(&StateEvent::ActiveConnectionStateChanged { new: 2, old: 4 }));
        assert!(events.contains(&StateEvent::ActiveConnectionsChanged));

        state.write(DOWN);
        let back = observe(&source);
        let events = state_events(&after, &back);
        assert!(events.contains(&StateEvent::DeviceStateChanged { new: 30, old: 100 }));
        assert!(events.contains(&StateEvent::ActiveConnectionStateChanged { new: 4, old: 2 }));
        assert!(events.contains(&StateEvent::ActiveConnectionsChanged));
    }

    #[test]
    fn accepted_request_goes_4_to_1_then_state_file_goes_to_2_and_clears_pending() {
        let state = TempState::new(DOWN);
        let source = Source::new(state.path.clone());
        let before = observe(&source);
        source.note_activation_accepted();
        let activating = observe(&source);
        assert_eq!(activating.active_state, 1);
        assert!(state_events(&before, &activating)
            .contains(&StateEvent::ActiveConnectionStateChanged { new: 1, old: 4 }));

        state.write(UP);
        let backend = source.read();
        source.settle_activation(&backend);
        let connected = observe(&source);
        assert!(!source.activation_pending());
        assert_eq!(connected.device_state, 100);
        assert_eq!(connected.active_state, 2);
        assert_eq!(connected.active_connections, vec![ACTIVE_PATH.to_string()]);
        let events = state_events(&activating, &connected);
        assert!(events.contains(&StateEvent::DeviceStateChanged { new: 100, old: 30 }));
        assert!(events.contains(&StateEvent::ActiveConnectionStateChanged { new: 2, old: 1 }));
        assert!(events.contains(&StateEvent::ActiveConnectionsChanged));
    }
}
