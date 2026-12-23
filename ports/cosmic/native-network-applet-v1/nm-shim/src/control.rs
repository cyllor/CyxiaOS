// SPDX-License-Identifier: GPL-3.0-or-later
//
// Control-plane boundary for NetworkManager write actions (lane 8 proposal).
//
// The D-Bus object org.freedesktop.NetworkManager is a projection of state
// owned by the kernel. Write actions are never "performed" inside the shim:
// they are forwarded through `ControlClient` to the (not yet implemented)
// config store + connect state machine owned by the lane1/lane2 work pools.
//
// The default implementation, `UnavailableControl`, reports `Unavailable`,
// which main.rs maps to org.freedesktop.DBus.Error.NotSupported. Therefore,
// until a real transport exists, every connection action fails explicitly and
// the shim never invents a connected state, address, AP or active connection.
//
// The exact contract the shim needs (operations, request/response fields and
// error classes) is recorded in
// `ports/cosmic/native-network-applet-v1/nm-shim-control-api.md`.

use std::collections::HashMap;
use std::fmt;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;

use zbus::zvariant::OwnedValue;

/// Errors a control-plane client can return. main.rs maps these to stable
/// D-Bus errors (see `fn map_control_error`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // error classes are produced by future transports / exercised in tests
pub enum ControlError {
    /// No control channel exists in this build/configuration.
    /// D-Bus: org.freedesktop.DBus.Error.NotSupported
    Unavailable(String),
    /// The caller/owner does not have write authority for this operation.
    /// D-Bus: org.freedesktop.DBus.Error.AccessDenied
    Denied(String),
    /// Unknown profile/device/active connection.
    /// D-Bus: org.freedesktop.DBus.Error.UnknownObject
    NotFound(String),
    /// Malformed request (bad path, unsupported profile type, ...).
    /// D-Bus: org.freedesktop.DBus.Error.InvalidArgs
    Invalid(String),
    /// Another operation is in flight or a bounded queue is full.
    /// D-Bus: org.freedesktop.DBus.Error.Failed ("busy: ...")
    Busy(String),
    /// Backend refusal/failure.
    /// D-Bus: org.freedesktop.DBus.Error.Failed
    Failed(String),
}

impl fmt::Display for ControlError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (kind, message) = match self {
            Self::Unavailable(message) => ("unavailable", message),
            Self::Denied(message) => ("denied", message),
            Self::NotFound(message) => ("not-found", message),
            Self::Invalid(message) => ("invalid", message),
            Self::Busy(message) => ("busy", message),
            Self::Failed(message) => ("failed", message),
        };
        write!(formatter, "control {kind}: {message}")
    }
}

/// `NetworkManager.ActivateConnection(connection, device, specific_object)`.
/// All three are the original D-Bus object paths, passed through unchanged;
/// lane1 maps `connection` to its config-store profile, lane2 to its request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivationRequest {
    pub connection: String,
    pub device: String,
    pub specific_object: String,
}

/// `NetworkManager.AddAndActivateConnection(connection, device, specific_object)`.
/// `settings` is the original `a{sa{sv}}` map (already validated by the caller
/// only syntactically). lane1 owns profile creation and its authorization.
#[derive(Debug, Clone)]
pub struct AddActivationRequest {
    pub settings: HashMap<String, HashMap<String, OwnedValue>>,
    pub device: String,
    pub specific_object: String,
}

/// Reply to a successful request submission. **Accepted is not connected**:
/// the only source of connected/IP/device state remains /proc/cyxia/network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivationReply {
    /// D-Bus path of the NetworkManager Connection.Active object the caller
    /// should observe. The shim returns it verbatim.
    pub active_connection: String,
    /// Settings.Connection path. Required by AddAndActivateConnection (whose
    /// D-Bus reply is `(connection, active_connection)`); may be None for
    /// ActivateConnection.
    pub connection: Option<String>,
}

/// The boundary that lane1 (config store/write authorization) and lane2
/// (connect state machine) have to implement behind a future transport.
///
/// Implementations must be non-blocking or bounded: a D-Bus method call must
/// not hold a zbus worker for a long connect attempt. They return only after
/// the request was *accepted into the kernel/worker queue*; actual progress
/// is read back from /proc/cyxia/network (or lane2's extended state), never
/// from the reply.
pub trait ControlClient: Send + Sync {
    fn activate_connection(
        &self,
        request: &ActivationRequest,
    ) -> Result<ActivationReply, ControlError>;

    fn add_and_activate_connection(
        &self,
        request: &AddActivationRequest,
    ) -> Result<ActivationReply, ControlError>;

    fn deactivate_connection(&self, active_connection: &str) -> Result<(), ControlError>;

    fn disconnect_device(&self, device: &str) -> Result<(), ControlError>;
}

/// Default client when no kernel control transport is wired yet.
///
/// It is deliberately "unavailable", not a silent success: every connection
/// action stays an explicit org.freedesktop.DBus.Error.NotSupported. No
/// request is queued and no state is changed.
#[derive(Debug, Default, Clone, Copy)]
#[allow(dead_code)] // kept as default-for-tests and the no-transport fallback
pub struct UnavailableControl;

impl UnavailableControl {
    pub const MESSAGE: &'static str =
        "cyxia-nm-shim: no kernel network control channel is wired yet \
         (configuration/activation need lane1/lane2; see nm-shim-control-api.md)";
}

impl ControlClient for UnavailableControl {
    fn activate_connection(
        &self,
        _request: &ActivationRequest,
    ) -> Result<ActivationReply, ControlError> {
        Err(ControlError::Unavailable(Self::MESSAGE.to_string()))
    }

    fn add_and_activate_connection(
        &self,
        _request: &AddActivationRequest,
    ) -> Result<ActivationReply, ControlError> {
        Err(ControlError::Unavailable(Self::MESSAGE.to_string()))
    }

    fn deactivate_connection(&self, _active_connection: &str) -> Result<(), ControlError> {
        Err(ControlError::Unavailable(Self::MESSAGE.to_string()))
    }

    fn disconnect_device(&self, _device: &str) -> Result<(), ControlError> {
        Err(ControlError::Unavailable(Self::MESSAGE.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_control_refuses_every_operation_without_success() {
        let control = UnavailableControl;
        let activation = control.activate_connection(&ActivationRequest {
            connection: "/org/freedesktop/NetworkManager/Settings/1".to_string(),
            device: "/org/freedesktop/NetworkManager/Devices/1".to_string(),
            specific_object: "/".to_string(),
        });
        assert!(matches!(activation, Err(ControlError::Unavailable(_))));

        let inline = control.add_and_activate_connection(&AddActivationRequest {
            settings: HashMap::new(),
            device: "/org/freedesktop/NetworkManager/Devices/1".to_string(),
            specific_object: "/".to_string(),
        });
        assert!(matches!(inline, Err(ControlError::Unavailable(_))));
        assert!(matches!(
            control.deactivate_connection("/org/freedesktop/NetworkManager/ActiveConnection/1"),
            Err(ControlError::Unavailable(_))
        ));
        assert!(matches!(
            control.disconnect_device("/org/freedesktop/NetworkManager/Devices/1"),
            Err(ControlError::Unavailable(_))
        ));
    }
}

/// Canonical `CYXIA_NETCFG v1` request lines accepted by lane1's
/// `kernel/src/desktop/network/config.rs` parser. `mode=none` is the explicit
/// clear/down request (it bumps the generation and lane2 calls its disconnect
/// entry exactly once).
pub const NETCFG_DHCP_LINE: &str = "CYXIA_NETCFG v1 mode=dhcp\n";
pub const NETCFG_CLEAR_LINE: &str = "CYXIA_NETCFG v1 mode=none\n";

/// Control client that submits lane1's `CYXIA_NETCFG v1` proposal by writing
/// one canonical line to `/proc/cyxia/network-config`.
///
/// The kernel write gate is `ConfigAuthority::NmShim` (the Runner launched as
/// `cyxia-nm-shim`), not Linux uid/file mode: an ordinary uid 0 process gets
/// EACCES. A successful write only means the *proposal* was accepted and the
/// generation bumped; the lane2 poller must apply it, and the connected/IP
/// output still comes exclusively from `/proc/cyxia/network`.
///
/// This is the minimal wired path: `ActivateConnection` and an ethernet
/// `AddAndActivateConnection` write `mode=dhcp`; `DeactivateConnection` and
/// `Device.Disconnect` write the canonical clear line. Static is not exposed
/// here (no applet UI path provides addresses); `ipv4.method` other than
/// `auto` is refused instead of silently turning into DHCP.
#[derive(Debug, Clone)]
pub struct NetcfgControl {
    path: PathBuf,
    device: String,
    active_connection: String,
    connection: String,
}

impl NetcfgControl {
    pub fn new(
        path: PathBuf,
        device: impl Into<String>,
        active_connection: impl Into<String>,
        connection: impl Into<String>,
    ) -> Self {
        Self {
            path,
            device: device.into(),
            active_connection: active_connection.into(),
            connection: connection.into(),
        }
    }

    fn check_device(&self, device: &str) -> Result<(), ControlError> {
        // `NetworkManager.ActivateConnection` uses "/" to mean "choose the
        // device". There is only one wired device here.
        if device == self.device || device == "/" {
            Ok(())
        } else {
            Err(ControlError::NotFound(format!(
                "cyxia-nm-shim has only the wired device {} (got {device})",
                self.device
            )))
        }
    }

    fn check_wired_specific_object(&self, specific: &str) -> Result<(), ControlError> {
        if specific == "/" {
            Ok(())
        } else {
            Err(ControlError::Invalid(format!(
                "only the wired specific_object '/' is supported (got {specific})"
            )))
        }
    }

    fn write_line(&self, line: &str) -> Result<(), ControlError> {
        // No O_CREAT/O_TRUNC/O_APPEND: the virtual config object only accepts
        // a write-capable open and one complete canonical line per write.
        let mut file = OpenOptions::new()
            .write(true)
            .open(&self.path)
            .map_err(|error| self.io_error("open the network-config control path", error))?;
        let written = file
            .write(line.as_bytes())
            .map_err(|error| self.io_error("write the network-config control line", error))?;
        if written != line.len() {
            return Err(ControlError::Failed(format!(
                "short write to {}: {written} of {} bytes",
                self.path.display(),
                line.len()
            )));
        }
        Ok(())
    }

    fn io_error(&self, action: &str, error: std::io::Error) -> ControlError {
        match error.kind() {
            std::io::ErrorKind::NotFound => ControlError::Unavailable(format!(
                "{}: {action}: {} is not present (is v0303-cosmic-net-config built?)",
                self.path.display(),
                error
            )),
            std::io::ErrorKind::PermissionDenied => ControlError::Denied(format!(
                "{}: {action}: {} (write authority is only ConfigAuthority::NmShim / the cyxia-nm-shim Runner)",
                self.path.display(),
                error
            )),
            std::io::ErrorKind::InvalidInput => ControlError::Invalid(format!(
                "{}: {action}: {} (kernel rejected the canonical line)",
                self.path.display(),
                error
            )),
            _ => ControlError::Failed(format!(
                "{}: {action}: {}",
                self.path.display(),
                error
            )),
        }
    }

    fn activation_reply(&self) -> ActivationReply {
        ActivationReply {
            active_connection: self.active_connection.clone(),
            connection: Some(self.connection.clone()),
        }
    }

    fn activation_request(&self, request: &ActivationRequest) -> Result<(), ControlError> {
        self.check_device(&request.device)?;
        self.check_wired_specific_object(&request.specific_object)?;
        if request.connection == "/" || !request.connection.starts_with('/') {
            return Err(ControlError::Invalid(format!(
                "connection must be a Settings.Connection path (got {})",
                request.connection
            )));
        }
        Ok(())
    }
}

impl ControlClient for NetcfgControl {
    fn activate_connection(
        &self,
        request: &ActivationRequest,
    ) -> Result<ActivationReply, ControlError> {
        self.activation_request(request)?;
        self.write_line(NETCFG_DHCP_LINE)?;
        Ok(self.activation_reply())
    }

    fn add_and_activate_connection(
        &self,
        request: &AddActivationRequest,
    ) -> Result<ActivationReply, ControlError> {
        self.check_device(&request.device)?;
        self.check_wired_specific_object(&request.specific_object)?;
        let kind = request
            .settings
            .get("connection")
            .and_then(|section| section.get("type"))
            .and_then(|value| String::try_from(value.clone()).ok());
        match kind.as_deref() {
            Some("802-3-ethernet") => {}
            Some(other) => {
                return Err(ControlError::Invalid(format!(
                    "only wired 802-3-ethernet is supported (got connection.type={other}); there is no Wi-Fi device"
                )))
            }
            None => {
                return Err(ControlError::Invalid(
                    "settings.connection.type is missing".to_string(),
                ))
            }
        }
        if let Some(method) = request
            .settings
            .get("ipv4")
            .and_then(|section| section.get("method"))
            .and_then(|value| String::try_from(value.clone()).ok())
        {
            if method != "auto" {
                return Err(ControlError::Invalid(format!(
                    "only ipv4.method=auto (DHCP) is supported (got {method}); static profiles are not exposed by this shim"
                )));
            }
        }
        self.write_line(NETCFG_DHCP_LINE)?;
        Ok(self.activation_reply())
    }

    fn deactivate_connection(&self, active_connection: &str) -> Result<(), ControlError> {
        if active_connection != self.active_connection {
            return Err(ControlError::NotFound(format!(
                "unknown active connection {active_connection}"
            )));
        }
        self.write_line(NETCFG_CLEAR_LINE)
    }

    fn disconnect_device(&self, device: &str) -> Result<(), ControlError> {
        self.check_device(device)?;
        self.write_line(NETCFG_CLEAR_LINE)
    }
}

#[cfg(test)]
mod netcfg_tests {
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
                "cyxia-netcfg-control-{}-{}.txt",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::write(&path, "CYXIA_NETCFG v1 mode=none\n").unwrap();
            Self { path }
        }

        fn text(&self) -> String {
            std::fs::read_to_string(&self.path).unwrap()
        }
    }

    impl Drop for TempConfig {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    fn control(config: &TempConfig) -> NetcfgControl {
        NetcfgControl::new(config.path.clone(), DEVICE, ACTIVE, CONNECTION)
    }

    fn activation() -> ActivationRequest {
        ActivationRequest {
            connection: CONNECTION.to_string(),
            device: DEVICE.to_string(),
            specific_object: "/".to_string(),
        }
    }

    fn ethernet_settings(method: &str) -> HashMap<String, HashMap<String, OwnedValue>> {
        let mut connection = HashMap::new();
        connection.insert(
            "type".to_string(),
            OwnedValue::from(zbus::zvariant::Str::from("802-3-ethernet")),
        );
        let mut ipv4 = HashMap::new();
        ipv4.insert(
            "method".to_string(),
            OwnedValue::from(zbus::zvariant::Str::from(method)),
        );
        let mut settings = HashMap::new();
        settings.insert("connection".to_string(), connection);
        settings.insert("ipv4".to_string(), ipv4);
        settings
    }

    #[test]
    fn netcfg_control_writes_the_canonical_dhcp_and_clear_lines() {
        let config = TempConfig::new();
        let control = control(&config);

        let reply = control.activate_connection(&activation()).unwrap();
        assert_eq!(reply.active_connection, ACTIVE);
        assert_eq!(reply.connection.as_deref(), Some(CONNECTION));
        assert_eq!(config.text(), NETCFG_DHCP_LINE);

        control.deactivate_connection(ACTIVE).unwrap();
        assert_eq!(config.text(), NETCFG_CLEAR_LINE);

        control.disconnect_device(DEVICE).unwrap();
        assert_eq!(config.text(), NETCFG_CLEAR_LINE);
    }

    #[test]
    fn netcfg_control_accepts_only_wired_ethernet_dhcp_profiles() {
        let config = TempConfig::new();
        let control = control(&config);

        let mut settings = ethernet_settings("auto");
        let reply = control
            .add_and_activate_connection(&AddActivationRequest {
                settings: settings.clone(),
                device: DEVICE.to_string(),
                specific_object: "/".to_string(),
            })
            .unwrap();
        assert_eq!(reply.connection.as_deref(), Some(CONNECTION));
        assert_eq!(config.text(), NETCFG_DHCP_LINE);

        settings.get_mut("ipv4").unwrap().insert(
            "method".to_string(),
            OwnedValue::from(zbus::zvariant::Str::from("manual")),
        );
        assert!(matches!(
            control.add_and_activate_connection(&AddActivationRequest {
                settings: settings.clone(),
                device: DEVICE.to_string(),
                specific_object: "/".to_string(),
            }),
            Err(ControlError::Invalid(_))
        ));

        settings.get_mut("ipv4").unwrap().insert(
            "method".to_string(),
            OwnedValue::from(zbus::zvariant::Str::from("auto")),
        );
        settings.get_mut("connection").unwrap().insert(
            "type".to_string(),
            OwnedValue::from(zbus::zvariant::Str::from("802-11-wireless")),
        );
        assert!(matches!(
            control.add_and_activate_connection(&AddActivationRequest {
                settings,
                device: DEVICE.to_string(),
                specific_object: "/".to_string(),
            }),
            Err(ControlError::Invalid(_))
        ));
    }

    #[test]
    fn netcfg_control_rejects_wrong_device_specific_object_and_active_path() {
        let config = TempConfig::new();
        let control = control(&config);
        assert!(matches!(
            control.activate_connection(&ActivationRequest {
                device: "/org/freedesktop/NetworkManager/Devices/9".to_string(),
                ..activation()
            }),
            Err(ControlError::NotFound(_))
        ));
        assert!(matches!(
            control.activate_connection(&ActivationRequest {
                specific_object: "/org/freedesktop/NetworkManager/AccessPoint/1".to_string(),
                ..activation()
            }),
            Err(ControlError::Invalid(_))
        ));
        assert!(matches!(
            control.deactivate_connection("/org/freedesktop/NetworkManager/ActiveConnection/9"),
            Err(ControlError::NotFound(_))
        ));
        // None of the refusals changed the proposal file.
        assert_eq!(config.text(), "CYXIA_NETCFG v1 mode=none\n");
    }

    #[test]
    fn netcfg_control_reports_a_missing_control_path_as_unavailable() {
        let path = std::env::temp_dir().join(format!(
            "cyxia-netcfg-missing-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let control = NetcfgControl::new(path, DEVICE, ACTIVE, CONNECTION);
        assert!(matches!(
            control.activate_connection(&activation()),
            Err(ControlError::Unavailable(_))
        ));
    }
}
