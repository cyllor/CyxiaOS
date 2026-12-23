//! QEMU guest-side probe for the nm-shim Settings.Connection + StateChanged path.
//! It drives the same public nmrs API the applet uses and reads /proc/cyxia/network
//! (the authoritative state) to verify down -> DHCP -> down.
//! prints `NMSHIM_PROBE ...` lines; the host parser asserts them.

use std::{
    io::Write,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use futures_util::StreamExt;
use nmrs::{ConnectByUuidConfig, NetworkManager};
use zbus::zvariant::OwnedObjectPath;

const BUS_NAME: &str = "org.freedesktop.NetworkManager";
const DEVICE_PATH: &str = "/org/freedesktop/NetworkManager/Devices/1";
const SETTINGS_PATH: &str = "/org/freedesktop/NetworkManager/Settings";
const SETTINGS_IFACE: &str = "org.freedesktop.NetworkManager.Settings";
const CONNECTION_PATH: &str = "/org/freedesktop/NetworkManager/Settings/1";
const CONNECTION_UUID: &str = "c42b2b2e-6d47-4a8e-9b75-0a0b0c0d0e0f";
const STATE_PATH: &str = "/proc/cyxia/network";

fn out(line: &str) {
    let mut stdout = std::io::stdout();
    let _ = writeln!(stdout, "{line}");
    let _ = stdout.flush();
}

fn fail(stage: &str, message: &str) -> ! {
    out(&format!("NMSHIM_PROBE done result=FAIL stage={stage} error={message}"));
    std::process::exit(2);
}

fn state_line() -> Option<String> {
    std::fs::read_to_string(STATE_PATH)
        .ok()
        .map(|text| text.trim().to_string())
}

fn state_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{key}=");
    line.split_whitespace()
        .find_map(|part| part.strip_prefix(prefix.as_str()))
}

fn is_down(line: &str) -> bool {
    state_value(line, "ipv4") == Some("none") && state_value(line, "source") == Some("none")
}

fn is_up(line: &str) -> bool {
    state_value(line, "ipv4").is_some_and(|value| value != "none")
        && state_value(line, "source") == Some("dhcp")
        && state_value(line, "dhcp") == Some("assigned")
}

async fn wait_state<F: Fn(&str) -> bool>(what: &str, predicate: F, secs: u64) -> Option<String> {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        if let Some(line) = state_line() {
            if predicate(&line) {
                return Some(line);
            }
        }
        if Instant::now() >= deadline {
            out(&format!("NMSHIM_PROBE wait_timeout phase={what}"));
            return None;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

// Separate modules: zbus names the generated signal args structs after the
// signal (StateChanged), so two traits in one module collide.
mod device_proxy {
    #[zbus::proxy(
        interface = "org.freedesktop.NetworkManager.Device",
        default_service = "org.freedesktop.NetworkManager",
        default_path = "/org/freedesktop/NetworkManager/Devices/1"
    )]
    pub trait DeviceProbe {
        #[zbus(property)]
        fn state(&self) -> zbus::Result<u32>;

        #[zbus(signal, name = "StateChanged")]
        fn device_state_changed(&self, new_state: u32, old_state: u32, reason: u32);
    }
}

mod active_proxy {
    #[zbus::proxy(
        interface = "org.freedesktop.NetworkManager.Connection.Active",
        default_service = "org.freedesktop.NetworkManager",
        default_path = "/org/freedesktop/NetworkManager/ActiveConnection/1"
    )]
    pub trait ActiveProbe {
        #[zbus(property)]
        fn state(&self) -> zbus::Result<u32>;

        #[zbus(signal, name = "StateChanged")]
        fn activation_state_changed(&self, state: u32, reason: u32);
    }
}

use active_proxy::ActiveProbeProxy;
use device_proxy::DeviceProbeProxy;

#[derive(Default)]
struct Seen {
    device: Vec<(u32, u32, u32)>,
    active: Vec<(u32, u32)>,
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    std::env::set_var("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/run/user/0/bus");
    let initial = state_line().unwrap_or_else(|| fail("initial_state", "cannot read /proc/cyxia/network"));
    out(&format!("NMSHIM_PROBE state phase=initial line={initial}"));
    if !initial.starts_with("CYXIA_NET v1 ") {
        fail("initial_state", "not a CYXIA_NET v1 line");
    }

    let nm = match NetworkManager::new().await {
        Ok(nm) => nm,
        Err(error) => fail("nmrs_new", &error.to_string()),
    };
    out("NMSHIM_PROBE nmrs_new result=OK");
    let conn = nm.dbus_connection().clone();

    let reply = match conn
        .call_method(
            Some(BUS_NAME),
            SETTINGS_PATH,
            Some(SETTINGS_IFACE),
            "ListConnections",
            &(),
        )
        .await
    {
        Ok(reply) => reply,
        Err(error) => fail("settings_list_connections", &error.to_string()),
    };
    let list: Vec<OwnedObjectPath> = match reply.body().deserialize() {
        Ok(list) => list,
        Err(error) => fail("settings_list_connections_decode", &error.to_string()),
    };
    let has_wired = list.iter().any(|path| path.as_str() == CONNECTION_PATH);
    out(&format!(
        "NMSHIM_PROBE settings_list_connections count={} wired={has_wired}",
        list.len()
    ));
    if !has_wired {
        fail("settings_list_connections", "wired Settings.Connection missing");
    }

    let reply = match conn
        .call_method(
            Some(BUS_NAME),
            SETTINGS_PATH,
            Some(SETTINGS_IFACE),
            "GetConnectionByUuid",
            &(CONNECTION_UUID,),
        )
        .await
    {
        Ok(reply) => reply,
        Err(error) => fail("settings_get_connection_by_uuid", &error.to_string()),
    };
    let lookup: OwnedObjectPath = match reply.body().deserialize() {
        Ok(path) => path,
        Err(error) => fail("settings_get_connection_by_uuid_decode", &error.to_string()),
    };
    out(&format!(
        "NMSHIM_PROBE settings_get_connection_by_uuid path={}",
        lookup.as_str()
    ));
    if lookup.as_str() != CONNECTION_PATH {
        fail("settings_get_connection_by_uuid", "unexpected path");
    }

    match nm.list_saved_connections().await {
        Ok(saved) => out(&format!(
            "NMSHIM_PROBE nmrs_saved_connections count={} has_uuid={}",
            saved.len(),
            saved.iter().any(|entry| entry.uuid == CONNECTION_UUID)
        )),
        Err(error) => out(&format!(
            "NMSHIM_PROBE nmrs_saved_connections error={error}"
        )),
    }

    // Subscribe to the two StateChanged signals before any transition. The
    // listener tasks stay alive for the whole probe.
    let seen: Arc<Mutex<Seen>> = Arc::new(Mutex::new(Seen::default()));
    let (device_ready_tx, device_ready_rx) = tokio::sync::oneshot::channel();
    let device_conn = conn.clone();
    let device_seen = seen.clone();
    let device_task = tokio::spawn(async move {
        let device = match DeviceProbeProxy::builder(&device_conn)
            .path(DEVICE_PATH)
            .expect("device path")
            .build()
            .await
        {
            Ok(device) => device,
            Err(error) => {
                out(&format!("NMSHIM_PROBE signal_device_subscribe_failed error={error}"));
                let _ = device_ready_tx.send(false);
                return;
            }
        };
        let mut stream = match device.receive_device_state_changed().await {
            Ok(stream) => stream,
            Err(error) => {
                out(&format!("NMSHIM_PROBE signal_device_subscribe_failed error={error}"));
                let _ = device_ready_tx.send(false);
                return;
            }
        };
        let _ = device_ready_tx.send(true);
        while let Some(signal) = stream.next().await {
            if let Ok(args) = signal.args() {
                out(&format!(
                    "NMSHIM_PROBE signal device_state_changed new={} old={} reason={}",
                    args.new_state, args.old_state, args.reason
                ));
                device_seen.lock().unwrap().device.push((
                    args.new_state,
                    args.old_state,
                    args.reason,
                ));
            }
        }
    });

    let active = match ActiveProbeProxy::new(&conn).await {
        Ok(active) => active,
        Err(error) => fail("active_proxy", &error.to_string()),
    };
    let mut active_stream = match active.receive_activation_state_changed().await {
        Ok(stream) => stream,
        Err(error) => fail("active_signal_subscribe", &error.to_string()),
    };
    let active_seen = seen.clone();
    let active_task = tokio::spawn(async move {
        while let Some(signal) = active_stream.next().await {
            if let Ok(args) = signal.args() {
                out(&format!(
                    "NMSHIM_PROBE signal activation_state_changed state={} reason={}",
                    args.state, args.reason
                ));
                active_seen.lock().unwrap().active.push((args.state, args.reason));
            }
        }
    });

    match device_ready_rx.await {
        Ok(true) => {}
        _ => fail("device_signal_subscribe", "listener did not become ready"),
    }
    // Let the spawned tasks reach stream.next() before the first transition.
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Reach the prerequisite down state through the real D-Bus method.
    if !is_down(&initial) {
        match nm.disconnect_by_uuid(CONNECTION_UUID).await {
            Ok(()) => out("NMSHIM_PROBE nmrs_disconnect_by_uuid phase=initial result=OK"),
            Err(error) => fail("initial_disconnect", &error.to_string()),
        }
        match wait_state("down_after_initial_disconnect", is_down, 20).await {
            Some(line) => out(&format!("NMSHIM_PROBE state phase=down line={line}")),
            None => fail("wait_down_after_initial_disconnect", "timeout"),
        }
    } else {
        out("NMSHIM_PROBE state phase=down line=already-down");
    }
    // Let the shim's 250ms /proc poll observe this transition before we leave it.
    tokio::time::sleep(Duration::from_millis(900)).await;

    let started = Instant::now();
    match nm
        .connect_by_uuid(CONNECTION_UUID, ConnectByUuidConfig::default())
        .await
    {
        Ok(()) => out(&format!(
            "NMSHIM_PROBE nmrs_connect_by_uuid result=OK elapsed_ms={}",
            started.elapsed().as_millis()
        )),
        Err(error) => fail("connect_by_uuid", &error.to_string()),
    }

    let up_line = match wait_state("up_after_connect", is_up, 10).await {
        Some(line) => line,
        None => fail("wait_up_after_connect", "no DHCP-assigned state"),
    };
    out(&format!("NMSHIM_PROBE state phase=up line={up_line}"));
    // Let the 250ms poll see the connected transition as well.
    tokio::time::sleep(Duration::from_millis(700)).await;
    for key in ["ipv4", "prefix", "gateway", "source", "dhcp"] {
        out(&format!(
            "NMSHIM_PROBE up_field {key}={}",
            state_value(&up_line, key).unwrap_or("missing")
        ));
    }

    let device = match DeviceProbeProxy::new(&conn).await {
        Ok(device) => device,
        Err(error) => fail("device_proxy", &error.to_string()),
    };
    let device_state_up = match device.state().await {
        Ok(state) => state,
        Err(error) => fail("device_state_up", &error.to_string()),
    };
    out(&format!("NMSHIM_PROBE device_state phase=up value={device_state_up}"));
    if device_state_up != 100 {
        fail("device_state_up", "device state is not 100 after connect");
    }

    tokio::time::sleep(Duration::from_millis(300)).await;
    {
        let seen = seen.lock().unwrap();
        let device_signal_100 = seen.device.iter().any(|&(new, _, _)| new == 100);
        let active_signal_2 = seen.active.iter().any(|&(state, _)| state == 2);
        out(&format!(
            "NMSHIM_PROBE signals phase=up device_events={} active_events={} device_100={device_signal_100} active_2={active_signal_2}",
            seen.device.len(),
            seen.active.len()
        ));
        if !device_signal_100 {
            fail("signals_up", "did not observe Device.StateChanged(100)");
        }
        if !active_signal_2 {
            fail("signals_up", "did not observe ActiveConnection.StateChanged(2)");
        }
    }

    match nm.disconnect_by_uuid(CONNECTION_UUID).await {
        Ok(()) => out("NMSHIM_PROBE nmrs_disconnect_by_uuid phase=down result=OK"),
        Err(error) => fail("disconnect_after_up", &error.to_string()),
    }
    let down_line = match wait_state("down_after_disconnect", is_down, 20).await {
        Some(line) => line,
        None => fail("wait_down_after_disconnect", "no down state after clear"),
    };
    out(&format!("NMSHIM_PROBE state phase=after_disconnect line={down_line}"));
    // Let the 250ms poll see the connected->disconnected transition.
    tokio::time::sleep(Duration::from_millis(900)).await;
    let device_state_down = match device.state().await {
        Ok(state) => state,
        Err(error) => fail("device_state_down", &error.to_string()),
    };
    out(&format!(
        "NMSHIM_PROBE device_state phase=after_disconnect value={device_state_down}"
    ));
    if device_state_down != 30 {
        fail("device_state_down", "device state is not 30 after disconnect");
    }
    {
        let seen = seen.lock().unwrap();
        let device_signal_30 = seen.device.iter().any(|&(new, _, _)| new == 30);
        let active_signal_4 = seen.active.iter().any(|&(state, _)| state == 4);
        out(&format!(
            "NMSHIM_PROBE signals phase=down device_events={} active_events={} device_30={device_signal_30} active_4={active_signal_4}",
            seen.device.len(),
            seen.active.len()
        ));
        if !device_signal_30 {
            fail("signals_down", "did not observe Device.StateChanged(30)");
        }
        if !active_signal_4 {
            fail("signals_down", "did not observe ActiveConnection.StateChanged(4)");
        }
    }

    // Touch the borrowed proxies so the compiler keeps them alive above.
    drop(device_task);
    drop(active_task);
    drop(active);

    out("NMSHIM_PROBE done result=OK");
}
