"""Bind the opt-in object envelope to the actual paired native host images."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = 'rootfs/usr/share/cyxia/cosmic-applets-v1.json'
BUS = 'rootfs/etc/dbus-1/session.conf'
BUS_SOURCE = ROOT / 'ports/cosmic/native-workspace-applets-v1/session-bus.conf'
BUS_SOURCE_V2 = ROOT / 'ports/cosmic/native-workspace-applets-v1/session-bus-v2.conf'
POPUP_POLICY = ROOT / 'ports/cosmic/native-popup-input-v1/source-policy.json'
NOTIFICATIONS_FEATURE = 'cosmic-notifications-applet-v1'
FIELDS = dict(profile='cosmic-applets-objects-v1', fds_per_process=128,
    open_descriptions=512, unix_endpoints=128, unix_connections=64, shared_objects=32, shared_mappings_per_process=32,
    session_bus_connections=32, panel_popup_input='cosmic-panel-popup-input-v1')
NOTIFICATIONS_FIELDS = dict(FIELDS, profile='cosmic-notifications-applet-objects-v1', shared_objects=48)
# Versioned v2 envelope: reviews the raised session-bus ceiling for the
# NetworkManager shim while the v1 profile (32 connections, session-bus.conf)
# and every old receipt stay valid and byte-identical.  Only the profile name
# and the connection ceiling differ; the paired host image hashes are unchanged.
FIELDS_V2 = dict(FIELDS, profile='cosmic-applets-objects-v2', session_bus_connections=48)
NOTIFICATIONS_FIELDS_V2 = dict(NOTIFICATIONS_FIELDS,
    profile='cosmic-notifications-applet-objects-v2', session_bus_connections=48)
# Versioned v3 envelope: v2's 48-connection session bus plus the reviewed
# expanded AF_UNIX pool (160 endpoints / 80 connections) and runtime
# ObjectProfile epoll_instances (80; reported in USER_OBJECT_PROFILE, not a
# JSON field).  v1/v2 stay accepted with their original 128/64 values.
FIELDS_V3 = dict(FIELDS_V2, profile='cosmic-applets-objects-v3',
    unix_endpoints=160, unix_connections=80)
NOTIFICATIONS_FIELDS_V3 = dict(NOTIFICATIONS_FIELDS_V2,
    profile='cosmic-notifications-applet-objects-v3',
    unix_endpoints=160, unix_connections=80)
# Each accepted profile names its own reviewed session-bus source.
PROFILE_BUS_SOURCE = {
    FIELDS['profile']: BUS_SOURCE,
    NOTIFICATIONS_FIELDS['profile']: BUS_SOURCE,
    FIELDS_V2['profile']: BUS_SOURCE_V2,
    NOTIFICATIONS_FIELDS_V2['profile']: BUS_SOURCE_V2,
    FIELDS_V3['profile']: BUS_SOURCE_V2,
    NOTIFICATIONS_FIELDS_V3['profile']: BUS_SOURCE_V2,
}


def validate(prefix, inputs, *, notifications=False):
    path = Path(prefix) / CONTRACT
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 4096:
        raise ValueError('missing bounded COSMIC applet object contract')
    value = json.loads(path.read_text())
    variants = ((NOTIFICATIONS_FIELDS, NOTIFICATIONS_FIELDS_V2, NOTIFICATIONS_FIELDS_V3)
                if notifications else (FIELDS, FIELDS_V2, FIELDS_V3))
    fields = next((variant for variant in variants
                   if variant['profile'] == value.get('profile')), None)
    if (fields is None or set(value) != {*fields, 'hosts', 'host_source_policy_sha256', 'session_bus_sha256', 'panel_popup_source_policy_sha256'}
            or any(type(value[k]) is not type(v) or value[k] != v for k, v in fields.items())
            or set(value['hosts']) != {'cosmic-session.elf', 'cosmic-panel.elf'}):
        raise ValueError('COSMIC applet object contract mismatch')
    expected = hashlib.sha256((ROOT / 'ports/cosmic/native-applet-hosts-v1/source-policy.json').read_bytes()).hexdigest()
    if value['host_source_policy_sha256'] != expected:
        raise ValueError('COSMIC applet host source contract changed')
    bus_sha = hashlib.sha256(PROFILE_BUS_SOURCE[fields['profile']].read_bytes()).hexdigest()
    if value['session_bus_sha256'] != bus_sha or inputs.get(BUS) != bus_sha:
        raise ValueError('COSMIC applet session bus contract changed')
    if value['panel_popup_source_policy_sha256'] != hashlib.sha256(POPUP_POLICY.read_bytes()).hexdigest():
        raise ValueError('COSMIC panel popup source contract changed')
    for name, digest in value['hosts'].items():
        if name not in inputs or inputs[name] != digest:
            raise ValueError('COSMIC applet host image differs: ' + name)
    return value
