"""Recompute the observed blocked desktop result from local raw captures."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
import chromium_x11_session as session
from chromium_x11_interaction import HEADER, painted
from chromium_x11_session_check import _input_receipts


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inspect(folder):
    def read(name):
        return json.loads((folder / name).read_text())

    raw = (folder / "session/serial.bin").read_bytes()
    trace = (folder / "session/trace.log").read_text()
    result, windows, qmp = read("result.json"), read("windows.json"), read("qmp.json")
    require(read("qemu-source.json")["binary_sha256"] == session.QEMU_SHA256, "QEMU")
    require(read("session/state.json")["exit_code"] == 0, "QEMU exit")
    require(result["image_sha256"] == session.evidence.IMAGE_SHA256, "media")
    replay, app = session.classify(raw, trace, result["image_sha256"], None, windows)
    for key, value in json.loads(json.dumps(replay)).items():
        require(result[key] == value, key)
    for key, name in (("serial", "serial.bin"), ("trace", "trace.log"), ("command", "qemu-command.json")):
        require(result[key + "_sha256"] == sha(folder / "session" / name), key)
    require(app == (folder / "application.log").read_text(), "stderr")
    _, records, _ = session.load_records(raw)
    log, _ = session.evidence.records(records)
    require(len(log["RETIRED"]) == 2 and log["STOP"][0][:2] == (3, 4), "retirement")
    require(result["status"] == "BLOCKED" and result["window_drag_verified"], "X11")
    require(result["navigation_started"] and not result["page_and_input_verified"], "navigation")
    require(read("page/failure.json")["frames"] == [], "unexpected page frame")
    require("GPU process isn't usable. Goodbye." in app and log["SIGNAL"][0][:2] == (258, 6), "exit")
    text = session.InspectorChannel(SimpleNamespace(raw=raw)).text
    clients = [json.loads(data) for data in re.findall(rb'X11_INSPECT WINDOW (\{[^\r\n]*\})\r?\n', text)]
    positions = []
    for field, count, name in (("drag_input", 6, "client"), ("native_input", 5, "after-drag")):
        row, = [row for row in windows if field in row]
        client, = row["clients"]
        require(client in clients and client["title"] == "", "client")
        clients = clients[clients.index(client)+1:]
        receipts = row[field]
        start = receipts[0]["message"]["id"] - 1
        end = qmp.index(receipts[0]) + 2*count
        require(_input_receipts(SimpleNamespace(transcript=qmp[:end]), start, count) == receipts, field)
        ppm = (folder / (name + ".ppm")).read_bytes()
        require(not painted(ppm, client, 0), "unexpected ready colors")
        x, y, w, h = (client[k] for k in ("x", "y", "width", "height"))
        for cx in (x + w // 4, x + 3 * w // 4):
            for cy in range(y + 3 * h // 4, y + 3 * h // 4 + 8):
                offset = len(HEADER) + (cy*1024 + cx)*3
                require(ppm[offset:offset+24] == b"\xff"*24, "nonwhite sample")
        positions.append(client)
    require(session.moved(*positions), "window changed")
    return dict(status=result["status"], kernel_sha256=result["kernel_sha256"], desktop=result["desktop"],
                windows=positions, serial_frames=result["transport_frames"], traffic=result["x11_traffic"],
                mouse_dispatch_seen=result["mouse_dispatch_seen"], key_dispatch_seen=result["key_dispatch_seen"],
                navigation_started=result["navigation_started"], page_and_input_verified=False,
                roles_denied=dict(Counter(r["role"] for r in result["denied_roles"])),
                rights_denied=result["denied_rights"], signal=log["SIGNAL"], stop=log["STOP"],
                retired=log["RETIRED"], sha256={name: sha(folder / name) for name in (
                    "session/serial.bin", "session/trace.log", "application.log", "windows.json", "qmp.json",
                    "page/failure.json", "client.ppm", "after-drag.ppm", "result.json")})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("captures", nargs="+", type=Path)
    args = parser.parse_args()
    print(json.dumps(dict(media_sha256=session.evidence.IMAGE_SHA256, qemu_sha256=session.QEMU_SHA256,
                          captures=[inspect(folder) for folder in args.captures]), indent=2))
