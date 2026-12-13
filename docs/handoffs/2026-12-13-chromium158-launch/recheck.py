"""Offline verification of the exact saved launch series. Does not start QEMU."""
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE if (HERE/"transport.py").is_file() else HERE.parents[2]/"tools"))
from chromium_start_evidence import IMAGE_SHA256, classify, ranges, records
from transport import FrameDecoder


def check(ok, name):
    if not ok:
        raise ValueError(name)


def read(path):
    return json.loads(path.read_bytes())


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify(root):
    ref = read(HERE/"measurements.json")
    release = root/"release"
    kernel = sha(release/"kernel.elf")
    check(kernel == ref["kernel_sha256"], "kernel")
    for name, expected in ref["runs"].items():
        folder = release/name
        run = read(folder/"run.json")
        check(sha(folder/"run.json") == expected["run_sha256"], name)
        for path, key in (("trace.log", "trace"), ("serial.bin", "serial"), ("command.json", "command")):
            check(sha(folder/path) == run[key+"_sha256"], name+"/"+path)
        cmd = read(folder/"command.json")
        check(cmd[cmd.index("-dfilter")+1] == ranges() and cmd[cmd.index("-nic")+1] == "none", name+"/CLI")
        check(run["kernel_sha256"] == kernel and run["qemu_sha256"] == ref["qemu_sha256"], name+"/identity")
        check(run["qemu_exit"] == run["corrupt"] == run["lost"] == run["pending"] == 0, name+"/transport")
        decoder = FrameDecoder()
        serial = b"".join(decoder.feed((folder/"serial.bin").read_bytes()))
        check(not (decoder.buffer or decoder.loss or decoder.corrupt)
              and decoder.frames == run["frames"] and serial == (folder/"serial.txt").read_bytes(), name+"/UART")
        trace = (folder/"trace.log").read_text()
        result, app = classify(serial, trace, run["image_sha256"])
        result["run_sha256"] = sha(folder/"run.json")
        check(json.loads(json.dumps(result)) == read(folder/"milestones.json"), name+"/milestones")
        check(app.encode() == (folder/"application.log").read_bytes(), name+"/app")
        log, _ = records(serial)
        check(result["complete_capture"] and list(log["STOP"][0]) == expected["stop"], name+"/stop")
        if name.startswith("boot"):
            check(run["image_sha256"] == IMAGE_SHA256 and not run["negative_control"], name+"/media")
            check(result["runtime_status"] == "BLOCKED_X11" and not result["desktop_verified"], name+"/runtime")
            check(len(log["THREAD"]) == 11 and len(result["executions"]) == 45, name+"/threads")
            check(len({i for i, _, _ in log["OPEN"] if i < 95}) == 59, name+"/objects")
            check({5210, 665, 5248}.issubset(i for i, _, _ in log["SHARED"]), name+"/assets")
            # Loss of the child CPU trace or exact package must invalidate the claim.
            parent_only = "\n".join(line for line in trace.splitlines() if "/000000542" not in line)
            check(not classify(serial, parent_only, IMAGE_SHA256)[0]["zygote_request_handled"], name+"/child")
            check(not classify(serial, trace, "0"*64)[0]["pinned_browser_entry"], name+"/binding")
        else:
            check(run["negative_control"] and run["image_sha256"] != IMAGE_SHA256, name+"/negative")
            check(not result["executions"] and "SPAWN" not in log, name+"/no execution")
            if name in ("elf", "text"):
                index = {"elf": 0, "text": 18318}[name]
                check(log["CORRUPT"][0][2] == index, name+"/page")
            if name != "text":
                check("ENTER" not in log, name+"/no loader")
        print(name, "verified", expected["stop"])
    check(sha(root/"control/guest/run.json") == ref["v4_control_sha256"], "V4")
    check(sha(root/"x11-control/summary.json") == ref["x11_control_sha256"]
          and read(root/"x11-control/summary.json")["status"] == "PASS", "standalone X.Org")
    print("Evidence verified. Browser reached X11. Shared graphical session remains blocked.")


if __name__ == "__main__":
    verify(Path(sys.argv[1]) if len(sys.argv) > 1 else HERE)
