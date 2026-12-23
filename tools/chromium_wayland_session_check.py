"""Check the native Wayland protocol, process roots and guest scanout together."""
from hashlib import sha256

if __package__:
    from . import chromium_start_evidence as evidence
    from .transport import FrameDecoder
else:
    import chromium_start_evidence as evidence
    from transport import FrameDecoder

COLORS = (bytes((41, 85, 153)), bytes((170, 79, 24)), bytes((26, 139, 80)))
HEADER = b"P6\n1024 768\n255\n"
ORDER = {258: 0, 260: 258, 384: 258, 448: 258, 512: 260}


def decode(raw):
    decoder = FrameDecoder()
    frames = []
    for offset in range(0, len(raw), 65536):
        frames.extend(decoder.feed(raw[offset:offset + 65536]))
    if not frames or decoder.buffer or decoder.loss or decoder.corrupt:
        raise ValueError("incomplete session transport")
    lines = [f.rstrip(b"\r\n") for f in frames if f.startswith(b"V5_")]
    events = []
    for line in lines:
        row = evidence.SERIAL.fullmatch(line)
        if row is None:
            raise ValueError("bad kernel record")
        events.append((row[1].decode(), int(row[2]), int(row[3]), int(row[4])))
    table, diagnostics = evidence.records(b"\n".join(lines))
    return b"".join(frames), events, table, diagnostics


def find_surface(events):
    """Follow wl_surface -> xdg_surface -> xdg_toplevel on the browser connection."""
    display = surface = xdg = top = serial = attached = None
    connected = ack = committed = False
    surfaces, pools, buffers = set(), set(), set()
    shell_surfaces = {}
    titles = []
    for name, a, b, c in events:
        if name == "WL_CONNECT" and (a, b, c) == (258, 3, 0):
            if connected:
                return None
            connected = True
        elif name == "WL_FD" and connected and a == 258 and c:
            if display is not None:
                return None
            display = c
        elif display is not None and a == display:
            if name == "WL_TRACE_STOP":
                return None
            if name == "WL_SURFACE" and b and c:
                surfaces.add(b)
            elif name == "WL_XDG" and c in surfaces and b:
                shell_surfaces[b] = c
            elif name == "WL_TOP" and c in shell_surfaces and b:
                if top:
                    return None
                top, xdg, surface = b, c, shell_surfaces[c]
            elif name == "WL_POOL" and b and c:
                pools.add(b)
            elif name == "WL_BUFFER" and b and c in pools:
                buffers.add(b)
            elif name == "WL_CONFIG" and b == xdg and top:
                serial = c
            elif name == "WL_ACK" and b == xdg and c == serial:
                ack, serial = True, None
            elif name == "WL_ATTACH" and b == surface and c and ack:
                attached = c if c in buffers else None
            elif name == "WL_COMMIT" and b == surface and c == attached and attached:
                committed, attached = True, None
            elif name == "WL_TITLE" and b == top and c == len(titles) + 1:
                titles.append(c)
    if not committed:
        return None
    return dict(handle=display, surface=surface, xdg=xdg, toplevel=top, titles=titles)


def focused_input(events, surface):
    """Only code 272 and key 30 are emitted by the kernel observer."""
    if not surface:
        return False
    display, target = surface["handle"], surface["surface"]
    focus = set()
    seen = []
    ready = False
    for name, a, b, c in events:
        if a != display:
            continue
        if name == "WL_COMMIT" and b == target and c:
            ready = True
        elif name == "WL_PTR_ENTER" and c == target:
            focus.add("WL_BUTTON")
        elif name == "WL_KEY_ENTER" and c == target:
            focus.add("WL_KEY")
        elif name in ("WL_BUTTON", "WL_KEY"):
            if not ready or name not in focus or b != target:
                return False
            seen.append((name, c))
    return seen == [("WL_BUTTON", 1), ("WL_BUTTON", 0), ("WL_KEY", 1), ("WL_KEY", 0)]


def roots(events):
    committed = {}
    running = {}
    entered = set()
    policies = set()
    for name, a, b, c in events:
        if name == "SPAWN" and c == 260 and a and b:
            if 260 in committed or committed.get(258, a) != a:
                return None
            committed.update({258: a, 260: b})
        elif name == "ROLE_COMMIT":
            if b not in (384, 448, 512) or ORDER[b] != a or a not in committed or b in committed or not c:
                return None
            committed[b] = c
        elif name == "ROLE_PC":
            if a == 258 and b:
                committed.setdefault(a, b)
            if committed.get(a) != b or not (336 << 30 <= c < 337 << 30) or a in running:
                return None
            running[a] = b
        elif name == "OWNER" and a == 2:
            if c not in running or not b:
                return None
            entered.add(c)
        elif name == "RESOURCE":
            if a not in (384, 448) or a not in entered or running[a] != b or not c:
                return None
            policies.add(a)
    if (set(committed) != set(ORDER) or len(set(committed.values())) != len(ORDER)
            or committed != running or set(ORDER) != entered or policies != {384, 448}):
        return None
    return committed


def ipc(events):
    """Match each accepted invitation to the actual remote channel delivered by SCM_RIGHTS."""
    pending = {}
    delivered = {}
    for name, a, b, c in events:
        if name == "BROKER_SEND":
            if a not in (384, 448, 512) or not b or not c or a in pending or a in delivered:
                return None
            pending[a] = b
        elif name == "BROKER_RECV":
            if a != 258 or pending.pop(b, None) != c or c in delivered.values():
                return None
            delivered[b] = c
    if pending or set(delivered) != {384, 448, 512}:
        return None
    return delivered


def diagnose(raw, phase, region=None):
    """Return the viewport criteria and measured values without hiding a failure.

    Same geometry, thresholds and return value as viewport(); viewport() is
    exactly diagnose()["view"]. A failed sample reports which criterion
    stopped it and the numbers behind that decision.
    """
    if not raw.startswith(HEADER) or len(raw) != len(HEADER) + 1024 * 768 * 3:
        raise ValueError("unexpected scanout geometry")
    data = memoryview(raw)[len(HEADER):]
    color = COLORS[phase]
    report = dict(phase=phase, region=region, candidate_rows=None, matches=0,
                  tested=0, foreground=0, columns=0, lines=0, failed=None,
                  passed=False, view=None)
    if region is None:
        # Require 160x120 pixels of the page background. Exclude isolated
        # toolbar and cursor colors. Only sample the interior on later scans.
        rows = []
        for y in range(8, 768, 8):
            line = bytes(data[y * 3072:(y + 1) * 3072])
            if line.count(color) < 160:
                continue
            cols = [x for x in range(8, 1024, 8) if line[3*x:3*x+3] == color]
            if len(cols) >= 20:
                rows.append((y, cols[0], cols[-1]))
        report["candidate_rows"] = len(rows)
        if len(rows) < 15:
            report["failed"] = "background_rows"
            return report
        region = (max(0, min(r[1] for r in rows)), rows[0][0],
                  max(r[2] for r in rows), rows[-1][0])
        report["region"] = region
    left, top, right, bottom = region
    if (not (0 <= left < right < 1024 and 0 <= top < bottom < 768)
            or right - left < 152 or bottom - top < 112):
        report["failed"] = "region_geometry"
        return report
    matches = total = 0
    for y in range(top, bottom+1, 8):
        for x in range(left, right+1, 8):
            at = (y * 1024 + x) * 3
            total += 1
            matches += data[at:at+3] == color
    report.update(matches=matches, tested=total)
    if matches * 100 < total * 85:
        report["failed"] = "background_coverage"
        return report
    # The background may be submitted before the web font arrives. The
    # pinned page centers white text on each solid color. A cursor alone
    # cannot cover 44 columns in the middle of the viewport.
    center = (top + bottom) // 2
    foreground = 0
    columns, lines = set(), set()
    for y in range(center - 24, center + 25):
        for x in range(left + 16, right - 15):
            at = (y * 1024 + x) * 3
            if min(data[at:at+3]) >= 224:
                columns.add(x)
                lines.add(y)
                foreground += 1
    report.update(foreground=foreground, columns=len(columns),
                  lines=len(lines))
    if foreground < 160 or len(columns) < 44 or len(lines) < 10:
        report["failed"] = "foreground"
        return report
    report.update(passed=True, view=dict(
        region=region, matches=matches, tested=total, foreground=foreground,
        sha256=sha256(raw).hexdigest()))
    return report


def viewport(raw, phase, region=None):
    """Find a contiguous page-sized area, then require the same area on input."""
    return diagnose(raw, phase, region)["view"]


def check_qmp(rows, files):
    """Match actual QMP requests to replies, including each saved frame."""
    commands = []
    pending = {}
    for row in rows:
        msg = row["message"]
        if row["direction"] == "send":
            if msg["id"] in pending:
                return False
            pending[msg["id"]] = msg
        elif row["direction"] == "receive" and "id" in msg:
            request = pending.pop(msg["id"], None)
            if not request or "return" not in msg or "error" in msg:
                return False
            args = request.get("arguments", {})
            if request.get("execute") == "screendump":
                if args.get("filename") in files:
                    commands.append(files.index(args["filename"]))
            elif request.get("execute") == "input-send-event":
                for item in args["events"]:
                    if item["type"] != "rel":
                        commands.append(item)
    click = lambda down: {"type":"btn","data":{"button":"left","down":down}}
    key = lambda down: {"type":"key","data":{"key":{"type":"qcode","data":"a"},"down":down}}
    return not pending and commands == [0, click(True), click(False), 1, key(True), key(False), 2]
