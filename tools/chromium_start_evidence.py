"""Read CPU execution traces and kernel receipts for the pinned AArch64 trial.

A complete trace is evidence of the milestones it contains only. QEMU quitting
normally cannot turn a guest failure into a successful desktop session.
"""
import re
import struct

IMAGE_SHA256 = "d937c7a0e4b4255e22d52297abf96dfeac6f5f416cc2ab8121707d7f7e56c21a"
IMAGE_BYTES = 881561600
BASE, CHILD, LD = 336 << 30, 512 << 20, (337 << 30) + 0x1b280
# Offsets in the exact, unstripped ELF pinned in chromium_start_image.SHELL.
SYMBOLS = {
    0x479eb00: "_start", 0x479ec14: "main", 0x4973ebc: "ContentMainRunnerImpl::Initialize",
    0xa58f010: "BasicStartupComplete", 0x624f25c: "EnterContentProcess",
    0xaab5120: "InitializeICU", 0xa58f490: "PreSandboxStartup",
    0xbd4dd64: "InitSharedInstanceWithPakPath", 0x49752b4: "ContentMainRunnerImpl::Run",
    0x49759a8: "RunBrowser", 0xa58f698: "ShellMainDelegate::RunProcess",
    0x9194d28: "BrowserMain", 0x9195604: "BrowserMainLoop::Init",
    0x9195848: "EarlyInitialization", 0x52085d0: "OzonePlatform::InitializeForUI",
    0xbd688bc: "x11::Connection", 0xbd69968: "x11::Connection (other)",
    0x91968b4: "PreCreateThreads", 0x919731c: "CreateThreads",
    0xa5947f0: "Shell::CreateNewWindow", 0xa5940d0: "Shell::CreateShell",
    0xa594958: "Shell::LoadURL", 0x9085b44: "ZygoteCommunication::ForkRequest",
    0x5232324: "X11Window::CreateXWindow", 0x5234140: "X11Window::Map",
    0x523d0ac: "X11Window::DispatchUiEvent", 0x52400f4: "X11Window::OnFocusEvent",
    0xc274868: "InputMethodAuraLinux::DispatchKeyEvent",
    0x51ee180: "x11::ReadEvent<KeyEvent>", 0x51ee380: "x11::ReadEvent<ButtonEvent>",
    0x51dee54: "x11::ReadEvent<Input::DeviceEvent>",
    0xbd64bb4: "KeyboardCodeFromXKeyEvent",
    0xc9b4da0: "WindowTreeHost::DispatchKeyEventPostIME",
    0x96a5a50: "NavigationControllerImpl::LoadURLWithParamsForResult",
    0x96c4d64: "NavigationRequest::StartNavigation",
    0x96cf330: "NavigationRequest::BeginNavigation",
    0xc9a7be0: "WindowEventDispatcher::PreDispatchMouseEvent",
    0xc9a8498: "WindowEventDispatcher::PreDispatchKeyEvent",
    0xcd89e30: "Widget::OnKeyEvent", 0xcd89f4c: "Widget::OnMouseEvent",
    0x980b39c: "RenderWidgetHostViewAura::OnKeyEvent",
    0x980b48c: "RenderWidgetHostViewAura::OnMouseEvent",
    0xa698084: "SimpleThread::ThreadMain", 0xa69834c: "DelegateSimpleThread::Run",
    0x624f4a8: "LaunchContentProcess", 0x9ad9930: "LaunchZygote", 0x9ad97f4: "ZygoteHostImpl::Init",
    0x9ad8c58: "SandboxHostLinux::Init", 0x9ad8f80: "SandboxIPCHandler::Run",
    0x61fe954: "CreateGenericZygote", 0x61fea9c: "CreateUnsandboxedZygote",
    0xa6e6e14: "MessagePumpEpoll", 0xa68c208: "ThreadPoolInstance::Create",
    0xaafd244: "mojo::core::Init", 0xa3c5a4c: "ZygoteMain",
    0x9085944: "ReadSandboxStatus", 0xa3c1048: "ProcessRequests",
    0xa3c29bc: "HandleGetSandboxStatus", 0xa3c1660: "HandleRequestFromBrowser",
}
TRACE = re.compile(r"Trace 0: 0x[0-9a-f]+ \[00000000/([0-9a-f]{16})/00000001/[0-9a-f]{8}\]\s*")
SERIAL = re.compile(rb"V5_([A-Z0-9_]+) a=(\d+) b=(\d+) c=(\d+)")


def ranges():
    return ",".join(hex(BASE + shift + pc) + "+0x10" for pc in SYMBOLS for shift in (0, CHILD))


def checkpoints(trace):
    result = []
    for line in trace.splitlines():
        match = TRACE.fullmatch(line)
        if not match:
            raise ValueError("unexpected TCG record")
        pc = int(match[1], 16)
        child = pc >= BASE + CHILD
        offset = pc - BASE - (CHILD if child else 0)
        if offset in SYMBOLS:
            result.append(dict(pid=260 if child else 258, pc=hex(pc), symbol=SYMBOLS[offset]))
        elif not any(0 < offset - start < 16 for start in SYMBOLS):
            raise ValueError("TCG address outside the configured filter")
    return result


def records(output):
    log = {}
    diagnostic = bytearray()
    for line in output.splitlines():
        if not line.startswith(b"V5_"):
            continue
        match = SERIAL.fullmatch(line)
        if not match:
            raise ValueError("malformed kernel record")
        name = match[1].decode("ascii")
        a, b, c = (int(match[i]) for i in range(2, 5))
        if any(v >= 1 << 64 for v in (a, b, c)):
            raise ValueError("record overflow")
        if name == "OUT":
            fd, length = divmod(a, 32)
            if fd not in (1, 2) or not 1 <= length <= 16:
                raise ValueError("malformed user output")
            diagnostic.extend(struct.pack("<QQ", b, c)[:length])
        else:
            log.setdefault(name, []).append((a, b, c))
    return log, diagnostic.decode("utf8", "replace")


def ordered(seq, required):
    seq = iter(seq)
    return all(item in seq for item in required)


def classify(output, trace, image_hash):
    log, diagnostic = records(output)
    pcs = checkpoints(trace)
    parent = [r["symbol"] for r in pcs if r["pid"] == 258]
    child = [r["symbol"] for r in pcs if r["pid"] == 260]
    complete = len(log.get("STOP", [])) == 1 and b"PANIC" not in output
    trusted = (image_hash == IMAGE_SHA256 and complete and "CORRUPT" not in log
               and log.get("VERIFIED") == [(5334, 95, 213224)]
               and log.get("ELF") == [(BASE + 0x479eb00, LD, 2)])
    required = ("_start", "main", "ContentMainRunnerImpl::Initialize", "BasicStartupComplete",
                "EnterContentProcess", "InitializeICU", "PreSandboxStartup", "InitSharedInstanceWithPakPath")
    enter, spawn, second = (log.get(key, []) for key in ("ENTER", "SPAWN", "CHILD_ELF"))
    entered = (trusted and len(enter) == 1 and enter[0][:2] == (LD, BASE + 0x479eb00)
               and ordered(parent, required) and (2, 3, 258) in log.get("OWNER", [])
               and any(nr == 214 and LD - 0x1b280 <= pc < LD + 0x40000 for nr, _, pc in log.get("CALL", [])))
    paired = (entered and len(spawn) == len(second) == 1 and spawn[0][0] != spawn[0][1]
              and spawn[0][2] == 260 and second[0][:2] == (LD + CHILD, BASE + CHILD + 0x479eb00)
              and "CreateUnsandboxedZygote" not in parent
              and ordered(parent, ("CreateGenericZygote", "LaunchZygote", "LaunchContentProcess"))
              and ordered(child, (*required, "ZygoteMain", "ProcessRequests", "HandleRequestFromBrowser",
                                  "HandleGetSandboxStatus"))
              and (2, 3, 260) in log.get("OWNER", []) and (260, 3, 8) in log.get("RECEIVED", [])
              and any(pid == 258 and n == 8 for pid, _, n in log.get("SENT", [])))
    ui = (paired and ordered(parent, ("RunBrowser", "mojo::core::Init", "BrowserMain",
                                     "BrowserMainLoop::Init", "EarlyInitialization",
                                     "OzonePlatform::InitializeForUI", "x11::Connection")))
    x11 = (ui and {(258, 1, 2), (258, 2, 2)}.issubset(log.get("X11", []))
           and "Missing X server or $DISPLAY" in diagnostic)
    orderly = (complete and log["STOP"][0][:2] == (0, 1) and log.get("EXIT_BY") == [(258, 94, 1)]
               and len(log.get("RETIRED", [])) == 2 and not any(
                   k in log for k in ("FAULT", "TRAP", "SIGNAL", "STALLED", "CORRUPT"))
               and b"FATAL:" not in diagnostic.encode())
    return dict(runtime_status="BLOCKED_X11" if x11 and orderly else "INCOMPLETE",
                pinned_browser_entry=entered, zygote_request_handled=paired,
                browser_main_and_x11_init=ui, x11_endpoint_absent=x11, desktop_verified=False,
                renderer_verified=False, production_authority=False, complete_capture=complete,
                exit_by=log.get("EXIT_BY"), stop=log.get("STOP"), threads=log.get("THREAD", []),
                memory=log.get("PAGES"), x11_connect=log.get("X11"), executions=pcs), diagnostic
