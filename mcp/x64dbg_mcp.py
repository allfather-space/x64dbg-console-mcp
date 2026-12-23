#!/usr/bin/env python3
"""
x64dbg MCP server.

Exposes the x64dbg debugger to AI agents over the Model Context Protocol
(stdio transport). It drives x64dbg-console.exe / x32dbg-console.exe in JSON
mode and picks the right architecture automatically from the target binary.

No third-party dependencies: Python 3.8+ standard library only.

Configuration (environment variables):
  X64DBG_PATH         folder that contains x64\\x64dbg-console.exe and
                      x32\\x32dbg-console.exe (default: ../bin next to this file)
  X64DBG_TIMEOUT_MS   default wait timeout for run/step commands (default 10000)
  X64DBG_MAX_LOG      max characters of debugger log returned per call (default 20000)
"""

from __future__ import annotations

import ctypes
import json
import os
import queue
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

SERVER_NAME = "x64dbg"
SERVER_VERSION = "1.0.0"
SUPPORTED_PROTOCOLS = ["2025-06-18", "2025-03-26", "2024-11-05"]

DEFAULT_TIMEOUT_MS = int(os.environ.get("X64DBG_TIMEOUT_MS", "10000"))
STARTUP_TIMEOUT_MS = 60000  # process start-up (module loads, database) can be slow
MAX_LOG = int(os.environ.get("X64DBG_MAX_LOG", "20000"))


def log(msg: str) -> None:
    """Diagnostics go to stderr (stdout is the MCP channel)."""
    sys.stderr.write(f"[x64dbg-mcp] {msg}\n")
    sys.stderr.flush()


# ---------------------------------------------------------------------------
# Locating the console binaries
# ---------------------------------------------------------------------------

def candidate_roots() -> List[Path]:
    roots = []
    env = os.environ.get("X64DBG_PATH")
    if env:
        roots.append(Path(env))
    here = Path(__file__).resolve().parent
    roots += [here.parent / "bin", here.parent / "release", here, here.parent]
    return roots


def find_console(arch: str) -> Path:
    exe = "x64dbg-console.exe" if arch == "x64" else "x32dbg-console.exe"
    sub = "x64" if arch == "x64" else "x32"
    tried = []
    for root in candidate_roots():
        for path in (root / sub / exe, root / exe, root / "bin" / sub / exe):
            tried.append(str(path))
            if path.is_file():
                return path
    raise RuntimeError(
        f"{exe} not found. Build it (src\\console\\build.bat {'x64' if arch == 'x64' else 'x86'}) "
        f"or set X64DBG_PATH. Tried:\n  " + "\n  ".join(tried)
    )


# ---------------------------------------------------------------------------
# Architecture detection
# ---------------------------------------------------------------------------

def pe_arch(path: str) -> str:
    with open(path, "rb") as f:
        mz = f.read(0x40)
        if len(mz) < 0x40 or mz[:2] != b"MZ":
            raise RuntimeError(f"{path} is not a PE file")
        (pe_off,) = struct.unpack_from("<I", mz, 0x3C)
        f.seek(pe_off)
        hdr = f.read(6)
        if hdr[:4] != b"PE\0\0":
            raise RuntimeError(f"{path} has an invalid PE header")
        (machine,) = struct.unpack_from("<H", hdr, 4)
    if machine == 0x8664:
        return "x64"
    if machine == 0x14C:
        return "x32"
    raise RuntimeError(f"unsupported machine type 0x{machine:04X} (only x86/x64 are supported)")


def process_arch(pid: int) -> str:
    if struct.calcsize("P") == 4 and not os.environ.get("PROCESSOR_ARCHITEW6432"):
        return "x32"
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        raise RuntimeError(f"cannot open process {pid} (error {ctypes.get_last_error()}); try running elevated")
    try:
        wow64 = ctypes.c_int(0)
        if not kernel32.IsWow64Process(handle, ctypes.byref(wow64)):
            raise RuntimeError(f"IsWow64Process failed (error {ctypes.get_last_error()})")
        return "x32" if wow64.value else "x64"
    finally:
        kernel32.CloseHandle(handle)


def quote(s: str) -> str:
    """Quote a string argument for an x64dbg command."""
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def one_line(s: str) -> str:
    return s.replace("\r", " ").replace("\n", " ")


# ---------------------------------------------------------------------------
# Console process wrapper
# ---------------------------------------------------------------------------

class ConsoleError(RuntimeError):
    pass


class Console:
    def __init__(self, arch: str):
        self.arch = arch
        self.exe = find_console(arch)
        env = dict(os.environ)
        env["X64DBG_CONSOLE_MODE"] = "json"
        flags = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW
        self.proc = subprocess.Popen(
            [str(self.exe)],
            cwd=str(self.exe.parent),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            creationflags=flags,
        )
        self.lock = threading.Lock()
        self.next_id = 1
        self.pending: Dict[int, "queue.Queue[dict]"] = {}
        self.pending_lock = threading.Lock()
        self.ready = threading.Event()
        self.ready_msg: Optional[dict] = None
        self.stderr_tail: List[str] = []
        self.startup_log = ""
        threading.Thread(target=self._read_stdout, daemon=True).start()
        threading.Thread(target=self._read_stderr, daemon=True).start()
        if not self.ready.wait(60):
            self.kill()
            raise ConsoleError("x64dbg-console did not become ready within 60s:\n" + "".join(self.stderr_tail[-30:]))
        if not self.ready_msg or self.ready_msg.get("type") != "ready":
            raise ConsoleError(f"x64dbg-console failed to start: {self.ready_msg}\n" + "".join(self.stderr_tail[-30:]))
        self.startup_log = self.ready_msg.get("log", "")
        log(f"started {self.exe} (pid {self.proc.pid})")

    def _read_stdout(self) -> None:
        assert self.proc.stdout
        for raw in self.proc.stdout:
            line = raw.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                self.stderr_tail.append("[non-json] " + line + "\n")
                continue
            kind = msg.get("type")
            if kind in ("ready", "fatal"):
                self.ready_msg = msg
                self.ready.set()
            elif kind == "response":
                rid = msg.get("id")
                with self.pending_lock:
                    q = self.pending.get(rid)
                if q:
                    q.put(msg)
        # process exited: wake everyone up
        self.ready.set()
        with self.pending_lock:
            for q in self.pending.values():
                q.put({"type": "response", "ok": False, "error": "x64dbg-console exited", "log": ""})

    def _read_stderr(self) -> None:
        assert self.proc.stderr
        for raw in self.proc.stderr:
            self.stderr_tail.append(raw.decode("utf-8", errors="replace"))
            if len(self.stderr_tail) > 200:
                del self.stderr_tail[:100]

    def alive(self) -> bool:
        return self.proc.poll() is None

    def request(self, line: str, wait_s: float) -> dict:
        if not self.alive():
            raise ConsoleError("x64dbg-console is not running")
        with self.lock:
            rid = self.next_id
            self.next_id += 1
            q: "queue.Queue[dict]" = queue.Queue()
            with self.pending_lock:
                self.pending[rid] = q
            try:
                assert self.proc.stdin
                self.proc.stdin.write(f"#{rid} {one_line(line)}\n".encode("utf-8"))
                self.proc.stdin.flush()
                try:
                    return q.get(timeout=wait_s)
                except queue.Empty:
                    raise ConsoleError(f"no response from x64dbg-console after {wait_s:.0f}s for: {line}")
            finally:
                with self.pending_lock:
                    self.pending.pop(rid, None)

    def close(self) -> None:
        if not self.alive():
            return
        try:
            assert self.proc.stdin
            self.proc.stdin.write(b"exit\n")
            self.proc.stdin.flush()
            self.proc.wait(10)
        except Exception:
            self.kill()

    def kill(self) -> None:
        try:
            self.proc.kill()
        except Exception:
            pass


class Debugger:
    """Owns at most one console process (x64 or x32)."""

    def __init__(self) -> None:
        self.console: Optional[Console] = None
        self.lock = threading.RLock()

    def ensure(self, arch: Optional[str] = None) -> Console:
        with self.lock:
            if self.console and self.console.alive():
                if arch is None or self.console.arch == arch:
                    return self.console
                log(f"switching console from {self.console.arch} to {arch}")
                self.console.close()
                self.console = None
            self.console = Console(arch or "x64")
            return self.console

    def call(self, line: str, timeout_ms: Optional[int] = None, arch: Optional[str] = None) -> dict:
        console = self.ensure(arch)
        t = DEFAULT_TIMEOUT_MS if timeout_ms is None else max(0, int(timeout_ms))
        # Raw debugger commands get an explicit wait timeout.
        if not line.startswith("."):
            line = f".x {t} {line}"
        resp = console.request(line, wait_s=t / 1000.0 + 60)
        if console.startup_log:
            resp["log"] = console.startup_log + resp.get("log", "")
            console.startup_log = ""
        return resp

    def shutdown(self) -> None:
        with self.lock:
            if self.console:
                self.console.close()
                self.console = None


DBG = Debugger()


# ---------------------------------------------------------------------------
# Tool helpers
# ---------------------------------------------------------------------------

def trim_log(text: str) -> str:
    text = text.strip("\n")
    if len(text) > MAX_LOG:
        return "[...log truncated...]\n" + text[-MAX_LOG:]
    return text


def format_response(resp: dict) -> str:
    out: Dict[str, Any] = {}
    if resp.get("ok"):
        result = resp.get("result")
        if isinstance(result, str):
            out["result"] = result
        elif result not in (None, {}):
            out["result"] = result
        if isinstance(result, dict) and result.get("success") is False:
            out["error"] = ("command failed, see log for the reason" if resp.get("log", "").strip() else
                            "command failed (unknown command, invalid arguments, or not allowed in the current state)")
    else:
        out["error"] = resp.get("error", "unknown error")
    out["state"] = resp.get("state")
    lg = trim_log(resp.get("log", ""))
    if lg:
        out["log"] = lg
    return json.dumps(out, indent=1, ensure_ascii=False)


def run(line: str, timeout_ms: Optional[int] = None, arch: Optional[str] = None) -> str:
    resp = DBG.call(line, timeout_ms, arch)
    text = format_response(resp)
    if not resp.get("ok"):
        raise ToolError(text)
    result = resp.get("result")
    if isinstance(result, dict) and result.get("success") is False:
        raise ToolError(text)
    return text


class ToolError(Exception):
    pass


TOOLS: List[Dict[str, Any]] = []
HANDLERS: Dict[str, Callable[[Dict[str, Any]], str]] = {}


def tool(name: str, description: str, properties: Optional[Dict[str, Any]] = None, required: Optional[List[str]] = None, read_only: bool = False):
    def wrap(fn: Callable[[Dict[str, Any]], str]):
        schema: Dict[str, Any] = {"type": "object", "properties": properties or {}}
        if required:
            schema["required"] = required
        entry: Dict[str, Any] = {"name": name, "description": description, "inputSchema": schema}
        entry["annotations"] = {"readOnlyHint": read_only}
        TOOLS.append(entry)
        HANDLERS[name] = fn
        return fn
    return wrap


ADDR = {"type": "string", "description": "Address or x64dbg expression, e.g. 0x401000, cip, rsp+8, kernel32.CreateFileW, [rsp]"}
TIMEOUT = {"type": "integer", "description": f"Max milliseconds to wait for the debuggee to pause again (default {DEFAULT_TIMEOUT_MS}). On timeout the debuggee keeps running; use wait or pause."}


# ---------------------------------------------------------------------------
# Session tools
# ---------------------------------------------------------------------------

@tool("launch", "Start debugging an executable. Architecture (x64/x32) is detected from the PE header. "
      "Stops at the system breakpoint/entry depending on settings; then use run/step/breakpoints.",
      {"path": {"type": "string", "description": "Full path to the .exe (or .dll) to debug"},
       "args": {"type": "string", "description": "Command line arguments for the program"},
       "cwd": {"type": "string", "description": "Working directory (default: the exe's folder)"},
       "timeout_ms": TIMEOUT},
      ["path"])
def t_launch(a):
    path = os.path.abspath(a["path"])
    if not os.path.isfile(path):
        raise ToolError(f"file not found: {path}")
    arch = pe_arch(path)
    cwd = a.get("cwd") or os.path.dirname(path)
    return run(f"init {quote(path)}, {quote(a.get('args', ''))}, {quote(cwd)}", a.get("timeout_ms", STARTUP_TIMEOUT_MS), arch)


@tool("attach", "Attach the debugger to a running process by PID (architecture detected automatically).",
      {"pid": {"type": "integer", "description": "Process ID"}, "timeout_ms": TIMEOUT}, ["pid"])
def t_attach(a):
    pid = int(a["pid"])
    # 'scriptcmd' makes x64dbg pause at the attach point (a plain attach keeps running).
    return run(f"scriptcmd attach .{pid}", a.get("timeout_ms", STARTUP_TIMEOUT_MS), process_arch(pid))


@tool("detach", "Detach from the debuggee and let it continue running.")
def t_detach(a):
    return run("detach")


@tool("stop", "Terminate the debuggee and end the debug session.")
def t_stop(a):
    if not DBG.console or not DBG.console.alive():
        return json.dumps({"state": "not started"})
    state = DBG.call(".state").get("state")
    if state == "stopped":
        return json.dumps({"state": "stopped", "result": "no debuggee is running"})
    return run("stop")


@tool("state", "Current debugger state (stopped/running/paused), PID/TID and current instruction.", read_only=True)
def t_state(a):
    if not DBG.console or not DBG.console.alive():
        return json.dumps({"state": "not started", "hint": "use launch or attach"})
    return run(".state")


# ---------------------------------------------------------------------------
# Execution control
# ---------------------------------------------------------------------------

@tool("run", "Continue execution (F9) until a breakpoint/exception or the timeout. Optionally run until an address.",
      {"until": {"type": "string", "description": "Optional address/expression to run to (one-shot breakpoint)"},
       "pass_exceptions": {"type": "boolean", "description": "Pass the current exception to the program (erun)"},
       "timeout_ms": TIMEOUT})
def t_run(a):
    cmd = "erun" if a.get("pass_exceptions") else "run"
    if a.get("until"):
        cmd += " " + a["until"]
    return run(cmd, a.get("timeout_ms"))


@tool("pause", "Pause the running debuggee.")
def t_pause(a):
    return run("pause", 5000)


@tool("step_into", "Single-step into calls (F7).",
      {"count": {"type": "integer", "description": "Number of steps (default 1)"}, "timeout_ms": TIMEOUT})
def t_step_into(a):
    n = int(a.get("count", 1))
    return run("sti" if n <= 1 else f"sti {n:#x}", a.get("timeout_ms"))


@tool("step_over", "Step over calls (F8).",
      {"count": {"type": "integer", "description": "Number of steps (default 1)"}, "timeout_ms": TIMEOUT})
def t_step_over(a):
    n = int(a.get("count", 1))
    return run("sto" if n <= 1 else f"sto {n:#x}", a.get("timeout_ms"))


@tool("step_out", "Run until the current function returns and stop in the caller, right after the call.",
      {"timeout_ms": TIMEOUT})
def t_step_out(a):
    # x64dbg's rtr stops ON the ret instruction; one more step lands in the caller.
    first = DBG.call("rtr", a.get("timeout_ms"))
    result = first.get("result") or {}
    if not first.get("ok") or result.get("success") is False or result.get("state") != "paused":
        text = format_response(first)
        if not first.get("ok") or result.get("success") is False:
            raise ToolError(text)
        return text
    loc = (result.get("location") or {}).get("instruction", "")
    if not loc.startswith("ret"):
        return format_response(first)  # stopped early (breakpoint/exception)
    second = DBG.call("sti", a.get("timeout_ms"))
    second["log"] = first.get("log", "") + second.get("log", "")
    return format_response(second)


@tool("run_to_user_code", "Run until execution returns to user (non-system) code.", {"timeout_ms": TIMEOUT})
def t_rtu(a):
    return run("rtu", a.get("timeout_ms"))


@tool("wait", "Wait until the debuggee pauses or stops.", {"timeout_ms": TIMEOUT}, read_only=True)
def t_wait(a):
    t = int(a.get("timeout_ms", DEFAULT_TIMEOUT_MS))
    resp = DBG.call(f".wait {t}", None)
    resp_text = format_response(resp)
    return resp_text


# ---------------------------------------------------------------------------
# Generic command access
# ---------------------------------------------------------------------------

@tool("command", "Execute any x64dbg command (full command reference: https://help.x64dbg.com/en/latest/commands/). "
      "Examples: 'bp kernel32.CreateFileW', 'bph rsp, w, 8', 'rax=0', 'asm rip, \"nop\"', 'cmt rip, \"note\"', "
      "'SetBreakpointCondition addr, \"rcx==5\"', 'savedata \"C:\\\\out.bin\", addr, size', 'strref mod.main()', 'findasm \"call rax\"'. "
      "If the command resumes the debuggee it waits until it pauses again. Search commands fill a results table, read it with 'references'.",
      {"command": {"type": "string", "description": "The x64dbg command line"}, "timeout_ms": TIMEOUT},
      ["command"])
def t_command(a):
    cmd = a["command"].strip()
    if not cmd:
        raise ToolError("empty command")
    return run(cmd, a.get("timeout_ms"))


@tool("console", "Run an x64dbg-console built-in (starts with '.'), e.g. '.info rip', '.stack 32', '.find rip module E8 ?? ?? ?? ??'. '.help' lists them.",
      {"line": {"type": "string", "description": "Built-in command line starting with '.'"}}, ["line"])
def t_console(a):
    line = a["line"].strip()
    if not line.startswith("."):
        raise ToolError("built-ins start with '.'; use the 'command' tool for debugger commands")
    return run(line)


# ---------------------------------------------------------------------------
# Inspection
# ---------------------------------------------------------------------------

@tool("registers", "Read CPU registers (annotated with symbols/strings) and flags.",
      {"all": {"type": "boolean", "description": "Also include debug registers, MXCSR and XMM registers"}}, read_only=True)
def t_regs(a):
    return run(".regs all" if a.get("all") else ".regs")


@tool("set_register", "Set a register or flag value, e.g. name='rax' value='0x1234', name='zf' value='1'.",
      {"name": {"type": "string"}, "value": {"type": "string", "description": "Value or expression"}}, ["name", "value"])
def t_set_reg(a):
    return run(f"{a['name'].strip()}={a['value'].strip()}")


@tool("evaluate", "Evaluate an x64dbg expression (registers, memory [addr], symbols, arithmetic, functions like mod.base()).",
      {"expression": {"type": "string"}}, ["expression"], read_only=True)
def t_eval(a):
    return run(".eval " + a["expression"])


@tool("disassemble", "Disassemble instructions with labels, branch targets and comments.",
      {"address": {**ADDR, "description": ADDR["description"] + " (default: cip)"},
       "count": {"type": "integer", "description": "Number of instructions (default 20, max 2000)"}}, read_only=True)
def t_disasm(a):
    return run(f".disasm {quote_expr(a.get('address', 'cip'))} {int(a.get('count', 20))}")


@tool("read_memory", "Read debuggee memory as a hex dump (unreadable bytes shown as ??).",
      {"address": ADDR, "size": {"type": "integer", "description": "Bytes to read (default 256, max 1048576)"}},
      ["address"], read_only=True)
def t_read_mem(a):
    resp = DBG.call(f".mem {quote_expr(a['address'])} {int(a.get('size', 256))}")
    if resp.get("ok") and isinstance(resp.get("result"), dict):
        r = resp["result"]
        # The dump is the useful part for the model; drop the duplicate flat hex for large reads.
        if int(r.get("size", 0)) > 256:
            r.pop("hex", None)
    text = format_response(resp)
    if not resp.get("ok"):
        raise ToolError(text)
    return text


@tool("write_memory", "Write bytes to debuggee memory.",
      {"address": ADDR, "hex": {"type": "string", "description": "Bytes as hex, e.g. '90 90' or 'EB05'"}},
      ["address", "hex"])
def t_write_mem(a):
    return run(f".write {quote_expr(a['address'])} {a['hex']}")


@tool("assemble", "Assemble an instruction at an address (patches memory), e.g. instruction='jmp 0x401020'.",
      {"address": ADDR, "instruction": {"type": "string"},
       "fill_nops": {"type": "boolean", "description": "Pad the remaining bytes of the old instruction with NOPs (default true)"}},
      ["address", "instruction"])
def t_asm(a):
    fill = ", 1" if a.get("fill_nops", True) else ""
    return run(f"asm {a['address']}, {quote(a['instruction'])}{fill}")


@tool("stack", "Show stack values with symbols/strings.",
      {"count": {"type": "integer", "description": "Number of pointer-sized entries (default 24)"},
       "address": {**ADDR, "description": "Start address (default: csp)"}}, read_only=True)
def t_stack(a):
    line = f".stack {int(a.get('count', 24))}"
    if a.get("address"):
        line += " " + quote_expr(a["address"])
    return run(line)


@tool("call_stack", "Show the call stack of the current thread.", read_only=True)
def t_callstack(a):
    return run(".callstack")


@tool("address_info", "Everything known about an address: module/RVA/section/file offset, page rights, label, comment, string, pointer target, instruction.",
      {"address": ADDR}, ["address"], read_only=True)
def t_info(a):
    return run(".info " + a["address"])


@tool("modules", "List loaded modules (name, base, size, entry, path).",
      {"filter": {"type": "string", "description": "Optional substring filter"}}, read_only=True)
def t_modules(a):
    return run(".modules " + a.get("filter", "")).rstrip()


@tool("memory_map", "List memory regions with protection and owner.",
      {"filter": {"type": "string", "description": "Optional substring filter on the info column"}}, read_only=True)
def t_memmap(a):
    return run(".memmap " + a.get("filter", ""))


@tool("threads", "List threads (TID, current instruction, start address, TEB).", read_only=True)
def t_threads(a):
    return run(".threads")


@tool("switch_thread", "Make another thread current, by thread ID.", {"tid": {"type": "integer"}}, ["tid"])
def t_switch_thread(a):
    return run(f"switchthread {int(a['tid']):#x}")


# ---------------------------------------------------------------------------
# Breakpoints
# ---------------------------------------------------------------------------

@tool("breakpoint_set", "Set a breakpoint. type: software (default), hardware (uses debug registers, access r/w/x), memory (page guard, access r/w/x/a).",
      {"address": ADDR,
       "type": {"type": "string", "enum": ["software", "hardware", "memory"]},
       "access": {"type": "string", "description": "hardware: r, w or x; memory: r, w, x or a (any). Default x"},
       "size": {"type": "integer", "description": "hardware breakpoint size: 1, 2, 4 or 8 (default 1)"},
       "condition": {"type": "string", "description": "Optional break condition expression, e.g. 'rcx==5'"},
       "log": {"type": "string", "description": "Optional log text, e.g. 'CreateFileW({utf16@[rsp+8]})'; use with condition '0' for a logging-only tracepoint"},
       "oneshot": {"type": "boolean", "description": "Remove after first hit (software only)"}},
      ["address"])
def t_bp_set(a):
    addr = a["address"]
    kind = a.get("type", "software")
    access = a.get("access", "x")
    if kind == "software":
        cmd = f"bp {addr}" + (", ss" if a.get("oneshot") else "")
        setcond, setlog = "SetBreakpointCondition", "SetBreakpointLog"
    elif kind == "hardware":
        cmd = f"bph {addr}, {access}, {int(a.get('size', 1))}"
        setcond, setlog = "SetHardwareBreakpointCondition", "SetHardwareBreakpointLog"
    elif kind == "memory":
        cmd = f"bpm {addr}, 0, {access}"
        setcond, setlog = "SetMemoryBreakpointCondition", "SetMemoryBreakpointLog"
    else:
        raise ToolError(f"unknown breakpoint type {kind}")
    out = [run(cmd)]
    if a.get("condition"):
        out.append(run(f"{setcond} {addr}, {quote(a['condition'])}"))
    if a.get("log"):
        out.append(run(f"{setlog} {addr}, {quote(a['log'])}"))
    return "\n".join(out)


@tool("breakpoint_delete", "Delete a breakpoint (or all of a type when address is omitted).",
      {"address": ADDR, "type": {"type": "string", "enum": ["software", "hardware", "memory"]}})
def t_bp_del(a):
    cmd = {"software": "bpc", "hardware": "bphc", "memory": "bpmc"}[a.get("type", "software")]
    return run(f"{cmd} {a['address']}" if a.get("address") else cmd)


@tool("breakpoint_enable", "Enable or disable a breakpoint.",
      {"address": ADDR, "enabled": {"type": "boolean"}, "type": {"type": "string", "enum": ["software", "hardware", "memory"]}},
      ["address", "enabled"])
def t_bp_enable(a):
    kind = a.get("type", "software")
    prefix = {"software": "bp", "hardware": "bph", "memory": "bpm"}[kind]
    cmd = f"{prefix}e" if a["enabled"] else f"{prefix}d"
    return run(f"{cmd} {a['address']}")


@tool("breakpoint_list", "List all breakpoints with hit counts and conditions.", read_only=True)
def t_bp_list(a):
    return run(".bps")


# ---------------------------------------------------------------------------
# Searching & annotation
# ---------------------------------------------------------------------------

@tool("find_bytes", "Search memory for a byte pattern (?? = wildcard byte).",
      {"pattern": {"type": "string", "description": "e.g. '48 8B 05 ?? ?? ?? ??'"},
       "address": {**ADDR, "description": "Start address, or any address inside the module to search"},
       "size": {"type": "string", "description": "Bytes to search, or 'module' (default) for the whole module containing address"}},
      ["pattern", "address"], read_only=True)
def t_find(a):
    return run(f".find {quote_expr(a['address'])} {a.get('size', 'module')} {a['pattern']}")


@tool("references", "Read the results table of the last search command (strref, findall, findasm, modcallfind, findallmem, reffind, ...).",
      {"limit": {"type": "integer", "description": "Max rows (default 200)"},
       "offset": {"type": "integer", "description": "Skip rows (default 0)"},
       "filter": {"type": "string", "description": "Only rows containing this text"}}, read_only=True)
def t_refs(a):
    line = f".refs {int(a.get('limit', 200))} {int(a.get('offset', 0))}"
    if a.get("filter"):
        line += " " + a["filter"]
    return run(line)


@tool("find_strings", "Find string references in a module's code (like 'Search for > String references'). Results are returned directly.",
      {"address": {**ADDR, "description": "Any address in the module to scan (default: cip)"},
       "filter": {"type": "string", "description": "Only strings containing this text"},
       "limit": {"type": "integer", "description": "Max rows (default 200)"}}, read_only=True)
def t_strings(a):
    addr = a.get("address", "cip")
    run(f"strref {addr}", 120000)
    return t_refs({"limit": a.get("limit", 200), "filter": a.get("filter")})


@tool("annotate", "Set a label and/or comment at an address (saved in the x64dbg database).",
      {"address": ADDR, "label": {"type": "string"}, "comment": {"type": "string"}}, ["address"])
def t_annotate(a):
    out = []
    if a.get("label"):
        out.append(run(f"lbl {a['address']}, {quote(a['label'])}"))
    if a.get("comment"):
        out.append(run(f"cmt {a['address']}, {quote(a['comment'])}"))
    if not out:
        raise ToolError("give label and/or comment")
    return "\n".join(out)


@tool("dump_memory_to_file", "Save a memory range of the debuggee to a file.",
      {"address": ADDR, "size": {"type": "string", "description": "Size in bytes (number or expression)"},
       "path": {"type": "string", "description": "Output file path"}}, ["address", "size", "path"])
def t_savedata(a):
    return run(f"savedata {quote(os.path.abspath(a['path']))}, {a['address']}, {a['size']}")


def quote_expr(expr: str) -> str:
    """Console built-ins split on spaces; quote expressions that contain spaces."""
    expr = str(expr).strip()
    return f'"{expr}"' if " " in expr else expr


# ---------------------------------------------------------------------------
# MCP stdio server
# ---------------------------------------------------------------------------

INSTRUCTIONS = """x64dbg debugger for Windows x86/x64 programs.
Typical flow: launch (or attach) -> breakpoint_set / run / step_over / step_into -> registers, disassemble, read_memory, stack -> stop.
Addresses accept x64dbg expressions: 0x401000, rip/cip, rsp+8, [rsp], module.dll base via mod.base("name"), symbols like kernel32.CreateFileW.
Every reply includes the debugger state and any new log output (breakpoint hits, exceptions, module loads).
Use 'command' for anything not covered by a dedicated tool (full x64dbg command set)."""


def send(msg: dict) -> None:
    sys.stdout.write(json.dumps(msg, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def handle(req: dict) -> Optional[dict]:
    method = req.get("method")
    rid = req.get("id")
    params = req.get("params") or {}
    if rid is None:  # notification
        return None
    if method == "initialize":
        requested = params.get("protocolVersion")
        version = requested if requested in SUPPORTED_PROTOCOLS else SUPPORTED_PROTOCOLS[0]
        return {"jsonrpc": "2.0", "id": rid, "result": {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            "instructions": INSTRUCTIONS,
        }}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": rid, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        fn = HANDLERS.get(name)
        if fn is None:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": f"unknown tool: {name}"}}
        try:
            text = fn(args)
            is_error = False
        except ToolError as e:
            text, is_error = str(e), True
        except Exception as e:  # noqa: BLE001
            text, is_error = f"{type(e).__name__}: {e}", True
        return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": text}], "isError": is_error}}
    if method in ("resources/list", "prompts/list"):
        key = method.split("/")[0]
        return {"jsonrpc": "2.0", "id": rid, "result": {key: []}}
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"method not found: {method}"}}


def main() -> None:
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8")
        sys.stdout.reconfigure(encoding="utf-8")
    # Tool calls can block for a long time (waiting on the debuggee), so each
    # request runs on its own thread; console access is serialized internally.
    write_lock = threading.Lock()

    def worker(req: dict) -> None:
        resp = handle(req)
        if resp is not None:
            with write_lock:
                send(resp)

    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError:
                with write_lock:
                    send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}})
                continue
            if isinstance(req, list):
                for r in req:
                    threading.Thread(target=worker, args=(r,), daemon=True).start()
            else:
                threading.Thread(target=worker, args=(req,), daemon=True).start()
    finally:
        DBG.shutdown()


if __name__ == "__main__":
    main()
