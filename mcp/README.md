# x64dbg for AI: console + MCP server

There are two parts. Both run on the normal x64dbg engine, without the Qt GUI.

| Part | What it is | Who uses it |
|---|---|---|
| `x64dbg-console.exe` / `x32dbg-console.exe` | A command-line debugger. It has an interactive prompt and a JSON line protocol. | Humans in a terminal, scripts, or an AI using a shell |
| `mcp/x64dbg_mcp.py` | An MCP server that runs the console in the background | Claude Code, Claude Desktop, Cursor, or any MCP client |

## 1. Build

You need Visual Studio 2022 or newer with the C++ tools, plus CMake and Ninja. Qt5 is downloaded automatically.

```powershell
src\console\build.bat x64
```

```powershell
src\console\build.bat x86
```

The output goes to `bin\x64\x64dbg-console.exe` and `bin\x32\x32dbg-console.exe`. Build both if you want to debug 32-bit and 64-bit programs. The MCP server picks the right one for each target.

## 2. Using the console directly

```text
> bin\x64\x64dbg-console.exe
x64dbg> .init C:\Windows\System32\whoami.exe
[paused] 0x00007FFB2E5A0F44 <ntdll.LdrInitShouldBreak+...> | int3
x64dbg> bp whoami.exe:entry      (or: bp mod.entry(mod.main()))
x64dbg> run
[paused] 0x00007FF7A8C61234 <whoami.exe+0x1234> | sub rsp, 28
x64dbg> .regs
x64dbg> .disasm cip 10
x64dbg> .stack 8
x64dbg> sto                      (step over, F8)
x64dbg> exit
```

* A line that does not start with `.` is sent to x64dbg as a normal command. All x64dbg commands work: `bp`, `run`, `sti`, `sto`, `rtr`, `bph`, `bpm`, `asm`, `strref`, `findasm`, and so on. See the [command reference](https://help.x64dbg.com/en/latest/commands/).
* Commands that resume the debuggee wait until it pauses again, then print where it stopped. The default limit is 10 s and can be changed with `.timeout`.
* **Ctrl+C** pauses a running debuggee. `exit` quits.
* `.help` lists the built-in commands:

| Built-in | Description |
|---|---|
| `.init <exe> [args]` | start debugging (handles quoting) |
| `.state`, `.wait [ms]` | state / wait for pause |
| `.regs [all]` | registers with symbol and string annotations |
| `.eval <expr>` | evaluate an expression |
| `.disasm [addr] [n]` | disassembly with labels, branch targets, comments |
| `.mem <addr> [size]`, `.write <addr> <hex>` | read/write memory |
| `.stack [n]`, `.callstack` | stack |
| `.info <addr>` | module, RVA, section, file offset, rights, label, string, pointer |
| `.modules`, `.memmap`, `.threads`, `.bps` | lists |
| `.find <start> <size\|module> <pattern>` | byte pattern search, `??` = wildcard |
| `.refs [limit] [offset] [filter]` | result table of `strref`/`findall`/`findasm`/`modcallfind`... |
| `.x <timeout_ms> <cmd>` | run a command with its own wait timeout |

The debugger's own command-line options also work. For example, `x64dbg-console.exe C:\app.exe` starts debugging that program right away, and `-p <pid>` attaches to a running process.

### JSON mode (for programs and AIs)

JSON mode turns on automatically when stdin is not a terminal (a pipe). You can also force it with `X64DBG_CONSOLE_MODE=json`.

* On startup the console prints one line: `{"type":"ready","arch":"x64",...}`
* Send one command per line. You can add an id: `#7 .regs`
* Each command gets back one line:
  ```json
  {"type":"response","id":7,"ok":true,"result":{...},"state":"paused","log":"...new log output..."}
  ```
* Stray output from the debugger never shows up on stdout. It goes to stderr, so stdout stays clean JSON.

Example from PowerShell:

```powershell
".init C:\Windows\System32\whoami.exe`n.regs`nexit" | bin\x64\x64dbg-console.exe
```

## 3. MCP server

The server only needs Python 3.8 or newer. It has no other dependencies.

**Claude Code** (run in the repo root):

```powershell
claude mcp add x64dbg -- python "$PWD\mcp\x64dbg_mcp.py"
```

The repo also includes a `.mcp.json`. Claude Code started in this folder offers to enable it automatically.

**Claude Desktop / Cursor / other clients**: add this to the client's MCP config:

```json
{
  "mcpServers": {
    "x64dbg": {
      "command": "python",
      "args": ["C:\\path\\to\\x64dbg\\mcp\\x64dbg_mcp.py"],
      "env": { "X64DBG_PATH": "C:\\path\\to\\x64dbg\\bin" }
    }
  }
}
```

`X64DBG_PATH` is only needed if the binaries are not in `..\bin` relative to the script. A release layout with `x64\` and `x32\` folders also works.

### Tools

| Tool | Purpose |
|---|---|
| `launch`, `attach`, `detach`, `stop`, `state` | sessions (x64/x32 picked automatically) |
| `run`, `pause`, `step_into`, `step_over`, `step_out`, `run_to_user_code`, `wait` | execution |
| `breakpoint_set` (software/hardware/memory, condition, log), `breakpoint_delete`, `breakpoint_enable`, `breakpoint_list` | breakpoints |
| `registers`, `set_register`, `evaluate`, `disassemble`, `read_memory`, `write_memory`, `assemble`, `stack`, `call_stack`, `address_info` | inspection and patching |
| `modules`, `memory_map`, `threads`, `switch_thread` | process info |
| `find_bytes`, `find_strings`, `references`, `annotate`, `dump_memory_to_file` | analysis |
| `command`, `console` | any x64dbg command or console built-in |

Every tool reply includes the debugger state and any new log output, such as breakpoint hits, exceptions, and module loads. The AI always knows what happened.

Environment variables: `X64DBG_PATH`, `X64DBG_TIMEOUT_MS` (default wait, 10000), and `X64DBG_MAX_LOG` (log characters per reply, 20000).
