# x64dbg for AI: console + MCP server

**Let AI agents debug Windows programs with x64dbg.**

This project adds a **command-line version of [x64dbg](https://github.com/x64dbg/x64dbg)** and an **[MCP](https://modelcontextprotocol.io) server**, so Claude, Cursor, or any MCP-compatible AI can launch programs, set breakpoints, step through code, read registers and memory, and patch instructions without clicking through a GUI.

```text
You:    Debug C:\tools\crackme.exe, break on CreateFileW and tell me which file it opens.
Claude: launch → breakpoint_set kernel32.CreateFileW → run → registers → read_memory [rcx]
        It opens "C:\Users\...\license.key" with GENERIC_READ.
```

* 🖥️ **`x64dbg-console.exe`**: x64dbg in your terminal, with an interactive prompt and readable tables
* 🤖 **JSON mode**: one command per line in, one JSON reply per line out. Built for scripts and AIs.
* 🔌 **MCP server**: 37 debugger tools for Claude Code, Claude Desktop, Cursor, and other MCP clients
* ⚙️ **Full x64dbg engine**: every x64dbg command, the expression language, plugins, and databases work
* 🎯 **x64 and x32**: the right debugger is picked automatically from the target file or process
* 🐍 **No extra dependencies**: the MCP server uses only the Python standard library

---

## Contents

- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Build](#build)
- [Use it with an AI (MCP)](#use-it-with-an-ai-mcp)
- [Use the console yourself](#use-the-console-yourself)
- [JSON protocol](#json-protocol)
- [Project layout](#project-layout)
- [Limitations](#limitations)
- [Credits and license](#credits-and-license)

## How it works

```mermaid
flowchart LR
    AI["AI agent<br/>(Claude, Cursor, ...)"] -- "MCP (stdio)" --> MCP["mcp/x64dbg_mcp.py"]
    MCP -- "JSON lines" --> CON["x64dbg-console.exe<br/>x32dbg-console.exe"]
    YOU["You in a terminal"] -- "interactive prompt" --> CON
    CON --> ENG["x64dbg engine<br/>(x64dbg.dll + TitanEngine)"]
    ENG --> PROC["Program being debugged"]
```

x64dbg is split into a debugger engine and a Qt GUI that talk through a "bridge". The console replaces the GUI side of that bridge. It sends commands to the real engine and turns everything the engine wants to display (log, state changes, search results) into text or JSON.

When a command resumes the program (`run`, `step`, `init`...), the console **waits until it stops again** and reports where it is. Every reply also carries any new log output, such as breakpoint hits, exceptions, and module loads, so the AI always knows what happened.

## Requirements

* Windows 10 or 11 (x64)
* **To build:** Visual Studio 2022 or newer with the *Desktop development with C++* workload, CMake ≥ 3.15, and Ninja. Qt5 is downloaded automatically during the build.
* **For the MCP server:** Python 3.8 or newer

## Build

```powershell
git clone --recursive https://github.com/<your-username>/<this-repo>.git
cd <this-repo>
src\console\build.bat x64
src\console\build.bat x86
```

* Build `x64` to debug 64-bit programs and `x86` to debug 32-bit programs. Build both to handle anything.
* The binaries end up in `bin\x64\x64dbg-console.exe` and `bin\x32\x32dbg-console.exe`, next to the normal x64dbg GUI.
* The first build compiles all of x64dbg and takes about 10 minutes. Later builds are incremental.
* If you cloned without `--recursive`, run `git submodule update --init --recursive` first.

## Use it with an AI (MCP)

### Claude Code

```powershell
claude mcp add --scope user x64dbg -- python "C:\path\to\repo\mcp\x64dbg_mcp.py"
```

If you open Claude Code inside the repo folder, the included `.mcp.json` also offers to enable the server automatically.

### Claude Desktop, Cursor, and other MCP clients

Add this to the client's MCP configuration:

```json
{
  "mcpServers": {
    "x64dbg": {
      "command": "python",
      "args": ["C:\\path\\to\\repo\\mcp\\x64dbg_mcp.py"]
    }
  }
}
```

### Tools

| Group | Tools |
|---|---|
| Session | `launch`, `attach`, `detach`, `stop`, `state` |
| Execution | `run`, `pause`, `step_into`, `step_over`, `step_out`, `run_to_user_code`, `wait` |
| Breakpoints | `breakpoint_set` (software / hardware / memory, with condition or log text), `breakpoint_delete`, `breakpoint_enable`, `breakpoint_list` |
| Inspect | `registers`, `evaluate`, `disassemble`, `read_memory`, `stack`, `call_stack`, `address_info`, `modules`, `memory_map`, `threads` |
| Modify | `set_register`, `write_memory`, `assemble`, `annotate`, `switch_thread` |
| Search | `find_bytes` (with `??` wildcards), `find_strings`, `references` |
| Other | `dump_memory_to_file`, `command` (any x64dbg command), `console` (console built-ins) |

Addresses accept the full [x64dbg expression syntax](https://help.x64dbg.com/en/latest/introduction/Expressions.html): `0x401000`, `rip`, `rsp+8`, `[rsp]`, `kernel32.CreateFileW`, `mod.entry(mod.main())`, and so on.

### Example prompts

* *"Launch `C:\app\test.exe`, run to the entry point and disassemble the first 30 instructions."*
* *"Set a logging breakpoint on `kernel32.CreateFileW` that prints the file name without stopping, then run the program and summarize which files it touches."*
* *"Find the string 'Invalid license' and show me the code that references it."*
* *"Attach to PID 1234, pause it and show me the call stack of every thread."*

### Settings (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `X64DBG_PATH` | `..\bin` next to the script | Folder that contains `x64\` and `x32\` with the console executables |
| `X64DBG_TIMEOUT_MS` | `10000` | How long run/step commands wait for the program to stop |
| `X64DBG_MAX_LOG` | `20000` | Maximum log characters returned per reply |

## Use the console yourself

```text
> bin\x64\x64dbg-console.exe
x64dbg-console (x64) ready. Type .help for help, 'exit' to quit.
x64dbg> .init C:\Windows\System32\whoami.exe
[paused] 0x00007FF99EFDF4EE <ntdll+0x11F4EE> | jmp 0x00007FF99EFDF4F0
x64dbg> run
[paused] 0x00007FF7E9F91CB0 <whoami.OptionalHeader.AddressOfEntryPoint> | sub rsp, 0x28
x64dbg> .disasm cip 3
address             bytes       instruction              label                               cip
------------------  ----------  -----------------------  ----------------------------------  ----
0x00007FF7E9F91CB0  4883EC28    sub rsp, 0x28            OptionalHeader.AddressOfEntryPoint  true
0x00007FF7E9F91CB4  E8FB040000  call 0x00007FF7E9F921B4
0x00007FF7E9F91CB9  4883C428    add rsp, 0x28
x64dbg> sto
x64dbg> .regs
x64dbg> exit
```

* Any line that doesn't start with `.` is a normal [x64dbg command](https://help.x64dbg.com/en/latest/commands/): `bp`, `run`, `sti`, `sto`, `rtr`, `bph`, `bpm`, `asm`, `strref`, `findasm`, ...
* **Ctrl+C** pauses a running program. `exit` quits.
* The debugger's own command-line options also work, for example `x64dbg-console.exe C:\app.exe` or `x64dbg-console.exe -p 1234`.

| Built-in | Description |
|---|---|
| `.init <exe> [args]` | start debugging a program (handles quoting for you) |
| `.state`, `.wait [ms]` | current state, wait for the program to stop |
| `.regs [all]` | registers, annotated with symbols and strings |
| `.eval <expr>` | evaluate an expression |
| `.disasm [addr] [n]` | disassembly with labels, branch targets and comments |
| `.mem <addr> [size]`, `.write <addr> <hex>` | read / write memory |
| `.stack [n]`, `.callstack` | stack view and call stack |
| `.info <addr>` | module, RVA, section, file offset, page rights, label, string, pointer |
| `.modules`, `.memmap`, `.threads`, `.bps` | lists (with an optional filter) |
| `.find <start> <size\|module> <pattern>` | byte pattern search, `??` = wildcard |
| `.refs [limit] [offset] [filter]` | results of the last `strref` / `findall` / `findasm` / `modcallfind` |
| `.x <timeout_ms> <cmd>` | run a command with its own wait timeout |
| `.help` | full list |

## JSON protocol

The console switches to JSON mode automatically when its input is a pipe. You can also force it with `X64DBG_CONSOLE_MODE=json`. This makes it easy to drive from any language, not just through MCP.

```text
→ (startup)      {"type":"ready","arch":"x64","protocol":1,"pid":18640}
← #1 .init C:\Windows\System32\whoami.exe
→                {"type":"response","id":1,"ok":true,"result":{"command":"init ...","success":true,"state":"paused","location":{...}},"state":"paused","log":"..."}
← #2 .regs
→                {"type":"response","id":2,"ok":true,"result":{"rax":"0x...","rip":"0x... <whoami+0x1CB4>",...},"state":"paused","log":""}
```

* Prefix a line with `#<id>` and the id is echoed back in the reply.
* Errors come back as `"ok":false,"error":"..."`.
* stdout carries only JSON. Anything else the debugger prints goes to stderr.

PowerShell one-liner:

```powershell
".init C:\Windows\System32\whoami.exe`n.regs`nexit" | bin\x64\x64dbg-console.exe
```

## Project layout

Everything in this project sits on top of an unmodified x64dbg source tree:

| Path | What it is |
|---|---|
| [`src/console/console.cpp`](src/console/console.cpp) | The console host: REPL, JSON protocol, built-in commands, GUI bridge implementation |
| [`src/console/json.h`](src/console/json.h) | Small JSON writer and table renderer |
| [`src/console/build.bat`](src/console/build.bat) | One-step build script |
| [`mcp/x64dbg_mcp.py`](mcp/x64dbg_mcp.py) | The MCP server |
| [`mcp/README.md`](mcp/README.md) | Detailed usage notes |
| `cmake.toml` / `CMakeLists.txt` | Adds the `console` build target |
| `.mcp.json` | Lets Claude Code pick up the server automatically in this folder |

For the original x64dbg documentation, see the [x64dbg repository](https://github.com/x64dbg/x64dbg) and [help.x64dbg.com](https://help.x64dbg.com).

## Limitations

* Windows only. x86 and x64 targets are supported; ARM64 targets are not.
* One debug session at a time per MCP server.
* While the program is running, a long `run` blocks other commands until it stops or the timeout expires (default 10 s). Then you can use `pause` or `wait`.
* x64dbg saves breakpoints, labels and comments per program in its database, so they carry over to the next run. Use `breakpoint_list` / `breakpoint_delete` to clean up.
* GUI-only features (graph view, dialogs, plugin windows) have no console equivalent.

## Responsible use

A debugger can inspect and modify any program you run. Only use this on software you own or are allowed to analyze, such as your own code, malware samples in a lab, CTF challenges, or authorized security research.

## Credits and license

* Built on **[x64dbg](https://github.com/x64dbg/x64dbg)** by mrexodia and the x64dbg contributors. All debugger functionality comes from their engine.
* Debug engine: [TitanEngine](https://github.com/x64dbg/TitanEngine). Disassembly: [Zydis](https://zydis.re). Assembly: [XEDParse](https://github.com/x64dbg/XEDParse) and [asmjit](https://github.com/asmjit).

This project is licensed under the **GNU General Public License v3.0**, the same license as x64dbg. See [LICENSE](LICENSE). It is an independent project and is not affiliated with or endorsed by the x64dbg team.
