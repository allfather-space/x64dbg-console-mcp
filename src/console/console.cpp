// x64dbg-console: a console host for the x64dbg debugger engine.
//
// It replaces the Qt GUI with a REPL that is pleasant for humans and
// structured for machines (AI agents, MCP servers, scripts).
//
// Modes (chosen at startup):
//   text  - interactive REPL with a prompt, live log output and tables.
//   json  - line protocol: one request per input line, one JSON object per
//           output line. Selected automatically when stdin is not a console,
//           or forced with the environment variable X64DBG_CONSOLE_MODE=json|text.
//
// Input lines:
//   <debugger command>      any x64dbg command (bp, run, sti, init, ...)
//   .<builtin> [args]       console built-ins (.help lists them)
//   #<id> <line>            (json mode) tag the request, the id is echoed back
//
// All of the debugger's own command-line options (-p, -c, -cf, filename, ...)
// keep working because the debugger core parses the process command line.

#include "../bridge/bridgemain.h"
#include "../bridge/startupargs.h"
#include "../dbg/_dbgfunctions.h"
#include "../dbg/concurrentqueue/blockingconcurrentqueue.h"
#include "../headless/stringutils.h"
#include "json.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <fcntl.h>
#include <functional>
#include <io.h>
#include <iostream>
#include <map>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#define CONSOLE_PROTOCOL_VERSION 1

#ifdef _WIN64
#define ARCH_NAME "x64"
#else
#define ARCH_NAME "x32"
#endif

// ---------------------------------------------------------------------------
// Global state
// ---------------------------------------------------------------------------

enum class OutputMode { Text, Json };
static OutputMode gMode = OutputMode::Text;
static bool gInteractive = false; // stdin is a real console
static FILE* gOut = nullptr; // protocol / REPL output stream
static std::mutex gOutMutex;

static std::vector<SCRIPTTYPEINFO> scriptInfo;
static bool dbgStopped = false;
static DWORD dwGuiThreadId = 0;
static moodycamel::BlockingConcurrentQueue<std::function<bool()>> queue;
static std::atomic<bool> shutdownRequested{ false };
static std::atomic<bool> ctrlCPressed{ false };
static std::atomic<HANDLE> commandThreadHandle{ nullptr };
static std::mutex redirectLogMutex;
static FILE* redirectLogFile = nullptr;

// Log buffer (json mode): drained into every response.
static std::mutex gLogMutex;
static std::string gLog;
static bool gLogTruncated = false;
static constexpr size_t kMaxLog = 4 * 1024 * 1024;

// Debug state tracking (fed by GUI_SET_DEBUG_STATE).
static std::atomic<int> gState{ stopped };
static std::atomic<unsigned> gStateSeq{ 0 };
static std::mutex gStateMutex;
static std::condition_variable gStateCv;
static std::atomic<int> gDefaultTimeout{ 10000 };

// Reference view (results of findall, strref, findasm, modcallfind, ...)
struct ReferenceTable
{
    std::string name;
    std::vector<std::string> columns;
    std::vector<std::vector<std::string>> rows;
    unsigned generation = 0;
};
static std::mutex gRefMutex;
static ReferenceTable gRef;

struct GuiState
{
    duint disasm = 0;
    duint cip = 0;
    duint dump = 0;
    duint stack = 0;
    duint csp = 0;
    duint graph = 0;
    duint memmap = 0;
    duint symmod = 0;
    std::string globalNotes;
    std::string debuggeeNotes;
} guistate;

// ---------------------------------------------------------------------------
// Output helpers
// ---------------------------------------------------------------------------

static void writeOut(const std::string & text)
{
    std::lock_guard<std::mutex> lock(gOutMutex);
    fwrite(text.data(), 1, text.size(), gOut);
    fflush(gOut);
}

static void writeJson(const JValue & v)
{
    writeOut(v.dump() + "\n");
}

static void appendRedirectedLog(const char* text)
{
    std::lock_guard<std::mutex> lock(redirectLogMutex);
    if(redirectLogFile == nullptr)
        return;
    fwrite(text, 1, strlen(text), redirectLogFile);
    fflush(redirectLogFile);
}

static void stopRedirectLog()
{
    std::lock_guard<std::mutex> lock(redirectLogMutex);
    if(redirectLogFile)
    {
        fclose(redirectLogFile);
        redirectLogFile = nullptr;
    }
}

static void startRedirectLog(const char* filename)
{
    stopRedirectLog();
    if(filename == nullptr || *filename == '\0')
        return;
    FILE* file = nullptr;
    if(_wfopen_s(&file, Utf8ToUtf16(filename).c_str(), L"ab") != 0 || file == nullptr)
        return;
    std::lock_guard<std::mutex> lock(redirectLogMutex);
    redirectLogFile = file;
}

static std::atomic<ULONGLONG> gLastLogTick{ 0 };

// Wait until the debugger's batched log output has been delivered:
// at least 120ms after the call, and no new log text for 60ms (max 1s).
static void settleLog()
{
    const ULONGLONG start = GetTickCount64();
    while(true)
    {
        const ULONGLONG now = GetTickCount64();
        if(now - start >= 1000)
            break;
        if(now - start >= 120 && now - gLastLogTick.load() >= 60)
            break;
        Sleep(10);
    }
}

static void logMessage(const char* text)
{
    if(text == nullptr || *text == '\0')
        return;
    gLastLogTick = GetTickCount64();
    appendRedirectedLog(text);
    if(gMode == OutputMode::Text)
    {
        writeOut(text);
        return;
    }
    std::lock_guard<std::mutex> lock(gLogMutex);
    gLog += text;
    if(gLog.size() > kMaxLog)
    {
        gLog.erase(0, gLog.size() - kMaxLog / 2);
        gLogTruncated = true;
    }
}

static std::string drainLog()
{
    std::lock_guard<std::mutex> lock(gLogMutex);
    std::string result;
    if(gLogTruncated)
        result = "[log truncated]\n";
    result += gLog;
    gLog.clear();
    gLogTruncated = false;
    return result;
}

// ---------------------------------------------------------------------------
// Formatting / evaluation helpers
// ---------------------------------------------------------------------------

static std::string hexAddr(duint v)
{
    char buf[32];
    sprintf_s(buf, "0x%0*llX", (int)sizeof(duint) * 2, (unsigned long long)v);
    return buf;
}

static std::string hexNum(unsigned long long v)
{
    char buf[32];
    sprintf_s(buf, "0x%llX", v);
    return buf;
}

static duint evalOrThrow(const std::string & expr)
{
    bool ok = false;
    duint value = DbgEval(expr.c_str(), &ok);
    if(!ok)
        throw std::runtime_error("invalid expression: " + expr);
    return value;
}

static void requireDebugging()
{
    if(!DbgIsDebugging())
        throw std::runtime_error("not debugging (use init/attach first)");
}

static std::string stripAuto(const char* s)
{
    if(s == nullptr)
        return "";
    if(*s == '\1')
        s++;
    return s;
}

static std::string symbolOf(duint addr)
{
    char mod[MAX_MODULE_SIZE] = "";
    char label[MAX_LABEL_SIZE] = "";
    bool hasMod = DbgGetModuleAt(addr, mod);
    if(DbgGetLabelAt(addr, SEG_DEFAULT, label))
        return hasMod ? std::string(mod) + "." + label : std::string(label);
    if(hasMod)
    {
        duint base = DbgFunctions()->ModBaseFromAddr(addr);
        if(base)
            return std::string(mod) + "+" + hexNum(addr - base);
        return mod;
    }
    return "";
}

static std::string stringAt(duint addr)
{
    char text[MAX_STRING_SIZE] = "";
    if(DbgGetStringAt(addr, text))
        return text;
    return "";
}

static std::string commentAt(duint addr)
{
    char text[MAX_COMMENT_SIZE] = "";
    if(DbgGetCommentAt(addr, text))
        return stripAuto(text);
    return "";
}

static std::string stateName()
{
    if(!DbgIsDebugging())
        return gState.load() == initialized ? "starting" : "stopped";
    return DbgIsRunning() ? "running" : "paused";
}

static std::string bytesHex(const unsigned char* data, size_t size)
{
    static const char* digits = "0123456789ABCDEF";
    std::string out;
    out.reserve(size * 2);
    for(size_t i = 0; i < size; i++)
    {
        out.push_back(digits[data[i] >> 4]);
        out.push_back(digits[data[i] & 0xF]);
    }
    return out;
}

static JValue disasmOne(duint addr, int & size)
{
    DISASM_INSTR instr = {};
    DbgDisasmAt(addr, &instr);
    size = instr.instr_size > 0 ? instr.instr_size : 1;
    unsigned char bytes[16] = {};
    bool readable = DbgMemRead(addr, bytes, (std::min)(size, 16));
    auto o = JValue::object();
    o.set("address", hexAddr(addr));
    o.set("bytes", readable ? bytesHex(bytes, (std::min)(size, 16)) : std::string("??"));
    o.set("instruction", readable ? std::string(instr.instruction) : std::string("???"));
    char label[MAX_LABEL_SIZE] = "";
    if(DbgGetLabelAt(addr, SEG_DEFAULT, label))
        o.set("label", label);
    duint dest = DbgGetBranchDestination(addr);
    if(dest)
    {
        auto sym = symbolOf(dest);
        o.set("target", sym.empty() ? hexAddr(dest) : hexAddr(dest) + " <" + sym + ">");
    }
    auto comment = commentAt(addr);
    if(!comment.empty())
        o.set("comment", comment);
    return o;
}

static JValue locationInfo()
{
    auto o = JValue::object();
    if(!DbgIsDebugging())
        return o;
    duint cip = DbgValFromString("cip");
    o.set("cip", hexAddr(cip));
    auto sym = symbolOf(cip);
    if(!sym.empty())
        o.set("symbol", sym);
    int size = 0;
    auto ins = disasmOne(cip, size);
    if(auto text = ins.get("instruction"))
        o.set("instruction", text->text());
    o.set("tid", (unsigned long long)DbgGetThreadId());
    return o;
}

// ---------------------------------------------------------------------------
// Waiting for the debuggee
// ---------------------------------------------------------------------------

static bool isSettled()
{
    int s = gState.load();
    if(DbgIsDebugging())
        return s == paused && !DbgIsRunning();
    // Not debugging: only an in-progress session start is unsettled.
    return s != initialized;
}

static bool waitSettled(int timeoutMs)
{
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    std::unique_lock<std::mutex> lock(gStateMutex);
    while(!isSettled())
    {
        if(shutdownRequested.load())
            return false;
        if(timeoutMs >= 0 && std::chrono::steady_clock::now() >= deadline)
            return false;
        gStateCv.wait_for(lock, std::chrono::milliseconds(20));
    }
    return true;
}

// Execute a debugger command synchronously and (optionally) wait until the
// debuggee pauses/stops again if the command resumed it.
static JValue execCommand(const std::string & command, int timeoutMs)
{
    const bool wasDebugging = DbgIsDebugging();
    const unsigned seq0 = gStateSeq.load();
    const bool success = DbgCmdExecDirect(command.c_str());

    bool activity = gStateSeq.load() != seq0 || !isSettled();
    if(!activity && !wasDebugging && timeoutMs > 0)
    {
        // Session start (init/attach) is asynchronous: give it a moment to begin.
        auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(150);
        while(std::chrono::steady_clock::now() < until)
        {
            if(gStateSeq.load() != seq0 || !isSettled())
            {
                activity = true;
                break;
            }
            Sleep(10);
        }
    }

    bool timedOut = false;
    if(activity && timeoutMs > 0)
        timedOut = !waitSettled(timeoutMs);

    // The debugger delivers log text from a batching thread (~100ms), so wait
    // for it before replying; otherwise messages land in the next response.
    settleLog();

    auto result = JValue::object();
    result.set("command", command);
    result.set("success", success);
    result.set("state", stateName());
    if(activity)
    {
        result.set("resumed", true);
        if(timedOut)
            result.set("timed_out", true);
        if(stateName() == "paused")
            result.set("location", locationInfo());
    }
    return result;
}

// ---------------------------------------------------------------------------
// Built-in commands
// ---------------------------------------------------------------------------

struct Args
{
    std::vector<std::string> v;
    std::string rest(size_t from) const
    {
        std::string out;
        for(size_t i = from; i < v.size(); i++)
        {
            if(!out.empty())
                out.push_back(' ');
            out += v[i];
        }
        return out;
    }
    std::string get(size_t i, const std::string & def = "") const
    {
        return i < v.size() ? v[i] : def;
    }
};

static Args tokenize(const std::string & line)
{
    Args args;
    std::string cur;
    bool quoted = false, any = false;
    for(char c : line)
    {
        if(c == '"')
        {
            quoted = !quoted;
            any = true;
            continue;
        }
        if(!quoted && (c == ' ' || c == '\t'))
        {
            if(any || !cur.empty())
                args.v.push_back(cur);
            cur.clear();
            any = false;
            continue;
        }
        cur.push_back(c);
    }
    if(any || !cur.empty())
        args.v.push_back(cur);
    return args;
}

static int toInt(const std::string & s, int def)
{
    if(s.empty())
        return def;
    try
    {
        return (int)std::stoll(s, nullptr, 0);
    }
    catch(...)
    {
        return (int)evalOrThrow(s);
    }
}

static JValue cmdState(const Args &)
{
    auto o = JValue::object();
    o.set("state", stateName());
    o.set("debugging", DbgIsDebugging());
    if(DbgIsDebugging())
    {
        o.set("pid", (unsigned long long)DbgGetProcessId());
        o.set("tid", (unsigned long long)DbgGetThreadId());
        if(!DbgIsRunning())
        {
            auto loc = locationInfo();
            for(auto & m : loc.members())
                o.set(m.first, m.second);
        }
    }
    return o;
}

static JValue cmdWait(const Args & a)
{
    int timeout = toInt(a.get(1), gDefaultTimeout.load());
    bool ok = waitSettled(timeout);
    settleLog();
    auto o = cmdState(a);
    if(!ok)
        o.set("timed_out", true);
    return o;
}

static JValue cmdRegs(const Args & a)
{
    requireDebugging();
    REGDUMP_AVX512 rd = {};
    if(!DbgGetRegDumpEx(&rd, sizeof(rd)))
        throw std::runtime_error("failed to get registers");
    auto & c = rd.regcontext;
    auto o = JValue::object();
#ifdef _WIN64
    const char* names[] = { "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip" };
    duint values[] = { c.cax, c.cbx, c.ccx, c.cdx, c.csi, c.cdi, c.cbp, c.csp, c.r8, c.r9, c.r10, c.r11, c.r12, c.r13, c.r14, c.r15, c.cip };
    const char* flagsName = "rflags";
#else
    const char* names[] = { "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip" };
    duint values[] = { c.cax, c.cbx, c.ccx, c.cdx, c.csi, c.cdi, c.cbp, c.csp, c.cip };
    const char* flagsName = "eflags";
#endif
    bool annotate = a.get(1) != "raw";
    for(size_t i = 0; i < _countof(names); i++)
    {
        std::string text = hexAddr(values[i]);
        if(annotate)
        {
            auto sym = symbolOf(values[i]);
            if(!sym.empty())
                text += " <" + sym + ">";
            else
            {
                auto str = stringAt(values[i]);
                if(!str.empty())
                    text += " " + str;
            }
        }
        o.set(names[i], text);
    }
    o.set(flagsName, hexAddr(c.eflags));
    auto fl = c.eflags;
    std::string flags;
    const std::pair<const char*, int> bits[] = { {"CF", 0}, {"PF", 2}, {"AF", 4}, {"ZF", 6}, {"SF", 7}, {"TF", 8}, {"IF", 9}, {"DF", 10}, {"OF", 11} };
    for(auto & b : bits)
    {
        if(!flags.empty())
            flags.push_back(' ');
        flags += std::string(b.first) + "=" + ((fl >> b.second) & 1 ? "1" : "0");
    }
    o.set("flags", flags);
    char seg[128];
    sprintf_s(seg, "cs=%04X ds=%04X es=%04X fs=%04X gs=%04X ss=%04X", c.cs, c.ds, c.es, c.fs, c.gs, c.ss);
    o.set("segments", seg);
    o.set("last_error", hexNum(rd.lastError));
    o.set("last_status", hexNum(rd.lastStatus));
    if(a.get(1) == "all")
    {
        o.set("dr0", hexAddr(c.dr0));
        o.set("dr1", hexAddr(c.dr1));
        o.set("dr2", hexAddr(c.dr2));
        o.set("dr3", hexAddr(c.dr3));
        o.set("dr6", hexAddr(c.dr6));
        o.set("dr7", hexAddr(c.dr7));
        o.set("mxcsr", hexNum(c.MxCsr));
        int count = (int)sizeof(void*) == 8 ? 16 : 8;
        for(int i = 0; i < count; i++)
        {
            char buf[64];
            sprintf_s(buf, "%016llX%016llX", (unsigned long long)c.ZmmRegisters[i].Low.Low.High, (unsigned long long)c.ZmmRegisters[i].Low.Low.Low);
            o.set("xmm" + std::to_string(i), buf);
        }
    }
    return o;
}

static JValue cmdEval(const Args & a)
{
    auto expr = a.rest(1);
    if(expr.empty())
        throw std::runtime_error("usage: .eval <expression>");
    bool ok = false;
    duint value = DbgEval(expr.c_str(), &ok);
    if(!ok)
        throw std::runtime_error("invalid expression: " + expr);
    auto o = JValue::object();
    o.set("expression", expr);
    o.set("value", hexNum(value));
    o.set("decimal", std::to_string((unsigned long long)value));
    o.set("signed", std::to_string((long long)(dsint)value));
    if(DbgIsDebugging())
    {
        auto sym = symbolOf(value);
        if(!sym.empty())
            o.set("symbol", sym);
        auto str = stringAt(value);
        if(!str.empty())
            o.set("string", str);
    }
    return o;
}

// Reads memory page by page, unreadable bytes are reported as missing.
static std::vector<int> readMemory(duint addr, size_t size)
{
    std::vector<int> out(size, -1);
    std::vector<unsigned char> buf;
    size_t done = 0;
    while(done < size)
    {
        duint cur = addr + done;
        size_t pageLeft = 0x1000 - (cur & 0xFFF);
        size_t chunk = (std::min)(pageLeft, size - done);
        buf.resize(chunk);
        if(DbgMemRead(cur, buf.data(), chunk))
            for(size_t i = 0; i < chunk; i++)
                out[done + i] = buf[i];
        done += chunk;
    }
    return out;
}

static JValue cmdMem(const Args & a, bool human)
{
    requireDebugging();
    if(a.v.size() < 2)
        throw std::runtime_error("usage: .mem <address> [size=256]");
    duint addr = evalOrThrow(a.get(1));
    size_t size = (size_t)toInt(a.get(2), 256);
    if(size == 0 || size > 1024 * 1024)
        throw std::runtime_error("size must be between 1 and 1048576");
    auto data = readMemory(addr, size);
    auto o = JValue::object();
    o.set("address", hexAddr(addr));
    o.set("size", (unsigned long long)size);
    std::string hex;
    size_t readable = 0;
    for(int b : data)
    {
        if(b < 0)
            hex += "??";
        else
        {
            char t[3];
            sprintf_s(t, "%02X", b);
            hex += t;
            readable++;
        }
    }
    o.set("readable", (unsigned long long)readable);
    if(!human)
        o.set("hex", hex);
    auto lines = JValue::array();
    for(size_t off = 0; off < size; off += 16)
    {
        std::string line = hexAddr(addr + off) + "  ";
        std::string ascii;
        for(size_t i = 0; i < 16; i++)
        {
            if(off + i < size)
            {
                int b = data[off + i];
                if(b < 0)
                {
                    line += "?? ";
                    ascii.push_back('?');
                }
                else
                {
                    char t[4];
                    sprintf_s(t, "%02X ", b);
                    line += t;
                    ascii.push_back(b >= 0x20 && b < 0x7F ? (char)b : '.');
                }
            }
            else
                line += "   ";
            if(i == 7)
                line.push_back(' ');
        }
        lines.push(line + " " + ascii);
    }
    o.set("dump", lines);
    return o;
}

static std::vector<unsigned char> parseHexBytes(const std::string & text)
{
    std::string clean;
    for(char c : text)
        if(isxdigit((unsigned char)c))
            clean.push_back(c);
        else if(c != ' ' && c != ',' && c != ':' && c != '-')
            throw std::runtime_error(std::string("invalid hex character: ") + c);
    if(clean.size() % 2)
        throw std::runtime_error("hex string has odd length");
    std::vector<unsigned char> out;
    for(size_t i = 0; i < clean.size(); i += 2)
        out.push_back((unsigned char)std::stoi(clean.substr(i, 2), nullptr, 16));
    return out;
}

static JValue cmdWrite(const Args & a)
{
    requireDebugging();
    if(a.v.size() < 3)
        throw std::runtime_error("usage: .write <address> <hex bytes>");
    duint addr = evalOrThrow(a.get(1));
    auto bytes = parseHexBytes(a.rest(2));
    if(bytes.empty())
        throw std::runtime_error("no bytes to write");
    if(!DbgMemWrite(addr, bytes.data(), bytes.size()))
        throw std::runtime_error("failed to write memory at " + hexAddr(addr));
    GuiUpdateAllViews();
    auto o = JValue::object();
    o.set("address", hexAddr(addr));
    o.set("written", (unsigned long long)bytes.size());
    return o;
}

static JValue cmdDisasm(const Args & a)
{
    requireDebugging();
    duint addr = a.v.size() > 1 ? evalOrThrow(a.get(1)) : DbgValFromString("cip");
    int count = toInt(a.get(2), 16);
    if(count <= 0 || count > 2000)
        throw std::runtime_error("count must be between 1 and 2000");
    duint cip = DbgValFromString("cip");
    auto list = JValue::array();
    for(int i = 0; i < count; i++)
    {
        int size = 0;
        auto ins = disasmOne(addr, size);
        if(addr == cip)
            ins.set("cip", true);
        list.push(std::move(ins));
        addr += size;
    }
    return list;
}

// Case-insensitive substring match (ASCII), used by all list filters.
static bool icontains(const std::string & haystack, const std::string & needle)
{
    auto it = std::search(haystack.begin(), haystack.end(), needle.begin(), needle.end(), [](char a, char b)
    {
        return tolower((unsigned char)a) == tolower((unsigned char)b);
    });
    return it != haystack.end();
}

static std::vector<MEMPAGE> memoryPages()
{
    std::vector<MEMPAGE> pages;
    for(int attempt = 0; attempt < 2 && pages.empty(); attempt++)
    {
        // Right after attach the debugger hasn't built its memory map yet.
        if(attempt == 1)
            DbgFunctions()->MemUpdateMap();
        MEMMAP mm = {};
        if(!DbgMemMap(&mm))
            continue;
        if(mm.page)
        {
            pages.assign(mm.page, mm.page + mm.count);
            BridgeFree(mm.page);
        }
    }
    return pages;
}

static JValue cmdMemmap(const Args & a)
{
    requireDebugging();
    std::string filter = a.rest(1);
    auto list = JValue::array();
    for(auto & page : memoryPages())
    {
        auto & mbi = page.mbi;
        std::string info = page.info;
        if(!filter.empty() && !icontains(info, filter))
            continue;
        char rights[RIGHTS_STRING_SIZE] = "";
        DbgFunctions()->PageRightsToString(mbi.Protect, rights);
        const char* type = mbi.Type == MEM_IMAGE ? "IMG" : mbi.Type == MEM_MAPPED ? "MAP" : mbi.Type == MEM_PRIVATE ? "PRV" : "";
        auto o = JValue::object();
        o.set("base", hexAddr((duint)mbi.BaseAddress));
        o.set("size", hexNum(mbi.RegionSize));
        o.set("protect", rights);
        o.set("type", type);
        o.set("info", info);
        list.push(std::move(o));
    }
    return list;
}

static JValue cmdModules(const Args & a)
{
    requireDebugging();
    std::string filter = a.rest(1);
    std::map<duint, bool> seen;
    auto list = JValue::array();
    for(auto & page : memoryPages())
    {
        duint base = (duint)page.mbi.BaseAddress;
        if(page.mbi.Type != MEM_IMAGE || DbgFunctions()->ModBaseFromAddr(base) != base || seen.count(base))
            continue;
        seen[base] = true;
        char name[MAX_MODULE_SIZE] = "";
        if(!DbgFunctions()->ModNameFromAddr(base, name, true))
            continue;
        if(!filter.empty() && !icontains(name, filter))
            continue;
        char path[MAX_PATH * 2] = "";
        DbgFunctions()->ModPathFromAddr(base, path, sizeof(path));
        auto o = JValue::object();
        o.set("name", name);
        o.set("base", hexAddr(base));
        o.set("size", hexNum(DbgFunctions()->ModSizeFromAddr(base)));
        bool ok = false;
        duint entry = DbgEval(("mod.entry(" + hexNum(base) + ")").c_str(), &ok);
        o.set("entry", ok && entry ? hexAddr(entry) : std::string(""));
        o.set("party", DbgFunctions()->ModGetParty(base) == mod_system ? "system" : "user");
        o.set("path", path);
        list.push(std::move(o));
    }
    return list;
}

static JValue cmdThreads(const Args &)
{
    requireDebugging();
    THREADLIST tl = {};
    DbgGetThreadList(&tl);
    auto list = JValue::array();
    for(int i = 0; i < tl.count; i++)
    {
        auto & t = tl.list[i];
        auto o = JValue::object();
        o.set("number", t.BasicInfo.ThreadNumber);
        o.set("tid", (unsigned long long)t.BasicInfo.ThreadId);
        o.set("current", i == tl.CurrentThread);
        auto sym = symbolOf(t.ThreadCip);
        o.set("cip", sym.empty() ? hexAddr(t.ThreadCip) : hexAddr(t.ThreadCip) + " <" + sym + ">");
        auto ssym = symbolOf(t.BasicInfo.ThreadStartAddress);
        o.set("start", ssym.empty() ? hexAddr(t.BasicInfo.ThreadStartAddress) : hexAddr(t.BasicInfo.ThreadStartAddress) + " <" + ssym + ">");
        o.set("teb", hexAddr(t.BasicInfo.ThreadLocalBase));
        o.set("suspend", (unsigned long long)t.SuspendCount);
        o.set("name", t.BasicInfo.threadName);
        list.push(std::move(o));
    }
    if(tl.list)
        BridgeFree(tl.list);
    return list;
}

static JValue cmdBreakpoints(const Args &)
{
    auto list = JValue::array();
    const std::pair<BPXTYPE, const char*> types[] = { {bp_normal, "software"}, {bp_hardware, "hardware"}, {bp_memory, "memory"}, {bp_dll, "dll"}, {bp_exception, "exception"} };
    for(auto & t : types)
    {
        BPMAP map = {};
        DbgGetBpList(t.first, &map);
        for(int i = 0; i < map.count; i++)
        {
            auto & bp = map.bp[i];
            auto o = JValue::object();
            o.set("type", t.second);
            if(t.first == bp_dll)
                o.set("address", bp.mod);
            else if(t.first == bp_exception)
                o.set("address", hexNum(bp.addr));
            else
                o.set("address", hexAddr(bp.addr));
            auto sym = (t.first == bp_dll || t.first == bp_exception) ? std::string() : symbolOf(bp.addr);
            o.set("symbol", sym);
            o.set("enabled", bp.enabled);
            o.set("hits", (unsigned long long)bp.hitCount);
            o.set("oneshot", bp.singleshoot);
            o.set("name", bp.name);
            o.set("condition", bp.breakCondition);
            o.set("log", bp.logText);
            o.set("command", bp.commandText);
            list.push(std::move(o));
        }
        if(map.bp)
            BridgeFree(map.bp);
    }
    return list;
}

static JValue cmdCallstack(const Args &)
{
    requireDebugging();
    DBGCALLSTACK cs = {};
    DbgFunctions()->GetCallStack(&cs);
    auto list = JValue::array();
    for(int i = 0; i < cs.total; i++)
    {
        auto & e = cs.entries[i];
        auto o = JValue::object();
        o.set("stack", hexAddr(e.addr));
        auto toSym = symbolOf(e.to);
        o.set("return_to", toSym.empty() ? hexAddr(e.to) : hexAddr(e.to) + " <" + toSym + ">");
        auto fromSym = symbolOf(e.from);
        o.set("from", fromSym.empty() ? hexAddr(e.from) : hexAddr(e.from) + " <" + fromSym + ">");
        o.set("comment", stripAuto(e.comment));
        list.push(std::move(o));
    }
    if(cs.entries)
        BridgeFree(cs.entries);
    return list;
}

static JValue cmdStack(const Args & a)
{
    requireDebugging();
    duint csp = a.v.size() > 2 ? evalOrThrow(a.get(2)) : DbgValFromString("csp");
    int count = toInt(a.get(1), 16);
    if(count <= 0 || count > 4096)
        throw std::runtime_error("count must be between 1 and 4096");
    auto list = JValue::array();
    for(int i = 0; i < count; i++)
    {
        duint addr = csp + i * sizeof(duint);
        duint value = 0;
        auto o = JValue::object();
        o.set("address", hexAddr(addr));
        if(!DbgMemRead(addr, &value, sizeof(value)))
        {
            o.set("value", "??");
            list.push(std::move(o));
            continue;
        }
        o.set("value", hexAddr(value));
        std::string info;
        STACK_COMMENT sc = {};
        if(DbgStackCommentGet(addr, &sc) && *sc.comment)
            info = sc.comment;
        else
        {
            info = symbolOf(value);
            if(info.empty())
                info = stringAt(value);
        }
        o.set("info", info);
        list.push(std::move(o));
    }
    return list;
}

static JValue cmdInfo(const Args & a)
{
    requireDebugging();
    if(a.v.size() < 2)
        throw std::runtime_error("usage: .info <address>");
    duint addr = evalOrThrow(a.rest(1));
    auto o = JValue::object();
    o.set("address", hexAddr(addr));
    o.set("symbol", symbolOf(addr));
    char mod[MAX_MODULE_SIZE] = "";
    if(DbgGetModuleAt(addr, mod))
    {
        duint base = DbgFunctions()->ModBaseFromAddr(addr);
        o.set("module", mod);
        o.set("module_base", hexAddr(base));
        o.set("rva", hexNum(addr - base));
        o.set("file_offset", hexNum(DbgFunctions()->VaToFileOffset(addr)));
        char section[MAX_SECTION_SIZE * 5] = "";
        if(DbgFunctions()->SectionFromAddr(addr, section))
            o.set("section", section);
    }
    duint size = 0;
    duint pageBase = DbgMemFindBaseAddr(addr, &size);
    if(pageBase)
    {
        char rights[RIGHTS_STRING_SIZE] = "";
        DbgFunctions()->GetPageRights(addr, rights);
        o.set("page_base", hexAddr(pageBase));
        o.set("page_size", hexNum(size));
        o.set("rights", rights);
    }
    o.set("readable", DbgMemIsValidReadPtr(addr));
    auto comment = commentAt(addr);
    if(!comment.empty())
        o.set("comment", comment);
    auto str = stringAt(addr);
    if(!str.empty())
        o.set("string", str);
    duint ptr = 0;
    if(DbgMemRead(addr, &ptr, sizeof(ptr)))
    {
        o.set("pointer_value", hexAddr(ptr));
        auto psym = symbolOf(ptr);
        if(!psym.empty())
            o.set("pointer_symbol", psym);
    }
    duint fstart = 0, fend = 0;
    if(DbgFunctionGet(addr, &fstart, &fend))
        o.set("function", hexAddr(fstart) + "-" + hexAddr(fend));
    auto bpType = DbgGetBpxTypeAt(addr);
    if(bpType != bp_none)
        o.set("breakpoint_types", (unsigned long long)bpType);
    if(DbgMemIsValidReadPtr(addr))
    {
        int isize = 0;
        auto ins = disasmOne(addr, isize);
        if(auto text = ins.get("instruction"))
            o.set("instruction", text->text());
    }
    return o;
}

static JValue cmdFind(const Args & a)
{
    requireDebugging();
    if(a.v.size() < 4)
        throw std::runtime_error("usage: .find <start> <size|module> <hex pattern with ?? wildcards>");
    duint start = evalOrThrow(a.get(1));
    duint size = 0;
    // size may be the literal word 'module' to search the whole module containing start
    if(a.get(2) == "module")
    {
        duint base = DbgFunctions()->ModBaseFromAddr(start);
        if(!base)
            throw std::runtime_error("start address is not inside a module");
        start = base;
        size = DbgFunctions()->ModSizeFromAddr(base);
    }
    else
        size = evalOrThrow(a.get(2));
    std::string pat = a.rest(3);
    std::vector<int> pattern;
    std::string clean;
    for(char c : pat)
        if(c != ' ')
            clean.push_back(c);
    if(clean.empty() || clean.size() % 2)
        throw std::runtime_error("pattern must be whole hex bytes, use ?? for wildcards");
    for(size_t i = 0; i < clean.size(); i += 2)
    {
        auto b = clean.substr(i, 2);
        if(b == "??" || b == "?")
            pattern.push_back(-1);
        else if(isxdigit((unsigned char)b[0]) && isxdigit((unsigned char)b[1]))
            pattern.push_back(std::stoi(b, nullptr, 16));
        else
            throw std::runtime_error("invalid pattern byte: " + b);
    }
    const size_t maxResults = 1000;
    auto list = JValue::array();
    const size_t block = 0x10000;
    std::vector<int> prev;
    duint offset = 0;
    while(offset < size && list.size() < maxResults)
    {
        size_t chunk = (size_t)(std::min<duint>)(block, size - offset);
        auto data = readMemory(start + offset, chunk);
        // prepend overlap from previous block
        std::vector<int> buf(prev);
        buf.insert(buf.end(), data.begin(), data.end());
        duint bufStart = start + offset - prev.size();
        for(size_t i = 0; i + pattern.size() <= buf.size() && list.size() < maxResults; i++)
        {
            bool match = true;
            for(size_t j = 0; j < pattern.size(); j++)
            {
                if(buf[i + j] < 0 || (pattern[j] >= 0 && buf[i + j] != pattern[j]))
                {
                    match = false;
                    break;
                }
            }
            if(match)
            {
                duint hit = bufStart + i;
                auto o = JValue::object();
                o.set("address", hexAddr(hit));
                o.set("symbol", symbolOf(hit));
                list.push(std::move(o));
            }
        }
        size_t keep = (std::min)(pattern.size() - 1, buf.size());
        prev.assign(buf.end() - keep, buf.end());
        offset += chunk;
    }
    auto o = JValue::object();
    o.set("start", hexAddr(start));
    o.set("size", hexNum(size));
    o.set("count", (unsigned long long)list.size());
    if(list.size() >= maxResults)
        o.set("truncated", true);
    o.set("results", list);
    return o;
}

static JValue cmdRefs(const Args & a)
{
    int limit = toInt(a.get(1), 200);
    int offset = toInt(a.get(2), 0);
    std::string filter = a.rest(3);
    std::lock_guard<std::mutex> lock(gRefMutex);
    auto o = JValue::object();
    o.set("name", gRef.name);
    auto cols = JValue::array();
    for(auto & c : gRef.columns)
        cols.push(c);
    o.set("columns", cols);
    o.set("total", (unsigned long long)gRef.rows.size());
    auto rows = JValue::array();
    int matched = 0;
    for(auto & r : gRef.rows)
    {
        if(!filter.empty())
        {
            bool hit = false;
            for(auto & cell : r)
                if(icontains(cell, filter))
                    hit = true;
            if(!hit)
                continue;
        }
        if(matched++ < offset)
            continue;
        if((int)rows.size() >= limit)
        {
            o.set("truncated", true);
            break;
        }
        auto row = JValue::object();
        for(size_t c = 0; c < gRef.columns.size(); c++)
        {
            auto name = gRef.columns[c].empty() ? "col" + std::to_string(c) : gRef.columns[c];
            row.set(name, c < r.size() ? r[c] : std::string());
        }
        rows.push(std::move(row));
    }
    o.set("rows", rows);
    return o;
}

static const char* kHelp =
    "x64dbg-console - built-in commands (anything else is sent to the debugger):\n"
    "  .help                         this help\n"
    "  .init <exe> [args...]         start debugging a program (handles quoting for you)\n"
    "  .state                        debug state and current location\n"
    "  .wait [ms]                    wait until the debuggee pauses or stops\n"
    "  .x <timeout_ms> <command>     run a debugger command with an explicit wait timeout (0 = no wait)\n"
    "  .timeout [ms]                 get/set the default wait timeout after run/step commands\n"
    "  .regs [all|raw]               registers (annotated with symbols/strings)\n"
    "  .eval <expr>                  evaluate an expression (e.g. .eval [rsp+8])\n"
    "  .disasm [addr] [count]        disassemble (default: cip, 16)\n"
    "  .mem <addr> [size]            hex dump memory (default 256 bytes)\n"
    "  .write <addr> <hex>           write bytes (e.g. .write rip 90 90)\n"
    "  .stack [count] [addr]         stack values with symbols/strings\n"
    "  .callstack                    call stack\n"
    "  .info <addr>                  everything known about an address\n"
    "  .modules [filter]             loaded modules\n"
    "  .memmap [filter]              memory map\n"
    "  .threads                      threads\n"
    "  .bps                          breakpoints\n"
    "  .find <start> <size|module> <pattern>   byte pattern search (?? = wildcard)\n"
    "  .refs [limit] [offset] [filter]         results of the last findall/strref/findasm/modcallfind/...\n"
    "  .log                          (json mode) return buffered log output\n"
    "  .exit                         quit (also: exit, quit)\n"
    "\n"
    "Common debugger commands:\n"
    "  init \"C:\\\\path\\\\app.exe\"   start debugging (escape \\ as \\\\)   attach <pid>  detach  stop\n"
    "  run (F9)  pause  sti (F7 step into)  sto (F8 step over)  rtr (run to return)  rtu (run to user code)\n"
    "  bp <addr>  bpc <addr>  bph <addr>[, r|w|x[, size]]  bpm <addr>[, 0, r|w|x]  bpd/bpe  SetBreakpointCondition\n"
    "  bp kernel32.CreateFileW    run until a symbol is hit\n"
    "  rax=1234   set register      asm <addr>, \"nop\"   assemble     cmt <addr>, \"text\"   comment\n"
    "  findall <addr>, \"E8 ?? ?? ?? ??\"   strref <addr>   findasm \"call rax\"   modcallfind <addr>  -> then .refs\n"
    "  Full reference: https://help.x64dbg.com/en/latest/commands/\n";

using Handler = std::function<JValue(const Args &)>;

static JValue dispatchBuiltin(const Args & a)
{
    const auto & name = a.v[0];
    bool human = gMode == OutputMode::Text;
    if(name == ".help" || name == ".h" || name == ".?")
    {
        if(human)
        {
            writeOut(kHelp);
            return JValue();
        }
        return JValue(kHelp);
    }
    if(name == ".state")
        return cmdState(a);
    if(name == ".wait")
        return cmdWait(a);
    if(name == ".timeout")
    {
        if(a.v.size() > 1)
            gDefaultTimeout = toInt(a.get(1), 10000);
        auto o = JValue::object();
        o.set("timeout_ms", gDefaultTimeout.load());
        return o;
    }
    if(name == ".x")
    {
        if(a.v.size() < 3)
            throw std::runtime_error("usage: .x <timeout_ms> <command>");
        return JValue(); // handled by caller (needs raw text)
    }
    if(name == ".regs" || name == ".r")
        return cmdRegs(a);
    if(name == ".eval" || name == ".e" || name == ".?")
        return cmdEval(a);
    if(name == ".disasm" || name == ".u" || name == ".d")
        return cmdDisasm(a);
    if(name == ".mem" || name == ".db")
        return cmdMem(a, human);
    if(name == ".write")
        return cmdWrite(a);
    if(name == ".stack" || name == ".k")
        return cmdStack(a);
    if(name == ".callstack" || name == ".cs")
        return cmdCallstack(a);
    if(name == ".info")
        return cmdInfo(a);
    if(name == ".modules" || name == ".lm")
        return cmdModules(a);
    if(name == ".memmap")
        return cmdMemmap(a);
    if(name == ".threads")
        return cmdThreads(a);
    if(name == ".bps" || name == ".bl")
        return cmdBreakpoints(a);
    if(name == ".find")
        return cmdFind(a);
    if(name == ".refs")
        return cmdRefs(a);
    if(name == ".log")
        return JValue(); // log is attached to every response anyway
    if(name == ".version")
    {
        auto o = JValue::object();
        o.set("arch", ARCH_NAME);
        o.set("protocol", CONSOLE_PROTOCOL_VERSION);
        o.set("pid", (unsigned long long)GetCurrentProcessId());
        return o;
    }
    throw std::runtime_error("unknown built-in '" + name + "' (try .help)");
}

static void requestShutdown()
{
    if(shutdownRequested.exchange(true))
        return;
    queue.enqueue([]()
    {
        return false;
    });
}

static void renderHuman(const JValue & result)
{
    if(result.type() == JValue::Type::Null)
        return;
    // Command results: show a compact status line instead of the full object.
    if(result.isObject() && result.get("command") && result.get("state"))
    {
        std::string line;
        auto success = result.get("success");
        if(success && success->text() == "false")
            line += "[command failed] ";
        if(result.get("resumed"))
        {
            line += "[" + result.get("state")->text() + "]";
            if(result.get("timed_out"))
                line += " (still running after timeout; use .wait or pause)";
            if(auto loc = result.get("location"))
            {
                if(auto cip = loc->get("cip"))
                    line += " " + cip->text();
                if(auto sym = loc->get("symbol"))
                    line += " <" + sym->text() + ">";
                if(auto ins = loc->get("instruction"))
                    line += " | " + ins->text();
            }
        }
        if(!line.empty())
            writeOut(line + "\n");
        return;
    }
    std::string out;
    // Hex dumps read better as plain lines
    if(result.isObject() && result.get("dump"))
    {
        for(auto & line : result.get("dump")->items())
            out += line.text() + "\n";
        writeOut(out);
        return;
    }
    JRender(result, out);
    writeOut(out);
}

static void processLine(std::string line)
{
    while(!line.empty() && (line.back() == '\r' || line.back() == '\n'))
        line.pop_back();

    // Optional request id: "#<id> <line>"
    JValue id;
    if(!line.empty() && line[0] == '#')
    {
        auto space = line.find(' ');
        std::string idText = line.substr(1, space == std::string::npos ? std::string::npos : space - 1);
        line = space == std::string::npos ? std::string() : line.substr(space + 1);
        char* end = nullptr;
        long long n = strtoll(idText.c_str(), &end, 10);
        if(end && *end == '\0' && !idText.empty())
            id = JValue(n);
        else
            id = JValue(idText);
    }

    size_t first = line.find_first_not_of(" \t");
    line = first == std::string::npos ? std::string() : line.substr(first);

    JValue result;
    std::string error;
    bool exitAfter = false;
    if(line.empty())
    {
        if(gMode == OutputMode::Text)
            return;
        result = JValue::object();
    }
    else if(line == "exit" || line == "quit" || line == ".exit" || line == ".quit" || line == ".q")
    {
        exitAfter = true;
        result = JValue("bye");
    }
    else
    {
        try
        {
            if(line[0] == '.')
            {
                auto args = tokenize(line);
                if(args.v[0] == ".init" || args.v[0] == ".open")
                {
                    // .init <path> [arguments...]  - start debugging with proper quoting
                    if(args.v.size() < 2)
                        throw std::runtime_error("usage: .init <path to exe> [arguments...]");
                    auto escape = [](std::string s)
                    {
                        std::string out;
                        for(char c : s)
                        {
                            if(c == '\\' || c == '"')
                                out.push_back('\\');
                            out.push_back(c);
                        }
                        return out;
                    };
                    auto path = args.v[1];
                    auto cwd = path.substr(0, path.find_last_of("\\/") == std::string::npos ? 0 : path.find_last_of("\\/"));
                    auto cmd = "init \"" + escape(path) + "\", \"" + escape(args.rest(2)) + "\", \"" + escape(cwd) + "\"";
                    // Process start-up (module loads, database) can take a while.
                    result = execCommand(cmd, (std::max)(gDefaultTimeout.load(), 60000));
                }
                else if(args.v[0] == ".x")
                {
                    if(args.v.size() < 3)
                        throw std::runtime_error("usage: .x <timeout_ms> <command>");
                    int timeout = toInt(args.get(1), gDefaultTimeout.load());
                    // command is everything after the timeout token (raw, quotes preserved)
                    auto pos = line.find(args.v[1], 2);
                    auto cmd = line.substr(pos + args.v[1].size());
                    cmd = cmd.substr(cmd.find_first_not_of(" \t"));
                    result = execCommand(cmd, timeout);
                }
                else
                    result = dispatchBuiltin(args);
            }
            else
            {
                result = execCommand(line, gDefaultTimeout.load());
            }
        }
        catch(const std::exception & e)
        {
            error = e.what();
        }
    }

    if(gMode == OutputMode::Json)
    {
        auto response = JValue::object();
        response.set("type", "response");
        response.set("id", id);
        response.set("ok", error.empty());
        if(error.empty())
            response.set("result", result);
        else
            response.set("error", error);
        response.set("state", stateName());
        response.set("log", drainLog());
        writeJson(response);
    }
    else
    {
        if(!error.empty())
            writeOut("error: " + error + "\n");
        else if(!exitAfter)
            renderHuman(result);
    }

    if(exitAfter)
        requestShutdown();
}

// ---------------------------------------------------------------------------
// Console control
// ---------------------------------------------------------------------------

static BOOL WINAPI consoleCtrlHandler(DWORD ctrlType)
{
    switch(ctrlType)
    {
    case CTRL_C_EVENT:
        // Ctrl+C pauses the debuggee (like the GUI pause button)
        ctrlCPressed = true;
        if(DbgIsDebugging() && DbgIsRunning())
            DbgCmdExec("pause");
        else if(gMode == OutputMode::Text)
            writeOut("\n(Ctrl+C pauses a running debuggee; type 'exit' to quit)\n");
        return TRUE;
    case CTRL_BREAK_EVENT:
    case CTRL_CLOSE_EVENT:
    case CTRL_LOGOFF_EVENT:
    case CTRL_SHUTDOWN_EVENT:
        requestShutdown();
        if(auto handle = commandThreadHandle.load())
            CancelSynchronousIo(handle);
        return TRUE;
    default:
        return FALSE;
    }
}

// ---------------------------------------------------------------------------
// GUI interface implementation (called by the bridge)
// ---------------------------------------------------------------------------

extern "C" __declspec(dllexport) int _gui_guiinit(int argc, char* argv[])
{
    const char* errormsg = DbgInitBlocking();
    if(errormsg)
    {
        if(gMode == OutputMode::Json)
        {
            auto fatal = JValue::object();
            fatal.set("type", "fatal");
            fatal.set("error", errormsg);
            fatal.set("log", drainLog());
            writeJson(fatal);
        }
        else
            writeOut(std::string(errormsg) + "\n");
        return 1;
    }
    SetConsoleCtrlHandler(consoleCtrlHandler, TRUE);

    if(gMode == OutputMode::Json)
    {
        auto ready = JValue::object();
        ready.set("type", "ready");
        ready.set("arch", ARCH_NAME);
        ready.set("protocol", CONSOLE_PROTOCOL_VERSION);
        ready.set("pid", (unsigned long long)GetCurrentProcessId());
        ready.set("log", drainLog());
        writeJson(ready);
    }
    else
    {
        writeOut("\nx64dbg-console (" ARCH_NAME ") ready. Type .help for help, 'exit' to quit.\n");
    }

    std::thread commandThread([]()
    {
        while(!shutdownRequested.load())
        {
            if(gMode == OutputMode::Text && gInteractive)
                writeOut("x64dbg> ");
            std::string line;
            if(!std::getline(std::cin, line))
            {
                if(gInteractive && ctrlCPressed.exchange(false) && !shutdownRequested.load())
                {
                    std::cin.clear();
                    continue;
                }
                requestShutdown();
                break;
            }
            ctrlCPressed = false;
            processLine(line);
        }
    });
    commandThreadHandle = (HANDLE)commandThread.native_handle();

    while(true)
    {
        std::function<bool()> job;
        queue.wait_dequeue(job);
        if(!job())
        {
            DbgExit();
            dbgStopped = true;
            if(auto handle = commandThreadHandle.load())
                CancelSynchronousIo(handle);
            break;
        }
    }
    // The command thread may be blocked in a console read; don't wait for it forever.
    if(commandThread.joinable())
    {
        if(WaitForSingleObject(commandThreadHandle.load(), 2000) == WAIT_OBJECT_0)
            commandThread.join();
        else
            commandThread.detach();
    }
    commandThreadHandle = nullptr;
    stopRedirectLog();
    SetConsoleCtrlHandler(consoleCtrlHandler, FALSE);
    if(gMode == OutputMode::Json)
    {
        auto bye = JValue::object();
        bye.set("type", "exit");
        writeJson(bye);
    }
    return 0;
}

extern "C" __declspec(dllexport) void* _gui_sendmessage(GUIMSG type, void* param1, void* param2)
{
    if(dbgStopped) // no more messages once the debugger stopped
        return nullptr;

    switch(type)
    {
    case GUI_UPDATE_WINDOW_TITLE:
        if(gInteractive && param1)
            SetConsoleTitleW(Utf8ToUtf16((const char*)param1).c_str());
        break;

    case GUI_GET_WINDOW_HANDLE:
        return GetConsoleWindow();

    case GUI_CLOSE_APPLICATION:
        requestShutdown();
        if(auto handle = commandThreadHandle.load())
            CancelSynchronousIo(handle);
        break;

    case GUI_SYMBOL_LOG_ADD:
        // Symbol loading chatter is only interesting to humans.
        if(param1 && gMode == OutputMode::Text && getenv("X64DBG_CONSOLE_SYMBOL_LOG"))
            logMessage((std::string("[SYMBOL] ") + (const char*)param1).c_str());
        break;

    case GUI_ADD_MSG_TO_LOG_HTML:
    case GUI_ADD_MSG_TO_LOG:
        logMessage((const char*)param1);
        break;

    case GUI_REDIRECT_LOG:
        startRedirectLog((const char*)param1);
        break;

    case GUI_STOP_REDIRECT_LOG:
        stopRedirectLog();
        break;

    case GUI_SET_DEBUG_STATE:
    {
        {
            std::lock_guard<std::mutex> lock(gStateMutex);
            gState = (int)(duint)param1;
            gStateSeq++;
        }
        gStateCv.notify_all();
    }
    break;

    case GUI_SCRIPT_ERROR:
        if(param2)
            logMessage((std::string("[script error] line ") + std::to_string((int)(duint)param1) + ": " + (const char*)param2 + "\n").c_str());
        break;

    case GUI_SCRIPT_MESSAGE:
        if(param1)
            logMessage((std::string("[script] ") + (const char*)param1 + "\n").c_str());
        break;

    case GUI_SCRIPT_MSGYN:
        if(param1)
            logMessage((std::string("[script question, answered yes] ") + (const char*)param1 + "\n").c_str());
        return (void*)1;

    case GUI_REGISTER_SCRIPT_LANG:
    {
        SCRIPTTYPEINFO* info = (SCRIPTTYPEINFO*)param1;
        info->id = (int)scriptInfo.size();
        scriptInfo.push_back(*info);
    }
    break;

    case GUI_DUMP_AT:
        guistate.dump = (duint)param1;
        break;

    case GUI_DISASSEMBLE_AT:
        guistate.disasm = (duint)param1;
        guistate.cip = (duint)param2;
        break;

    case GUI_STACK_DUMP_AT:
        guistate.stack = (duint)param1;
        guistate.csp = (duint)param2;
        break;

    case GUI_SET_GLOBAL_NOTES:
        if(param1)
            guistate.globalNotes = (const char*)param1;
        break;

    case GUI_SET_DEBUGGEE_NOTES:
        if(param1)
            guistate.debuggeeNotes = (const char*)param1;
        break;

    case GUI_GET_GLOBAL_NOTES:
    case GUI_GET_DEBUGGEE_NOTES:
    {
        const auto & notes = type == GUI_GET_GLOBAL_NOTES ? guistate.globalNotes : guistate.debuggeeNotes;
        char* result = nullptr;
        if(!notes.empty())
        {
            result = (char*)BridgeAlloc(notes.size() + 1);
            strcpy_s(result, notes.size() + 1, notes.c_str());
        }
        *(char**)param1 = result;
    }
    break;

    case GUI_SELECTION_GET:
    {
        int hWindow = (int)(duint)param1;
        SELECTIONDATA* selection = (SELECTIONDATA*)param2;
        if(!DbgIsDebugging())
            return (void*)false;
        duint p = 0;
        switch(hWindow)
        {
        case GUI_DISASSEMBLY:
            p = guistate.disasm;
            break;
        case GUI_DUMP:
            p = guistate.dump;
            break;
        case GUI_STACK:
            p = guistate.stack;
            break;
        case GUI_GRAPH:
            p = guistate.graph;
            break;
        case GUI_MEMMAP:
            p = guistate.memmap;
            break;
        case GUI_SYMMOD:
            p = guistate.symmod;
            break;
        default:
            return (void*)false;
        }
        selection->start = selection->end = p;
        return (void*)true;
    }

    case GUI_SELECTION_SET:
    {
        int hWindow = (int)(duint)param1;
        const SELECTIONDATA* selection = (const SELECTIONDATA*)param2;
        if(!DbgIsDebugging())
            return (void*)false;
        switch(hWindow)
        {
        case GUI_DISASSEMBLY:
            guistate.disasm = selection->start;
            break;
        case GUI_DUMP:
            guistate.dump = selection->start;
            break;
        case GUI_STACK:
            guistate.stack = selection->start;
            break;
        case GUI_GRAPH:
            guistate.graph = selection->start;
            break;
        case GUI_MEMMAP:
            guistate.memmap = selection->start;
            break;
        case GUI_SYMMOD:
            guistate.symmod = selection->start;
            break;
        default:
            return (void*)false;
        }
        return (void*)true;
    }

    // Reference view: keep the table so .refs can return it.
    case GUI_REF_INITIALIZE:
    {
        std::lock_guard<std::mutex> lock(gRefMutex);
        gRef.name = param1 ? (const char*)param1 : "";
        gRef.columns.clear();
        gRef.rows.clear();
        gRef.generation++;
    }
    break;

    case GUI_REF_ADDCOLUMN:
    {
        std::lock_guard<std::mutex> lock(gRefMutex);
        gRef.columns.push_back(param2 ? (const char*)param2 : "");
    }
    break;

    case GUI_REF_DELETEALLCOLUMNS:
    {
        std::lock_guard<std::mutex> lock(gRefMutex);
        gRef.columns.clear();
        gRef.rows.clear();
    }
    break;

    case GUI_REF_SETROWCOUNT:
    {
        std::lock_guard<std::mutex> lock(gRefMutex);
        int rows = (int)(duint)param1;
        gRef.rows.resize(rows < 0 ? 0 : rows);
    }
    break;

    case GUI_REF_GETROWCOUNT:
    case GUI_REF_SEARCH_GETROWCOUNT:
    {
        std::lock_guard<std::mutex> lock(gRefMutex);
        return (void*)(duint)gRef.rows.size();
    }

    case GUI_REF_SETCELLCONTENT:
    {
        auto info = (CELLINFO*)param1;
        if(info && info->row >= 0 && info->col >= 0)
        {
            std::lock_guard<std::mutex> lock(gRefMutex);
            if((size_t)info->row >= gRef.rows.size())
                gRef.rows.resize(info->row + 1);
            auto & row = gRef.rows[info->row];
            if((size_t)info->col >= row.size())
                row.resize(info->col + 1);
            row[info->col] = info->str ? info->str : "";
        }
    }
    break;

    case GUI_REF_GETCELLCONTENT:
    case GUI_REF_SEARCH_GETCELLCONTENT:
    {
        std::string content;
        {
            std::lock_guard<std::mutex> lock(gRefMutex);
            size_t row = (size_t)(duint)param1, col = (size_t)(duint)param2;
            if(row < gRef.rows.size() && col < gRef.rows[row].size())
                content = gRef.rows[row][col];
        }
        auto data = (char*)BridgeAlloc(content.size() + 1);
        memcpy(data, content.c_str(), content.size() + 1);
        return data;
    }

    case GUI_EXECUTE_ON_GUI_THREAD:
    {
        if(GetCurrentThreadId() == dwGuiThreadId)
            ((GUICALLBACKEX)param1)(param2);
        else
        {
            queue.enqueue([param1, param2]()
            {
                ((GUICALLBACKEX)param1)(param2);
                return true;
            });
        }
    }
    break;

    default:
        // Everything else is view refresh / dialog plumbing with no console equivalent.
        break;
    }
    return nullptr;
}

extern "C" __declspec(dllexport) const char* _gui_translate_text(const char* source)
{
    return source;
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

static void selectMode()
{
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    DWORD consoleMode = 0;
    gInteractive = hIn != INVALID_HANDLE_VALUE && GetFileType(hIn) == FILE_TYPE_CHAR && GetConsoleMode(hIn, &consoleMode);
    gMode = gInteractive ? OutputMode::Text : OutputMode::Json;

    char env[32] = "";
    size_t len = 0;
    if(getenv_s(&len, env, "X64DBG_CONSOLE_MODE") == 0 && len)
    {
        if(_stricmp(env, "json") == 0)
            gMode = OutputMode::Json;
        else if(_stricmp(env, "text") == 0)
            gMode = OutputMode::Text;
    }

    if(gMode == OutputMode::Json)
    {
        // Keep the protocol stream clean: give it a private copy of stdout
        // and route everything else that writes to stdout into stderr.
        _setmode(_fileno(stdout), _O_BINARY);
        int fd = _dup(_fileno(stdout));
        gOut = _fdopen(fd, "wb");
        _dup2(_fileno(stderr), _fileno(stdout));
        SetStdHandle(STD_OUTPUT_HANDLE, GetStdHandle(STD_ERROR_HANDLE));
        setvbuf(gOut, nullptr, _IOFBF, 1 << 16);
    }
    else
    {
        SetConsoleOutputCP(CP_UTF8);
        SetConsoleCP(CP_UTF8);
        gOut = stdout;
    }
    setvbuf(stdout, nullptr, _IONBF, 0);
    setvbuf(stderr, nullptr, _IONBF, 0);
}

int main(int argc, char* argv[])
{
    SetErrorMode(SEM_FAILCRITICALERRORS);
    dwGuiThreadId = GetCurrentThreadId();
    selectMode();

    auto hMainModule = GetModuleHandleW(nullptr);
    const auto startupOptions = ParseHostStartupOptions();

    std::wstring userDirectory;
    if(!startupOptions.userDirectory.empty())
        userDirectory = startupOptions.userDirectory;
    else
    {
        wchar_t szUserDirectory[MAX_PATH] = L"";
        GetModuleFileNameW(hMainModule, szUserDirectory, _countof(szUserDirectory));
        auto period = wcsrchr(szUserDirectory, L'.');
        if(period == nullptr)
        {
            fputs("Error getting module directory!\n", stderr);
            return EXIT_FAILURE;
        }
        *period = L'\0';
        CreateDirectoryW(szUserDirectory, nullptr);
        userDirectory = szUserDirectory;
    }

    BRIDGE_CONFIG config = {};
    config.hGuiModule = hMainModule;
    config.szUserDirectory = userDirectory.c_str();
    const wchar_t* errormsg = BridgeInit(&config);
    if(errormsg != nullptr)
    {
        fwprintf(stderr, L"BridgeInit failed: %s\n", errormsg);
        return EXIT_FAILURE;
    }
    errormsg = BridgeStart();
    if(errormsg != nullptr)
    {
        fwprintf(stderr, L"BridgeStart failed: %s\n", errormsg);
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
