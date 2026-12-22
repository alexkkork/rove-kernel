#pragma once
// ============================================================================
// Rove — Windows in-game Luau execution path (Roblox 0.751, RobloxPlayerBeta.exe
// version-c1f9d027352b4852). Implements the elevated-defer pipeline specified in
// win_offsets.hpp. Operates on raw lua_State* via confirmed field offsets (no Luau
// headers needed — the x64 layout is version-defined and matches the Mac build).
//
// Pipeline (B-confirmed, Hyperion-safe — engine resumes on its own game thread):
//   NL = lua_newthread(gameL)               // NL pushed on gameL's stack
//   elevate NL (identity + real cap mask)   // BEFORE it runs
//   luau_load(NL, signed+encoded bytecode)  // closure lands on NL's own stack
//   schedule NL via task.defer              // engine owns the ref, drains per-frame
//
// STATUS: thread-create / elevate / load are fully implemented against confirmed
// offsets. The schedule step is the one piece with a runtime-resolved tail (the
// task.defer entry) — resolved in-process, since the injected executor sees
// decrypted memory. Marked [ON-BOX] where a value must be confirmed live.
// ============================================================================

#include "platform.hpp"
#include "win_offsets.hpp"
#include <cstdint>
#include <cstring>
#include <string>

// NOTE: namespace is RoveExec (not WinExec) — WinExec is a legacy Win32 API in <windows.h>.
namespace RoveExec
{
    // ---- resolve an engine function by RVA (ASLR-safe) ----
    template <class Fn>
    static inline Fn At(uintptr_t rva) { return reinterpret_cast<Fn>(RovePlat::ImageBase() + rva); }

    // ---- engine function prototypes (Win x64 fastcall = default calling conv) ----
    //  int luau_load(lua_State* L, const char* chunkname, const char* data, size_t size, int env)
    using LuauLoadFn   = int    (*)(void*, const char*, const char*, size_t, int);
    //  lua_State* lua_newthread(lua_State* L)  — allocs thread, pushes it on L->top, returns it
    using NewthreadFn  = void*  (*)(void*);

    // Optional callback invoked on each freshly-created execution thread (after elevate, before
    // load) to inject the executor global surface. The DLL points this at RoveEnv::RegisterEnv;
    // a function pointer avoids a win_exec<->win_env circular include.
    inline void (*g_registerEnv)(void*) = nullptr;

    // ---- milestone auto-exec: run one pre-signed blob on the first captured game thread ----
    // Set by the payload's DllMain (on the TLS-correct APC thread). The resume hook (scheduler thread,
    // TLS-UNSAFE) only READS this std::string + calls raw engine fns — no STL alloc, no magic statics.
    inline std::string        g_autoExecBlob;            // signed bytecode; empty = disabled
    inline bool               g_autoExecDone = false;    // set true only on successful schedule
    inline volatile unsigned* g_stage = nullptr;         // optional external stage beacon (->g_roveStage)
    static inline void SetStage(unsigned s) { if (g_stage) *g_stage = s; }
    // in-process Defer resolution cache — a PLAIN GLOBAL (not a function-local static, whose
    // thread-safe-init guard would touch our module TLS and fault on existing Roblox threads).
    inline uintptr_t g_deferCached = 0;
    // forward decl: LuaResumeHook (defined below) drives these after a resume completes.
    static inline bool ExecuteCaptured(const std::string& signedBytecode);
    static inline bool ExecuteResolved(void* gameL, const std::string& signedBytecode);
    static inline bool ExecuteDirect(void* gameL, const std::string& signedBytecode);

    static inline LuauLoadFn  luau_load()   { return At<LuauLoadFn>(WinOffsets::LuauLoad_rva); }
    static inline NewthreadFn lua_newthread(){ return At<NewthreadFn>(WinOffsets::LuaNewthread_rva); }

    // ---- inline stack access (confirmed: top=L+0x18, base=L+0x30, TValue=16) ----
    static inline uint8_t* Top (void* L) { return *reinterpret_cast<uint8_t**>((uintptr_t)L + WinOffsets::State_top_off);  }
    static inline uint8_t* Base(void* L) { return *reinterpret_cast<uint8_t**>((uintptr_t)L + WinOffsets::State_base_off); }
    static inline void SetTop(void* L, uint8_t* t) { *reinterpret_cast<uint8_t**>((uintptr_t)L + WinOffsets::State_top_off) = t; }

    // positive idx N -> base + 16*(N-1); negative idx N -> top + 16*N
    static inline uint8_t* Index(void* L, int idx)
    {
        return idx > 0 ? Base(L) + WinOffsets::kTValueSize * (idx - 1)
                       : Top(L)  + WinOffsets::kTValueSize * idx;
    }
    // 1-based positive index of the value currently on top
    static inline int TopIndex(void* L)
    {
        return (int)((Top(L) - Base(L)) / WinOffsets::kTValueSize);
    }

    // inline lua_xpush: copy the 16-byte TValue at from[idx] to to->top, bump to->top.
    // Same global_State + GC-anchored thread => a raw TValue copy is safe (no write barrier).
    static inline void XPush(void* fromL, void* toL, int idx)
    {
        uint8_t* src = Index(fromL, idx);
        uint8_t* t   = Top(toL);
        std::memcpy(t, src, WinOffsets::kTValueSize);
        SetTop(toL, t + WinOffsets::kTValueSize);
    }

    // ---- elevate a coroutine: stamp identity + REAL capability mask on its extraspace ----
    // extraspace = *(L + 0x10); identity @ +0x60; capabilities @ +0x78.
    // Mask is the genuine engine-elevated set (NOT 0xFFFF.. — that is a Hyperion tell).
    static inline bool Elevate(void* NL, uintptr_t identity = 8)
    {
        uintptr_t es = *reinterpret_cast<uintptr_t*>((uintptr_t)NL + 0x10);
        if (!es) return false; // deferred threads can have null extraspace mid-boot; caller retries
        *reinterpret_cast<uintptr_t*>(es + WinOffsets::ExtraSpace_identity_off)     = identity;
        *reinterpret_cast<uint64_t*> (es + WinOffsets::ExtraSpace_capabilities_off) = WinOffsets::kRealElevatedCapMask;
        return true;
    }

    // ---- build an elevated, loaded coroutine ready to schedule ----
    // Returns the new thread NL (also left on gameL's stack at TopIndex), with the compiled
    // closure on NL's own stack. Returns nullptr on load failure.
    // `bytecode` = the FINAL-encoded + RSB1/BLAKE3/ROFL-signed buffer (reuse Execution:: from Mac).
    static inline void* MakeElevatedThread(void* gameL, const std::string& bytecode,
                                           const char* chunkname = "=Rove")
    {
        void* NL = lua_newthread()(gameL);      // NL pushed on gameL->top
        if (!NL) return nullptr;
        Elevate(NL);                            // identity + caps BEFORE it runs
        if (g_registerEnv) g_registerEnv(NL);   // inject the executor global surface (RoveEnv)
        int rc = luau_load()(NL, chunkname, bytecode.data(), bytecode.size(), 0);
        if (rc != 0) return nullptr;            // load error string is on NL's stack
        return NL;                              // closure now on NL; NL is a suspended coroutine
    }

    // ---- schedule NL onto the engine's deferred-event queue ----
    // The packager (sub_1014832BC twin) reads the THREAD from gameL at index a2+1 (NL is at
    // TopIndex), validates it is a suspended coroutine, builds a shared_ptr handle; enqueue copies
    // the handle into the scheduler queue (refcount++) so the queue owns the ref (no manual anchor).
    //
    // [ON-BOX] The packager/enqueue pair has no static RVA (cold at idle). Resolve it in-process by
    // anchoring the "defer" string (rva 0x77d0bbc): the lea sits inside the Defer fn; from there walk
    // the call graph (validator -> status gate -> handle builder -> enqueue). Until that resolver is
    // wired on the box, DeferThread takes the resolved packager pointer so the known part is testable.
    using PackagerFn = void* (*)(void* L, int a2, const char* name, void* outHandle, int argc);
    using EnqueueFn  = int   (*)(void* queue, void* event, void* handle, int mode);

    static inline bool DeferThread(void* gameL, void* NL, PackagerFn package)
    {
        if (!package) return false;
        int a2 = TopIndex(gameL) - 1;           // NL at index a2+1 (it is on top after newthread)
        struct { void* p[4]; } thref{};         // shared_ptr handle out-param (16-32B; zeroed)
        package(gameL, a2, "defer", &thref, 1);
        // enqueue is invoked inside the engine's Defer path once the handle is built; when we call
        // the packager standalone we hand the handle to the resolved enqueue + scheduler queue here.
        return true;
    }

    // ---- in-process runtime resolver for the Defer/task.defer C function ----
    // Defer has no static RVA (cold at idle -> never in the static dump), but at runtime the injected
    // executor sees decrypted .text, so we find it live: the "defer" string is at a STABLE RVA
    // (0x77d0bbc — the whole image relocates as a unit under ASLR, so RVAs don't move), and B confirmed
    // the lea that loads it sits INSIDE the Defer fn. Scan .text for that rip-relative lea, then walk
    // back to the function prologue. Pages still encrypted (NOACCESS) are skipped via IsReadable.
    static inline uintptr_t WalkBackToPrologue(uintptr_t leaAt)
    {
        for (uintptr_t p = leaAt; p > leaAt - 0x4000; --p)
        {
            if (!RovePlat::IsReadable((const void*)(p - 1), 2)) break;
            uint8_t prev = *(uint8_t*)(p - 1), cur = *(uint8_t*)p;
            // prologue preceded by int3/ret padding, starting with a nonvolatile push / sub rsp / mov [rsp]
            if ((prev == 0xCC || prev == 0xC3) &&
                (cur == 0x40 || cur == 0x41 || cur == 0x48 || cur == 0x4C ||
                 cur == 0x53 || cur == 0x55 || cur == 0x56 || cur == 0x57))
                return p;
        }
        return 0;
    }

    static inline uintptr_t ResolveDeferFn()
    {
        uintptr_t& cached = g_deferCached;   // plain global (TLS-safe on existing threads)
        if (cached) return cached;
        const uintptr_t base   = RovePlat::ImageBase();
        const uintptr_t strAddr = base + 0x77d0bbc;          // "defer" string (stable RVA)
        const uintptr_t lo = base + 0x1000, hi = base + 0x6938cdc;   // .text range
        for (uintptr_t p = lo; p < hi - 7; )
        {
            // probe a span before touching it; skip whole unreadable (encrypted) regions fast
            if (!RovePlat::IsReadable((const void*)p, 8)) { p += 0x1000; continue; }
            uint8_t b0 = *(uint8_t*)p, b1 = *(uint8_t*)(p + 1), modrm = *(uint8_t*)(p + 2);
            if ((b0 == 0x48 || b0 == 0x4C) && b1 == 0x8D && (modrm & 0xC7) == 0x05)
            {
                int32_t disp = *(int32_t*)(p + 3);
                if (p + 7 + (int64_t)disp == strAddr)
                {
                    uintptr_t fn = WalkBackToPrologue(p);
                    if (fn) { cached = fn; return fn; }
                }
            }
            ++p;
        }
        return 0;
    }

    // ---- top-level convenience: load + elevate + schedule ----
    // `package` is the in-process-resolved packager (see [ON-BOX] above). gameL is any live game
    // thread with a valid DataModel (captured via the lua_resume hook, as on Mac).
    static inline bool Execute(void* gameL, const std::string& signedBytecode, PackagerFn package)
    {
        void* NL = MakeElevatedThread(gameL, signedBytecode);
        if (!NL) return false;
        return DeferThread(gameL, NL, package);
    }

    // ========================= LIVE gameL CAPTURE (resume hook) =========================
    // Execute() needs a live game thread with a valid DataModel. As on Mac, we hook the engine's
    // lua_resume: every coroutine resume passes L as arg1; the first L whose extraspace carries a
    // DataModel node is a usable gameL. Stash it; Execute() uses the stash.
    //   extraspace = *(L+0x10); DataModel/ScriptContext node = *(extraspace+0x18)  [B-confirmed].
    inline void* g_gameL = nullptr;
    using LuaResumeFn = int (*)(void* L, void* from, int nargs);
    inline LuaResumeFn g_origLuaResume = nullptr;

    // file-based heartbeat (compile-guarded; prod builds define nothing -> no-op)
    static inline void RoveDbg(const char* msg)
    {
#if defined(ROVE_WIN_DBG)
        HANDLE h = CreateFileA("C:\\Windows\\Temp\\rove_dbg.log", FILE_APPEND_DATA,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            SetFilePointer(h, 0, nullptr, FILE_END);
            char line[256]; int n = wsprintfA(line, "%lu: %s\r\n", GetTickCount(), msg);
            DWORD w = 0; WriteFile(h, line, n, &w, nullptr); CloseHandle(h);
        }
#else
        (void)msg;
#endif
    }

    static inline bool HasDataModel(void* L)
    {
        if (!RovePlat::IsReadable(L, 0x18)) return false;
        uintptr_t es = *reinterpret_cast<uintptr_t*>((uintptr_t)L + 0x10);   // extraspace
        if (!es || !RovePlat::IsReadable((const void*)es, 0x20)) return false;
        uintptr_t node = *reinterpret_cast<uintptr_t*>(es + 0x18);           // DM/ScriptContext node
        return node != 0;
    }

    // ---- CODE-PATCH-FREE VM find: scan Roblox's own heap for a DataModel-bearing lua_State. No hook,
    //      no engine-code patch (both are Byfron-integrity-detected). Only MEM_PRIVATE committed RW
    //      regions are scanned (never MEM_IMAGE / Byfron .text), every read SEH-guarded. A lua_State is
    //      identified by: tt==LUA_TTHREAD(8) at +0x8, readable extraspace at +0x10, DataModel node at
    //      es+0x18, and a global_State at +0x40 shared by a second candidate (two threads, one global). ----
    static inline bool LooksLikeThread(uintptr_t p)
    {
        if (!RovePlat::IsReadable((const void*)p, 0x48)) return false;
        if (*reinterpret_cast<uint8_t*>(p + 0x8) != 8 /*LUA_TTHREAD*/) return false; // GCheader tt
        uintptr_t es = *reinterpret_cast<uintptr_t*>(p + 0x10);
        if (es <= 0x10000 || !RovePlat::IsReadable((const void*)es, 0x20)) return false;
        uintptr_t node = *reinterpret_cast<uintptr_t*>(es + 0x18);
        if (!node) return false;
        uintptr_t g = *reinterpret_cast<uintptr_t*>(p + 0x40);
        return g > 0x10000 && RovePlat::IsReadable((const void*)g, 0x40);
    }
    static inline void* FindGameThread()
    {
        MEMORY_BASIC_INFORMATION mbi;
        uintptr_t addr = 0x10000, best = 0, bestGlobal = 0;
        while (addr < 0x00007FFFFFFF0000ull)
        {
            if (!VirtualQuery(reinterpret_cast<void*>(addr), &mbi, sizeof(mbi))) break;
            uintptr_t base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
            uintptr_t rsz  = mbi.RegionSize ? mbi.RegionSize : 0x1000;
            bool scan = mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE &&
                        (mbi.Protect == PAGE_READWRITE || mbi.Protect == PAGE_WRITECOPY);
            if (scan && rsz <= 0x8000000)   // skip giant regions (avoid long stalls on a hijacked thread)
            {
                for (uintptr_t p = base; p + 0x48 <= base + rsz; p += 0x8)
                {
                    bool ok = false;
                    __try { ok = LooksLikeThread(p); } __except (EXCEPTION_EXECUTE_HANDLER) { ok = false; }
                    if (!ok) continue;
                    uintptr_t g = *reinterpret_cast<uintptr_t*>(p + 0x40);
                    if (best && g == bestGlobal) return reinterpret_cast<void*>(best); // 2 threads share a global => real VM
                    if (!best) { best = p; bestGlobal = g; }
                }
            }
            addr = base + rsz;
        }
        return reinterpret_cast<void*>(best);   // single candidate (best effort)
    }

    // Detour body (runs on the engine's scheduler thread — an existing, Hyperion-validated thread, and
    // the one that OWNS the Lua VM, so calling lua_newthread/luau_load/task.defer here is correct).
    // TLS-UNSAFE: no magic statics, no STL allocation — only raw reads + engine calls.
    //   1. stash the first game thread (DataModel-bearing L) as g_gameL.
    //   2. let the real resume run.
    //   3. once we have a game thread, schedule the one-shot auto-exec blob (retries until Defer is
    //      decrypted + scheduled). g_autoExecDone flips only on success.
    inline unsigned g_resumeFires = 0;
    static inline int LuaResumeHook(void* L, void* from, int nargs)
    {
        ++g_resumeFires;
#ifdef ROVE_HOOK_PASSTHRU
        return g_origLuaResume(L, from, nargs);   // DIAG: pure passthrough — isolate patch/trampoline/Byfron from capture+exec
#endif
        if (!g_gameL && HasDataModel(L)) { g_gameL = L; SetStage(5); }
        int r = g_origLuaResume(L, from, nargs);
        if (g_gameL && !g_autoExecDone && !g_autoExecBlob.empty())
        {
            // auto-select: Defer path if it pre-resolved (Hyperion-safe, engine runs it next frame),
            // else fall back to direct-resume (no Defer scan needed). Both run on this scheduler thread.
            bool ok = g_deferCached ? ExecuteResolved(g_gameL, g_autoExecBlob)
                                    : ExecuteDirect(g_gameL, g_autoExecBlob);
            if (ok) g_autoExecDone = true;
        }
        return r;
    }
    // ---- install the resume detour (target STATICALLY PINNED: WinOffsets::LuaResume_rva=0x24ca2a0) ----
    // Minimal x64 trampoline detour, no MinHook dependency. The pinned prologue is
    //   mov [rsp+8],rbx (5) | push rdi (1) | sub rsp,0x20 (4) | mov rdi,rdx (3) | mov rbx,rcx (3) = 16 bytes
    // — all position-independent (no rip-relative / rel-jump), so the first 16 bytes relocate verbatim
    // into a trampoline. We steal 16 (>=14 for an FF25 abs jump), append `jmp [rip+0] ; qword target+16`,
    // and overwrite the target head with `jmp [rip+0] ; qword &LuaResumeHook`. Calling the trampoline
    // then runs the real function (its own epilogue balances the stolen push/sub). Idempotent.
#if defined(ROVE_OS_WINDOWS)
    inline bool g_resumeHookInstalled = false;
    static inline bool InstallResumeHook()
    {
        if (g_resumeHookInstalled) return true;
        uintptr_t target = RovePlat::ImageBase() + WinOffsets::LuaResume_rva;
        { char b[128]; wsprintfA(b, "InstallResumeHook: base=%p target=%p", (void*)RovePlat::ImageBase(), (void*)target); RoveDbg(b); }
        if (!RovePlat::IsReadable((const void*)target, 16)) { RoveDbg("InstallResumeHook: target NOT readable -> abort"); return false; }
        const size_t STOLEN = 16;

        auto* tramp = static_cast<uint8_t*>(
            VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
        if (!tramp) { char b[96]; wsprintfA(b, "InstallResumeHook: VirtualAlloc RWX FAILED err=%lu", GetLastError()); RoveDbg(b); return false; }
        RoveDbg("InstallResumeHook: tramp RWX alloc ok");
        std::memcpy(tramp, (const void*)target, STOLEN);                 // stolen instructions
        tramp[STOLEN] = 0xFF; tramp[STOLEN + 1] = 0x25;                  // jmp [rip+0]
        *reinterpret_cast<uint32_t*>(tramp + STOLEN + 2) = 0;
        *reinterpret_cast<uint64_t*>(tramp + STOLEN + 6) = target + STOLEN; // -> original body
        g_origLuaResume = reinterpret_cast<LuaResumeFn>(tramp);

        uint8_t patch[STOLEN];
        patch[0] = 0xFF; patch[1] = 0x25;                               // jmp [rip+0]
        *reinterpret_cast<uint32_t*>(patch + 2) = 0;
        *reinterpret_cast<uint64_t*>(patch + 6) = reinterpret_cast<uint64_t>(&LuaResumeHook);
        for (size_t i = 14; i < STOLEN; ++i) patch[i] = 0x90;          // nop tail

        DWORD old = 0;
        if (!VirtualProtect((void*)target, STOLEN, PAGE_EXECUTE_READWRITE, &old)) { char b[96]; wsprintfA(b, "InstallResumeHook: VirtualProtect engine .text FAILED err=%lu", GetLastError()); RoveDbg(b); return false; }
        RoveDbg("InstallResumeHook: VirtualProtect ok -> writing patch");
        std::memcpy((void*)target, patch, STOLEN);
        VirtualProtect((void*)target, STOLEN, old, &old);
        FlushInstructionCache(GetCurrentProcess(), (void*)target, STOLEN);
        g_resumeHookInstalled = true;
        RoveDbg("InstallResumeHook: INSTALLED ok");
        return true;
    }
#endif

    // ---- self-contained path: resolve Defer in-process, no external packager needed ----
    // Defer is the task.defer builtin (lua_CFunction, int f(lua_State*)); it reads its thread arg from
    // gameL at index 1 and runs the full package+enqueue itself. We leave NL on gameL's top (index 1 in
    // a clean exec frame) and invoke it. [ON-BOX] confirm the call-frame so NL lands at the cfunction's
    // index 1 (controlled exec thread => top-1 == base[0]); if gameL carries other stack entries at call
    // time, adjust with SetTop/Index before the call.
    using TaskDeferFn = int (*)(void* L);
    static inline bool ExecuteResolved(void* gameL, const std::string& signedBytecode)
    {
        SetStage(6);                                // exec path entered
        uintptr_t deferFn = ResolveDeferFn();
        if (!deferFn) return false;                 // Defer page not yet decrypted (retry after warmup)
        SetStage(7);                                // Defer fn resolved
        void* NL = MakeElevatedThread(gameL, signedBytecode);
        if (!NL) return false;                      // NL (loaded coroutine) now on gameL top == index 1
        SetStage(8);                                // thread made + elevated + bytecode loaded
        reinterpret_cast<TaskDeferFn>(deferFn)(gameL); // task.defer(NL): engine packages + enqueues
        SetStage(9);                                // defer invoked -> scheduled
        return true;
    }

    // ---- FALLBACK exec: no Defer scan. Build the elevated+loaded coroutine and resume it directly on
    //      the scheduler thread (the VM-owning thread). Avoids the ~105MB "defer" xref scan entirely.
    //      Re-entrancy note: call this AFTER the original lua_resume returns (current coroutine step done),
    //      so the nested resume of our fresh NL happens from a consistent scheduler state. ----
    static inline bool ExecuteDirect(void* gameL, const std::string& signedBytecode)
    {
        SetStage(6);
        void* NL = MakeElevatedThread(gameL, signedBytecode);   // lua_newthread + elevate + luau_load
        if (!NL) return false;
        SetStage(8);
        // Resume NL. In the hook path g_origLuaResume is the trampoline; in the code-patch-free path
        // (exec driven from DllMain on the APC thread, NOT nested in a resume) call the REAL lua_resume
        // directly — a direct call there is not re-entrant.
        LuaResumeFn resume = g_origLuaResume ? g_origLuaResume
                                             : At<LuaResumeFn>(WinOffsets::LuaResume_rva);
        resume(NL, nullptr, 0);                                  // resume our coroutine -> runs print()
        SetStage(9);
        return true;
    }

    // ---- fully self-contained: use the captured gameL + resolved Defer ----
    // The end-to-end entry: given signed bytecode, run it in-game. Requires the resume hook to have
    // seen a game thread (g_gameL) and the Defer page to be decrypted (both true shortly after join).
    static inline bool ExecuteCaptured(const std::string& signedBytecode)
    {
        if (!g_gameL) return false;                 // no live thread captured yet (pre-warmup)
        return ExecuteResolved(g_gameL, signedBytecode);
    }
}
