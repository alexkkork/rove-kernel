// Rove Windows executor DLL: resume-hook capture + loopback command channel + full env surface.
// Built with ROVE_HAVE_LUAU and linked against the bundled Luau (VM+Compiler+Ast) static libs, so
// loadstring/compile and the whole RoveEnv function surface are live.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include "win_exec.hpp"
#include "win_encode.hpp"
#include "win_env.hpp"
#include "win_server.hpp"
#include "platform_windows.inl"
#include <string>

struct lua_State;

// Stage beacon: the injector reads this back via ReadProcessMemory to see how far we got, with NO
// dependency on file I/O or the socket. 1=DllMain 2=host-ok 3=worker 4=hook-done(+100 if failed)
// 5=gameL captured 6=server starting.
extern "C" __declspec(dllexport) volatile unsigned g_roveStage = 0;

// Exported so the KERNEL driver (v11) can install the lua_resume detour (usermode can't — Byfron's ACG
// blocks executable allocation/protection, err 1655). Their post-reloc VALUES are absolute addresses:
//   g_pLuaResumeHook  -> address of our detour body (driver patches lua_resume head to jmp here)
//   g_pOrigLuaResume  -> address of the g_origLuaResume slot (driver stores the trampoline there so the
//                        detour chains back to the real lua_resume).
extern "C" __declspec(dllexport) void*  g_pLuaResumeHook = reinterpret_cast<void*>(&RoveExec::LuaResumeHook);
extern "C" __declspec(dllexport) void** g_pOrigLuaResume = reinterpret_cast<void**>(&RoveExec::g_origLuaResume);

// Milestone one-shot: a hardcoded print, compiled+signed on the APC thread in DllMain, then scheduled
// by the resume hook on the engine's own scheduler thread. Distinctive marker so we can grep the log.
static const char* kPrintScript = "print('ROVE_ONLINE_c1f9d027')";

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH) {
        // We run on a real, already-running Roblox thread (kernel APC), and the v9/v10 bootstrap ran
        // LdrpHandleTlsData for our stomped module first, so THIS thread is TLS-correct: CRT / STL /
        // Luau-compile are safe here. We deliberately do NOT CreateThread — Byfron neutralizes any new
        // thread whose start address lands in our stomped region (proven: diag stalled at stage 2 even
        // TLS-free). Instead we install the lua_resume detour and let the engine's OWN scheduler thread
        // (existing + Hyperion-validated) drive compilation output + execution.
        g_roveStage = 1;
        RoveExec::g_stage = &g_roveStage;                                   // hook raises 5 (gameL) / 6 (exec)
#ifdef ROVE_DIAG_NOOP
        g_roveStage = 2;   // DIAG: skip CompileAndSign — isolate APC/bootstrap crash from payload work
#else
        RoveExec::g_autoExecBlob = RoveEncode::CompileAndSign(kPrintScript); // compile+remap+sign (TLS-ok here)
        g_roveStage = RoveExec::g_autoExecBlob.empty() ? 102 : 2;           // 2 = signed bytecode ready
        // CODE-PATCH-FREE exec. Byfron integrity-kills ANY code modification (module stomp AND engine
        // patch), so NO lua_resume hook and NO engine patch. Instead: scan Roblox's OWN heap for a
        // DataModel-bearing lua_State, then run the print right here on this APC thread — inside the
        // stomp's ~8s integrity window. The exec is a few engine calls (ms), so the print lands and
        // flushes to the log before Byfron's periodic scan detects the stomped module and kills us.
        if (!RoveExec::g_autoExecBlob.empty()) {
            void* gl = RoveExec::FindGameThread();
            g_roveStage = gl ? 3 : 103;                                      // 3 = VM found, 103 = not found
            if (gl) {
                RoveExec::g_gameL = gl;
                if (RoveExec::ExecuteDirect(gl, RoveExec::g_autoExecBlob))    // lua_newthread+elevate+load+resume
                    g_roveStage = 9;                                         // 9 = print executed
            }
        }
#endif
    }
    return TRUE;
}
