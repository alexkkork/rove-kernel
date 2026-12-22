// Minimal Rove injector (probe 1: LoadLibrary). Usage: rove_inject.exe <dll-path> [process-name]
// Opens the target, writes the DLL path, CreateRemoteThread(LoadLibraryA). Reports each step so we
// can see exactly where/if Byfron intervenes.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <cstdio>
#include <cstring>

static DWORD findPid(const char* name){
  HANDLE s=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0); PROCESSENTRY32 pe{sizeof(pe)};
  DWORD best=0; SIZE_T bestWS=0;
  if(Process32First(s,&pe)) do{
    if(_stricmp(pe.szExeFile,name)==0){
      HANDLE h=OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ,FALSE,pe.th32ProcessID);
      SIZE_T ws=0; if(h){ PROCESS_MEMORY_COUNTERS pmc{}; if(GetProcessMemoryInfo(h,&pmc,sizeof(pmc))) ws=pmc.WorkingSetSize; CloseHandle(h); }
      if(ws>bestWS){ bestWS=ws; best=pe.th32ProcessID; }
    }
  }while(Process32Next(s,&pe));
  CloseHandle(s); return best;
}

int main(int argc, char** argv) {
    const char* dll = argc > 1 ? argv[1] : "C:\\rove_work\\inject\\rove_win.dll";
    const char* proc = argc > 2 ? argv[2] : "RobloxPlayerBeta.exe";
    char full[MAX_PATH]; GetFullPathNameA(dll, MAX_PATH, full, nullptr);
    printf("[inject] dll=%s\n", full);

    DWORD pid = findPid(proc);
    if (!pid) { printf("[inject] process %s not found\n", proc); return 2; }
    printf("[inject] %s pid=%lu\n", proc, pid);

    HANDLE h = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!h) { printf("[inject] OpenProcess FAILED err=%lu\n", GetLastError()); return 3; }
    printf("[inject] OpenProcess ok\n");

    size_t n = strlen(full) + 1;
    void* rptr = VirtualAllocEx(h, nullptr, n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!rptr) { printf("[inject] VirtualAllocEx FAILED err=%lu\n", GetLastError()); return 4; }
    if (!WriteProcessMemory(h, rptr, full, n, nullptr)) { printf("[inject] WPM FAILED err=%lu\n", GetLastError()); return 5; }
    printf("[inject] wrote path @ %p\n", rptr);

    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    auto pLL = (LPTHREAD_START_ROUTINE)GetProcAddress(k32, "LoadLibraryA");
    HANDLE t = CreateRemoteThread(h, nullptr, 0, pLL, rptr, 0, nullptr);
    if (!t) { printf("[inject] CreateRemoteThread FAILED err=%lu\n", GetLastError()); return 6; }
    printf("[inject] remote thread created, waiting...\n");
    WaitForSingleObject(t, 8000);
    DWORD code = 0; GetExitCodeThread(t, &code);
    printf("[inject] remote thread exit/module-handle=0x%lx\n", code);
    printf("[inject] target still alive: %s\n", findPid(proc) ? "YES" : "NO (crashed/closed)");
    CloseHandle(t); CloseHandle(h);
    return 0;
}
