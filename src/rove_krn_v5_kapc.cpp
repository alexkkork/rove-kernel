// Rove kernel driver v5: plant shellcode in Roblox RWX region, queue a USER-MODE APC from kernel to
// Roblox threads to execute it, wait, and report whether it ran (marker written) + Roblox alive.
// Tests whether a kernel-queued APC evades Byfron's "RIP entered unbacked memory" neutralization
// (which killed the usermode CreateRemoteThread + thread-hijack triggers).
#include <ntddk.h>
#include <ntstrsafe.h>

extern "C" {
    NTSTATUS PsLookupProcessByProcessId(HANDLE, PEPROCESS*);
    UCHAR*   PsGetProcessImageFileName(PEPROCESS);
    void     KeStackAttachProcess(PEPROCESS, PVOID);
    void     KeUnstackDetachProcess(PVOID);
    NTSTATUS ZwAllocateVirtualMemory(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG);
    NTSTATUS PsLookupThreadByThreadId(HANDLE, PETHREAD*);
    HANDLE   PsGetThreadProcessId(PETHREAD);
    void     KeInitializeApc(PVOID, PVOID, int, PVOID, PVOID, PVOID, char, PVOID);
    char     KeInsertQueueApc(PVOID, PVOID, PVOID, int);
    PVOID    ExAllocatePool2(ULONG64, SIZE_T, ULONG);
    NTSTATUS DriverEntry(PDRIVER_OBJECT, PUNICODE_STRING);
}
#define POOL_NP        0x0000000000000040ULL
#define POOL_NP_EXEC   0x0000000000000080ULL

static void WriteProof(const char* msg, SIZE_T len)
{
    UNICODE_STRING path; RtlInitUnicodeString(&path, L"\\??\\C:\\Windows\\Temp\\rove_krn.txt");
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &path, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    HANDLE hf = NULL; IO_STATUS_BLOCK iosb{};
    if (NT_SUCCESS(ZwCreateFile(&hf, GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb, NULL, FILE_ATTRIBUTE_NORMAL, 0,
                                FILE_OVERWRITE_IF, FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, NULL, 0))) {
        ZwWriteFile(hf, NULL, NULL, NULL, &iosb, (PVOID)msg, (ULONG)len, NULL, NULL); ZwClose(hf);
    }
}
static bool IsRobloxPlayer(const UCHAR* n){ const char* w="notepad"; for(int i=0;w[i];++i) if(!n||n[i]!=(UCHAR)w[i]) return false; return true; }

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT, PUNICODE_STRING)
{
    char out[512]; PEPROCESS robP = NULL; HANDLE robPid = NULL;
    for (ULONG_PTR pid = 4; pid < 0x40000 && !robP; pid += 4) {
        PEPROCESS p = NULL;
        if (NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)pid, &p))) {
            if (IsRobloxPlayer(PsGetProcessImageFileName(p))) { robP = p; robPid = (HANDLE)pid; } else ObDereferenceObject(p);
        }
    }
    if (!robP) { const char m[]="v5: Roblox NOT FOUND\r\n"; WriteProof(m,sizeof(m)-1); return STATUS_SUCCESS; }

    // executable kernel stub for KernelRoutine = { ret }  (leaks KAPC; safe for PoC)
    UCHAR* kstub = (UCHAR*)ExAllocatePool2(POOL_NP_EXEC, 16, 'evoR');
    if (kstub) kstub[0] = 0xC3;

    UCHAR apc[0x40] = {0};
    PVOID region = NULL; SIZE_T rsize = 0x2000; NTSTATUS astat = STATUS_UNSUCCESSFUL, wstat = STATUS_UNSUCCESSFUL;
    ULONG64 marker = 0x1122334455667788ULL, readback = 0; ULONG queued = 0, delivered = 0;

    KeStackAttachProcess(robP, apc);
    astat = ZwAllocateVirtualMemory((HANDLE)-1, &region, 0, &rsize, MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (NT_SUCCESS(astat) && region) {
        __try {
            UCHAR* sc = (UCHAR*)region; PVOID slot = (PUCHAR)region + 0x800; int i = 0;
            sc[i++]=0x48; sc[i++]=0xB8; *(ULONG64*)(sc+i)=(ULONG64)slot; i+=8;   // mov rax, slot
            sc[i++]=0x48; sc[i++]=0xB9; *(ULONG64*)(sc+i)=marker;       i+=8;    // mov rcx, marker
            sc[i++]=0x48; sc[i++]=0x89; sc[i++]=0x08;                            // mov [rax], rcx
            sc[i++]=0xC3;                                                        // ret
            *(volatile ULONG64*)slot = 0;
            wstat = STATUS_SUCCESS;
        } __except(EXCEPTION_EXECUTE_HANDLER) { wstat = GetExceptionCode(); }
    }

    if (NT_SUCCESS(wstat) && kstub) {
        // queue a user-mode APC pointing at the shellcode to Roblox threads (brute TID scan)
        for (ULONG_PTR tid = 4; tid < 0x40000 && queued < 48; tid += 4) {
            PETHREAD et = NULL;
            if (NT_SUCCESS(PsLookupThreadByThreadId((HANDLE)tid, &et))) {
                if (PsGetThreadProcessId(et) == robPid) {
                    PVOID kapc = ExAllocatePool2(POOL_NP, 0x100, 'evoR');
                    if (kapc) {
                        KeInitializeApc(kapc, (PVOID)et, 0, kstub, NULL, region, 1, NULL);
                        if (KeInsertQueueApc(kapc, NULL, NULL, 0)) queued++;
                    }
                }
                ObDereferenceObject(et);
            }
        }
        // wait up to ~6s for an alertable thread to deliver the APC; poll the marker slot
        for (int w = 0; w < 30; ++w) {
            LARGE_INTEGER iv; iv.QuadPart = -2000000; // 200ms
            KeDelayExecutionThread(0, 0, &iv);
            __try { readback = *(volatile ULONG64*)((PUCHAR)region + 0x800); } __except(EXCEPTION_EXECUTE_HANDLER) { readback = 0xDEAD; }
            if (readback == marker) { delivered = 1; break; }
        }
    }
    KeUnstackDetachProcess(apc);

    bool alive = true; { PEPROCESS chk=NULL; if (NT_SUCCESS(PsLookupProcessByProcessId(robPid,&chk))) ObDereferenceObject(chk); else alive=false; }
    ObDereferenceObject(robP);

    RtlStringCbPrintfA(out, sizeof(out),
        "v5 KERNEL APC EXEC test:\r\n  pid=%llu region=%p alloc=0x%08X write=0x%08X\r\n  apcs_queued=%lu delivered=%lu readback=0x%016llX (want 0x1122334455667788)\r\n  roblox_alive=%d\r\n",
        (ULONG64)(ULONG_PTR)robPid, region, astat, wstat, queued, delivered, readback, alive?1:0);
    size_t cb=0; RtlStringCbLengthA(out, sizeof(out), &cb); WriteProof(out, cb);
    return STATUS_SUCCESS;
}
