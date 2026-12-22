// Rove kernel driver — live-image dumper.
// Byfron keeps RobloxPlayerBeta .text ENCRYPTED on disk and decrypts it in memory, so the on-disk file
// is useless for code RE. This driver snapshots the LIVE (decrypted) mapped image to disk so we can
// disassemble the real .text with capstone and xref the plaintext .rdata error strings
// ("bytecode version mismatch" @ VA rva 0xF7FBE2C-ish) to pin luau_load / the bytecode loader.
// Reads cross-process with MmCopyVirtualMemory (NO KeStackAttach during file I/O -> no BSOD).
#include <ntddk.h>
#include <ntstrsafe.h>
extern "C" {
    NTSTATUS PsLookupProcessByProcessId(HANDLE, PEPROCESS*);
    UCHAR*   PsGetProcessImageFileName(PEPROCESS);
    PVOID    PsGetProcessPeb(PEPROCESS);
    void     KeStackAttachProcess(PEPROCESS, PVOID);
    void     KeUnstackDetachProcess(PVOID);
    NTSTATUS MmCopyVirtualMemory(PEPROCESS,PVOID,PEPROCESS,PVOID,SIZE_T,KPROCESSOR_MODE,PSIZE_T);
    PEPROCESS IoGetCurrentProcess(void);
    NTSTATUS KeDelayExecutionThread(KPROCESSOR_MODE, BOOLEAN, PLARGE_INTEGER);
    PVOID    ExAllocatePool2(ULONG64, SIZE_T, ULONG);
    void     ExFreePoolWithTag(PVOID, ULONG);
    NTSTATUS DriverEntry(PDRIVER_OBJECT, PUNICODE_STRING);
}
#define POOL_NP 0x40ULL
#define TAG 'vmoD'

static bool IsRbx(const UCHAR* n){ const char* w="RobloxPlayerBe"; for(int i=0;w[i];++i) if(!n||n[i]!=(UCHAR)w[i]) return false; return true; }

// small status log
static char g_log[1024]; static size_t g_loff=0;
static void L(const char* s){ RtlStringCbCatA(g_log,sizeof(g_log),s); RtlStringCbLengthA(g_log,sizeof(g_log),&g_loff); }
static void WriteLog(){ UNICODE_STRING p; RtlInitUnicodeString(&p,L"\\??\\C:\\Windows\\Temp\\rove_dump.txt");
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa,&p,OBJ_CASE_INSENSITIVE|OBJ_KERNEL_HANDLE,NULL,NULL);
    HANDLE h=NULL; IO_STATUS_BLOCK io{}; if(NT_SUCCESS(ZwCreateFile(&h,GENERIC_WRITE|SYNCHRONIZE,&oa,&io,NULL,FILE_ATTRIBUTE_NORMAL,0,FILE_OVERWRITE_IF,FILE_SYNCHRONOUS_IO_NONALERT|FILE_NON_DIRECTORY_FILE,NULL,0))){ ZwWriteFile(h,NULL,NULL,NULL,&io,g_log,(ULONG)g_loff,NULL,NULL); ZwClose(h);} }

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT, PUNICODE_STRING)
{
    g_log[0]=0; g_loff=0; L("ROVE dumper (wait-for-process storm capture):\r\n");
    PEPROCESS robP=NULL;
    // WAIT for Roblox to appear (fire this driver BEFORE relaunch) so capture starts at the first moment
    // of the climb, beating kdmapper latency vs a fast cached climb. Poll ~300ms up to ~90s.
    { LARGE_INTEGER wd; wd.QuadPart=-3000000;
      for(int tries=0; tries<300 && !robP; ++tries){
        for(ULONG_PTR pid=4; pid<0x40000 && !robP; pid+=4){ PEPROCESS p=NULL;
            if(NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)pid,&p))){ if(IsRbx(PsGetProcessImageFileName(p))) robP=p; else ObDereferenceObject(p);} }
        if(!robP) KeDelayExecutionThread(KernelMode,FALSE,&wd);
      } }
    if(!robP){ L("  Roblox NOT FOUND (timeout)\r\n"); WriteLog(); return STATUS_SUCCESS; }
    L("  Roblox appeared -> capturing climb\r\n");

    // image base + size via PEB (brief attach, no file IO while attached)
    ULONG64 robloxBase=0, imageSize=0; UCHAR apc[0x40]={0};
    KeStackAttachProcess(robP,apc);
    __try { PUCHAR peb=(PUCHAR)PsGetProcessPeb(robP);
        if(peb && MmIsAddressValid(peb)){ PUCHAR ldr=*(PUCHAR*)(peb+0x18);
            if(ldr && MmIsAddressValid(ldr)){ PUCHAR first=*(PUCHAR*)(ldr+0x10);
                if(first && MmIsAddressValid(first)){ robloxBase=(ULONG64)*(PVOID*)(first+0x30); imageSize=*(ULONG*)(first+0x40); } } }
    } __except(EXCEPTION_EXECUTE_HANDLER){}
    KeUnstackDetachProcess(apc);

    if(!robloxBase || !imageSize){ L("  base/size FAIL\r\n"); WriteLog(); ObDereferenceObject(robP); return STATUS_SUCCESS; }
    { char b[128]; RtlStringCbPrintfA(b,sizeof(b),"  robloxBase=%p imageSize=0x%llX\r\n",(PVOID)robloxBase,imageSize); L(b); }

    // open output file
    UNICODE_STRING fp; RtlInitUnicodeString(&fp,L"\\??\\C:\\Windows\\Temp\\rbx_live.bin");
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa,&fp,OBJ_CASE_INSENSITIVE|OBJ_KERNEL_HANDLE,NULL,NULL);
    HANDLE hf=NULL; IO_STATUS_BLOCK io{};
    if(!NT_SUCCESS(ZwCreateFile(&hf,GENERIC_WRITE|SYNCHRONIZE,&oa,&io,NULL,FILE_ATTRIBUTE_NORMAL,0,FILE_OVERWRITE_IF,FILE_SYNCHRONOUS_IO_NONALERT|FILE_NON_DIRECTORY_FILE,NULL,0))){
        L("  output open FAIL\r\n"); WriteLog(); ObDereferenceObject(robP); return STATUS_SUCCESS; }

    // SINGLE-PASS fault-in dump of .text only ([0, DUMPSZ)). One pass is box-safe (the 6-pass loop
    // BSOD'd it). Byfron keeps .text no-access except while executing, so one pass grabs ~26% (whatever
    // ran recently); take several of these over time and UNION them locally on the Mac. File offset==RVA.
    const ULONG64 DUMPSZ = 0x693A000ULL;            // through end of .text (strings come from rbx_full.bin)
    const SIZE_T CH=0x100000;
    PUCHAR buf=(PUCHAR)ExAllocatePool2(POOL_NP,CH,TAG);
    if(!buf){ L("  pool FAIL\r\n"); ZwClose(hf); WriteLog(); ObDereferenceObject(robP); return STATUS_SUCCESS; }
    // STORM-CAPTURE: MmCopyVirtualMemory reads only RESIDENT pages and NEVER faults a guarded page, so
    // looping it is box-safe (unlike the direct-fault read). Loop many passes over a ~30s window to
    // UNION whatever is resident at each moment — fired as Roblox relaunches, this spans the script-
    // compilation climb where luau_load is hot. Seek-write each newly-seen non-zero page once.
    PEPROCESS me=IoGetCurrentProcess();
    const ULONG NPAGES=(ULONG)(DUMPSZ/0x1000);
    PUCHAR seen=(PUCHAR)ExAllocatePool2(POOL_NP,(NPAGES/8)+1,TAG);
    if(!seen){ L("  seen pool FAIL\r\n"); ExFreePoolWithTag(buf,TAG); ZwClose(hf); WriteLog(); ObDereferenceObject(robP); return STATUS_SUCCESS; }
    RtlZeroMemory(seen,(NPAGES/8)+1);
    LARGE_INTEGER dly; dly.QuadPart=-10000000;   // 1s between passes
    ULONG64 written=0; ULONG newPages=0; const int PASSES=28;
    for(int pass=0; pass<PASSES; ++pass){
        for(ULONG64 off=0; off<DUMPSZ; off+=0x1000){ ULONG pg=(ULONG)(off/0x1000);
            if(seen[pg>>3]&(1<<(pg&7))) continue;
            SIZE_T done=0; NTSTATUS rs=MmCopyVirtualMemory(robP,(PVOID)(robloxBase+off),me,buf,0x1000,KernelMode,&done);
            if(!NT_SUCCESS(rs)||done<0x1000) continue;
            bool nz=false; for(int q=0;q<0x1000;q+=8){ if(*(ULONG64*)(buf+q)){nz=true;break;} }
            if(!nz) continue;
            LARGE_INTEGER bo; bo.QuadPart=(LONGLONG)off;
            ZwWriteFile(hf,NULL,NULL,NULL,&io,buf,0x1000,&bo,NULL);
            seen[pg>>3]|=(1<<(pg&7)); newPages++; written+=0x1000;
        }
        if(pass+1<PASSES) KeDelayExecutionThread(KernelMode,FALSE,&dly);
    }
    ExFreePoolWithTag(seen,TAG);
    ExFreePoolWithTag(buf,TAG);
    ZwClose(hf);
    { char b[160]; RtlStringCbPrintfA(b,sizeof(b),"  SINGLE-PASS: nonzeroPages=%lu writtenBytes=0x%llX -> C:\\Windows\\Temp\\rbx_live.bin\r\n",newPages,written); L(b); }
    WriteLog();
    ObDereferenceObject(robP);
    return STATUS_SUCCESS;
}
