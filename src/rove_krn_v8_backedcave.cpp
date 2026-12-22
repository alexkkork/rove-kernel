// Rove kernel driver v8: write a tiny MARKER shellcode into a BACKED code cave (the 0xCC run in
// dbghelp.dll .text) and trigger it via a kernel-queued user-mode APC. Purpose: test whether
// executing RIP from BACKED (image) module memory evades Byfron's "RIP in unbacked memory"
// neutralization that killed v5 (unbacked RWX APC, STAGE 0). If the marker is written AND Roblox
// stays alive + running, backed-cave execution is the foundation for the internal executor.
#include <ntddk.h>
#include <ntstrsafe.h>
extern "C" {
    NTSTATUS PsLookupProcessByProcessId(HANDLE, PEPROCESS*);
    UCHAR*   PsGetProcessImageFileName(PEPROCESS);
    PVOID    PsGetProcessPeb(PEPROCESS);
    void     KeStackAttachProcess(PEPROCESS, PVOID);
    void     KeUnstackDetachProcess(PVOID);
    NTSTATUS ZwProtectVirtualMemory(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);
    NTSTATUS ZwAllocateVirtualMemory(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG);
    NTSTATUS PsLookupThreadByThreadId(HANDLE, PETHREAD*);
    HANDLE   PsGetThreadProcessId(PETHREAD);
    void     KeInitializeApc(PVOID, PVOID, int, PVOID, PVOID, PVOID, char, PVOID);
    char     KeInsertQueueApc(PVOID, PVOID, PVOID, int);
    PVOID    ExAllocatePool2(ULONG64, SIZE_T, ULONG);
    NTSTATUS DriverEntry(PDRIVER_OBJECT, PUNICODE_STRING);
}
#define POOL_NP      0x40ULL
#define POOL_NP_EXEC 0x80ULL

static void WriteProof(const char* m, SIZE_T n){
    UNICODE_STRING p; RtlInitUnicodeString(&p, L"\\??\\C:\\Windows\\Temp\\rove_krn.txt");
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa,&p,OBJ_CASE_INSENSITIVE|OBJ_KERNEL_HANDLE,NULL,NULL);
    HANDLE h=NULL; IO_STATUS_BLOCK io{};
    if(NT_SUCCESS(ZwCreateFile(&h,GENERIC_WRITE|SYNCHRONIZE,&oa,&io,NULL,FILE_ATTRIBUTE_NORMAL,0,FILE_OVERWRITE_IF,FILE_SYNCHRONOUS_IO_NONALERT|FILE_NON_DIRECTORY_FILE,NULL,0))){ ZwWriteFile(h,NULL,NULL,NULL,&io,(PVOID)m,(ULONG)n,NULL,NULL); ZwClose(h);} }
static bool IsRbx(const UCHAR* n){ const char* w="RobloxPlayerBe"; for(int i=0;w[i];++i) if(!n||n[i]!=(UCHAR)w[i]) return false; return true; }
static bool WideHas(const wchar_t* h, USHORT hc, const char* nd){ if(!h) return false; for(USHORT i=0;i<hc;++i){USHORT j=0; while(nd[j]){ wchar_t a=h[i+j]; if(a>=L'A'&&a<=L'Z')a+=32; char nc=nd[j]; char b=(nc>='A'&&nc<='Z')?nc+32:nc; if((i+j)>=hc||a!=(wchar_t)(UCHAR)b) break; ++j;} if(!nd[j]) return true;} return false; }

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT, PUNICODE_STRING)
{
    char out[640]; PEPROCESS robP=NULL; HANDLE robPid=NULL;
    for(ULONG_PTR pid=4; pid<0x40000 && !robP; pid+=4){ PEPROCESS p=NULL;
        if(NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)pid,&p))){ if(IsRbx(PsGetProcessImageFileName(p))){robP=p;robPid=(HANDLE)pid;} else ObDereferenceObject(p);} }
    if(!robP){ const char m[]="v8: Roblox NOT FOUND\r\n"; WriteProof(m,sizeof(m)-1); return STATUS_SUCCESS; }

    UCHAR* kstub=(UCHAR*)ExAllocatePool2(POOL_NP_EXEC,16,'8voR'); if(kstub) kstub[0]=0xC3;

    UCHAR apc[0x40]={0};
    PVOID dbg=NULL; ULONG dbgSize=0; PUCHAR cave=NULL; ULONG caveLen=0;
    PVOID slotPage=NULL; SIZE_T slotSz=0x1000;
    NTSTATUS protStat=STATUS_UNSUCCESSFUL, allocStat=STATUS_UNSUCCESSFUL; ULONG oldProt=0;
    ULONG64 marker=0x1122334455667788ULL, readback=0; ULONG queued=0, delivered=0; bool wrote=false;

    KeStackAttachProcess(robP,apc);
    __try {
        // locate dbghelp.dll via PEB loader list
        PUCHAR peb=(PUCHAR)PsGetProcessPeb(robP);
        if(peb && MmIsAddressValid(peb)){ PUCHAR ldr=*(PUCHAR*)(peb+0x18);
            if(ldr && MmIsAddressValid(ldr)){ PUCHAR head=ldr+0x10, cur=*(PUCHAR*)head;
                for(int i=0;i<256 && cur && cur!=head;++i){ wchar_t* nb=*(wchar_t**)(cur+0x60); USHORT nl=*(USHORT*)(cur+0x58)/2;
                    if(nb && MmIsAddressValid(nb) && WideHas(nb,nl,"dbghelp")){ dbg=*(PVOID*)(cur+0x30); dbgSize=*(ULONG*)(cur+0x40); break; }
                    cur=*(PUCHAR*)cur; } } }
        // find biggest 0xCC run (backed cave)
        if(dbg && dbgSize){ PUCHAR base=(PUCHAR)dbg; ULONG runC=0; PUCHAR runCa=NULL;
            for(ULONG o=0x1000;o<dbgSize;++o){ PUCHAR a=base+o;
                if(((ULONG_PTR)a & 0xFFF)==0 && !MmIsAddressValid(a)){ o+=0xFFF; runC=0; continue; }
                if(*a==0xCC){ if(!runC)runCa=a; runC++; if(runC>caveLen){caveLen=runC;cave=runCa;} } else runC=0; } }

        // marker slot in a private page (data in private memory is NOT the exec wall)
        allocStat=ZwAllocateVirtualMemory((HANDLE)-1,&slotPage,0,&slotSz,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
        if(NT_SUCCESS(allocStat) && slotPage) *(volatile ULONG64*)slotPage=0;

        if(cave && caveLen>=64 && slotPage){
            // make the cave page writable, write the marker shellcode, restore protection
            PVOID pbase=cave; SIZE_T psz=64;
            protStat=ZwProtectVirtualMemory((HANDLE)-1,&pbase,&psz,PAGE_EXECUTE_READWRITE,&oldProt);
            if(NT_SUCCESS(protStat)){
                UCHAR sc[32]; int i=0;
                sc[i++]=0x48;sc[i++]=0xB8;*(ULONG64*)(sc+i)=(ULONG64)slotPage;i+=8; // mov rax, slot
                sc[i++]=0x48;sc[i++]=0xB9;*(ULONG64*)(sc+i)=marker;i+=8;            // mov rcx, marker
                sc[i++]=0x48;sc[i++]=0x89;sc[i++]=0x08;                            // mov [rax], rcx
                sc[i++]=0xC3;                                                      // ret
                for(int k=0;k<i;++k) cave[k]=sc[k];
                wrote=true;
                ULONG tmp; PVOID pb2=cave; SIZE_T ps2=64;
                ZwProtectVirtualMemory((HANDLE)-1,&pb2,&ps2,oldProt?oldProt:PAGE_EXECUTE_READ,&tmp); // restore RX
            }
        }

        // trigger: user-mode APC into the BACKED cave shellcode
        if(wrote && kstub){
            for(ULONG_PTR tid=4; tid<0x40000 && queued<64; tid+=4){ PETHREAD et=NULL;
                if(NT_SUCCESS(PsLookupThreadByThreadId((HANDLE)tid,&et))){
                    if(PsGetThreadProcessId(et)==robPid){ PVOID kapc=ExAllocatePool2(POOL_NP,0x100,'8voR');
                        if(kapc){ KeInitializeApc(kapc,(PVOID)et,0,kstub,NULL,(PVOID)cave,1,NULL);
                            if(KeInsertQueueApc(kapc,NULL,NULL,0)) queued++; } }
                    ObDereferenceObject(et); } }
            for(int w=0; w<40; ++w){ LARGE_INTEGER iv; iv.QuadPart=-2000000; KeDelayExecutionThread(0,0,&iv);
                readback=*(volatile ULONG64*)slotPage; if(readback==marker){ delivered=1; break; } }
        }
    } __except(EXCEPTION_EXECUTE_HANDLER){ RtlStringCbPrintfA(out,sizeof(out),"v8 EXC 0x%08X\r\n",GetExceptionCode()); KeUnstackDetachProcess(apc); ObDereferenceObject(robP); size_t c; RtlStringCbLengthA(out,sizeof(out),&c); WriteProof(out,c); return STATUS_SUCCESS; }
    KeUnstackDetachProcess(apc);

    bool alive=true; { PEPROCESS chk=NULL; if(NT_SUCCESS(PsLookupProcessByProcessId(robPid,&chk))) ObDereferenceObject(chk); else alive=false; }
    ObDereferenceObject(robP);

    RtlStringCbPrintfA(out,sizeof(out),
        "v8 BACKED-CAVE EXEC test (pid=%llu):\r\n  dbghelp=%p size=0x%X\r\n  cave=%p len=%lu  protStat=0x%08X oldProt=0x%X wrote=%d\r\n  slot=%p allocStat=0x%08X\r\n  apcs_queued=%lu delivered=%lu readback=0x%016llX (want 0x1122334455667788)\r\n  roblox_alive=%d\r\n",
        (ULONG64)(ULONG_PTR)robPid, dbg, dbgSize, cave, caveLen, protStat, oldProt, wrote?1:0, slotPage, allocStat, queued, delivered, readback, alive?1:0);
    size_t cb=0; RtlStringCbLengthA(out,sizeof(out),&cb); WriteProof(out,cb);
    return STATUS_SUCCESS;
}
