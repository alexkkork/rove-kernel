// Rove kernel driver v7: locate dbghelp.dll in Roblox (PEB walk) and scan its image for the largest
// code caves (runs of 0x00 and 0xCC) — space to host a small BACKED loader/bootstrap so executing
// RIP reads as inside a known module. Read-only.
#include <ntddk.h>
#include <ntstrsafe.h>
extern "C" {
    NTSTATUS PsLookupProcessByProcessId(HANDLE, PEPROCESS*);
    UCHAR*   PsGetProcessImageFileName(PEPROCESS);
    PVOID    PsGetProcessPeb(PEPROCESS);
    void     KeStackAttachProcess(PEPROCESS, PVOID);
    void     KeUnstackDetachProcess(PVOID);
    NTSTATUS DriverEntry(PDRIVER_OBJECT, PUNICODE_STRING);
}
static void WriteProof(const char* m, SIZE_T n){
    UNICODE_STRING p; RtlInitUnicodeString(&p, L"\\??\\C:\\Windows\\Temp\\rove_krn.txt");
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa,&p,OBJ_CASE_INSENSITIVE|OBJ_KERNEL_HANDLE,NULL,NULL);
    HANDLE h=NULL; IO_STATUS_BLOCK io{};
    if(NT_SUCCESS(ZwCreateFile(&h,GENERIC_WRITE|SYNCHRONIZE,&oa,&io,NULL,FILE_ATTRIBUTE_NORMAL,0,FILE_OVERWRITE_IF,FILE_SYNCHRONOUS_IO_NONALERT|FILE_NON_DIRECTORY_FILE,NULL,0))){ ZwWriteFile(h,NULL,NULL,NULL,&io,(PVOID)m,(ULONG)n,NULL,NULL); ZwClose(h);} }
static bool IsRbx(const UCHAR* n){ const char* w="RobloxPlayerBe"; for(int i=0;w[i];++i) if(!n||n[i]!=(UCHAR)w[i]) return false; return true; }
static bool WideHas(const wchar_t* h, USHORT hc, const char* nd){ if(!h) return false; for(USHORT i=0;i<hc;++i){USHORT j=0; while(nd[j]){ wchar_t a=h[i+j]; if(a>=L'A'&&a<=L'Z')a+=32; char nc=nd[j]; char b=(nc>='A'&&nc<='Z')?nc+32:nc; if((i+j)>=hc||a!=(wchar_t)(UCHAR)b) break; ++j;} if(!nd[j]) return true;} return false; }

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT, PUNICODE_STRING)
{
    char out[512]; size_t off=0; PEPROCESS robP=NULL; HANDLE robPid=NULL;
    for(ULONG_PTR pid=4; pid<0x40000 && !robP; pid+=4){ PEPROCESS p=NULL;
        if(NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)pid,&p))){ if(IsRbx(PsGetProcessImageFileName(p))){robP=p;robPid=(HANDLE)pid;} else ObDereferenceObject(p);} }
    if(!robP){ const char m[]="v7: Roblox NOT FOUND\r\n"; WriteProof(m,sizeof(m)-1); return STATUS_SUCCESS; }
    RtlStringCbPrintfA(out,sizeof(out),"v7 cave scan (pid=%llu):\r\n",(ULONG64)(ULONG_PTR)robPid); RtlStringCbLengthA(out,sizeof(out),&off);

    UCHAR apc[0x40]={0}; PVOID dbg=NULL; ULONG dbgSize=0;
    KeStackAttachProcess(robP,apc);
    __try {
        PUCHAR peb=(PUCHAR)PsGetProcessPeb(robP);
        if(peb && MmIsAddressValid(peb)){ PUCHAR ldr=*(PUCHAR*)(peb+0x18);
            if(ldr && MmIsAddressValid(ldr)){ PUCHAR head=ldr+0x10, cur=*(PUCHAR*)head;
                for(int i=0;i<256 && cur && cur!=head;++i){ wchar_t* nb=*(wchar_t**)(cur+0x60); USHORT nl=*(USHORT*)(cur+0x58)/2;
                    if(nb && MmIsAddressValid(nb) && WideHas(nb,nl,"dbghelp")){ dbg=*(PVOID*)(cur+0x30); dbgSize=*(ULONG*)(cur+0x40); break; }
                    cur=*(PUCHAR*)cur; } } }
        if(dbg && dbgSize){
            // scan for longest runs of 0x00 and 0xCC within the image (skip first 0x1000 header)
            PUCHAR base=(PUCHAR)dbg; ULONG bestZ=0,bestC=0; PUCHAR bestZa=NULL,bestCa=NULL;
            ULONG runZ=0,runC=0; PUCHAR runZa=NULL,runCa=NULL;
            for(ULONG o=0x1000;o<dbgSize;++o){
                PUCHAR a=base+o;
                if(((ULONG_PTR)a & 0xFFF)==0 && !MmIsAddressValid(a)){ o+=0xFFF; runZ=runC=0; continue; }
                UCHAR b=*a;
                if(b==0x00){ if(!runZ)runZa=a; runZ++; if(runZ>bestZ){bestZ=runZ;bestZa=runZa;} } else runZ=0;
                if(b==0xCC){ if(!runC)runCa=a; runC++; if(runC>bestC){bestC=runC;bestCa=runCa;} } else runC=0;
            }
            char l[256]; RtlStringCbPrintfA(l,sizeof(l),"  dbghelp base=%p size=0x%X\r\n  biggest 0x00 cave: %lu bytes @ %p\r\n  biggest 0xCC cave: %lu bytes @ %p\r\n",dbg,dbgSize,bestZ,bestZa,bestC,bestCa);
            size_t ll=0; RtlStringCbLengthA(l,sizeof(l),&ll); if(off+ll<sizeof(out)-1){ RtlStringCbCatA(out,sizeof(out),l); off+=ll; }
        } else RtlStringCbCatA(out,sizeof(out),"  dbghelp not found\r\n");
    } __except(EXCEPTION_EXECUTE_HANDLER){ char e[48]; RtlStringCbPrintfA(e,sizeof(e),"  EXC 0x%08X\r\n",GetExceptionCode()); RtlStringCbCatA(out,sizeof(out),e); }
    KeUnstackDetachProcess(apc); ObDereferenceObject(robP);
    size_t cb=0; RtlStringCbLengthA(out,sizeof(out),&cb); WriteProof(out,cb);
    return STATUS_SUCCESS;
}
