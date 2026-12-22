// Rove kernel driver v10: module-stomp loader + LDR-entry fixup. v9 proved the payload's DllMain runs
// (stage 2) but the CreateThread'd worker died in ntdll thread-init: the stomped module's LDR entry
// still had its ORIGINAL cached EntryPoint, so every new thread fired DLL_THREAD_ATTACH into what is
// now our payload's garbage at that offset -> fault before the worker. v10 fixes it: after stomping,
// find the LDR_DATA_TABLE_ENTRY by DllBase==targetBase and zero EntryPoint + set DONT_CALL_FOR_THREADS.
//
// Rove kernel driver v9: module-stomp loader. Reads the staged payload image (prepared by rove_stomp:
// relocated to a loaded module's base + imports resolved), writes it OVER that module (per-section
// protections, no RWX signature), builds a guarded SEH/TLS bootstrap stub in the BACKED dbghelp code
// cave, and kernel-APCs Roblox threads into the stub. Payload then executes entirely from BACKED (image)
// memory -> past Byfron's RIP-unbacked wall. Watches the payload's g_roveStage beacon.
#include <ntddk.h>
#include <ntstrsafe.h>
#include <ntimage.h>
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
    void     ExFreePoolWithTag(PVOID, ULONG);
    NTSTATUS DriverEntry(PDRIVER_OBJECT, PUNICODE_STRING);
}
#define POOL_NP 0x40ULL
#define POOL_NP_EXEC 0x80ULL
struct Hdr { ULONG64 magic, targetBase, imageSize, entryVA, ftAddr, pRAFT, pTls, stageRva; ULONG ftCnt, pad; };

static char g_out[900]; static size_t g_off=0;
static void A(const char* s){ RtlStringCbCatA(g_out,sizeof(g_out),s); RtlStringCbLengthA(g_out,sizeof(g_out),&g_off); }
static void WriteProof(){ UNICODE_STRING p; RtlInitUnicodeString(&p,L"\\??\\C:\\Windows\\Temp\\rove_krn.txt");
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa,&p,OBJ_CASE_INSENSITIVE|OBJ_KERNEL_HANDLE,NULL,NULL);
    HANDLE h=NULL; IO_STATUS_BLOCK io{}; if(NT_SUCCESS(ZwCreateFile(&h,GENERIC_WRITE|SYNCHRONIZE,&oa,&io,NULL,FILE_ATTRIBUTE_NORMAL,0,FILE_OVERWRITE_IF,FILE_SYNCHRONOUS_IO_NONALERT|FILE_NON_DIRECTORY_FILE,NULL,0))){ ZwWriteFile(h,NULL,NULL,NULL,&io,g_out,(ULONG)g_off,NULL,NULL); ZwClose(h);} }
static bool IsRbx(const UCHAR* n){ const char* w="RobloxPlayerBe"; for(int i=0;w[i];++i) if(!n||n[i]!=(UCHAR)w[i]) return false; return true; }
static bool WideHas(const wchar_t* h, USHORT hc, const char* nd){ if(!h) return false; for(USHORT i=0;i<hc;++i){USHORT j=0; while(nd[j]){ wchar_t a=h[i+j]; if(a>=L'A'&&a<=L'Z')a+=32; char nc=nd[j]; char b=(nc>='A'&&nc<='Z')?nc+32:nc; if((i+j)>=hc||a!=(wchar_t)(UCHAR)b) break; ++j;} if(!nd[j]) return true;} return false; }

static PVOID ReadStage(SIZE_T* outLen){
    UNICODE_STRING p; RtlInitUnicodeString(&p,L"\\??\\C:\\Windows\\Temp\\rove_stage.bin");
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa,&p,OBJ_CASE_INSENSITIVE|OBJ_KERNEL_HANDLE,NULL,NULL);
    HANDLE h=NULL; IO_STATUS_BLOCK io{};
    if(!NT_SUCCESS(ZwCreateFile(&h,GENERIC_READ|SYNCHRONIZE,&oa,&io,NULL,FILE_ATTRIBUTE_NORMAL,FILE_SHARE_READ,FILE_OPEN,FILE_SYNCHRONOUS_IO_NONALERT|FILE_NON_DIRECTORY_FILE,NULL,0))) return NULL;
    FILE_STANDARD_INFORMATION si{}; ZwQueryInformationFile(h,&io,&si,sizeof(si),FileStandardInformation);
    SIZE_T len=(SIZE_T)si.EndOfFile.QuadPart; if(len<sizeof(Hdr)||len>0x4000000){ ZwClose(h); return NULL; }
    PVOID buf=ExAllocatePool2(POOL_NP,len,'9voR'); if(!buf){ ZwClose(h); return NULL; }
    LARGE_INTEGER off{}; if(!NT_SUCCESS(ZwReadFile(h,NULL,NULL,NULL,&io,buf,(ULONG)len,&off,NULL))){ ExFreePoolWithTag(buf,'9voR'); ZwClose(h); return NULL; }
    ZwClose(h); *outLen=len; return buf;
}

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT, PUNICODE_STRING)
{
    g_out[0]=0; g_off=0; A("v9 MODULE-STOMP loader:\r\n");
    PEPROCESS robP=NULL; HANDLE robPid=NULL;
    for(ULONG_PTR pid=4; pid<0x40000 && !robP; pid+=4){ PEPROCESS p=NULL;
        if(NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)pid,&p))){ if(IsRbx(PsGetProcessImageFileName(p))){robP=p;robPid=(HANDLE)pid;} else ObDereferenceObject(p);} }
    if(!robP){ A("  Roblox NOT FOUND\r\n"); WriteProof(); return STATUS_SUCCESS; }

    SIZE_T fileLen=0; PVOID file=ReadStage(&fileLen);
    if(!file){ A("  stage file read FAILED\r\n"); WriteProof(); ObDereferenceObject(robP); return STATUS_SUCCESS; }
    Hdr* hd=(Hdr*)file; PUCHAR image=(PUCHAR)file+sizeof(Hdr);
    if(hd->magic!=0x524F5645535432ULL){ A("  bad magic\r\n"); WriteProof(); ExFreePoolWithTag(file,'9voR'); ObDereferenceObject(robP); return STATUS_SUCCESS; }
    { char l[256]; RtlStringCbPrintfA(l,sizeof(l),"  targetBase=%p imageSize=0x%llX entry=%p stageRva=0x%llX\r\n",(PVOID)hd->targetBase,hd->imageSize,(PVOID)hd->entryVA,hd->stageRva); A(l); }

    UCHAR* kstub=(UCHAR*)ExAllocatePool2(POOL_NP_EXEC,16,'9voR'); if(kstub) kstub[0]=0xC3;
    UCHAR apc[0x40]={0};
    PUCHAR cave=NULL; ULONG caveLen=0; PVOID dbg=NULL; ULONG dbgSize=0;
    PVOID ldrEntry=NULL; SIZE_T ldrSz=0x200; ULONG queued=0,delivered=0; bool imgWritten=false, stubWritten=false;
    ULONG stage0=0xFFFF, stageN=0; ULONG ldrPatched=0;

    KeStackAttachProcess(robP,apc);
    __try {
        // 1) write payload image over the target module, per-section protections
        PVOID rbase=(PVOID)hd->targetBase; SIZE_T rsz=hd->imageSize; ULONG oldWhole=0;
        NTSTATUS ps=ZwProtectVirtualMemory((HANDLE)-1,&rbase,&rsz,PAGE_EXECUTE_READWRITE,&oldWhole);
        if(NT_SUCCESS(ps)){
            PUCHAR dst=(PUCHAR)hd->targetBase; for(SIZE_T i=0;i<hd->imageSize;++i) dst[i]=image[i];
            imgWritten=true;
            // per-section protection from the image's own PE headers (now at targetBase)
            IMAGE_DOS_HEADER* d=(IMAGE_DOS_HEADER*)dst; IMAGE_NT_HEADERS64* nt=(IMAGE_NT_HEADERS64*)(dst+d->e_lfanew);
            IMAGE_SECTION_HEADER* s=(IMAGE_SECTION_HEADER*)((PUCHAR)&nt->OptionalHeader+nt->FileHeader.SizeOfOptionalHeader);
            for(int i=0;i<nt->FileHeader.NumberOfSections;i++){
                ULONG ch=s[i].Characteristics; ULONG prot=PAGE_READONLY;
                bool ex=(ch&IMAGE_SCN_MEM_EXECUTE)!=0, wr=(ch&IMAGE_SCN_MEM_WRITE)!=0;
                if(ex&&wr) prot=PAGE_EXECUTE_READWRITE; else if(ex) prot=PAGE_EXECUTE_READ; else if(wr) prot=PAGE_READWRITE;
                PVOID sb=(PVOID)(hd->targetBase+s[i].VirtualAddress); SIZE_T ssz=s[i].Misc.VirtualSize?s[i].Misc.VirtualSize:s[i].SizeOfRawData; ULONG o2;
                if(ssz) ZwProtectVirtualMemory((HANDLE)-1,&sb,&ssz,prot,&o2);
            }
            PVOID hb=(PVOID)hd->targetBase; SIZE_T hsz=0x1000; ULONG o3; ZwProtectVirtualMemory((HANDLE)-1,&hb,&hsz,PAGE_READONLY,&o3);

            // 1.5) LDR-entry fixup: find the stomped module's LDR_DATA_TABLE_ENTRY by DllBase==targetBase
            //      and neutralize thread callouts (zero EntryPoint + DONT_CALL_FOR_THREADS), so new
            //      threads (incl. our worker) don't fault on DLL_THREAD_ATTACH into stomped-image garbage.
            { PUCHAR peb2=(PUCHAR)PsGetProcessPeb(robP);
              if(peb2 && MmIsAddressValid(peb2)){ PUCHAR ldr2=*(PUCHAR*)(peb2+0x18);
                if(ldr2 && MmIsAddressValid(ldr2)){ PUCHAR head2=ldr2+0x10, cur2=*(PUCHAR*)head2;
                  for(int i=0;i<256 && cur2 && cur2!=head2;++i){
                    if(MmIsAddressValid(cur2) && *(PVOID*)(cur2+0x30)==(PVOID)hd->targetBase){
                      *(PVOID*)(cur2+0x38)=NULL;                 // EntryPoint = 0  -> ntdll skips callouts
                      *(ULONG*)(cur2+0x68) |= 0x00040000UL;      // LDRP_DONT_CALL_FOR_THREADS
                      ldrPatched=1; break; }
                    cur2=*(PUCHAR*)cur2; } } } }
        } else { char l[64]; RtlStringCbPrintfA(l,sizeof(l),"  img protect FAIL 0x%08X\r\n",ps); A(l); }

        // 2) ldrEntry (persistent, for LdrpHandleTlsData) + guard slot at +0x100
        ZwAllocateVirtualMemory((HANDLE)-1,&ldrEntry,0,&ldrSz,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
        if(ldrEntry){ *(PVOID*)((PUCHAR)ldrEntry+0x30)=(PVOID)hd->targetBase; *((PUCHAR)ldrEntry+0x100)=0; }

        // 3) find backed cave in dbghelp for the bootstrap stub
        PUCHAR peb=(PUCHAR)PsGetProcessPeb(robP);
        if(peb && MmIsAddressValid(peb)){ PUCHAR ldr=*(PUCHAR*)(peb+0x18);
            if(ldr && MmIsAddressValid(ldr)){ PUCHAR head=ldr+0x10, cur=*(PUCHAR*)head;
                for(int i=0;i<256 && cur && cur!=head;++i){ wchar_t* nb=*(wchar_t**)(cur+0x60); USHORT nl=*(USHORT*)(cur+0x58)/2;
                    if(nb && MmIsAddressValid(nb) && WideHas(nb,nl,"dbghelp")){ dbg=*(PVOID*)(cur+0x30); dbgSize=*(ULONG*)(cur+0x40); break; } cur=*(PUCHAR*)cur; } } }
        if(dbg && dbgSize){ PUCHAR b=(PUCHAR)dbg; ULONG r=0; PUCHAR ra=NULL;
            for(ULONG o=0x1000;o<dbgSize;++o){ PUCHAR a=b+o; if(((ULONG_PTR)a&0xFFF)==0 && !MmIsAddressValid(a)){o+=0xFFF;r=0;continue;}
                if(*a==0xCC){ if(!r)ra=a; r++; if(r>caveLen){caveLen=r;cave=ra;} } else r=0; } }

        // 4) build guarded bootstrap stub into the backed cave
        if(imgWritten && cave && caveLen>=192 && ldrEntry && kstub){
            UCHAR sc[256]; int i=0; ULONG64 guard=(ULONG64)ldrEntry+0x100;
            sc[i++]=0x48;sc[i++]=0xB8;*(ULONG64*)(sc+i)=guard;i+=8;      // mov rax, guard
            sc[i++]=0x80;sc[i++]=0x38;sc[i++]=0x00;                      // cmp byte[rax],0
            int jpos=i; sc[i++]=0x75;sc[i++]=0x00;                       // jne done (patch)
            sc[i++]=0xC6;sc[i++]=0x00;sc[i++]=0x01;                      // mov byte[rax],1
            // RtlAddFunctionTable(ftAddr, ftCnt, targetBase)
            sc[i++]=0x48;sc[i++]=0xB9;*(ULONG64*)(sc+i)=hd->ftAddr;i+=8;
            sc[i++]=0xBA;*(ULONG*)(sc+i)=hd->ftCnt;i+=4;
            sc[i++]=0x49;sc[i++]=0xB8;*(ULONG64*)(sc+i)=hd->targetBase;i+=8;
            sc[i++]=0x48;sc[i++]=0x83;sc[i++]=0xEC;sc[i++]=0x28;
            sc[i++]=0x48;sc[i++]=0xB8;*(ULONG64*)(sc+i)=hd->pRAFT;i+=8; sc[i++]=0xFF;sc[i++]=0xD0;
            sc[i++]=0x48;sc[i++]=0x83;sc[i++]=0xC4;sc[i++]=0x28;
            // LdrpHandleTlsData(ldrEntry)
            sc[i++]=0x48;sc[i++]=0xB9;*(ULONG64*)(sc+i)=(ULONG64)ldrEntry;i+=8;
            sc[i++]=0x48;sc[i++]=0x83;sc[i++]=0xEC;sc[i++]=0x28;
            sc[i++]=0x48;sc[i++]=0xB8;*(ULONG64*)(sc+i)=hd->pTls;i+=8; sc[i++]=0xFF;sc[i++]=0xD0;
            sc[i++]=0x48;sc[i++]=0x83;sc[i++]=0xC4;sc[i++]=0x28;
            // _DllMainCRTStartup(targetBase, 1, 0)
            sc[i++]=0x48;sc[i++]=0xB9;*(ULONG64*)(sc+i)=hd->targetBase;i+=8;
            sc[i++]=0xBA;*(ULONG*)(sc+i)=1;i+=4; sc[i++]=0x4D;sc[i++]=0x31;sc[i++]=0xC0;
            sc[i++]=0x48;sc[i++]=0x83;sc[i++]=0xEC;sc[i++]=0x28;
            sc[i++]=0x48;sc[i++]=0xB8;*(ULONG64*)(sc+i)=hd->entryVA;i+=8; sc[i++]=0xFF;sc[i++]=0xD0;
            sc[i++]=0x48;sc[i++]=0x83;sc[i++]=0xC4;sc[i++]=0x28;
            int done=i; sc[i++]=0xC3;                                    // ret
            sc[jpos+1]=(UCHAR)(done-(jpos+2));                           // patch jne rel8
            PVOID pb=cave; SIZE_T psz=(SIZE_T)i; ULONG oc;
            if(NT_SUCCESS(ZwProtectVirtualMemory((HANDLE)-1,&pb,&psz,PAGE_EXECUTE_READWRITE,&oc))){
                for(int k=0;k<i;++k) cave[k]=sc[k]; stubWritten=true;
                PVOID pb2=cave; SIZE_T ps2=(SIZE_T)i; ULONG oc2; ZwProtectVirtualMemory((HANDLE)-1,&pb2,&ps2,oc?oc:PAGE_EXECUTE_READ,&oc2);
            }
        }

        // 5) APC Roblox threads into the backed cave stub
        if(stubWritten){
            for(ULONG_PTR tid=4; tid<0x40000 && queued<96; tid+=4){ PETHREAD et=NULL;
                if(NT_SUCCESS(PsLookupThreadByThreadId((HANDLE)tid,&et))){
                    if(PsGetThreadProcessId(et)==robPid){ PVOID kapc=ExAllocatePool2(POOL_NP,0x100,'9voR');
                        if(kapc){ KeInitializeApc(kapc,(PVOID)et,0,kstub,NULL,(PVOID)cave,1,NULL); if(KeInsertQueueApc(kapc,NULL,NULL,0)) queued++; } }
                    ObDereferenceObject(et); } }
            for(int w=0;w<50;++w){ LARGE_INTEGER iv; iv.QuadPart=-2000000; KeDelayExecutionThread(0,0,&iv);
                if(hd->stageRva){ ULONG st=*(volatile ULONG*)(hd->targetBase+hd->stageRva);
                    if(stage0==0xFFFF) stage0=st; if(st!=stageN){ stageN=st; } if(st>=6){ delivered=1; break; } }
            }
        }
    } __except(EXCEPTION_EXECUTE_HANDLER){ char e[48]; RtlStringCbPrintfA(e,sizeof(e),"  EXC 0x%08X\r\n",GetExceptionCode()); A(e); }
    KeUnstackDetachProcess(apc);

    bool alive=true; { PEPROCESS chk=NULL; if(NT_SUCCESS(PsLookupProcessByProcessId(robPid,&chk))) ObDereferenceObject(chk); else alive=false; }
    { char l[320]; RtlStringCbPrintfA(l,sizeof(l),"  cave=%p len=%lu imgWritten=%d stubWritten=%d ldrPatched=%lu\r\n  apcs_queued=%lu delivered=%lu stage0=%lu stageN=%lu roblox_alive=%d\r\n",cave,caveLen,imgWritten?1:0,stubWritten?1:0,ldrPatched,queued,delivered,stage0,stageN,alive?1:0); A(l); }
    WriteProof();
    if(file) ExFreePoolWithTag(file,'9voR');
    ObDereferenceObject(robP);
    return STATUS_SUCCESS;
}
