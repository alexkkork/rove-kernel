// Rove kernel driver — CAVE-ONLY exec (no module stomp, no payload DLL, no APC).
// Byfron finding (see memory win-byfron-integrity-wall): the module STOMP is the ~8s integrity kill,
// and RIP executing in a stomped module is a fast kill; but a lua_resume 16-byte patch that jumps to
// code in the BACKED dbghelp cave is NOT separately detected. So: drop the stomp entirely. For a bare
// print() we don't need the 640KB payload/Luau compiler — just an AOT-compiled signed blob (embedded
// below) plus a tiny self-contained exec stub, both written into the backed cave, with lua_resume
// patched to jump to the stub. The stub (once): NL=lua_newthread(L); luau_load(NL,"=Rove",blob,len,0);
// lua_resume(NL,0,0) -> print; then tail-jmp the trampoline so the engine's real resume still runs.
// No stomped module => no 8s kill => Roblox survives => the print lands in the log.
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
    void     ExFreePoolWithTag(PVOID, ULONG);
    PVOID    ExAllocatePool2(ULONG64, SIZE_T, ULONG);
    NTSTATUS DriverEntry(PDRIVER_OBJECT, PUNICODE_STRING);
}
#define POOL_NP 0x40ULL

// engine RVAs (RobloxPlayerBeta.exe, 0.751 win, from win_offsets.hpp)
// PASSTHRU_ONLY: patch lua_resume -> the bare cave trampoline (no exec stub). Pure identity detour,
// backed-only RIP, NO stomp. Survives => the lua_resume byte-patch is NOT detected and the exec STUB
// is the crasher (debug stub). Crashes => the engine patch itself is detected even without a stomp.
static const bool PASSTHRU_ONLY = true;
static const ULONG64 RVA_LUA_NEWTHREAD = 0x20ef320ULL;
static const ULONG64 RVA_LUAU_LOAD     = 0x22b5f90ULL;
static const ULONG64 RVA_LUA_RESUME    = 0x24ca2a0ULL;

// AOT signed bytecode for print('ROVE_ONLINE_c1f9d027') (109 bytes) — from aot_compile.cpp
static const UCHAR kRoveBlob[] = {
  0x06,0x03,0x02,0x05,0x70,0x72,0x69,0x6E,0x74,0x14,0x52,0x4F,0x56,0x45,0x5F,0x4F,
  0x4E,0x4C,0x49,0x4E,0x45,0x5F,0x63,0x31,0x66,0x39,0x64,0x30,0x32,0x37,0x00,0x01,
  0x02,0x00,0x00,0x01,0x02,0x00,0x06,0xA3,0x00,0x00,0x00,0x35,0x00,0x00,0x46,0x00,
  0x00,0x00,0x00,0x6F,0x01,0x01,0x00,0x9F,0x00,0x02,0x01,0x82,0x00,0x01,0x00,0x02,
  0x03,0x01,0x03,0x02,0x00,0x01,0x00,0x01,0x18,0x00,0x00,0x00,0x00,0x00,0x00,0x01,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x70,0x18,0x17,0x74,0x32,0xC4,0x6A,0x01,
};
static const ULONG kRoveBlobLen = 109;

static char g_out[1400]; static size_t g_off=0;
static void A(const char* s){ RtlStringCbCatA(g_out,sizeof(g_out),s); RtlStringCbLengthA(g_out,sizeof(g_out),&g_off); }
static void WriteProof(){ UNICODE_STRING p; RtlInitUnicodeString(&p,L"\\??\\C:\\Windows\\Temp\\rove_krn.txt");
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa,&p,OBJ_CASE_INSENSITIVE|OBJ_KERNEL_HANDLE,NULL,NULL);
    HANDLE h=NULL; IO_STATUS_BLOCK io{}; if(NT_SUCCESS(ZwCreateFile(&h,GENERIC_WRITE|SYNCHRONIZE,&oa,&io,NULL,FILE_ATTRIBUTE_NORMAL,0,FILE_OVERWRITE_IF,FILE_SYNCHRONOUS_IO_NONALERT|FILE_NON_DIRECTORY_FILE,NULL,0))){ ZwWriteFile(h,NULL,NULL,NULL,&io,g_out,(ULONG)g_off,NULL,NULL); ZwClose(h);} }
static bool IsRbx(const UCHAR* n){ const char* w="RobloxPlayerBe"; for(int i=0;w[i];++i) if(!n||n[i]!=(UCHAR)w[i]) return false; return true; }
static bool WideHas(const wchar_t* h, USHORT hc, const char* nd){ if(!h) return false; for(USHORT i=0;i<hc;++i){USHORT j=0; while(nd[j]){ wchar_t a=h[i+j]; if(a>=L'A'&&a<=L'Z')a+=32; char nc=nd[j]; char b=(nc>='A'&&nc<='Z')?nc+32:nc; if((i+j)>=hc||a!=(wchar_t)(UCHAR)b) break; ++j;} if(!nd[j]) return true;} return false; }

// write through an MDL alias (bypasses VAD/section protection on image .text). Must be called attached.
static bool KWrite(PVOID dst, PVOID src, SIZE_T len){
    PMDL mdl=IoAllocateMdl(dst,(ULONG)len,FALSE,FALSE,NULL); if(!mdl) return false; bool ok=false;
    __try {
        MmProbeAndLockPages(mdl,KernelMode,IoReadAccess);
        PVOID map=MmMapLockedPagesSpecifyCache(mdl,KernelMode,MmNonCached,NULL,FALSE,NormalPagePriority);
        if(map){
            if(NT_SUCCESS(MmProtectMdlSystemAddress(mdl,PAGE_READWRITE))){ RtlCopyMemory(map,src,len); ok=true; }
            MmUnmapLockedPages(map,mdl);
        }
        MmUnlockPages(mdl);
    } __except(EXCEPTION_EXECUTE_HANDLER){ ok=false; }
    IoFreeMdl(mdl); return ok;
}

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT, PUNICODE_STRING)
{
    g_out[0]=0; g_off=0; A("ROVE CAVE-ONLY exec (no stomp):\r\n");
    PEPROCESS robP=NULL;
    for(ULONG_PTR pid=4; pid<0x40000 && !robP; pid+=4){ PEPROCESS p=NULL;
        if(NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)pid,&p))){ if(IsRbx(PsGetProcessImageFileName(p))){robP=p;} else ObDereferenceObject(p);} }
    if(!robP){ A("  Roblox NOT FOUND\r\n"); WriteProof(); return STATUS_SUCCESS; }

    UCHAR apc[0x40]={0};
    PUCHAR cave=NULL; ULONG caveLen=0; PVOID dbg=NULL; ULONG dbgSize=0; PVOID guardMem=NULL;
    ULONG64 robloxBase=0; int kwrote=0, hookInstalled=0; NTSTATUS sCave=-1;

    KeStackAttachProcess(robP,apc);
    __try {
        // 1) robloxBase = first LDR module (the main EXE)
        PUCHAR peb=(PUCHAR)PsGetProcessPeb(robP);
        if(peb && MmIsAddressValid(peb)){ PUCHAR ldr=*(PUCHAR*)(peb+0x18);
            if(ldr && MmIsAddressValid(ldr)){ PUCHAR first=*(PUCHAR*)(ldr+0x10);
                if(first && MmIsAddressValid(first)) robloxBase=(ULONG64)*(PVOID*)(first+0x30); } }
        // 2) backed code cave in dbghelp (longest run of 0xCC padding)
        if(peb && MmIsAddressValid(peb)){ PUCHAR ldr=*(PUCHAR*)(peb+0x18);
            if(ldr && MmIsAddressValid(ldr)){ PUCHAR head=ldr+0x10, cur=*(PUCHAR*)head;
                for(int i=0;i<256 && cur && cur!=head;++i){ wchar_t* nb=*(wchar_t**)(cur+0x60); USHORT nl=*(USHORT*)(cur+0x58)/2;
                    if(nb && MmIsAddressValid(nb) && WideHas(nb,nl,"dbghelp")){ dbg=*(PVOID*)(cur+0x30); dbgSize=*(ULONG*)(cur+0x40); break; } cur=*(PUCHAR*)cur; } } }
        if(dbg && dbgSize){ PUCHAR b=(PUCHAR)dbg; ULONG r=0; PUCHAR ra=NULL;
            for(ULONG o=0x1000;o<dbgSize;++o){ PUCHAR a=b+o; if(((ULONG_PTR)a&0xFFF)==0 && !MmIsAddressValid(a)){o+=0xFFF;r=0;continue;}
                if(*a==0xCC){ if(!r)ra=a; r++; if(r>caveLen){caveLen=r;cave=ra;} } else r=0; } }
        { char l[200]; RtlStringCbPrintfA(l,sizeof(l),"  robloxBase=%p cave=%p caveLen=%lu\r\n",(PVOID)robloxBase,cave,caveLen); A(l); }

        // 3) RW guard byte (cave is RX at runtime -> can't xchg into it)
        SIZE_T gsz=0x1000; ZwAllocateVirtualMemory((HANDLE)-1,&guardMem,0,&gsz,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
        if(guardMem) *(volatile UCHAR*)guardMem=0;

        if(robloxBase && cave && caveLen>=0x200 && guardMem){
            ULONG64 fnNewthread = robloxBase + RVA_LUA_NEWTHREAD;
            ULONG64 fnLuauLoad  = robloxBase + RVA_LUAU_LOAD;
            ULONG64 target      = robloxBase + RVA_LUA_RESUME;   // lua_resume (patch target + capture)
            // fixed cave layout: stub@+0x00, tramp@+0x100, chunk@+0x120, blob@+0x130
            PUCHAR  stubA  = cave;
            ULONG64 trampA = (ULONG64)cave + 0x100;
            ULONG64 chunkA = (ULONG64)cave + 0x120;
            ULONG64 blobA  = (ULONG64)cave + 0x130;

            // make the cave writable to lay everything down, then flip back to RX
            PVOID cb=cave; SIZE_T csz=caveLen; ULONG oc3;
            sCave=ZwProtectVirtualMemory((HANDLE)-1,&cb,&csz,PAGE_EXECUTE_READWRITE,&oc3);
            if(NT_SUCCESS(sCave)){
                // --- trampoline @+0x100: 16 stolen prologue bytes + jmp [rip] -> lua_resume+16 ---
                PUCHAR tr=(PUCHAR)trampA;
                for(int k=0;k<16;++k) tr[k]=((PUCHAR)target)[k];
                tr[16]=0xFF; tr[17]=0x25; *(ULONG*)(tr+18)=0; *(ULONG64*)(tr+22)=target+16;
                // --- chunkname @+0x120: "=Rove\0" ---
                { const char* cn="=Rove"; PUCHAR cp=(PUCHAR)chunkA; int k=0; for(;cn[k];++k) cp[k]=(UCHAR)cn[k]; cp[k]=0; }
                // --- blob @+0x130 ---
                { PUCHAR bp=(PUCHAR)blobA; for(ULONG k=0;k<kRoveBlobLen;++k) bp[k]=kRoveBlob[k]; }
                // --- exec stub @+0x00 ---
                UCHAR sc[256]; int i=0;
                sc[i++]=0x48;sc[i++]=0x83;sc[i++]=0xEC;sc[i++]=0x58;                 // sub rsp,0x58
                sc[i++]=0x48;sc[i++]=0x89;sc[i++]=0x4C;sc[i++]=0x24;sc[i++]=0x28;    // mov [rsp+0x28],rcx (L)
                sc[i++]=0x48;sc[i++]=0x89;sc[i++]=0x54;sc[i++]=0x24;sc[i++]=0x30;    // mov [rsp+0x30],rdx (from)
                sc[i++]=0x4C;sc[i++]=0x89;sc[i++]=0x44;sc[i++]=0x24;sc[i++]=0x38;    // mov [rsp+0x38],r8 (narg)
                sc[i++]=0x48;sc[i++]=0xB8;*(ULONG64*)(sc+i)=(ULONG64)guardMem;i+=8;  // mov rax,GUARD
                sc[i++]=0xB1;sc[i++]=0x01;                                          // mov cl,1
                sc[i++]=0x86;sc[i++]=0x08;                                          // xchg [rax],cl (atomic)
                sc[i++]=0x84;sc[i++]=0xC9;                                          // test cl,cl
                sc[i++]=0x0F;sc[i++]=0x85;int jpass1=i;*(ULONG*)(sc+i)=0;i+=4;       // jne PASS (rel32, patch later)
                // NL = lua_newthread(L)
                sc[i++]=0x48;sc[i++]=0x8B;sc[i++]=0x4C;sc[i++]=0x24;sc[i++]=0x28;    // mov rcx,[rsp+0x28]
                sc[i++]=0x48;sc[i++]=0xB8;*(ULONG64*)(sc+i)=fnNewthread;i+=8;        // mov rax,NEWTHREAD
                sc[i++]=0xFF;sc[i++]=0xD0;                                          // call rax
                sc[i++]=0x48;sc[i++]=0x89;sc[i++]=0x44;sc[i++]=0x24;sc[i++]=0x40;    // mov [rsp+0x40],rax (NL)
                // luau_load(NL, chunk, blob, len, 0)
                sc[i++]=0x48;sc[i++]=0x8B;sc[i++]=0x4C;sc[i++]=0x24;sc[i++]=0x40;    // mov rcx,[rsp+0x40]
                sc[i++]=0x48;sc[i++]=0xBA;*(ULONG64*)(sc+i)=chunkA;i+=8;             // mov rdx,CHUNK
                sc[i++]=0x49;sc[i++]=0xB8;*(ULONG64*)(sc+i)=blobA;i+=8;              // mov r8,BLOB
                sc[i++]=0x49;sc[i++]=0xB9;*(ULONG64*)(sc+i)=(ULONG64)kRoveBlobLen;i+=8; // mov r9,LEN
                sc[i++]=0x48;sc[i++]=0xC7;sc[i++]=0x44;sc[i++]=0x24;sc[i++]=0x20;*(ULONG*)(sc+i)=0;i+=4; // mov qword [rsp+0x20],0
                sc[i++]=0x48;sc[i++]=0xB8;*(ULONG64*)(sc+i)=fnLuauLoad;i+=8;         // mov rax,LUAULOAD
                sc[i++]=0xFF;sc[i++]=0xD0;                                          // call rax
                sc[i++]=0x85;sc[i++]=0xC0;                                          // test eax,eax
                sc[i++]=0x0F;sc[i++]=0x85;int jpass2=i;*(ULONG*)(sc+i)=0;i+=4;       // jnz PASS (load failed)
                // lua_resume(NL,0,0) via TRAMP (real resume)
                sc[i++]=0x48;sc[i++]=0x8B;sc[i++]=0x4C;sc[i++]=0x24;sc[i++]=0x40;    // mov rcx,[rsp+0x40]
                sc[i++]=0x31;sc[i++]=0xD2;                                          // xor edx,edx
                sc[i++]=0x45;sc[i++]=0x31;sc[i++]=0xC0;                             // xor r8d,r8d
                sc[i++]=0x48;sc[i++]=0xB8;*(ULONG64*)(sc+i)=trampA;i+=8;            // mov rax,TRAMP
                sc[i++]=0xFF;sc[i++]=0xD0;                                          // call rax
                int pass=i;
                sc[i++]=0x48;sc[i++]=0x8B;sc[i++]=0x4C;sc[i++]=0x24;sc[i++]=0x28;    // mov rcx,[rsp+0x28]
                sc[i++]=0x48;sc[i++]=0x8B;sc[i++]=0x54;sc[i++]=0x24;sc[i++]=0x30;    // mov rdx,[rsp+0x30]
                sc[i++]=0x4C;sc[i++]=0x8B;sc[i++]=0x44;sc[i++]=0x24;sc[i++]=0x38;    // mov r8,[rsp+0x38]
                sc[i++]=0x48;sc[i++]=0x83;sc[i++]=0xC4;sc[i++]=0x58;                 // add rsp,0x58
                sc[i++]=0x48;sc[i++]=0xB8;*(ULONG64*)(sc+i)=trampA;i+=8;            // mov rax,TRAMP
                sc[i++]=0xFF;sc[i++]=0xE0;                                          // jmp rax
                *(ULONG*)(sc+jpass1)=(ULONG)(pass-(jpass1+4));                       // patch jne rel32
                *(ULONG*)(sc+jpass2)=(ULONG)(pass-(jpass2+4));                       // patch jnz rel32
                for(int k=0;k<i;++k) stubA[k]=sc[k];
                { char sl[48]; RtlStringCbPrintfA(sl,sizeof(sl),"  stubLen=%d\r\n",i); A(sl); }

                // flip cave back to RX
                PVOID cb2=cave; SIZE_T csz2=caveLen; ULONG oc6; ZwProtectVirtualMemory((HANDLE)-1,&cb2,&csz2,PAGE_EXECUTE_READ,&oc6);

                // 4) patch lua_resume head -> jmp [rip] -> stub (via MDL; VAD section protection can't change)
                ULONG64 patchTgt = PASSTHRU_ONLY ? trampA : (ULONG64)stubA;
                UCHAR patch[16]; patch[0]=0xFF;patch[1]=0x25;*(ULONG*)(patch+2)=0;*(ULONG64*)(patch+6)=patchTgt;patch[14]=0x90;patch[15]=0x90;
                kwrote = KWrite((PVOID)target,patch,16)?1:0;
                if(kwrote) hookInstalled=1;
            }
            { char hl[200]; RtlStringCbPrintfA(hl,sizeof(hl),"  target=%p sCave=0x%08X kwrote=%d hookInstalled=%d stub=%p tramp=%p blob=%p\r\n",(PVOID)target,sCave,kwrote,hookInstalled,stubA,(PVOID)trampA,(PVOID)blobA); A(hl); }
        } else {
            A("  PRECONDITION FAIL (base/cave/guard)\r\n");
        }
    } __except(EXCEPTION_EXECUTE_HANDLER){ A("  SEH exception\r\n"); }

    KeUnstackDetachProcess(apc);
    WriteProof();
    ObDereferenceObject(robP);
    return STATUS_SUCCESS;
}
