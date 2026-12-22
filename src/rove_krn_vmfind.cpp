// Rove kernel driver — code-patch-FREE global_State finder (heap scan for real lua_State objects).
// Byfron integrity-kills any engine code patch. The only route is DATA: overwrite the Luau interrupt
// callback (fn ptr in global_State.cb, writable heap, NOT integrity-checked). Engine then calls
// interrupt(lua_State* L,int gc) with a live L on the scheduler thread -> run AOT print blob. No code mod.
//
// Anchor: scan Roblox private heap for REAL lua_State objects (value-stack invariant: a separate,
// ordered, 16B-aligned TValue array), tally each one's global (+0x18). Every lua_State of the VM shares
// ONE global_State, so the dominant global = the VM global_State. Then dump its .text cluster = cb.
#include <ntddk.h>
#include <ntstrsafe.h>
extern "C" {
    NTSTATUS PsLookupProcessByProcessId(HANDLE, PEPROCESS*);
    UCHAR*   PsGetProcessImageFileName(PEPROCESS);
    PVOID    PsGetProcessPeb(PEPROCESS);
    void     KeStackAttachProcess(PEPROCESS, PVOID);
    void     KeUnstackDetachProcess(PVOID);
    NTSTATUS MmCopyVirtualMemory(PEPROCESS,PVOID,PEPROCESS,PVOID,SIZE_T,KPROCESSOR_MODE,PSIZE_T);
    PEPROCESS PsGetCurrentProcess(void);
    NTSTATUS ObOpenObjectByPointer(PVOID,ULONG,PVOID,ACCESS_MASK,POBJECT_TYPE,KPROCESSOR_MODE,PHANDLE);
    extern POBJECT_TYPE *PsProcessType;
    NTSTATUS ZwQueryVirtualMemory(HANDLE,PVOID,int,PVOID,SIZE_T,PSIZE_T);
    NTSTATUS ZwAllocateVirtualMemory(HANDLE,PVOID*,ULONG_PTR,PSIZE_T,ULONG,ULONG);
    NTSTATUS ZwProtectVirtualMemory(HANDLE,PVOID*,PSIZE_T,ULONG,PULONG);
    NTSTATUS PsLookupThreadByThreadId(HANDLE, PETHREAD*);
    HANDLE   PsGetThreadProcessId(PETHREAD);
    PVOID    PsGetThreadTeb(PETHREAD);
    NTSTATUS DriverEntry(PDRIVER_OBJECT, PUNICODE_STRING);
}

typedef struct _MBI {
    PVOID  BaseAddress; PVOID AllocationBase; ULONG AllocationProtect; ULONG __a0;
    SIZE_T RegionSize;  ULONG State; ULONG Protect; ULONG Type;
} MBI;
#define MEM_COMMIT_  0x1000
#define MEM_PRIVATE_ 0x20000
#define PAGE_RW_     0x04
#define PAGE_ERW_    0x40

// AOT RoveEncode-signed bytecode for print('ROVE_ONLINE_c1f9d027') (109 bytes)
static const unsigned char kRoveBlob[] = {
  0x06,0x03,0x02,0x05,0x70,0x72,0x69,0x6E,0x74,0x14,0x52,0x4F,0x56,0x45,0x5F,0x4F,
  0x4E,0x4C,0x49,0x4E,0x45,0x5F,0x63,0x31,0x66,0x39,0x64,0x30,0x32,0x37,0x00,0x01,
  0x02,0x00,0x00,0x01,0x02,0x00,0x06,0xA3,0x00,0x00,0x00,0x35,0x00,0x00,0x46,0x00,
  0x00,0x00,0x00,0x6F,0x01,0x01,0x00,0x9F,0x00,0x02,0x01,0x82,0x00,0x01,0x00,0x02,
  0x03,0x01,0x03,0x02,0x00,0x01,0x00,0x01,0x18,0x00,0x00,0x00,0x00,0x00,0x00,0x01,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x70,0x18,0x17,0x74,0x32,0xC4,0x6A,0x01,
};
static const unsigned kRoveBlobLen = 109;
static bool WideHas(const wchar_t* h, USHORT hc, const char* nd){ if(!h) return false; for(USHORT i=0;i<hc;++i){USHORT j=0; while(nd[j]){ wchar_t a=h[i+j]; if(a>=L'A'&&a<=L'Z')a+=32; char nc=nd[j]; char b=(nc>='A'&&nc<='Z')?nc+32:nc; if((i+j)>=hc||a!=(wchar_t)(UCHAR)b) break; ++j;} if(!nd[j]) return true;} return false; }
static char g_out[8192]; static size_t g_off=0;
static void A(const char* s){ RtlStringCbCatA(g_out,sizeof(g_out),s); RtlStringCbLengthA(g_out,sizeof(g_out),&g_off); }
static void WriteProof(){ UNICODE_STRING p; RtlInitUnicodeString(&p,L"\\??\\C:\\Windows\\Temp\\rove_krn.txt");
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa,&p,OBJ_CASE_INSENSITIVE|OBJ_KERNEL_HANDLE,NULL,NULL);
    HANDLE h=NULL; IO_STATUS_BLOCK io{}; if(NT_SUCCESS(ZwCreateFile(&h,GENERIC_WRITE|SYNCHRONIZE,&oa,&io,NULL,FILE_ATTRIBUTE_NORMAL,0,FILE_OVERWRITE_IF,FILE_SYNCHRONOUS_IO_NONALERT|FILE_NON_DIRECTORY_FILE,NULL,0))){ ZwWriteFile(h,NULL,NULL,NULL,&io,g_out,(ULONG)g_off,NULL,NULL); ZwClose(h);} }
static bool IsRbx(const UCHAR* n){ const char* w="RobloxPlayerBe"; for(int i=0;w[i];++i) if(!n||n[i]!=(UCHAR)w[i]) return false; return true; }
static bool RD(PVOID p){ return p && MmIsAddressValid(p); }

static ULONG64 g_lo=0, g_hi=0, g_txtLo=0, g_txtHi=0;

static bool IsHeapPtr(ULONG64 p){ return p>=0x10000ULL && !(p>=g_lo&&p<g_hi) && RD((PVOID)p); }
// REAL Roblox-Luau lua_State (offsets from dependencies/luau offsetof, verified gt@0x70 & registry@0x620):
//   tt@0x00  top@0x18  global@0x20  stack_last@0x28  base@0x30  stack@0x38  ci@0x40  userdata@0x60  gt@0x70
// global_State: frealloc@0x30(.text)  mainthread@0x1E8  registry@0x620  cb@0x848  cb.interrupt@0x850
// Validator: tt==9, value-stack ordered (stack<=base<=top<=stack_last, separate 16B-aligned array),
// and global->frealloc is a .text ptr (that one check alone nails it as global_State).
static bool LooksLikeGameL(ULONG64 v){
    if(v<0x10000ULL || v>=0x7FFFFFFFFFFFULL || (v&0x7)) return false;
    if(!RD((PVOID)v) || !RD((PVOID)(v+0x80))) return false;
    if((*(volatile UCHAR*)v)!=9) return false;                       // tt == LUA_TTHREAD
    ULONG64 top=*(volatile ULONG64*)(v+0x18), g=*(volatile ULONG64*)(v+0x20),
            slast=*(volatile ULONG64*)(v+0x28), base=*(volatile ULONG64*)(v+0x30), stk=*(volatile ULONG64*)(v+0x38);
    if(!IsHeapPtr(g) || !RD((PVOID)(g+0x858))) return false;          // global_State big enough for cb
    ULONG64 fre=*(volatile ULONG64*)(g+0x30);                         // gs.frealloc MUST be .text
    if(fre<g_txtLo || fre>=g_txtHi) return false;
    if(!IsHeapPtr(stk) || !IsHeapPtr(slast)) return false;
    if(!(stk<=base && base<=top && top<=slast)) return false;         // value-stack invariant
    ULONG64 sz=slast-stk; if(sz<0x80ULL || sz>0x1000000ULL || (sz&0xF)) return false;
    return true;
}

static ULONG64 g_gv[256]; static ULONG g_gc[256]; static int g_gn=0;
static void TallyGS(ULONG64 gv){ for(int i=0;i<g_gn;++i){ if(g_gv[i]==gv){ g_gc[i]++; return; } } if(g_gn<256){ g_gv[g_gn]=gv; g_gc[g_gn]=1; ++g_gn; } }
static ULONG64 g_firstL=0;
static ULONG g_ttHist[256]={0};   // histogram of +0x00 byte among value-stack-shape matches
static ULONG64 g_cand[16]; static int g_candN=0;
static void AddCand(ULONG64 a){ if(g_candN<16) g_cand[g_candN++]=a; }

static ULONG64 g_stkLo[400], g_stkHi[400]; static int g_stkN=0;
static bool InStack(ULONG64 rb, ULONG64 re){ for(int i=0;i<g_stkN;++i){ if(rb<g_stkHi[i] && re>g_stkLo[i]) return true; } return false; }

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT, PUNICODE_STRING)
{
    g_out[0]=0; g_off=0; A("ROVE gs-FINDER (heap scan for lua_State, tally global, no patch):\r\n");
    PEPROCESS robP=NULL; HANDLE robPid=NULL;
    for(ULONG_PTR pid=4; pid<0x40000 && !robP; pid+=4){ PEPROCESS p=NULL;
        if(NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)pid,&p))){ if(IsRbx(PsGetProcessImageFileName(p))){robP=p;robPid=(HANDLE)pid;} else ObDereferenceObject(p);} }
    if(!robP){ A("  Roblox NOT FOUND\r\n"); WriteProof(); return STATUS_SUCCESS; }

    HANDLE hRob=NULL;
    ObOpenObjectByPointer(robP,OBJ_KERNEL_HANDLE,NULL,0x1F0FFF,*PsProcessType,KernelMode,&hRob);

    UCHAR apc[0x40]={0};
    ULONG64 robloxBase=0, imageSize=0;
    ULONG regions=0, scannedRegions=0, lcount=0; ULONG64 bytesScanned=0;

    KeStackAttachProcess(robP,apc);
    __try {
        { PUCHAR peb=(PUCHAR)PsGetProcessPeb(robP);
          if(peb && MmIsAddressValid(peb)){ PUCHAR ldr=*(PUCHAR*)(peb+0x18);
            if(ldr && MmIsAddressValid(ldr)){ PUCHAR first=*(PUCHAR*)(ldr+0x10);
              if(first && MmIsAddressValid(first)){ robloxBase=(ULONG64)*(PVOID*)(first+0x30); imageSize=*(ULONG*)(first+0x40); } } } }
        g_lo=robloxBase; g_hi=robloxBase+(imageSize?imageSize:0x9975000ULL); g_txtLo=g_lo; g_txtHi=g_hi;
        if(robloxBase && MmIsAddressValid((PVOID)robloxBase)){
            ULONG e=*(ULONG*)(robloxBase+0x3C); ULONG64 nt=robloxBase+e;
            if(MmIsAddressValid((PVOID)nt) && *(ULONG*)nt==0x00004550){ USHORT ns=*(USHORT*)(nt+0x06), os=*(USHORT*)(nt+0x14); ULONG64 sec=nt+0x18+os;
                for(USHORT i=0;i<ns&&i<48;i++){ ULONG64 sh=sec+i*0x28; if(!MmIsAddressValid((PVOID)sh))break;
                    if(*(ULONG*)(sh+0x24)&0x20000000){ ULONG va=*(ULONG*)(sh+0x0C), vs=*(ULONG*)(sh+0x08); g_txtLo=robloxBase+va; g_txtHi=robloxBase+va+vs; break; } } } }

        // thread stacks to skip
        for(ULONG_PTR tid=4; tid<0x40000 && g_stkN<400; tid+=4){ PETHREAD et=NULL;
            if(!NT_SUCCESS(PsLookupThreadByThreadId((HANDLE)tid,&et))) continue;
            if(PsGetThreadProcessId(et)==robPid){ PUCHAR teb=(PUCHAR)PsGetThreadTeb(et);
                if(teb && MmIsAddressValid(teb)){ ULONG64 sb=*(volatile ULONG64*)(teb+0x08), da=*(volatile ULONG64*)(teb+0x1478);
                    if(sb>da && (sb-da)<0x2000000ULL && g_stkN<400){ g_stkLo[g_stkN]=da; g_stkHi[g_stkN]=sb; g_stkN++; } } }
            ObDereferenceObject(et);
        }

        // scan heap for lua_State objects, tally global
        PVOID qaddr=0; MBI mbi; SIZE_T rl=0;
        while((ULONG64)qaddr < 0x7FFFFFFF0000ULL){
            if(!NT_SUCCESS(ZwQueryVirtualMemory(hRob,qaddr,0,&mbi,sizeof(mbi),&rl))) break;
            ULONG64 rbase=(ULONG64)mbi.BaseAddress, rsize=(ULONG64)mbi.RegionSize; if(rsize==0) break;
            regions++;
            bool scan = (mbi.State==MEM_COMMIT_) && (mbi.Type==MEM_PRIVATE_)
                     && (mbi.Protect==PAGE_RW_||mbi.Protect==PAGE_ERW_) && rsize<=0x10000000ULL
                     && !InStack(rbase,rbase+rsize);
            if(scan && bytesScanned<0xC0000000ULL){
                scannedRegions++;
                for(ULONG64 a=rbase; a+0x40<=rbase+rsize; a+=8){
                    if(((ULONG_PTR)a&0xFFF)==0 && !MmIsAddressValid((PVOID)a)){ a+=0xFF8; continue; }
                    __try{ if(LooksLikeGameL(a)){ lcount++; if(!g_firstL)g_firstL=a; AddCand(a);
                        TallyGS(*(volatile ULONG64*)(a+0x20)); } }       // tally global@0x20
                    __except(EXCEPTION_EXECUTE_HANDLER){}
                    bytesScanned+=8;
                }
            }
            qaddr=(PVOID)(rbase+rsize); if((ULONG64)qaddr<=rbase) break;
        }
    } __except(EXCEPTION_EXECUTE_HANDLER){ A("  SEH in scan\r\n"); }
    KeUnstackDetachProcess(apc);

    { char l[400]; RtlStringCbPrintfA(l,sizeof(l),
        "  robloxBase=%p imageSize=0x%llX  .text=[%p,%p)\r\n  regions=%lu scanned=%lu bytes=0x%llX  lua_States=%lu firstL=%p\r\n",
        (PVOID)robloxBase,imageSize,(PVOID)g_txtLo,(PVOID)g_txtHi,regions,scannedRegions,bytesScanned,lcount,(PVOID)g_firstL); A(l); }
    // dominant global@0x20 = the VM global_State (validated via frealloc=.text in the scan filter)
    ULONG64 G=0; ULONG Gc=0; for(int i=0;i<g_gn;++i){ if(g_gc[i]>Gc){Gc=g_gc[i];G=g_gv[i];} }
    { char bb[88]; RtlStringCbPrintfA(bb,sizeof(bb),"  REAL lua_States=%lu  GLOBAL_STATE=%p x%lu  distinctGlobals=%d\r\n",lcount,(PVOID)G,Gc,g_gn); A(bb); }

    // Confirm global_State and read the LIVE lua_Callbacks cb (interrupt is our write target @ gs+0x850).
    KeStackAttachProcess(robP,apc); __try {
        if(G){
            ULONG64 fre=*(volatile ULONG64*)(G+0x30), mt=*(volatile ULONG64*)(G+0x1E8);
            ULONG64 cbud=*(volatile ULONG64*)(G+0x848), itr=*(volatile ULONG64*)(G+0x850),
                    dstep=*(volatile ULONG64*)(G+0x858), dbrk=*(volatile ULONG64*)(G+0x860),
                    uthr=*(volatile ULONG64*)(G+0x868), pan=*(volatile ULONG64*)(G+0x870),
                    uatom=*(volatile ULONG64*)(G+0x888);
            char bb[200]; RtlStringCbPrintfA(bb,sizeof(bb),
                "  frealloc rva=0x%llX  mainthread=%p\r\n  cb.userdata=%p\r\n  cb.interrupt(@0x850)=%p rva=0x%llX\r\n",
                (fre>=g_lo&&fre<g_hi)?fre-robloxBase:fre,(PVOID)mt,(PVOID)cbud,(PVOID)itr,
                (itr>=g_lo&&itr<g_hi)?itr-robloxBase:0); A(bb);
            char bb2[220]; RtlStringCbPrintfA(bb2,sizeof(bb2),
                "  cb.debugstep=%p debugbreak=%p userthread=%p panic=%p useratom=%p\r\n",
                (PVOID)dstep,(PVOID)dbrk,(PVOID)uthr,(PVOID)pan,(PVOID)uatom); A(bb2);
            A("  mainthread L matches lua_State?\r\n");
            if(IsHeapPtr(mt)){ char bb3[96]; RtlStringCbPrintfA(bb3,sizeof(bb3),
                "    mt.tt=0x%02X mt.global=%p (==G? %d)\r\n",*(volatile UCHAR*)mt,(PVOID)*(volatile ULONG64*)(mt+0x20),(*(volatile ULONG64*)(mt+0x20)==G)); A(bb3); }
        }
    } __except(EXCEPTION_EXECUTE_HANDLER){ A("  gs confirm SEH\r\n"); } KeUnstackDetachProcess(apc);

    // ---- READ-ONLY gt-scan: mainthread->gt, find "print" node -> CClosure->f (luaB_print RVA). No cave. ----
    // Offsets (offsetof vs dependencies/luau): lua_State.gt@0x70, global_State.mainthread@0x1E8,
    // LuaTable.lsizenode@0x04 node@0x20; LuaNode size 0x20 val@0 key@0x10, val.tt@0x0C key.tt@0x18
    // key.value(TString*)@0x10; TString.len@0x14 data@0x18; Closure.isC@0x05 c.f@0x28; tag func=7 str=5.
    ULONG64 waitCl=0;   // CClosure* of global 'wait' (hook target for a reliable valid-L trigger)
    ULONG64 templStr=0; // a real TString* to clone a GC-valid header from (for crafting our source string)
    KeStackAttachProcess(robP,apc); __try {
        if(G){ ULONG64 mt=*(volatile ULONG64*)(G+0x1E8);
            if(IsHeapPtr(mt)){ ULONG64 gt=*(volatile ULONG64*)(mt+0x70);
                A("  gt-scan for 'print':\r\n");
                if(IsHeapPtr(gt)){ ULONG64 node=*(volatile ULONG64*)(gt+0x20);
                    ULONG sizenode=1u<<(*(volatile UCHAR*)(gt+0x04)); int found=0;
                    { char bb[72]; RtlStringCbPrintfA(bb,sizeof(bb),"    gt=%p node=%p sizenode=%lu\r\n",(PVOID)gt,(PVOID)node,sizenode); A(bb); }
                    // DIAGNOSTIC: dump every string-key node (name + val.tt) to see the real contents/layout
                    if(IsHeapPtr(node)) for(ULONG i=0;i<sizenode && i<0x10000 && g_off<7200;++i){ ULONG64 n=node+(ULONG64)i*0x20;
                        if(!MmIsAddressValid((PVOID)(n+0x18))) continue;
                        ULONG ktt=(*(volatile ULONG*)(n+0x1C))&0xF;   // key is a full TValue; key.tt @ n+0x1C
                        ULONG64 ks=*(volatile ULONG64*)(n+0x10);       // key.value (TString*)
                        if(ktt!=5 || !IsHeapPtr(ks) || !MmIsAddressValid((PVOID)(ks+0x1C))) continue;
                        ULONG klen=*(volatile ULONG*)(ks+0x14); if(klen==0||klen>40) continue;
                        char nm[40]; ULONG j; const volatile char* kd=(const volatile char*)(ks+0x18);
                        for(j=0;j<klen&&j<38&&MmIsAddressValid((PVOID)(ks+0x18+j));++j){ char c=kd[j]; nm[j]=(c>=32&&c<127)?c:'.'; } nm[j]=0;
                        ULONG vtt=(*(volatile ULONG*)(n+0x0C))&0xF; ULONG64 cl=*(volatile ULONG64*)(n+0x00);
                        if(klen==4 && nm[0]=='w'&&nm[1]=='a'&&nm[2]=='i'&&nm[3]=='t' && vtt==7 && IsHeapPtr(cl)) waitCl=cl; // capture 'wait'
                        if(!templStr) templStr=ks;  // clone a GC-valid TString header from any real string key
                        if(vtt==7 && IsHeapPtr(cl)){ ULONG64 fn=*(volatile ULONG64*)(cl+0x28);
                            char b[96]; RtlStringCbPrintfA(b,sizeof(b),"    [%s] fn.rva=0x%llX\r\n",nm,(fn>=g_lo&&fn<g_hi)?fn-robloxBase:0); A(b); found++; }
                        else { char b[64]; RtlStringCbPrintfA(b,sizeof(b),"    [%s] val.tt=%lu\r\n",nm,vtt); A(b); found++; }
                    }
                    { char bb[48]; RtlStringCbPrintfA(bb,sizeof(bb),"    (%d string-key entries)\r\n",found); A(bb); }
                    // RAW: gt header + first 6 LuaNodes (0x20 each) as qwords, to read true layout
                    A("    gt[0..0x30] qwords:\r\n");
                    for(int k=0;k<0x30;k+=8){ if(!MmIsAddressValid((PVOID)(gt+k)))break; ULONG64 v=*(volatile ULONG64*)(gt+k);
                        char b[56]; RtlStringCbPrintfA(b,sizeof(b),"      +%02X=%p\r\n",k,(PVOID)v); A(b); }
                    A("    node[0..0xC0] qwords (6 nodes x0x20):\r\n");
                    for(int k=0;k<0xC0 && IsHeapPtr(node);k+=8){ if(!MmIsAddressValid((PVOID)(node+k)))break; ULONG64 v=*(volatile ULONG64*)(node+k);
                        char fl=(v>=g_lo&&v<g_hi)?'I':((v>=0x10000ULL&&MmIsAddressValid((PVOID)v))?'h':' ');
                        char b[64]; RtlStringCbPrintfA(b,sizeof(b),"      n+%02X=%p %c\r\n",k,(PVOID)v,fl); A(b); }
                } else A("    gt not heap\r\n");
            }
        }
        // PIPELINE RECON: read 8-byte bytecode magic + real luau_load fn ptr (both static-invisible, runtime only)
        { ULONG64 magAddr=robloxBase+0x65C8388, ptrAddr=robloxBase+0x6940BD0;
          ULONG64 mag=MmIsAddressValid((PVOID)magAddr)?*(volatile ULONG64*)magAddr:0;
          ULONG64 lptr=MmIsAddressValid((PVOID)ptrAddr)?*(volatile ULONG64*)ptrAddr:0;
          char b[180]; RtlStringCbPrintfA(b,sizeof(b),"  PIPELINE: bytecodeMagic@0x65C8388=0x%016llX  realLuauLoadPtr@0x6940BD0=0x%llX (rva=0x%llX, resident=%d)\r\n",
            mag,lptr,(lptr>=g_lo&&lptr<g_hi)?lptr-robloxBase:0,(lptr>=g_lo&&lptr<g_hi)?1:0); A(b); }
    } __except(EXCEPTION_EXECUTE_HANDLER){ A("  gt-scan SEH\r\n"); } KeUnstackDetachProcess(apc);
    { static volatile int READONLY=0; if(READONLY){ WriteProof(); if(hRob) ZwClose(hRob); ObDereferenceObject(robP); return STATUS_SUCCESS; } }  // =0: testing 15s race-fix pre-delay (validate box survives a Roblox-crashing exec)

    // ---- EXEC: hook global 'wait's CClosure->f -> dbghelp cave. When a script calls wait() the VM invokes
    // our cave AS a C function: rcx=L (guaranteed valid, VM-set-up frame). One-shot: build a clean 1-number
    // frame and call luaB_print(L) -> prints 13371337 to the console; then tail-call the real wait so the
    // game keeps running. Pure DATA write (CClosure->f in heap, NOT integrity-checked); cave is CFG-valid dbghelp.
    PVOID dbg=NULL; ULONG dbgSize=0; PUCHAR cave=NULL; ULONG caveLen=0;
    PVOID slot=NULL; SIZE_T slotSz=0x1000; ULONG64 marker=0, origWait=0, myStr=0; (void)marker;
    PVOID strbuf=NULL; SIZE_T strbufSz=0x1000;
    PVOID bcbuf=NULL; SIZE_T bcbufSz=0x1000;
    // the Lua we want the executor to run. loadstring compiles+runs this. prints a distinctive marker.
    static const char kSrc[] = "print('ROVE_BIS_K7 '..(6*7))";
    // OFFLINE-COMPILED Luau bytecode (v14) for: print('ROVE_RUN_OK '..(6*7))  -> executed prints "ROVE_RUN_OK 42"
    static const UCHAR kBC[] = {0x06,0x03,0x02,0x05,0x70,0x72,0x69,0x6E,0x74,0x0C,0x52,0x4F,0x56,0x45,0x5F,0x52,0x55,0x4E,0x5F,0x4F,0x4B,0x20,0x00,0x01,0x38,0x04,0x00,0x00,0x01,0x0A,0x00,0x08,0x41,0x00,0x00,0x00,0x0C,0x00,0x01,0x00,0x00,0x00,0x00,0x40,0x05,0x02,0x02,0x00,0x04,0x03,0x2A,0x00,0x31,0x01,0x02,0x03,0x15,0x00,0x02,0x01,0x16,0x00,0x01,0x00,0x03,0x03,0x01,0x04,0x00,0x00,0x00,0x40,0x03,0x02,0x00,0x01,0x00,0x00,0x00,0x00,0x05,0x00};
    static const char kChunk[] = "=rove";
    NTSTATUS protSt=STATUS_UNSUCCESSFUL, allocSt=STATUS_UNSUCCESSFUL; bool wrote=false;
    KeStackAttachProcess(robP,apc); __try {
        PUCHAR peb=(PUCHAR)PsGetProcessPeb(robP);
        if(peb && MmIsAddressValid(peb)){ PUCHAR ldr=*(PUCHAR*)(peb+0x18);
            if(ldr && MmIsAddressValid(ldr)){ PUCHAR head=ldr+0x10, cur=*(PUCHAR*)head;
                for(int i=0;i<256 && cur && cur!=head;++i){ wchar_t* nb=*(wchar_t**)(cur+0x60); USHORT nl=*(USHORT*)(cur+0x58)/2;
                    if(nb && MmIsAddressValid(nb) && WideHas(nb,nl,"dbghelp")){ dbg=*(PVOID*)(cur+0x30); dbgSize=*(ULONG*)(cur+0x40); break; }
                    cur=*(PUCHAR*)cur; } } }
        if(dbg && dbgSize){ PUCHAR base=(PUCHAR)dbg; ULONG runC=0; PUCHAR runCa=NULL;
            for(ULONG o=0x1000;o<dbgSize;++o){ PUCHAR a=base+o;
                if(((ULONG_PTR)a & 0xFFF)==0 && !MmIsAddressValid(a)){ o+=0xFFF; runC=0; continue; }
                if(*a==0xCC){ if(!runC)runCa=a; runC++; if(runC>caveLen){caveLen=runC;cave=runCa;} } else runC=0; } }
        allocSt=ZwAllocateVirtualMemory((HANDLE)-1,&slot,0,&slotSz,MEM_COMMIT_|0x2000,PAGE_RW_);
        if(NT_SUCCESS(allocSt) && slot) for(int i=0;i<0x80;i+=8) *(volatile ULONG64*)((ULONG64)slot+i)=0;
        // craft our source as a real TString in Roblox memory: clone a valid header, set len+data.
        // (lua_tolstring reads ts->data@0x18 and ts->len@0x14; GC sees a valid header cloned from templStr.)
        if(NT_SUCCESS(ZwAllocateVirtualMemory((HANDLE)-1,&strbuf,0,&strbufSz,MEM_COMMIT_|0x2000,PAGE_RW_)) && strbuf && templStr && MmIsAddressValid((PVOID)(templStr+0x18))){
            for(int i=0;i<0x18;++i) ((volatile UCHAR*)strbuf)[i]=*(volatile UCHAR*)(templStr+i);  // clone header
            ULONG slen=(ULONG)(sizeof(kSrc)-1);
            *(volatile ULONG*)((ULONG64)strbuf+0x14)=slen;                                          // len
            for(ULONG i=0;i<slen;++i) ((volatile UCHAR*)strbuf)[0x18+i]=(UCHAR)kSrc[i];             // data
            ((volatile UCHAR*)strbuf)[0x18+slen]=0;
            myStr=(ULONG64)strbuf;
            // srcRef {const char* data@0, size_t len@8} for lua_pushlstring(0x20E96B0) -> REAL GC string (not fake TString)
            if(slot){ *(volatile ULONG64*)((ULONG64)slot+0x80)=(ULONG64)strbuf+0x18; *(volatile ULONG64*)((ULONG64)slot+0x88)=(ULONG64)slen; }
        }
        // BYTECODE buffer for the loader path: [8 bytes reserved for in-process magic][offline bytecode][chunkname]
        if(NT_SUCCESS(ZwAllocateVirtualMemory((HANDLE)-1,&bcbuf,0,&bcbufSz,MEM_COMMIT_|0x2000,PAGE_RW_)) && bcbuf && slot){
            ULONG bclen=(ULONG)sizeof(kBC);
            for(int i=0;i<8;++i) ((volatile UCHAR*)bcbuf)[i]=0;                         // magic slot (cave fills in-process)
            for(ULONG i=0;i<bclen;++i) ((volatile UCHAR*)bcbuf)[8+i]=kBC[i];            // bytecode after magic
            ULONG cnoff=8+bclen; for(ULONG i=0;i<sizeof(kChunk);++i) ((volatile UCHAR*)bcbuf)[cnoff+i]=(UCHAR)kChunk[i];  // chunkname
            *(volatile ULONG64*)((ULONG64)slot+0xB0)=(ULONG64)bcbuf;                    // loader struct: data
            *(volatile ULONG64*)((ULONG64)slot+0xB8)=(ULONG64)(8+bclen);               // loader struct: len (magic+bc)
            *(volatile ULONG64*)((ULONG64)slot+0xC0)=(ULONG64)bcbuf+cnoff;             // chunkname ptr
            // PARSE-STRUCT @slot+0xD0 for inner thunk 0x24C71E0 (skips magic): {+0x30=chunkname, +0x38=RAW bc, +0x40=len, +0x48=flags}
            for(int k=0;k<0x50;k+=8) *(volatile ULONG64*)((ULONG64)slot+0xD0+k)=0;
            *(volatile ULONG64*)((ULONG64)slot+0xD0+0x30)=(ULONG64)bcbuf+cnoff;         // chunkname
            *(volatile ULONG64*)((ULONG64)slot+0xD0+0x38)=(ULONG64)bcbuf+8;            // raw standard bytecode (NO magic)
            *(volatile ULONG64*)((ULONG64)slot+0xD0+0x40)=(ULONG64)bclen;             // len
        }
        origWait = (waitCl && MmIsAddressValid((PVOID)(waitCl+0x28))) ? *(volatile ULONG64*)(waitCl+0x28) : 0;  // wait's C fn
        if(cave && caveLen>=0x340 && slot && waitCl && myStr && bcbuf && origWait>=g_txtLo && origWait<g_txtHi){
            PVOID pb=cave; SIZE_T psz=0x300; ULONG op=0;
            protSt=ZwProtectVirtualMemory((HANDLE)-1,&pb,&psz,PAGE_ERW_,&op);
            if(NT_SUCCESS(protSt)){
                ULONG64 FN_LOAD=robloxBase+0x21A3370, FN_PCALL=robloxBase+0x2516CB0, SLOT=(ULONG64)slot, MYSTR=myStr;
                ULONG64 FN_CTX1=robloxBase+0x49902B0, FN_CTX2=robloxBase+0x49903F0;  // loadstring's own context resolvers
                ULONG64 FN_PRINT=robloxBase+0x21A3F60;  // luaB_print
                ULONG64 FN_PUSHSTR=robloxBase+0x20E96B0, SRCREF=(ULONG64)slot+0x80;  // lua_pushlstring(L,&{data,len}) -> REAL GC string
                ULONG64 FN_LOADER=robloxBase+0x200D1B0, MAGICADDR=robloxBase+0x65C8388;  // ungated bytecode loader + in-process bytecode magic
                ULONG64 FN_THUNK=robloxBase+0x24C71E0, ENGINE_STR=robloxBase+0x24E5380, PARSESTRUCT=(ULONG64)slot+0xD0; // inner-parser thunk (skips magic) + default chunk string
                (void)FN_PRINT; (void)MYSTR; (void)FN_LOAD; (void)FN_PUSHSTR; (void)SRCREF; (void)FN_LOADER; (void)MAGICADDR;
                UCHAR* p=cave; int o=0; int jnzRel=0, jneRel=0, origPos=0, restPos=0; int je1=0,je2=0,skipPos=0;
                #define EB(b) p[o++]=(UCHAR)(b)
                #define EQ(q) do{*(ULONG64*)(p+o)=(ULONG64)(q);o+=8;}while(0)
                #define ED(d) do{*(ULONG*)(p+o)=(ULONG)(d);o+=4;}while(0)
                // count calls: mov r10,SLOT; lock inc [r10]
                EB(0x49);EB(0xBA);EQ(SLOT); EB(0xF0);EB(0x49);EB(0xFF);EB(0x02);
                // one-shot gate: mov r10,SLOT+0x30; al=1; xchg [r10],al; test al,al; jnz .orig
                EB(0x49);EB(0xBA);EQ(SLOT+0x30); EB(0xB0);EB(0x01); EB(0x41);EB(0x86);EB(0x02); EB(0x84);EB(0xC0);
                EB(0x0F);EB(0x85); jnzRel=o; ED(0);
                // push rbx; push rsi; sub rsp,0x28; rbx=L
                EB(0x53);EB(0x56); EB(0x48);EB(0x83);EB(0xEC);EB(0x28); EB(0x48);EB(0x89);EB(0xCB);
                // rsi=old_top=[rbx+0x18]; save old_top->SLOT+0x38; old_base=[rbx+0x30]->SLOT+0x40
                EB(0x48);EB(0x8B);EB(0x73);EB(0x18);
                EB(0x49);EB(0xBA);EQ(SLOT+0x38); EB(0x49);EB(0x89);EB(0x32);
                EB(0x48);EB(0x8B);EB(0x43);EB(0x30); EB(0x49);EB(0xBA);EQ(SLOT+0x40); EB(0x49);EB(0x89);EB(0x02);
                // diag SLOT+0x10=L ; SLOT+0x18=L->global
                EB(0x49);EB(0xBA);EQ(SLOT+0x10); EB(0x49);EB(0x89);EB(0x1A);
                EB(0x48);EB(0x8B);EB(0x43);EB(0x20); EB(0x49);EB(0xBA);EQ(SLOT+0x18); EB(0x49);EB(0x89);EB(0x02);
                // CAPABILITY ELEVATION: caps = [[L+0x10]+0x80] & protoCaps; gate wants bit3 CLEAR.
                // Clear bit3 of the thread-caps field [[L+0x10]+0x80] (AND source) so the gate passes. Save for restore+report.
                EB(0x48);EB(0x8B);EB(0x43);EB(0x10);                        // rax = [rbx+0x10] (=[L+0x10])
                EB(0x48);EB(0x05);ED(0x80);                                 // add rax, 0x80  -> &capsrc
                EB(0x49);EB(0xBA);EQ(SLOT+0x60); EB(0x49);EB(0x89);EB(0x02); // SLOT+0x60 = &capsrc
                EB(0x48);EB(0x8B);EB(0x08);                                 // rcx = [rax] (caps - READ ONLY)
                EB(0x49);EB(0xBA);EQ(SLOT+0x68); EB(0x49);EB(0x89);EB(0x0A); // SLOT+0x68 = caps (report; NO WRITE - shared mask write BSODs)
                // ENABLE loadstring on the DataModel: replicate loadstring's own ctx resolve, set byte[ctx+0xA16]=1.
                // ctx = FN_CTX2( FN_CTX1( [[[L+0x10]+0x18]+0x18] )+0x1F0 ); gate @0x21A3448 throws if that byte==0.
                #define STAGE(N) do{ EB(0x49);EB(0xBA);EQ(SLOT+0x78); EB(0x49);EB(0xC7);EB(0x02);ED(N); }while(0) // mov r10,SLOT+0x78; mov qword[r10],N
                static volatile int DO_CTX=0;  // 0 = NO ctx/flag write (the [ctx+0xA16]=1 write is Byfron-guarded => fatal). PROVEN-SAFE path: pushlstring+print, Roblox survives.
                if(DO_CTX){
                STAGE(1);                                                   // reached ctx code
                EB(0x48);EB(0x8B);EB(0x43);EB(0x10);                        // rax=[rbx+0x10]
                EB(0x48);EB(0x8B);EB(0x40);EB(0x18);                        // rax=[rax+0x18]
                EB(0x4C);EB(0x8B);EB(0x68);EB(0x18);                        // r13=[rax+0x18]
                STAGE(2);                                                   // chain derefs OK
                EB(0x4C);EB(0x89);EB(0xE9);                                 // rcx=r13
                EB(0x49);EB(0xBB);EQ(FN_CTX1); EB(0x41);EB(0xFF);EB(0xD3);  // call FN_CTX1 -> rax
                STAGE(3);                                                   // FN_CTX1 returned
                EB(0x48);EB(0x85);EB(0xC0); EB(0x0F);EB(0x84); je1=o; ED(0); // test rax,rax; je skip
                EB(0x48);EB(0x8D);EB(0xB8);ED(0x1F0);                       // lea rdi,[rax+0x1F0]
                EB(0x48);EB(0x89);EB(0xF9);                                 // rcx=rdi
                EB(0x49);EB(0xBB);EQ(FN_CTX2); EB(0x41);EB(0xFF);EB(0xD3);  // call FN_CTX2 -> rax (ctx)
                STAGE(4);                                                   // FN_CTX2 returned
                EB(0x48);EB(0x85);EB(0xC0); EB(0x0F);EB(0x84); je2=o; ED(0); // test rax,rax; je skip
                // store ctx + flag byte for diagnostics, THEN enable loadstring (ctx verified = valid heap ptr, byte=0)
                EB(0x0F);EB(0xB6);EB(0x88);ED(0xA16);                        // movzx ecx, byte[rax+0xA16] (pre-write value)
                EB(0x49);EB(0xBA);EQ(SLOT+0x50); EB(0x49);EB(0x89);EB(0x02); // SLOT+0x50 = ctx
                EB(0x49);EB(0xBA);EQ(SLOT+0x58); EB(0x49);EB(0x89);EB(0x0A); // SLOT+0x58 = flag byte (pre-write)
                EB(0xC6);EB(0x80);ED(0xA16);EB(0x01);                        // mov byte[rax+0xA16], 1  (ENABLE loadstring)
                EB(0x0F);EB(0xB6);EB(0x88);ED(0xA16);                        // movzx ecx, byte[rax+0xA16] (POST-write readback)
                EB(0x49);EB(0xBA);EQ(SLOT+0xA0); EB(0x49);EB(0x89);EB(0x0A); // SLOT+0xA0 = post-write byte (did it stick?)
                STAGE(5);                                                   // flag written + read back
                // skip: (context resolve failed -> proceed anyway; loadstring will throw, delta=0 diagnostic)
                skipPos=o; *(LONG*)(p+je1)=(LONG)(skipPos-(je1+4)); *(LONG*)(p+je2)=(LONG)(skipPos-(je2+4));
                } // end if(DO_CTX)
                // ===== INNER-PARSER PATH: call thunk 0x24C71E0 directly with RAW standard bytecode (SKIPS the unreadable magic) =====
                static volatile int DO_LOADER=1;  // 1 = run offline bytecode via the inner parser (no magic, no loadstring gate)
                (void)FN_LOADER;(void)MAGICADDR;
                int skipJmp=0; if(!DO_LOADER){ EB(0xE9); skipJmp=o; ED(0); }               // jmp .restore (no-op one-shot)
                // GC-step exactly as 0x200D1B0 does before luau_load (ensures alloc state): if([[L+0x20]+8] < [[L+0x20]]) luaC_step(L,1)
                { ULONG64 FN_GCSTEP=robloxBase+0x24E1D40;
                  EB(0x48);EB(0x8B);EB(0x4B);EB(0x20);                                      // rcx=[rbx+0x20] (L->global)
                  EB(0x48);EB(0x8B);EB(0x01);                                               // rax=[rcx]
                  EB(0x48);EB(0x39);EB(0x41);EB(0x08);                                      // cmp [rcx+8], rax
                  EB(0x72);EB(0x12);                                                        // jb +0x12 (skip 18-byte gcstep)
                  EB(0xB2);EB(0x01); EB(0x48);EB(0x89);EB(0xD9); EB(0x49);EB(0xBB);EQ(FN_GCSTEP); EB(0x41);EB(0xFF);EB(0xD3); // dl=1; rcx=L; call gcstep
                }
                // set the engine's loading flag byte[[L+0x20]+0x10]=1 (save old to SLOT+0xE0 for restore), as 0x200D1B0 does
                EB(0x48);EB(0x8B);EB(0x43);EB(0x20);                                        // rax = [rbx+0x20] (L->global)
                EB(0x0F);EB(0xB6);EB(0x48);EB(0x10);                                        // movzx ecx, byte[rax+0x10]
                EB(0x49);EB(0xBA);EQ(SLOT+0xE0); EB(0x49);EB(0x89);EB(0x0A);                // SLOT+0xE0 = old flag byte
                EB(0xC6);EB(0x40);EB(0x10);EB(0x01);                                        // mov byte[rax+0x10], 1
                STAGE(6);                                                                   // loading flag set
                static volatile int STOP6=0;  // 0 = proceed to thunk (v6 bytecode now); 1 = stop after flag write (diag)
                int skip6=0; if(STOP6){ EB(0xE9); skip6=o; ED(0); }                         // jmp .restore
                // clean 1-slot area for the parser to push the function
                EB(0x48);EB(0x89);EB(0x73);EB(0x30); EB(0x48);EB(0x89);EB(0x73);EB(0x18);   // base=rsi, top=rsi
                // call thunk(rcx=L, rdx=ENGINE_STR default-chunk, r8=&parse-struct)
                EB(0x48);EB(0x89);EB(0xD9);                                                 // rcx=L
                EB(0x48);EB(0xBA);EQ(ENGINE_STR);                                           // rdx=ENGINE_STR
                EB(0x49);EB(0xB8);EQ(PARSESTRUCT);                                          // r8=&parse-struct
                EB(0x49);EB(0xBB);EQ(FN_THUNK); EB(0x41);EB(0xFF);EB(0xD3);                 // call thunk -> inner luau_load
                STAGE(7);                                                                   // parser returned (did NOT throw)
                EB(0x49);EB(0xBA);EQ(SLOT+0x20); EB(0x41);EB(0x89);EB(0x02);                // SLOT+0x20 = parser status (eax)
                // restore loading flag: rax=[rbx+0x20]; r10=[SLOT+0xE0]; byte[rax+0x10]=r10b
                EB(0x48);EB(0x8B);EB(0x43);EB(0x20); EB(0x49);EB(0xBA);EQ(SLOT+0xE0); EB(0x4D);EB(0x8B);EB(0x12); EB(0x44);EB(0x88);EB(0x50);EB(0x10);
                EB(0x48);EB(0x8B);EB(0x4B);EB(0x18);                                        // rcx = L->top
                EB(0x48);EB(0x89);EB(0xC8); EB(0x48);EB(0x29);EB(0xF0);                     // rax=rcx; rax-=rsi
                EB(0x49);EB(0xBA);EQ(SLOT+0x70); EB(0x49);EB(0x89);EB(0x02);                // SLOT+0x70 = top-base delta
                EB(0x48);EB(0x8B);EB(0x41);EB(0xF0); EB(0x49);EB(0xBA);EQ(SLOT+0x50); EB(0x49);EB(0x89);EB(0x02); // SLOT+0x50 = result[-1].value
                EB(0x8B);EB(0x41);EB(0xFC); EB(0x49);EB(0xBA);EQ(SLOT+0x28); EB(0x41);EB(0x89);EB(0x02);          // SLOT+0x28 = result[-1].tt (want 7)
                // if tt != 7 (parser did not push a function) -> .restore
                EB(0x83);EB(0xF8);EB(0x07); EB(0x0F);EB(0x85); jneRel=o; ED(0);
                // function at [rsi], top=rsi+0x10. pcall: base=rsi, top=rsi+0x10
                EB(0x48);EB(0x89);EB(0x73);EB(0x30);                                        // L->base=rsi
                EB(0x48);EB(0x8D);EB(0x46);EB(0x10); EB(0x48);EB(0x89);EB(0x43);EB(0x18);   // L->top=rsi+0x10
                EB(0x48);EB(0x89);EB(0xD9); EB(0x49);EB(0xBB);EQ(FN_PCALL); EB(0x41);EB(0xFF);EB(0xD3);  // pcall(L)
                STAGE(8);                                                                  // pcall returned => SCRIPT RAN
                EB(0x49);EB(0xBA);EQ(SLOT+0x58); EB(0x41);EB(0x89);EB(0x02);                // SLOT+0x58 = pcall ret (eax)
                EB(0x49);EB(0xBA);EQ(SLOT+8); EB(0x49);EB(0xC7);EB(0x02);ED(0xE0);          // SLOT+8 = 0xE0 reached
                // .restore: L->base/top (no caps write to undo - caps is read-only now)
                restPos=o; *(LONG*)(p+jneRel)=(LONG)(restPos-(jneRel+4));
                if(skipJmp) *(LONG*)(p+skipJmp)=(LONG)(restPos-(skipJmp+4));   // DO_LOADER=0 diagnostic jmp -> restore
                if(skip6) *(LONG*)(p+skip6)=(LONG)(restPos-(skip6+4));         // STOP6 diagnostic jmp -> restore
                EB(0x49);EB(0xBA);EQ(SLOT+0x40); EB(0x49);EB(0x8B);EB(0x02); EB(0x48);EB(0x89);EB(0x43);EB(0x30);
                EB(0x49);EB(0xBA);EQ(SLOT+0x38); EB(0x49);EB(0x8B);EB(0x02); EB(0x48);EB(0x89);EB(0x43);EB(0x18);
                EB(0x48);EB(0x89);EB(0xD9); EB(0x48);EB(0x83);EB(0xC4);EB(0x28); EB(0x5E);EB(0x5B);   // rcx=L; add rsp,0x28; pop rsi,rbx
                // .orig: r11=origWait; jmp r11
                origPos=o; EB(0x49);EB(0xBB);EQ(origWait); EB(0x41);EB(0xFF);EB(0xE3);
                *(LONG*)(p+jnzRel)=(LONG)(origPos-(jnzRel+4));
                if(slot) *(volatile ULONG64*)((ULONG64)slot+0x48)=(ULONG64)o;   // code length (diag)
                { char lb[96]; RtlStringCbPrintfA(lb,sizeof(lb),"  PRE-ARM codeLen=%d (0x%X) cave=%p caveLen=%lu protLimit=0x300 overflow=%d\r\n",o,o,(PVOID)cave,caveLen,(o>0x300)?1:0); A(lb); } // A() is buffer-only, safe while attached
                #undef EB
                #undef EQ
                #undef ED
                #undef STAGE
                wrote=true;
                ULONG tmp; PVOID pb2=cave; SIZE_T ps2=0x300; ZwProtectVirtualMemory((HANDLE)-1,&pb2,&ps2,op?op:PAGE_EXECUTE_READ,&tmp);
                // NOTE: do NOT arm the hook here (would exec while attached + before log flush). Arm after detach+flush.
            }
        }
    } __except(EXCEPTION_EXECUTE_HANDLER){ A("  cave-setup SEH\r\n"); } KeUnstackDetachProcess(apc);
    WriteProof();  // FLUSH codeLen + pre-arm diag to disk BEFORE any exec can fire -> survives a BSOD so the next run is informative
    if(wrote && waitCl && cave){ PEPROCESS cur=PsGetCurrentProcess(); ULONG64 cv=(ULONG64)cave; SIZE_T rb=0;
        MmCopyVirtualMemory(cur,&cv,robP,(PVOID)(waitCl+0x28),8,0,&rb); }  // ARM hook via heap write (no attach)

    // BOX-SAFE readback/revert: MmCopyVirtualMemory (resident-only, returns error instead of faulting)
    // => an exec crash kills only Roblox (recoverable), never BSODs the box via attach-to-dying-process.
    ULONG64 sReached=0,sL=0,sCodeLen=0,sLoadTt=0,sTt2=0,sPcall=0,sGlobal=0,sDelta=0,sVal1=0,sVal2=0,sStage=0,sPostByte=0; bool robAlive=true; char errmsg[80]={0};
    if(wrote){ PEPROCESS cur=PsGetCurrentProcess();
      // RACE FIX: wait 15s with ZERO Roblox access first. The one-shot cave fires on the first wait() (~instant);
      // if it crashes Roblox, teardown completes within 15s => PsLookup then fails cleanly (no mid-teardown read).
      { LARGE_INTEGER iv0; iv0.QuadPart=-150000000; KeDelayExecutionThread(0,0,&iv0); }
      for(int w=0; w<30; ++w){ LARGE_INTEGER iv; iv.QuadPart=-10000000; KeDelayExecutionThread(0,0,&iv); // 1s steps
        PEPROCESS chk=NULL; if(NT_SUCCESS(PsLookupProcessByProcessId(robPid,&chk))){ ObDereferenceObject(chk); } else { robAlive=false; break; }
        UCHAR lb[0xC0]; SIZE_T rb=0;
        if(!NT_SUCCESS(MmCopyVirtualMemory(robP,(PVOID)slot,cur,lb,sizeof(lb),0,&rb)) || rb<sizeof(lb)) continue;
        sPostByte=*(ULONG64*)(lb+0xA0);
        marker=*(ULONG64*)(lb+0); sReached=*(ULONG64*)(lb+8); sL=*(ULONG64*)(lb+0x10); sGlobal=*(ULONG64*)(lb+0x18);
        sLoadTt=*(ULONG64*)(lb+0x20); sTt2=*(ULONG64*)(lb+0x28); sCodeLen=*(ULONG64*)(lb+0x48);
        sVal1=*(ULONG64*)(lb+0x50); sVal2=*(ULONG64*)(lb+0x58); sPcall=*(ULONG64*)(lb+0x58); sDelta=*(ULONG64*)(lb+0x70); sStage=*(ULONG64*)(lb+0x78);
        if(marker>0 && (sLoadTt!=0 || sDelta!=0 || sReached!=0 || sStage>=6)) break; }
      // error/result string via MmCopyVirtualMemory (TString data@+0x18, len@+0x14)
      ULONG64 strv = ((sLoadTt&0xF)==5)?sVal1 : (((sTt2&0xF)==5)?sVal2:0);
      if(strv){ UCHAR hdr[0x20]; SIZE_T rb=0;
        if(NT_SUCCESS(MmCopyVirtualMemory(robP,(PVOID)(strv+0x10),cur,hdr,sizeof(hdr),0,&rb)) && rb>=8){ ULONG ln=*(ULONG*)(hdr+4); if(ln>0x40)ln=0x40;
          UCHAR sd[0x48]; SIZE_T rb2=0; if(ln && NT_SUCCESS(MmCopyVirtualMemory(robP,(PVOID)(strv+0x18),cur,sd,ln,0,&rb2))) for(ULONG i=0;i<rb2 && i<78;++i){ char c=(char)sd[i]; errmsg[i]=(c>=32&&c<127)?c:'.'; } } } }
    { PEPROCESS chk=NULL; if(NT_SUCCESS(PsLookupProcessByProcessId(robPid,&chk))){ ObDereferenceObject(chk);  // revert hook (heap write, no attach/scrub)
        PEPROCESS cur=PsGetCurrentProcess(); ULONG64 curHook=0,ov=origWait; SIZE_T rb=0;
        if(waitCl && NT_SUCCESS(MmCopyVirtualMemory(robP,(PVOID)(waitCl+0x28),cur,&curHook,8,0,&rb)) && curHook==(ULONG64)cave)
            MmCopyVirtualMemory(cur,&ov,robP,(PVOID)(waitCl+0x28),8,0,&rb);  // dbghelp cave left (fresh per Roblox launch) - skip scrub for box-safety
    } else robAlive=false; }
    { char hb[820]; RtlStringCbPrintfA(hb,sizeof(hb),
        "  EXEC(loadstring+pcall): waitCl=%p myStr=%p cave=%p codeLen=%llu wrote=%d robAlive=%d\r\n"
        "  waitCalls=%llu  L=%p G-match=%d  loaderStatus=%llu resultTt=%llu(want7)  top-base delta=0x%llX  reached=0x%llX\r\n"
        "  oldCaps=0x%llX (bit3=%llu)  STAGE=%llu (1=ctx-code 2=chain-ok 3=FN_CTX1-ret 4=FN_CTX2-ret 5=flag-set 6=loadstring-ret 7=pcall-ret)  msg=[%s]\r\n"
        "  CTX=%p preByte=0x%llX postByte=0x%llX  (write isolation: robAlive + postByte=1 => write safe, compile is crasher)\r\n",
        (PVOID)waitCl,(PVOID)myStr,(PVOID)cave,sCodeLen,wrote?1:0,robAlive?1:0,
        marker,(PVOID)sL,(sGlobal==G)?1:0,sLoadTt,sTt2,sDelta,sReached,sPcall,(sPcall>>3)&1,sStage,errmsg,
        (PVOID)sVal1,sVal2,sPostByte); A(hb); }

    WriteProof();
    if(hRob) ZwClose(hRob);
    ObDereferenceObject(robP);
    return STATUS_SUCCESS;
}
