// Rove manual-map injector. No LoadLibrary, no module-list entry. Targets the highest-working-set
// RobloxPlayerBeta (the in-game client). Resolves imports + relocations injector-side; stub calls DllMain.
// Usage: rove_mmap.exe <dll> [process] [pid]
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <vector>
#include <cstring>

static DWORD findExportRva(std::vector<uint8_t>& raw, IMAGE_NT_HEADERS64* nt, const char* name){
  auto& ed=nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
  if(!ed.Size) return 0;
  auto rva2off=[&](DWORD rva)->DWORD{
    auto sec=IMAGE_FIRST_SECTION(nt);
    for(int i=0;i<nt->FileHeader.NumberOfSections;i++){ DWORD va=sec[i].VirtualAddress, sz=sec[i].SizeOfRawData;
      if(rva>=va && rva<va+sz) return sec[i].PointerToRawData+(rva-va); }
    return 0; };
  auto exp=(IMAGE_EXPORT_DIRECTORY*)(raw.data()+rva2off(ed.VirtualAddress));
  DWORD* names=(DWORD*)(raw.data()+rva2off(exp->AddressOfNames));
  WORD*  ords =(WORD*) (raw.data()+rva2off(exp->AddressOfNameOrdinals));
  DWORD* funcs=(DWORD*)(raw.data()+rva2off(exp->AddressOfFunctions));
  for(DWORD i=0;i<exp->NumberOfNames;i++){ const char* nm=(const char*)(raw.data()+rva2off(names[i])); if(!strcmp(nm,name)) return funcs[ords[i]]; }
  return 0;
}

static DWORD findPid(const char* name){
  HANDLE s=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0); PROCESSENTRY32 pe{}; pe.dwSize=sizeof(pe);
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

// Base address of module `mod` as loaded IN THE TARGET pid (handles per-process ASLR for non-KnownDLLs).
static uint64_t targetModuleBase(DWORD pid, const char* mod){
  HANDLE s=CreateToolhelp32Snapshot(TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32,pid);
  if(s==INVALID_HANDLE_VALUE) return 0;
  MODULEENTRY32 me{}; me.dwSize=sizeof(me); uint64_t base=0;
  if(Module32First(s,&me)) do{
    if(_stricmp(me.szModule,mod)==0){ base=(uint64_t)me.modBaseAddr; break; }
  }while(Module32Next(s,&me));
  CloseHandle(s); return base;
}

int main(int argc,char**argv){
  const char* dll = argc>1?argv[1]:"D:\\rove_work\\inject\\rove_win.dll";
  const char* proc= argc>2?argv[2]:"RobloxPlayerBeta.exe";
  DWORD pid = (argc>3)?(DWORD)strtoul(argv[3],nullptr,10):0;

  FILE* f=fopen(dll,"rb"); if(!f){printf("[mmap] cannot open %s\n",dll);return 2;}
  fseek(f,0,SEEK_END); long sz=ftell(f); fseek(f,0,SEEK_SET);
  std::vector<uint8_t> raw(sz); fread(raw.data(),1,sz,f); fclose(f);
  printf("[mmap] dll %ld bytes\n",sz);

  auto dos=(IMAGE_DOS_HEADER*)raw.data();
  auto nt =(IMAGE_NT_HEADERS64*)(raw.data()+dos->e_lfanew);
  SIZE_T imageSize=nt->OptionalHeader.SizeOfImage;

  if(!pid) pid=findPid(proc);
  if(!pid){printf("[mmap] %s not found\n",proc);return 3;}
  HANDLE h=OpenProcess(PROCESS_ALL_ACCESS,FALSE,pid);
  if(!h){printf("[mmap] OpenProcess pid=%lu err=%lu\n",pid,GetLastError());return 4;}
  SIZE_T ws=0; { PROCESS_MEMORY_COUNTERS pmc{}; if(GetProcessMemoryInfo(h,&pmc,sizeof(pmc))) ws=pmc.WorkingSetSize; }
  printf("[mmap] pid=%lu opened (WS=%zu MB)\n",pid,(size_t)(ws/1048576));

  BYTE* remote=(BYTE*)VirtualAllocEx(h,nullptr,imageSize,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);
  if(!remote){printf("[mmap] VirtualAllocEx err=%lu\n",GetLastError());return 5;}
  printf("[mmap] remote image @ %p size=0x%zx\n",remote,(size_t)imageSize);

  std::vector<uint8_t> img(imageSize,0);
  memcpy(img.data(),raw.data(),nt->OptionalHeader.SizeOfHeaders);
  auto sec=IMAGE_FIRST_SECTION(nt);
  for(int i=0;i<nt->FileHeader.NumberOfSections;i++)
    if(sec[i].SizeOfRawData) memcpy(img.data()+sec[i].VirtualAddress, raw.data()+sec[i].PointerToRawData, sec[i].SizeOfRawData);

  uint64_t delta=(uint64_t)remote - nt->OptionalHeader.ImageBase;
  auto& rd=nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
  if(delta && rd.Size){
    auto br=(IMAGE_BASE_RELOCATION*)(img.data()+rd.VirtualAddress); DWORD done=0;
    while(done<rd.Size && br->SizeOfBlock){
      DWORD cnt=(br->SizeOfBlock-sizeof(IMAGE_BASE_RELOCATION))/2;
      auto ent=(WORD*)((BYTE*)br+sizeof(IMAGE_BASE_RELOCATION));
      for(DWORD j=0;j<cnt;j++) if((ent[j]>>12)==IMAGE_REL_BASED_DIR64) *(uint64_t*)(img.data()+br->VirtualAddress+(ent[j]&0xFFF))+=delta;
      done+=br->SizeOfBlock; br=(IMAGE_BASE_RELOCATION*)((BYTE*)br+br->SizeOfBlock);
    }
    printf("[mmap] relocations applied (delta=0x%llx)\n",(unsigned long long)delta);
  }
  auto& id=nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
  if(id.Size){
    auto imp=(IMAGE_IMPORT_DESCRIPTOR*)(img.data()+id.VirtualAddress);
    for(;imp->Name;imp++){
      const char* mod=(const char*)(img.data()+imp->Name);
      HMODULE hm=LoadLibraryA(mod);                 // injector-side, only to GetProcAddress + injBase
      uint64_t injBase=(uint64_t)hm;
      uint64_t tgtBase=targetModuleBase(pid,mod);   // ASLR base of this DLL IN THE TARGET
      bool notLoaded=(tgtBase==0);
      if(notLoaded){
        // Dependency absent in target -> force-load it there so its code/data are mapped.
        void* rname=VirtualAllocEx(h,nullptr,strlen(mod)+1,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
        WriteProcessMemory(h,rname,mod,strlen(mod)+1,nullptr);
        uint64_t pLL=(uint64_t)GetProcAddress(GetModuleHandleA("kernel32.dll"),"LoadLibraryA");
        HANDLE lt=CreateRemoteThread(h,nullptr,0,(LPTHREAD_START_ROUTINE)pLL,rname,0,nullptr);
        if(lt){ WaitForSingleObject(lt,5000); CloseHandle(lt); }
        tgtBase=targetModuleBase(pid,mod);
        if(!tgtBase) tgtBase=injBase;
      }
      auto oft=(IMAGE_THUNK_DATA64*)(img.data()+(imp->OriginalFirstThunk?imp->OriginalFirstThunk:imp->FirstThunk));
      auto ft =(IMAGE_THUNK_DATA64*)(img.data()+imp->FirstThunk);
      for(;oft->u1.AddressOfData;oft++,ft++){
        FARPROC fn;
        if(oft->u1.Ordinal&IMAGE_ORDINAL_FLAG64) fn=GetProcAddress(hm,(LPCSTR)(oft->u1.Ordinal&0xFFFF));
        else { auto ibn=(IMAGE_IMPORT_BY_NAME*)(img.data()+oft->u1.AddressOfData); fn=GetProcAddress(hm,ibn->Name); }
        // Rebase from injector address space to the target's: funcTgt = tgtBase + (funcInj - injBase).
        ft->u1.Function = tgtBase + ((uint64_t)fn - injBase);
      }
      printf("[mmap] imports: %-16s injBase=%p tgtBase=%p%s%s\n",mod,(void*)injBase,(void*)tgtBase,
             (tgtBase==injBase?" (same)":" REBASED"), (notLoaded?" [force-loaded in target]":""));
    }
  }
  if(!WriteProcessMemory(h,remote,img.data(),imageSize,nullptr)){printf("[mmap] WPM image err=%lu\n",GetLastError());return 6;}
  printf("[mmap] image written\n");

  uint64_t entry=(uint64_t)remote+nt->OptionalHeader.AddressOfEntryPoint;
  // Stub does, in order, all IN-TARGET: (1) RtlAddFunctionTable for the .pdata (SEH/C++ unwind),
  // (2) LdrpHandleTlsData to allocate a real TLS slot + set _tls_index (else CRT thread-local state
  // collides with the host's slot 0 and faults), (3) _DllMainCRTStartup(base, DLL_PROCESS_ATTACH, 0).
  auto& exd=nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
  uint64_t ftAddr=(uint64_t)remote+exd.VirtualAddress;
  uint32_t ftCnt=exd.Size/12; // sizeof(RUNTIME_FUNCTION)==12
  uint64_t pRAFT=(uint64_t)GetProcAddress(GetModuleHandleA("kernel32.dll"),"RtlAddFunctionTable");
  // LdrpHandleTlsData (unexported) RVA for ntdll 10.0.26100.7309 (PDB-resolved). ntdll is a KnownDLL
  // -> same base in injector and target this boot.
  const uint32_t LDR_HANDLE_TLS_RVA = 0x4c1e0;
  uint64_t pTls=(uint64_t)GetModuleHandleA("ntdll.dll")+LDR_HANDLE_TLS_RVA;
  // Persistent LDR_DATA_TABLE_ENTRY in the target (zeroed); LdrpHandleTlsData reads DllBase @ +0x30
  // and links the entry into LdrpTlsList, so it must outlive the call (never freed).
  BYTE* ldrEntry=(BYTE*)VirtualAllocEx(h,nullptr,0x120,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
  WriteProcessMemory(h,ldrEntry+0x30,&remote,8,nullptr);   // DllBase
  printf("[mmap] RtlAddFunctionTable=%p LdrpHandleTlsData=%p ldrEntry=%p ftCnt=%u\n",(void*)pRAFT,(void*)pTls,ldrEntry,ftCnt);

  std::vector<uint8_t> stub;
  auto b1=[&](uint8_t x){ stub.push_back(x); };
  auto b64=[&](uint64_t v){ for(int i=0;i<8;i++) b1((v>>(8*i))&0xff); };
  auto b32=[&](uint32_t v){ for(int i=0;i<4;i++) b1((v>>(8*i))&0xff); };
  // RtlAddFunctionTable(rcx=ftAddr, edx=ftCnt, r8=base)
  b1(0x48);b1(0xB9);b64(ftAddr); b1(0xBA);b32(ftCnt); b1(0x49);b1(0xB8);b64((uint64_t)remote);
  b1(0x48);b1(0x83);b1(0xEC);b1(0x28); b1(0x48);b1(0xB8);b64(pRAFT); b1(0xFF);b1(0xD0); b1(0x48);b1(0x83);b1(0xC4);b1(0x28);
  // LdrpHandleTlsData(rcx=ldrEntry)
  b1(0x48);b1(0xB9);b64((uint64_t)ldrEntry); b1(0x48);b1(0x83);b1(0xEC);b1(0x28);
  b1(0x48);b1(0xB8);b64(pTls); b1(0xFF);b1(0xD0); b1(0x48);b1(0x83);b1(0xC4);b1(0x28);
  // _DllMainCRTStartup(rcx=base, edx=1, r8=0)
  b1(0x48);b1(0xB9);b64((uint64_t)remote); b1(0xBA);b32(1); b1(0x4D);b1(0x31);b1(0xC0);
  b1(0x48);b1(0x83);b1(0xEC);b1(0x28); b1(0x48);b1(0xB8);b64(entry); b1(0xFF);b1(0xD0); b1(0x48);b1(0x83);b1(0xC4);b1(0x28);
  b1(0xC3);
  BYTE* rstub=(BYTE*)VirtualAllocEx(h,nullptr,stub.size(),MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);
  WriteProcessMemory(h,rstub,stub.data(),stub.size(),nullptr);
  HANDLE t=CreateRemoteThread(h,nullptr,0,(LPTHREAD_START_ROUTINE)rstub,nullptr,0,nullptr);
  if(!t){printf("[mmap] CreateRemoteThread err=%lu\n",GetLastError());return 7;}
  printf("[mmap] stub thread created (pid=%lu), DllMain invoking...\n",pid);
  WaitForSingleObject(t,8000);
  DWORD stageRva=findExportRva(raw,nt,"g_roveStage");
  printf("[mmap] g_roveStage rva=0x%lx -> beacon polling...\n",stageRva);
  if(stageRva){
    unsigned last=0xFFFFFFFF;
    for(int k=0;k<48;k++){
      unsigned st=0; SIZE_T got=0;
      ReadProcessMemory(h,(void*)((uint64_t)remote+stageRva),&st,sizeof(st),&got);
      if(st!=last){ printf("[mmap] STAGE=%u (t=%dms)\n",st,k*250); last=st; }
      if(st>=6) break;
      if(!findPid(proc)){ printf("[mmap] process GONE during staging (t=%dms)\n",k*250); break; }
      Sleep(250);
    }
  }
  printf("[mmap] target still alive: %s\n", findPid(proc)?"YES":"NO (crashed/closed)");
  return 0;
}
