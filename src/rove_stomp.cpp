// Rove module-stomp stager (usermode). Prepares the payload to execute from BACKED (image) memory:
// relocates rove_win.dll to the base of a chosen loaded-but-unused module in Roblox (default
// uiautomationcore.dll), resolves imports against the target's loaded modules, and stages the finished
// image + the metadata the kernel driver (v9) needs. The DRIVER does the actual write-over-module +
// backed bootstrap + trigger, so no usermode WriteProcessMemory/VirtualProtectEx touches the module
// (Byfron hooks those). Usage: rove_stomp.exe <payload.dll> [stompModule] [process]
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <vector>

static DWORD findPid(const char* name){
  HANDLE s=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0); PROCESSENTRY32 pe{}; pe.dwSize=sizeof(pe);
  DWORD best=0; SIZE_T bestWS=0;
  if(Process32First(s,&pe)) do{ if(_stricmp(pe.szExeFile,name)==0){
      HANDLE h=OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ,FALSE,pe.th32ProcessID);
      SIZE_T ws=0; if(h){ PROCESS_MEMORY_COUNTERS pmc{}; if(GetProcessMemoryInfo(h,&pmc,sizeof(pmc))) ws=pmc.WorkingSetSize; CloseHandle(h);}
      if(ws>bestWS){ bestWS=ws; best=pe.th32ProcessID; } } }while(Process32Next(s,&pe));
  CloseHandle(s); return best;
}
static DWORD findExportRva(std::vector<uint8_t>& raw, IMAGE_NT_HEADERS64* nt, const char* name){
  auto& ed=nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT]; if(!ed.Size) return 0;
  auto rva2off=[&](DWORD rva)->DWORD{ auto sec=IMAGE_FIRST_SECTION(nt);
    for(int i=0;i<nt->FileHeader.NumberOfSections;i++){ DWORD va=sec[i].VirtualAddress,sz=sec[i].SizeOfRawData;
      if(rva>=va && rva<va+sz) return sec[i].PointerToRawData+(rva-va);} return 0; };
  auto exp=(IMAGE_EXPORT_DIRECTORY*)(raw.data()+rva2off(ed.VirtualAddress));
  DWORD* names=(DWORD*)(raw.data()+rva2off(exp->AddressOfNames));
  WORD*  ords =(WORD*) (raw.data()+rva2off(exp->AddressOfNameOrdinals));
  DWORD* funcs=(DWORD*)(raw.data()+rva2off(exp->AddressOfFunctions));
  for(DWORD i=0;i<exp->NumberOfNames;i++){ const char* nm=(const char*)(raw.data()+rva2off(names[i])); if(!strcmp(nm,name)) return funcs[ords[i]]; }
  return 0;
}
static bool moduleInfo(DWORD pid,const char* mod,uint64_t& base,uint32_t& size){
  HANDLE s=CreateToolhelp32Snapshot(TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32,pid);
  if(s==INVALID_HANDLE_VALUE) return false;
  MODULEENTRY32 me{}; me.dwSize=sizeof(me); bool ok=false;
  if(Module32First(s,&me)) do{ if(_stricmp(me.szModule,mod)==0){ base=(uint64_t)me.modBaseAddr; size=me.modBaseSize; ok=true; break; } }while(Module32Next(s,&me));
  CloseHandle(s); return ok;
}

int main(int argc,char**argv){
  const char* dllp = argc>1?argv[1]:"D:\\rove_work\\inject\\rove_win.dll";
  const char* stompMod = argc>2?argv[2]:"uiautomationcore.dll";
  const char* proc = argc>3?argv[3]:"RobloxPlayerBeta.exe";

  FILE* f=fopen(dllp,"rb"); if(!f){printf("[stomp] cannot open %s\n",dllp);return 2;}
  fseek(f,0,SEEK_END); long sz=ftell(f); fseek(f,0,SEEK_SET);
  std::vector<uint8_t> raw(sz); fread(raw.data(),1,sz,f); fclose(f);
  auto dos=(IMAGE_DOS_HEADER*)raw.data();
  auto nt =(IMAGE_NT_HEADERS64*)(raw.data()+dos->e_lfanew);
  uint32_t imageSize=nt->OptionalHeader.SizeOfImage;
  printf("[stomp] payload %ld bytes SizeOfImage=0x%x\n",sz,imageSize);

  DWORD pid=findPid(proc); if(!pid){printf("[stomp] %s not found\n",proc);return 3;}
  uint64_t modBase=0; uint32_t modSize=0;
  if(!moduleInfo(pid,stompMod,modBase,modSize)){printf("[stomp] stomp module %s not loaded in pid %lu\n",stompMod,pid);return 4;}
  printf("[stomp] pid=%lu stomp %s base=0x%llx size=0x%x (need 0x%x)\n",pid,stompMod,(unsigned long long)modBase,modSize,imageSize);
  if(modSize<imageSize){printf("[stomp] module too small\n");return 5;}

  // build flat image, relocate to modBase, resolve imports against target's loaded modules
  std::vector<uint8_t> img(imageSize,0);
  memcpy(img.data(),raw.data(),nt->OptionalHeader.SizeOfHeaders);
  auto sec=IMAGE_FIRST_SECTION(nt);
  for(int i=0;i<nt->FileHeader.NumberOfSections;i++)
    if(sec[i].SizeOfRawData) memcpy(img.data()+sec[i].VirtualAddress, raw.data()+sec[i].PointerToRawData, sec[i].SizeOfRawData);

  uint64_t delta=modBase - nt->OptionalHeader.ImageBase;
  auto& rd=nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
  if(delta && rd.Size){
    auto br=(IMAGE_BASE_RELOCATION*)(img.data()+rd.VirtualAddress); DWORD done=0;
    while(done<rd.Size && br->SizeOfBlock){
      DWORD cnt=(br->SizeOfBlock-sizeof(IMAGE_BASE_RELOCATION))/2;
      auto ent=(WORD*)((BYTE*)br+sizeof(IMAGE_BASE_RELOCATION));
      for(DWORD j=0;j<cnt;j++) if((ent[j]>>12)==IMAGE_REL_BASED_DIR64) *(uint64_t*)(img.data()+br->VirtualAddress+(ent[j]&0xFFF))+=delta;
      done+=br->SizeOfBlock; br=(IMAGE_BASE_RELOCATION*)((BYTE*)br+br->SizeOfBlock);
    }
    printf("[stomp] relocations applied delta=0x%llx\n",(unsigned long long)delta);
  }
  auto& idd=nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
  if(idd.Size){
    auto imp=(IMAGE_IMPORT_DESCRIPTOR*)(img.data()+idd.VirtualAddress);
    for(;imp->Name;imp++){
      const char* mod=(const char*)(img.data()+imp->Name);
      HMODULE hm=LoadLibraryA(mod); uint64_t injBase=(uint64_t)hm;
      uint64_t tgtBase=0; uint32_t tsz=0; if(!moduleInfo(pid,mod,tgtBase,tsz)) tgtBase=injBase; // KnownDLLs share base
      auto oft=(IMAGE_THUNK_DATA64*)(img.data()+(imp->OriginalFirstThunk?imp->OriginalFirstThunk:imp->FirstThunk));
      auto ft =(IMAGE_THUNK_DATA64*)(img.data()+imp->FirstThunk);
      for(;oft->u1.AddressOfData;oft++,ft++){
        FARPROC fn; if(oft->u1.Ordinal&IMAGE_ORDINAL_FLAG64) fn=GetProcAddress(hm,(LPCSTR)(oft->u1.Ordinal&0xFFFF));
        else { auto ibn=(IMAGE_IMPORT_BY_NAME*)(img.data()+oft->u1.AddressOfData); fn=GetProcAddress(hm,ibn->Name); }
        ft->u1.Function = tgtBase + ((uint64_t)fn - injBase);
      }
      printf("[stomp] imports %-18s tgtBase=0x%llx\n",mod,(unsigned long long)tgtBase);
    }
  }

  // metadata the kernel needs for the backed bootstrap
  uint64_t entryVA = modBase + nt->OptionalHeader.AddressOfEntryPoint;
  auto& exd=nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
  uint64_t ftAddr = modBase + exd.VirtualAddress;
  uint32_t ftCnt  = exd.Size/12;
  uint64_t pRAFT  = (uint64_t)GetProcAddress(GetModuleHandleA("kernel32.dll"),"RtlAddFunctionTable");
  const uint32_t LDR_HANDLE_TLS_RVA = 0x4c1e0; // ntdll 10.0.26100.* (KnownDLL, same base in target)
  uint64_t pTls = (uint64_t)GetModuleHandleA("ntdll.dll") + LDR_HANDLE_TLS_RVA;

  // stage: header + image, to a file the driver reads
  uint64_t stageRva = findExportRva(raw,nt,"g_roveStage");
  // kernel-installed lua_resume detour: read the POST-RELOC values of the exported pointers directly
  // from the staged image (img is already relocated to modBase), giving absolute addresses.
  uint64_t hookFnAddr=0, origSlotAddr=0;
  { uint64_t rvH=findExportRva(raw,nt,"g_pLuaResumeHook"); if(rvH && rvH+8<=imageSize) hookFnAddr=*(uint64_t*)(img.data()+rvH);
    uint64_t rvO=findExportRva(raw,nt,"g_pOrigLuaResume"); if(rvO && rvO+8<=imageSize) origSlotAddr=*(uint64_t*)(img.data()+rvO); }
  struct Hdr { uint64_t magic, targetBase, imageSize, entryVA, ftAddr, pRAFT, pTls, stageRva; uint32_t ftCnt, pad; uint64_t hookFnAddr, origSlotAddr; };
  Hdr h{}; h.magic=0x524F5645535432ULL; h.targetBase=modBase; h.imageSize=imageSize; h.entryVA=entryVA;
  h.ftAddr=ftAddr; h.pRAFT=pRAFT; h.pTls=pTls; h.stageRva=stageRva; h.ftCnt=ftCnt;
  h.hookFnAddr=hookFnAddr; h.origSlotAddr=origSlotAddr;
  FILE* o=fopen("C:\\Windows\\Temp\\rove_stage.bin","wb");
  if(!o){printf("[stomp] cannot write stage\n");return 6;}
  fwrite(&h,1,sizeof(h),o); fwrite(img.data(),1,imageSize,o); fclose(o);
  printf("[stomp] staged: targetBase=0x%llx entry=0x%llx ftAddr=0x%llx ftCnt=%u pRAFT=0x%llx pTls=0x%llx\n",
         (unsigned long long)modBase,(unsigned long long)entryVA,(unsigned long long)ftAddr,ftCnt,
         (unsigned long long)pRAFT,(unsigned long long)pTls);
  printf("[stomp] hookFn=0x%llx origSlot=0x%llx\n",(unsigned long long)hookFnAddr,(unsigned long long)origSlotAddr);
  printf("[stomp] OK -> now kdmap rove_krn (v11) to write+ldrfix+install-hook+bootstrap+trigger\n");
  return 0;
}
