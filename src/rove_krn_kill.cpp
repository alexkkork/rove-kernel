// Rove kernel driver — terminate RobloxPlayerBeta from kernel so it reloads fresh.
// Byfron strips usermode terminate handles (Stop-Process/taskkill fail), but a kernel ZwTerminateProcess
// via an ObOpenObjectByPointer handle bypasses that. Killing it forces the launcher to relaunch -> a
// fresh script-compile STORM, during which luau_load is resident and capturable by the safe dumper.
#include <ntddk.h>
#include <ntstrsafe.h>
extern "C" {
    NTSTATUS PsLookupProcessByProcessId(HANDLE, PEPROCESS*);
    UCHAR*   PsGetProcessImageFileName(PEPROCESS);
    NTSTATUS ObOpenObjectByPointer(PVOID,ULONG,PVOID,ACCESS_MASK,POBJECT_TYPE,KPROCESSOR_MODE,PHANDLE);
    extern POBJECT_TYPE *PsProcessType;
    NTSTATUS ZwTerminateProcess(HANDLE, NTSTATUS);
    NTSTATUS DriverEntry(PDRIVER_OBJECT, PUNICODE_STRING);
}
static char g_log[512]; static size_t g_off=0;
static void L(const char* s){ RtlStringCbCatA(g_log,sizeof(g_log),s); RtlStringCbLengthA(g_log,sizeof(g_log),&g_off); }
static void WriteLog(){ UNICODE_STRING p; RtlInitUnicodeString(&p,L"\\??\\C:\\Windows\\Temp\\rove_kill.txt");
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa,&p,OBJ_CASE_INSENSITIVE|OBJ_KERNEL_HANDLE,NULL,NULL);
    HANDLE h=NULL; IO_STATUS_BLOCK io{}; if(NT_SUCCESS(ZwCreateFile(&h,GENERIC_WRITE|SYNCHRONIZE,&oa,&io,NULL,FILE_ATTRIBUTE_NORMAL,0,FILE_OVERWRITE_IF,FILE_SYNCHRONOUS_IO_NONALERT|FILE_NON_DIRECTORY_FILE,NULL,0))){ ZwWriteFile(h,NULL,NULL,NULL,&io,g_log,(ULONG)g_off,NULL,NULL); ZwClose(h);} }
static bool IsRbx(const UCHAR* n){ const char* w="RobloxPlayerBe"; for(int i=0;w[i];++i) if(!n||n[i]!=(UCHAR)w[i]) return false; return true; }

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT, PUNICODE_STRING)
{
    g_log[0]=0; g_off=0; L("ROVE kill:\r\n");
    int killed=0;
    for(ULONG_PTR pid=4; pid<0x40000; pid+=4){ PEPROCESS p=NULL;
        if(NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)pid,&p))){
            if(IsRbx(PsGetProcessImageFileName(p))){
                HANDLE h=NULL;
                NTSTATUS os=ObOpenObjectByPointer(p,OBJ_KERNEL_HANDLE,NULL,0x1F0FFF,*PsProcessType,KernelMode,&h);
                if(NT_SUCCESS(os) && h){ NTSTATUS ts=ZwTerminateProcess(h,0);
                    char b[96]; RtlStringCbPrintfA(b,sizeof(b),"  killed pid=%llu term=0x%X\r\n",(ULONG64)pid,ts); L(b); killed++; ZwClose(h); }
                else { char b[96]; RtlStringCbPrintfA(b,sizeof(b),"  open FAIL pid=%llu os=0x%X\r\n",(ULONG64)pid,os); L(b); }
            }
            ObDereferenceObject(p);
        }
    }
    if(!killed) L("  no Roblox found\r\n");
    WriteLog();
    return STATUS_SUCCESS;
}
