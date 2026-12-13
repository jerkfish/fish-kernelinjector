#include <windows.h>
#include <tlhelp32.h>
#include <conio.h>
#include <cstdio>
#include <cstring>
#include <string>
#include <memory>

struct CProcess
{
    HANDLE hProcess;        // +0x00
    std::string szName;     // +0x04 (MSVC x86 std::string is 24 bytes)

    DWORD GetProcessId();
};

DWORD CProcess::GetProcessId()
{
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);

    PROCESSENTRY32 pe = {};
    pe.dwSize = sizeof(pe);

    if (!Process32First(hSnapshot, &pe))
        return 0;

    do
    {

        if (strcmp(szName.c_str(), pe.szExeFile) == 0)
        {
            CloseHandle(hSnapshot);
            return pe.th32ProcessID;
        }
    } while (Process32Next(hSnapshot, &pe));
    return 0;
}

int main()
{
    std::unique_ptr<CProcess> pProcess(new CProcess{});
    pProcess->szName.assign("left4dead2.exe", 14);

    DWORD dwProcessId = pProcess->GetProcessId();
    if (!dwProcessId)
    {
        printf("Failed getting %s process ID, Make sure your game called left4dead2.exe\n",
               pProcess->szName.c_str());
        printf("Failed process initialization.\n");
    }
    else
    {
        pProcess->hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, dwProcessId);

        if (pProcess->hProcess == INVALID_HANDLE_VALUE)
            printf("Failed process initialization.\n");
    }

    char szDllPath[MAX_PATH];

    GetCurrentDirectoryA(MAX_PATH, szDllPath);
    // strcat_s(szDllPath, "\\l4d2.dll"); //PUT YOUR DLL PATH HERE
    printf("DLL Path: ");
    printf(szDllPath);          

    HMODULE hKernel32 = GetModuleHandleA("kernel32.dll");
    LPTHREAD_START_ROUTINE pLoadLibraryA =
        (LPTHREAD_START_ROUTINE)GetProcAddress(hKernel32, "LoadLibraryA");

    LPVOID pRemoteMem = NULL;
    HANDLE hThread = NULL;

    if (pLoadLibraryA &&
        (pRemoteMem = VirtualAllocEx(pProcess->hProcess, NULL, strlen(szDllPath) + 1,
                                     MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)) != NULL &&
        WriteProcessMemory(pProcess->hProcess, pRemoteMem, szDllPath,
                           strlen(szDllPath) + 1, NULL) &&
        (hThread = CreateRemoteThread(pProcess->hProcess, NULL, 0, pLoadLibraryA,
                                      pRemoteMem, 0, NULL)) != INVALID_HANDLE_VALUE)
    {
        // QUIRK: no timeout and the wait result is ignored (original behaviour).
        WaitForSingleObject(hThread, INFINITE);
        VirtualFreeEx(pProcess->hProcess, pRemoteMem, 0, MEM_RELEASE);
        printf("\nSuccessfully injected, Please close this window!\n\n\n\n");
    }
    else
    {
        printf("\nInjection failed!\n\n\n\n");
    }

    int nKey = _getwch();
    return nKey;                // original returns the key code from _getwch();
                                // unique_ptr destroys the object before returning
}
