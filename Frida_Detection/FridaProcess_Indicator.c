#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>

int is_frida_running() {
    HANDLE hSnapshot;
    PROCESSENTRY32 pe;

    pe.dwSize = sizeof(PROCESSENTRY32);
    hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);

    if (hSnapshot == INVALID_HANDLE_VALUE)
        return 0;

    if (Process32First(hSnapshot, &pe)) {
        do {
            // Common Frida process names
            if (
                _stricmp(pe.szExeFile, "frida-server.exe") == 0 ||
                _stricmp(pe.szExeFile, "frida.exe") == 0 ||
                _stricmp(pe.szExeFile, "frida-helper.exe") == 0
            ) {
                CloseHandle(hSnapshot);
                return 1; // Frida detected
            }
        } while (Process32Next(hSnapshot, &pe));
    }

    CloseHandle(hSnapshot);
    return 0;
}

int main() {
    if (is_frida_running()) {
        printf("Frida Detected\n");
    }
	else
    printf("Program running normally...\n");
    Sleep(5000);
    return 0;
}
