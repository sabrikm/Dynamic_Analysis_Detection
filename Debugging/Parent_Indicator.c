#include <windows.h>
#include <stdio.h>
#include <tlhelp32.h>



DWORD get_parent_pid(DWORD pid) {
    DWORD parent = 0;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
        return 0;

    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(PROCESSENTRY32);

    if (Process32First(snapshot, &pe)) {
        do {
            if (pe.th32ProcessID == pid) {
                parent = pe.th32ParentProcessID;
                break;
            }
        } while (Process32Next(snapshot, &pe));
    }

    CloseHandle(snapshot);
    return parent;
}

int is_suspicious_parent() {
    DWORD pid = GetCurrentProcessId();
    DWORD ppid = get_parent_pid(pid);

    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
        return 1;

    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(PROCESSENTRY32);

    if (Process32First(snapshot, &pe)) {
        do {
            if (pe.th32ProcessID == ppid) {
                if (_stricmp(pe.szExeFile, "explorer.exe") == 0 ||
                    _stricmp(pe.szExeFile, "cmd.exe") == 0) {
                    CloseHandle(snapshot);
					printf("Parent process: %s\n", pe.szExeFile);
                    return 0; // normal parent
                } else {
                    printf("Parent process: %s\n", pe.szExeFile);
                    CloseHandle(snapshot);
                    return 1; // suspicious parent
                }
            }
        } while (Process32Next(snapshot, &pe));
    }

    CloseHandle(snapshot);
    return 1;
}

int main() {
	
	if (is_suspicious_parent()) {
        printf("Suspicious Parent") ; 
	}
	else {
		printf("Normal Execution") ; 
	}
    return 0;
}
