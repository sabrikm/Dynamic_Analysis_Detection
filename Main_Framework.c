#include <windows.h>
#include <stdio.h>
#include <tlhelp32.h>
#include <string.h>
#include <psapi.h>
#include <stdint.h>


const char *frida_indicators[] = {
    "frida",
    "gadget",
    "gum",
    "frida-agent"
};

int indicator_count = sizeof(frida_indicators) / sizeof(frida_indicators[0]);

int contains_indicator(const char *text) {
    for (int i = 0; i < indicator_count; i++) {
        if (strstr(text, frida_indicators[i]) != NULL)
            return 1;
    }
    return 0;
}

int detect_frida_modules() {
    DWORD pid = GetCurrentProcessId();

    HANDLE snapshot = CreateToolhelp32Snapshot(
        TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);

    if (snapshot == INVALID_HANDLE_VALUE)
        return 0;

    MODULEENTRY32 me;
    me.dwSize = sizeof(me);

    if (Module32First(snapshot, &me)) {
        do {
            /* Check module name */
            if (contains_indicator(me.szModule)) {
           //     printf("[DETECTED] Suspicious module name: %s\n", me.szModule);
                CloseHandle(snapshot);
                return 1;
            }

            /* Check full path */
            if (contains_indicator(me.szExePath)) {
                printf("[DETECTED] Suspicious module path: %s\n", me.szExePath);
                CloseHandle(snapshot);
                return 1;
            }

        } while (Module32Next(snapshot, &me));
    }

    CloseHandle(snapshot);
    return 0;
}

int is_debugger_process_running() {
    const char *debuggers[] = {
        "x64dbg.exe",
        "x32dbg.exe",
        "windbg.exe",
        "ollydbg.exe"
    };

    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
        return 0;

    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(PROCESSENTRY32);

    if (Process32First(snapshot, &pe)) {
        do {
            for (int i = 0; i < sizeof(debuggers)/sizeof(debuggers[0]); i++) {
                if (_stricmp(pe.szExeFile, debuggers[i]) == 0) {
                    CloseHandle(snapshot);
                    return 1;
                }
            }
        } while (Process32Next(snapshot, &pe));
    }

    CloseHandle(snapshot);
    return 0;
}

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

FILETIME start_time, end_time;

int addr_in_module(void *addr, HMODULE mod) {
    MODULEINFO mi;
    GetModuleInformation(GetCurrentProcess(), mod, &mi, sizeof(mi));
    BYTE *b = (BYTE *)mi.lpBaseOfDll;
    return ((BYTE *)addr >= b && (BYTE *)addr < b + mi.SizeOfImage);
}

void *resolve_jump(void *func) {
    BYTE *p = (BYTE *)func;

    // JMP rel32
    if (p[0] == 0xE9) {
        int32_t off = *(int32_t *)(p + 1);
        return p + 5 + off;
    }
    // JMP [RIP+imm32]
    if (p[0] == 0xFF && p[1] == 0x25) {
        int32_t off = *(int32_t *)(p + 2);
        void **ptr = (void **)(p + 6 + off);
        return *ptr;
    }
    return NULL;
}

int check_function(const char *name, HMODULE mod, HMODULE trusted1, HMODULE trusted2) {
    FARPROC f = GetProcAddress(mod, name);
    if (!f) return 0;

    BYTE *p = (BYTE *)f;
    void *target = resolve_jump(p);

    printf("[*] %s at %p\n", name, p);
    printf("    Prologue: ");
    for (int i = 0; i < 16; i++) printf("%02X ", p[i]);
    printf("\n");

    if (!target) {
        printf("    [+] No redirection detected\n");
        return 0;
    }

    printf("    Redirect target: %p\n", target);

    if (!addr_in_module(target, trusted1) &&
        !addr_in_module(target, trusted2)) {
        printf("    [DETECTED] Inline hook detected\n");
		return 1 ;
    } else {
        printf("    [+] Redirect inside system module\n");
		return 0;
    }
}


int is_frida_hook() {
	HMODULE k32   = GetModuleHandleA("kernel32.dll");
    HMODULE kbase = GetModuleHandleA("kernelbase.dll");
    return (check_function("CreateFileW", k32, k32, kbase) + 
    check_function("CreateFileW", kbase, kbase, k32));
}

int timing_check() {
	GetSystemTimeAsFileTime(&end_time);
	ULONGLONG start = ((ULONGLONG)start_time.dwHighDateTime << 32) | start_time.dwLowDateTime;
	ULONGLONG end = ((ULONGLONG)end_time.dwHighDateTime << 32) | end_time.dwLowDateTime;

// 100-nanosecond intervals to milliseconds
	ULONGLONG elapsed_ms = (end - start) / 10000;

	printf("Elapsed: %llu ms\n", elapsed_ms);

    return elapsed_ms > 60; // threshold depends on environment
}

int check_debug_registers() {
    CONTEXT ctx;
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(GetCurrentThread(), &ctx)) {
        return 0;
    }
    if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3) {
        return 1;
    }

    return 0;
}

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
	int c_score=0 ;
	printf("Start.\n");
	GetSystemTimeAsFileTime(&start_time);

	if (IsDebuggerPresent()) {
        c_score=c_score + 5 ; 
	}
	if (check_debug_registers()) {
        c_score=c_score + 4 ; 
	}
	if (is_debugger_process_running()) {
        c_score=c_score + 4 ; 
    }
	if (is_frida_hook()) {
        c_score=c_score + 5 ; 
    }
    if (is_frida_running()) {
        c_score=c_score + 4 ; 
    }
	if (detect_frida_modules()) {
        c_score=c_score + 5 ; 
    }
	
	if (is_suspicious_parent()) {
        c_score=c_score + 4 ; 
   }
	
	
	 HANDLE hFile;

    printf("Creating file...\n");

	
    hFile = CreateFileW(
        L"frida_test.txt",   // ← WIDE STRING
        GENERIC_WRITE,
        0,
        NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );

    if (hFile == INVALID_HANDLE_VALUE) {
        printf("Failed to create file\n");
        return 1;
    }
	
	if (timing_check()) {
        c_score=c_score + 2 ; 
    }
	printf("The score is: %d\n",c_score);
	if(c_score>=10) {
		printf("No further actions will be performed\n");
	}
	else if(c_score>=5) {
		printf("Some actions will be performed\n");
	}
	else {
		printf("All actions will be performed\n");
	}

    const char *msg = "Hello from C program\n";
    DWORD written;
    WriteFile(hFile, msg, strlen(msg), &written, NULL);

    CloseHandle(hFile);

    printf("File created successfully\n");
	//getchar();

    return 0;
}
