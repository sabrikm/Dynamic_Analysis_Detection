#include <windows.h>
#include <psapi.h>
#include <stdio.h>
#include <stdint.h>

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

void check_function(const char *name, HMODULE mod, HMODULE trusted1, HMODULE trusted2) {
    FARPROC f = GetProcAddress(mod, name);
    if (!f) return;

    BYTE *p = (BYTE *)f;
    void *target = resolve_jump(p);

    printf("[*] %s at %p\n", name, p);
    printf("    Prologue: ");
    for (int i = 0; i < 16; i++) printf("%02X ", p[i]);
    printf("\n");

    if (!target) {
        printf("    [+] No redirection detected\n");
        return;
    }

    printf("    Redirect target: %p\n", target);

    if (!addr_in_module(target, trusted1) &&
        !addr_in_module(target, trusted2)) {
        printf("    [DETECTED] Inline hook detected\n");
    } else {
        printf("    [+] Redirect inside system module\n");
    }
}

int main() {
    HMODULE k32   = GetModuleHandleA("kernel32.dll");
    HMODULE kbase = GetModuleHandleA("kernelbase.dll");

    printf("\n=== Checking kernel32 ===\n");
    check_function("CreateFileW", k32, k32, kbase);

    printf("\n=== Checking kernelbase ===\n");
    check_function("CreateFileW", kbase, kbase, k32);

    // Normal API usage
    HANDLE h = CreateFileW(L"test.txt", GENERIC_WRITE, 0, NULL,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
        printf("\n[+] CreateFileW executed normally\n");
    }

    return 0;
}
