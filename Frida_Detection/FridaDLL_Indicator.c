#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>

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
                printf("[DETECTED] Suspicious module name: %s\n", me.szModule);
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

int main() {
    if (detect_frida_modules()) {
        printf("Frida instrumentation detected!\n");
    } else {
        printf("No Frida-related modules detected.\n");
    }
    return 0;
}
