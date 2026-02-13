#include <windows.h>
#include <stdio.h>

int main() {
	printf("Start.\n");
    if (IsDebuggerPresent()) {
        printf("This is a debugging mode.\n");
    } else {
        printf("This is the normal mode.\n");
    }
	printf("End\n");
	char ch = getchar();
    return 0;
}
