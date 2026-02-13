#include <windows.h>
#include <stdio.h>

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

int main() {
    if (check_debug_registers()) 
      printf("Debugging");
    else {
	  printf("Normal");	
    }
	char ch = getchar();
    return 0;
}
