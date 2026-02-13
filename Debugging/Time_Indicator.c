#include <windows.h>
#include <stdio.h>

FILETIME start_time, end_time;

int timing_check() {
	GetSystemTimeAsFileTime(&end_time);
	ULONGLONG start = ((ULONGLONG)start_time.dwHighDateTime << 32) | start_time.dwLowDateTime;
	ULONGLONG end = ((ULONGLONG)end_time.dwHighDateTime << 32) | end_time.dwLowDateTime;

// 100-nanosecond intervals to milliseconds
	ULONGLONG elapsed_ms = (end - start) / 10000;

	printf("Elapsed: %llu ms\n", elapsed_ms);

    return elapsed_ms > 60; // threshold depends on environment
}


int main() {
	GetSystemTimeAsFileTime(&start_time);
    if (timing_check()) {
        printf("Suspicious timing behavior detected\n");
    } else {
        printf("Timing within normal range\n");
    }
	getchar();
    return 0;
}
