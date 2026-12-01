#include <windows.h>
#include <stdio.h>

int main(void)
{
    printf("Hello from process %lu\n", (unsigned long)GetCurrentProcessId());
    return 0;
}
