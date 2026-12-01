#include <windows.h>

int main(void)
{
    return MessageBoxW(NULL, L"Delay import", L"PE example", MB_OK) == 0;
}
