// Opens a console for a GUI host that doesn't already have one.
#include <hooklib.hpp>
#include <cstdio>

HOOKLIB_DLLMAIN_ASYNC()
{
    if (!AllocConsole())
        return static_cast<LONG>(GetLastError());

    // AllocConsole provides Win32 handles; reopen the CRT streams on the new console.
    std::FILE* stream = nullptr;
    if (freopen_s(&stream, "CONOUT$", "w", stdout) != 0 ||
        freopen_s(&stream, "CONOUT$", "w", stderr) != 0)
        return ERROR_OPEN_FAILED;

    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::setvbuf(stderr, nullptr, _IONBF, 0);
    std::puts("Hello from stdout!");
    std::fputs("Hello from stderr!\n", stderr);
    return NO_ERROR;
}
