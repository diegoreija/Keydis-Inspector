/* Out-of-room probe: a small Windows program that polls Caps Lock through GetAsyncKeyState.
   Built with MinGW only by tests/generalization.rs; not part of the tool itself. */
#include <windows.h>

volatile int caps_seen = 0;

int main(void) {
    if (GetAsyncKeyState(0x14) & 0x8000) {
        caps_seen = 1;
    }
    return caps_seen;
}
