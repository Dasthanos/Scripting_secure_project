#include <stdio.h>
#include <string.h>

void set_name(char *dst, size_t cap, const char *name) {
    if (cap == 0) return;
    snprintf(dst, cap, "%s", name);
}
