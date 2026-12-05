#include <string.h>

int copy_field(char *dst, size_t dst_size, const char *src, size_t n) {
    if (n >= dst_size) return -1;
    memcpy(dst, src, n);
    dst[n] = '\0';
    return 0;
}
