#include <stdlib.h>
#include <string.h>

int load_record(const char *raw, size_t n) {
    char *copy = malloc(n + 1);
    if (!copy) return -1;
    memcpy(copy, raw, n);
    copy[n] = '\0';
    if (copy[0] != 'R') {
        free(copy);
        goto fail;
    }
    free(copy);
    return 0;
fail:
    free(copy);
    return -1;
}
