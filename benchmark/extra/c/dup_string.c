#include <stdlib.h>
#include <string.h>

char *dup_string(const char *src) {
    size_t len = strlen(src);
    char *p = malloc(len);
    if (!p) return NULL;
    strcpy(p, src);
    return p;
}
