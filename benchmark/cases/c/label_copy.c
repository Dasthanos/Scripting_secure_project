#include <string.h>

void store_label(char *dest, const char *label) {
    char tmp[16];
    size_t len = strlen(label);
    if (len > sizeof(tmp)) return;
    for (size_t i = 0; i <= len; i++) {
        tmp[i] = label[i];
    }
    strcpy(dest, tmp);
}
