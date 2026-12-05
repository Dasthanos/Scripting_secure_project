#include <stdio.h>
#include <string.h>

void greet(const char *name) {
    char buf[32];
    snprintf(buf, sizeof buf, "%s", name);
    printf("Hello, %s\n", buf);
}
