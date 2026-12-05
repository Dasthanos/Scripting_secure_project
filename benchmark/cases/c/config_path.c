#include <stdio.h>
#include <stdlib.h>

FILE *open_user_config(void) {
    char path[64];
    const char *home = getenv("HOME");
    sprintf(path, "%s/.toolrc", home);
    return fopen(path, "r");
}
