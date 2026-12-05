#include <stdio.h>

void read_command(void) {
    char buf[32];
    gets(buf);
    puts(buf);
}
