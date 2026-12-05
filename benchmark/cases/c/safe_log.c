#include <stdio.h>

void log_event(FILE *out, const char *message) {
    fprintf(out, "%s\n", message);
}
