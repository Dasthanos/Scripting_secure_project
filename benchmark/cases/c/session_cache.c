#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct session { char user[32]; int level; };

int close_session(struct session *s, int verbose) {
    free(s);
    if (verbose) {
        printf("closed session for %s\n", s->user);
    }
    return s->level;
}
