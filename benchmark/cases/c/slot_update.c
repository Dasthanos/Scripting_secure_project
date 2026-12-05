#include <stdlib.h>

static int slots[32];

int main(int argc, char **argv) {
    if (argc < 3) return 1;
    int idx = atoi(argv[1]);
    slots[idx] = atoi(argv[2]);
    return 0;
}
