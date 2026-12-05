#include <stdlib.h>

char *make_grid(int rows, int cols) {
    int total = rows * cols;
    char *grid = malloc(total);
    return grid;
}
