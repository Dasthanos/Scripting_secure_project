#include <stdlib.h>
#include <string.h>

struct entry { int key; char label[60]; };

struct entry *clone_table(const struct entry *src, unsigned int count) {
    struct entry *table = malloc(count * sizeof(struct entry));
    if (!table) return NULL;
    for (unsigned int i = 0; i < count; i++) {
        table[i] = src[i];
    }
    return table;
}
