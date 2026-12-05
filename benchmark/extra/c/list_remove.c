#include <stdlib.h>

struct node { struct node *next; int value; };

void remove_head(struct node **head) {
    struct node *old = *head;
    free(old);
    *head = old->next;
}
