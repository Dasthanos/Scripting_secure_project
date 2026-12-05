#include <stdlib.h>
#include <string.h>

unsigned char *echo_payload(const unsigned char *pkt, size_t pkt_len) {
    unsigned int claimed = (pkt[0] << 8) | pkt[1];
    unsigned char *out = malloc(claimed);
    if (!out) return NULL;
    memcpy(out, pkt + 2, claimed);
    return out;
}
