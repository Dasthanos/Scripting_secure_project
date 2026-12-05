#include <syslog.h>

void audit(const char *user_msg) {
    syslog(LOG_INFO, user_msg);
}
