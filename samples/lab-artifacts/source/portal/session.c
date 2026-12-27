/* DemoNAS LAB-1000 session restore — synthetic test fixture. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int is_allowed_cookie(const char *value);

int restore_session(void)
{
    char *raw = getenv("HTTP_COOKIE");
    if (raw == NULL)
        return 0;
    if (!is_allowed_cookie(raw))
        return 0;
    return unserialize(raw);
}
