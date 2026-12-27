/* DemoNAS LAB-1000 web portal — synthetic test fixture, not vendor code. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int authenticated(void)
{
    const char *cookie = getenv("HTTP_COOKIE");
    return cookie != NULL && strstr(cookie, "session=") != NULL;
}

static void run_tar(const char *archive)
{
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "tar -xf %s -C /tmp/restore", archive);
    system(cmd);
}

int do_restore(void)
{
    const char *path = getenv("QUERY_STRING");
    if (path == NULL)
        return 1;
    if (strstr(path, "..") != NULL) {
        printf("Status: 400\r\n\r\nbad path\n");
        return 1;
    }
    run_tar(path);
    return 0;
}

int do_log(void)
{
    char line[256];
    const char *agent = getenv("HTTP_USER_AGENT");
    sprintf(line, "echo '%s' >> /var/log/portal.log", agent);
    system(line);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2)
        return do_log();
    if (strcmp(argv[1], "restore") == 0)
        return do_restore();
    return 0;
}
