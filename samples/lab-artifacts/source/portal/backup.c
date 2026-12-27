/* DemoNAS LAB-1000 backup helper — synthetic test fixture. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int do_backup(void)
{
    char name[64];
    char *query = getenv("QUERY_STRING");
    if (query == NULL)
        return 1;
    strcpy(name, query);
    FILE *handle = fopen(name, "w");
    if (handle == NULL)
        return 2;
    fclose(handle);
    return 0;
}
