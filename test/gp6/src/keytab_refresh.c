/* Check the decision to reset the HTTP connection without a KDC or sleeps. */
#include "keytab.h"

#include <krb5.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

static time_t now = 1700000000;
static int issued;

time_t __wrap_time(time_t *out)
{
    if (out) *out = now;
    return now;
}

krb5_error_code __wrap_krb5_get_init_creds_keytab(
    krb5_context context, krb5_creds *creds, krb5_principal principal,
    krb5_keytab keytab, krb5_deltat start, const char *service, krb5_get_init_creds_opt *options)
{
    (void)context;
    (void)principal;
    (void)keytab;
    (void)start;
    (void)service;
    (void)options;
    issued++;
    creds->times.endtime = now + 80;
    return 0;
}

static int check(const char *path, const char *principal, int reset, int expected_tgts)
{
    char error[256] = "";
    int result = gp_keytab_select(path, principal, error, sizeof(error));
    if (result >= 0 && gp_keytab_unselect(error, sizeof(error)) != 0) return 0;
    if (result == reset && issued == expected_tgts) return 1;
    fprintf(stderr, "%s: reset=%d (expected %d), TGTs=%d (expected %d) %s\n",
            principal, result, reset, issued, expected_tgts, error);
    return 0;
}

int main(void)
{
    char path[] = "/tmp/sdp-authz-keytab-XXXXXX";
    char second[] = "/tmp/sdp-authz-keytab-XXXXXX";
    const char *user = "worker@EXAMPLE.TEST";
    const char *other = "other@EXAMPLE.TEST";
    int fd = mkstemp(path);
    int other_fd = -1;
    int result = EXIT_FAILURE;
    if (fd < 0) return EXIT_FAILURE;
    if (!check(path, user, 1, 1)) goto done;
    now += 39;
    if (!check(path, user, 0, 1)) goto done;
    now++;
    if (!check(path, user, 0, 2)) goto done;  /* new TGT, same connection */
    if (!check(path, other, 1, 3)) goto done;
    if (write(fd, "x", 1) != 1 || !check(path, other, 1, 4)) goto done;
    other_fd = mkstemp(second);
    if (other_fd < 0 || write(other_fd, "y", 1) != 1) goto done;
    if (!check(second, other, 1, 5) || !check(second, other, 0, 5)) goto done;
    /* Atomic rotation at the configured path, with an unchanged size. */
    if (rename(path, second) != 0) goto done;
    path[0] = '\0';
    if (!check(second, other, 1, 6)) goto done;
    result = EXIT_SUCCESS;
done:
    gp_keytab_clear();
    if (other_fd >= 0) {
        close(other_fd);
        unlink(second);
    }
    close(fd);
    if (path[0]) unlink(path);
    return result;
}
