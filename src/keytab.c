#include "keytab.h"

#include <errno.h>
#include <gssapi/gssapi_krb5.h>
#include <krb5.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

typedef struct GpKeytabCache {
    krb5_context ctx;
    krb5_ccache cache;
    char *cache_name, *path, *principal;
    struct stat keytab;
    time_t reacquire_at;
} GpKeytabCache;

static GpKeytabCache *policy_cache;

static void gp_keytab_cache_free(GpKeytabCache *tickets)
{
    if (!tickets) return;
    if (tickets->cache) krb5_cc_destroy(tickets->ctx, tickets->cache);
    if (tickets->cache_name) krb5_free_string(tickets->ctx, tickets->cache_name);
    if (tickets->ctx) krb5_free_context(tickets->ctx);
    free(tickets->path);
    free(tickets->principal);
    free(tickets);
}

void gp_keytab_clear(void)
{
    gp_keytab_cache_free(policy_cache);
    policy_cache = NULL;
}

static int keytab_changed(const GpKeytabCache *tickets, const struct stat *file)
{
    const struct stat *old = &tickets->keytab;
    return file->st_dev != old->st_dev || file->st_ino != old->st_ino ||
           file->st_size != old->st_size ||
           file->st_mtim.tv_sec != old->st_mtim.tv_sec || file->st_mtim.tv_nsec != old->st_mtim.tv_nsec ||
           file->st_ctim.tv_sec != old->st_ctim.tv_sec || file->st_ctim.tv_nsec != old->st_ctim.tv_nsec;
}

static void kerberos_error(const GpKeytabCache *tickets, krb5_error_code code, const char *action, char *error, size_t capacity)
{
    const char *message = krb5_get_error_message(tickets ? tickets->ctx : NULL, code);
    snprintf(error, capacity, "%s: %s", action, message);
    krb5_free_error_message(tickets ? tickets->ctx : NULL, message);
}

static int same_keytab_source(const GpKeytabCache *tickets, const char *path, const char *principal)
{
    struct stat file;
    return tickets && path && principal && !strcmp(path, tickets->path) &&
           !strcmp(principal, tickets->principal) && stat(path, &file) == 0 &&
           !keytab_changed(tickets, &file);
}

static GpKeytabCache *gp_keytab_cache_open(const char *path, const char *name, char *error, size_t capacity)
{
    krb5_keytab keytab = NULL;
    krb5_principal principal = NULL;
    krb5_get_init_creds_opt *options = NULL;
    krb5_creds creds = {0};
    krb5_error_code code;
    time_t now, expires, margin;
    struct stat file;
    GpKeytabCache *tickets;
    if (!path || path[0] != '/' || !name || !*name) {
        snprintf(error, capacity, "Kerberos requires an absolute keytab path and principal");
        return NULL;
    }
    if (stat(path, &file) != 0) {
        snprintf(error, capacity, "Cannot access Kerberos client keytab: %s", strerror(errno));
        return NULL;
    }
    if (!S_ISREG(file.st_mode)) {
        snprintf(error, capacity, "Kerberos client keytab must be a regular file");
        return NULL;
    }
    tickets = calloc(1, sizeof(*tickets));
    if (!tickets) {
        snprintf(error, capacity, "Cannot allocate Kerberos cache");
        return NULL;
    }
    code = krb5_init_context(&tickets->ctx);
    if (code) goto done;
    tickets->path = strdup(path);
    tickets->principal = strdup(name);
    if (!tickets->path || !tickets->principal) { code = ENOMEM; goto done; }
    code = krb5_parse_name_flags(tickets->ctx, name, KRB5_PRINCIPAL_PARSE_REQUIRE_REALM, &principal);
    if (code) goto done;
    code = krb5_kt_resolve(tickets->ctx, path, &keytab);
    if (code) goto done;
    code = krb5_cc_new_unique(tickets->ctx, "MEMORY", NULL, &tickets->cache);
    if (code) goto done;
    code = krb5_cc_get_full_name(tickets->ctx, tickets->cache, &tickets->cache_name);
    if (code) goto done;
    code = krb5_get_init_creds_opt_alloc(tickets->ctx, &options);
    if (code) goto done;
    code = krb5_get_init_creds_opt_set_out_ccache(tickets->ctx, options, tickets->cache);
    if (code) goto done;
    code = krb5_get_init_creds_keytab(tickets->ctx, &creds, principal, keytab, 0, NULL, options);
    if (code) goto done;
    now = time(NULL);
    /* MIT krb5 timestamps are unsigned wire seconds represented as int32_t. */
    expires = (uint32_t)creds.times.endtime;
    if (now == (time_t)-1 || expires <= now) { code = KRB5KRB_AP_ERR_TKT_EXPIRED; goto done; }
    margin = (expires - now) / 2;
    tickets->reacquire_at = expires - (margin > 300 ? 300 : margin);
    tickets->keytab = file;

done:
    if (code) kerberos_error(tickets, code, "Cannot acquire TGT from client keytab", error, capacity);
    if (tickets->ctx) krb5_free_cred_contents(tickets->ctx, &creds);
    if (options) krb5_get_init_creds_opt_free(tickets->ctx, options);
    if (keytab) krb5_kt_close(tickets->ctx, keytab);
    if (principal) krb5_free_principal(tickets->ctx, principal);
    if (code) {
        gp_keytab_cache_free(tickets);
        return NULL;
    }
    return tickets;
}

/* MIT GSSAPI resolves libcurl's default initiator credentials using the
 * thread's selected cache. The normal worker has no ambient GSS override. */
static int select_cache(const char *name, char *error, size_t capacity)
{
    OM_uint32 minor;
    if (gss_krb5_ccache_name(&minor, name, NULL) == GSS_S_COMPLETE) return 0;
    kerberos_error(policy_cache, minor, "Cannot select Ranger Kerberos credential cache", error, capacity);
    return -1;
}

int gp_keytab_select(const char *path, const char *principal, char *error, size_t capacity)
{
    int source_changed = !same_keytab_source(policy_cache, path, principal);
    if (source_changed || time(NULL) >= policy_cache->reacquire_at) {
        /* Reacquiring a TGT replaces the cache even when the identity is unchanged. */
        GpKeytabCache *fresh = gp_keytab_cache_open(path, principal, error, capacity);
        /* The file may have rotated since the first stat() above. */
        if (!source_changed && fresh)
            source_changed = keytab_changed(policy_cache, &fresh->keytab);
        gp_keytab_clear();
        if (!fresh) return -1;
        policy_cache = fresh;
    }
    if (select_cache(policy_cache->cache_name, error, capacity) != 0) return -1;
    return source_changed;
}

int gp_keytab_unselect(char *error, size_t capacity)
{
    return select_cache(NULL, error, capacity);
}
