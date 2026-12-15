#include "fetch.h"
#include "keytab.h"

#include <curl/curl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Private to the publisher process. Never initialized in the postmaster. */
enum auth_mode { AUTH_NONE, AUTH_BASIC, AUTH_NEGOTIATE, AUTH_KEYTAB };
static struct {
    int initialized;
    CURL *easy;
    enum auth_mode auth;
} client;

void gp_dsm_http_disconnect(void)
{
    if (client.easy) curl_easy_cleanup(client.easy);
    client.easy = NULL;
}

void gp_dsm_fetch_shutdown(void)
{
    gp_dsm_http_disconnect();
    gp_keytab_clear();
    if (client.initialized) curl_global_cleanup();
    client.initialized = 0;
}

static int transfer_interrupted(CURLcode status)
{
    return status == CURLE_SEND_ERROR || status == CURLE_RECV_ERROR ||
           status == CURLE_GOT_NOTHING || status == CURLE_PARTIAL_FILE ||
           status == CURLE_HTTP2 || status == CURLE_HTTP2_STREAM;
}

struct download {
    char *data;
    size_t length, capacity, maximum;
    const char *failure;
};

struct negotiate_headers {
    size_t matched;
    int next_request, sent;
};

/* Some libcurl versions continue anonymously if GSS cannot generate a
 * token. Record only whether the final request had an origin Negotiate
 * header. libcurl may split a line or a large AD token between callbacks. */
void gp_keytab_observe_headers(struct negotiate_headers *state, const char *data, size_t size)
{
    static const char prefix[] = "authorization: negotiate ";
    for (size_t i = 0; i < size; i++) {
        char ch = data[i];
        if (state->next_request) {
            state->sent = 0;
            state->next_request = 0;
        }
        if (ch == '\n') {
            state->next_request = state->matched == 0;
            state->matched = 0;
        } else if (ch != '\r' && state->matched != SIZE_MAX) {
            if (state->matched == sizeof(prefix) - 1) {
                if (ch != ' ' && ch != '\t') state->sent = 1;
                state->matched = SIZE_MAX;
            } else {
                if (ch >= 'A' && ch <= 'Z') ch += 'a' - 'A';
                if (ch == prefix[state->matched]) state->matched++;
                else state->matched = SIZE_MAX;
            }
        }
    }
}

static int observe_negotiate(CURL *easy, curl_infotype type, char *data, size_t size, void *user)
{
    (void)easy;
    if (type == CURLINFO_HEADER_OUT) gp_keytab_observe_headers(user, data, size);
    return 0;
}

static size_t append_body(char *data, size_t size, size_t count, void *user)
{
    struct download *out = user;
    if (size && count > (out->maximum - out->length) / size) {
        out->failure = "Ranger response exceeds ranger_max_bytes";
        return 0;
    }
    size_t bytes = size * count;
    if (!bytes) return 0;
    size_t needed = out->length + bytes + 1;
    if (needed > out->capacity) {
        size_t maximum = out->maximum + 1;
        size_t capacity = out->capacity ? out->capacity : (maximum < 4096 ? maximum : 4096);
        while (capacity < needed) capacity = capacity > maximum / 2 ? maximum : capacity * 2;
        char *larger = realloc(out->data, capacity);
        if (!larger) {
            out->failure = "cannot allocate memory for Ranger response";
            return 0;
        }
        out->data = larger;
        out->capacity = capacity;
    }
    memcpy(out->data + out->length, data, bytes);
    out->length += bytes;
    out->data[out->length] = '\0';
    return bytes;
}

static int has_part(CURLU *url, CURLUPart part)
{
    char *value = NULL;
    CURLUcode status = curl_url_get(url, part, &value, 0);
    curl_free(value);
    return status == CURLUE_OK;
}

/* RangerRESTUtils uses different version parameters for roles and users. */
static const struct {
    const char *path, *version, *flags;
} endpoints[GP_SNAPSHOT_COUNT] = {
    [GP_POLICIES] = {"plugins/secure/policies", "lastKnownVersion", "&supportsPolicyDeltas=false"},
    [GP_ROLES] = {"roles/secure", "lastKnownRoleVersion", ""},
    [GP_TAGS] = {"tags/secure", "lastKnownVersion", "&supportsTagDeltas=false"},
    [GP_USERSTORE] = {"xusers/secure", "lastKnownUserStoreVersion", ""}
};

/* Preserve an optional Admin context path. Escape the service as one component. */
static char *download_url(CURL *easy, const GpRangerFetchConfig *config,
                          enum GpSnapshotKind kind, int64_t version, int64_t activation)
{
    char *url = NULL, *scheme = NULL, *escaped = NULL;
    CURLU *base = curl_url();
    if (!base || curl_url_set(base, CURLUPART_URL, config->base_url, CURLU_DISALLOW_USER) != CURLUE_OK ||
        curl_url_get(base, CURLUPART_SCHEME, &scheme, 0) != CURLUE_OK ||
        (strcmp(scheme, "http") && strcmp(scheme, "https")) ||
        !has_part(base, CURLUPART_HOST) || has_part(base, CURLUPART_QUERY) || has_part(base, CURLUPART_FRAGMENT))
        goto done;
    size_t base_len = strlen(config->base_url);
    while (base_len && config->base_url[base_len - 1] == '/') --base_len;
    if (base_len > INT_MAX || strlen(config->service) > INT_MAX ||
        !strcmp(config->service, ".") || !strcmp(config->service, "..")) goto done;
    escaped = curl_easy_escape(easy, config->service, 0);
    if (!escaped) goto done;
    const char *format = "%.*s/service/%s/download/%s?%s=%" PRId64 "&lastActivationTime=%" PRId64
                         "&pluginId=gp6-dsm&pluginCapabilities=0%s";
    int length = snprintf(NULL, 0, format, (int)base_len, config->base_url, endpoints[kind].path,
                          escaped, endpoints[kind].version, version, activation, endpoints[kind].flags);
    if (length >= 0) {
        url = malloc((size_t)length + 1);
        if (url) snprintf(url, (size_t)length + 1, format, (int)base_len, config->base_url,
                          endpoints[kind].path, escaped, endpoints[kind].version, version, activation,
                          endpoints[kind].flags);
    }
done:
    curl_free(escaped);
    curl_free(scheme);
    curl_url_cleanup(base);
    return url;
}

int gp_ranger_fetch(const GpRangerFetchConfig *config, enum GpSnapshotKind kind,
                    int64_t known_version, int64_t activation_ms, char **body,
                    size_t *body_size, long *http_status, char *error, size_t error_cap)
{
    const char *failure = NULL;
    int result = -1;
    CURL *easy = NULL;
    char *url = NULL;
    struct curl_slist *headers = NULL;
    struct download output = {0};
    CURLcode status = CURLE_OK;
    enum auth_mode auth = AUTH_NONE;
    int keytab_selected = 0;
    struct negotiate_headers auth_headers = {0};
    char auth_error[256];
    if (body) *body = NULL;
    if (body_size) *body_size = 0;
    if (http_status) *http_status = 0;
    if (error && error_cap) *error = '\0';
    if (!body || !body_size || !http_status || !config || !config->base_url ||
        !config->service || !*config->service || (unsigned)kind >= GP_SNAPSHOT_COUNT ||
        known_version < -1 || activation_ms < 0 ||
        config->timeout_ms <= 0 || !config->max_bytes || config->max_bytes > INT64_MAX ||
        config->max_bytes >= SIZE_MAX) {
        failure = "invalid Ranger download parameters";
        goto done;
    }
    if (config->auth && !strcmp(config->auth, "basic")) {
        if (!config->username || !*config->username) { failure = "Ranger Basic auth needs a user"; goto done; }
        auth = AUTH_BASIC;
    } else if (config->auth && !strcmp(config->auth, "negotiate")) {
        auth = ((config->keytab && *config->keytab) || (config->principal && *config->principal))
               ? AUTH_KEYTAB : AUTH_NEGOTIATE;
    } else if (config->auth && *config->auth && strcmp(config->auth, "none")) {
        failure = "ranger_auth must be none, basic or negotiate"; goto done;
    }
    if (auth != AUTH_KEYTAB) gp_keytab_clear();
    if (!client.initialized) {
        status = curl_global_init(CURL_GLOBAL_DEFAULT);
        if (status != CURLE_OK) goto done;
        client.initialized = 1;
    }
    if ((auth == AUTH_KEYTAB || auth == AUTH_NEGOTIATE) &&
        !(curl_version_info(CURLVERSION_NOW)->features & CURL_VERSION_SPNEGO)) {
        failure = "libcurl lacks SPNEGO support"; goto done;
    }
    if (auth == AUTH_KEYTAB) {
        int source_changed = gp_keytab_select(config->keytab, config->principal, auth_error, sizeof(auth_error));
        if (source_changed < 0) { failure = auth_error; goto done; }
        keytab_selected = 1;
        /* A new principal or keytab must not inherit a previous SPNEGO session. */
        if (source_changed) gp_dsm_http_disconnect();
    }
    if (client.auth != auth) gp_dsm_http_disconnect();
    client.auth = auth;
    if (!client.easy) client.easy = curl_easy_init();
    easy = client.easy;
    if (!easy) { failure = "cannot create Ranger HTTP client"; goto done; }
    url = download_url(easy, config, kind, known_version, activation_ms);
    if (!url) { failure = "invalid Ranger Admin base URL or service name"; goto done; }
    headers = curl_slist_append(NULL, "Accept: application/json");
    if (!headers) { failure = "cannot allocate HTTP request headers"; goto done; }
    output.maximum = config->max_bytes;

#define SET_OPTION(key, value) do { status = curl_easy_setopt(easy, key, value); if (status != CURLE_OK) goto done; } while (0)
    SET_OPTION(CURLOPT_URL, url);
    SET_OPTION(CURLOPT_HTTPHEADER, headers);
    SET_OPTION(CURLOPT_NOSIGNAL, 1L);
    SET_OPTION(CURLOPT_MAXCONNECTS, 1L);
    SET_OPTION(CURLOPT_CONNECTTIMEOUT_MS, config->timeout_ms);
    SET_OPTION(CURLOPT_TIMEOUT_MS, config->timeout_ms);
    SET_OPTION(CURLOPT_WRITEFUNCTION, append_body);
    SET_OPTION(CURLOPT_WRITEDATA, &output);
    SET_OPTION(CURLOPT_ACCEPT_ENCODING, "");
    SET_OPTION(CURLOPT_MAXFILESIZE_LARGE, (curl_off_t)config->max_bytes);
    SET_OPTION(CURLOPT_SSL_VERIFYPEER, 1L);
    SET_OPTION(CURLOPT_SSL_VERIFYHOST, 2L);
    if (config->ca_file && *config->ca_file) SET_OPTION(CURLOPT_CAINFO, config->ca_file);
    if (auth == AUTH_BASIC) {
        SET_OPTION(CURLOPT_HTTPAUTH, (long)CURLAUTH_BASIC);
        SET_OPTION(CURLOPT_USERNAME, config->username);
        SET_OPTION(CURLOPT_PASSWORD, config->password ? config->password : "");
    } else if (auth == AUTH_NEGOTIATE || auth == AUTH_KEYTAB) {
        SET_OPTION(CURLOPT_HTTPAUTH, (long)CURLAUTH_NEGOTIATE);
        SET_OPTION(CURLOPT_USERPWD, ":");
        if (auth == AUTH_KEYTAB) {
            SET_OPTION(CURLOPT_DEBUGFUNCTION, observe_negotiate);
            SET_OPTION(CURLOPT_DEBUGDATA, &auth_headers);
            SET_OPTION(CURLOPT_VERBOSE, 1L);
        }
    }
#undef SET_OPTION
    status = curl_easy_perform(easy);
    curl_easy_getinfo(easy, CURLINFO_RESPONSE_CODE, http_status);
    if (status != CURLE_OK) {
        failure = output.failure;
        if (status == CURLE_FILESIZE_EXCEEDED) failure = "Ranger response exceeds ranger_max_bytes";
        if (!failure && transfer_interrupted(status) &&
            (!*http_status || *http_status == 200 || *http_status == 304))
            result = GP_RANGER_DISCONNECTED;
        goto done;
    }
    if (auth == AUTH_KEYTAB && !auth_headers.sent && (*http_status == 200 || *http_status == 304)) {
        failure = "Ranger keytab authentication failed to send a Negotiate token";
    } else if (*http_status == 304) {
        if (known_version < 0) failure = "Ranger returned 304 for a required full download";
        else result = 0;
    } else if (*http_status == 200 && output.length) {
        result = 1;
    } else {
        failure = *http_status == 200 ? "empty Ranger response" : "Ranger download rejected";
    }
done:
    if (keytab_selected && gp_keytab_unselect(auth_error, sizeof(auth_error)) != 0) {
        failure = auth_error;
        result = -1;
    }
    /* Detach all per-request pointers before releasing the headers and body.
     * Reset preserves libcurl's connection cache, including TLS sessions. */
    if (result < 0) gp_dsm_http_disconnect();
    else curl_easy_reset(easy);
    if (result < 0 && error && error_cap)
        snprintf(error, error_cap, "%s (HTTP %ld)", failure ? failure : curl_easy_strerror(status),
                 http_status ? *http_status : 0L);
    if (result == 1) {
        *body = output.data;
        *body_size = output.length;
    } else {
        free(output.data);
    }
    curl_slist_free_all(headers);
    free(url);
    return result;
}
