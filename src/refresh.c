#include "refresh.h"
#include "image.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *const names[GP_SNAPSHOT_COUNT] = {
    "ServicePolicies", "RangerRoles", "ServiceTags", "RangerUserStore"
};

int gp_ranger_prepare(const GpRangerCache *cache, const GpRangerFetchConfig *config, const char *service_def,
                      const int *enabled, int group_source, const GpVersions *previous,
                      int blocked, GpRangerUpdate *update, char *error, size_t capacity)
{
    GpDocument inputs[GP_SNAPSHOT_COUNT] = {{0}};
    int downloaded = 0;
    memset(update, 0, sizeof(*update));
    error[0] = '\0';
    update->group_source = enabled[GP_USERSTORE] ? group_source : GP_GROUPS_GREENPLUM;
    int changed = blocked || update->group_source != cache->group_source;

    for (int i = 0; i < GP_SNAPSHOT_COUNT; ++i) {
        if (i != GP_POLICIES && !enabled[i]) {
            if (cache->docs[i].data) changed = 1;
            continue;
        }
        char reason[256];
        GpDocument *doc = &update->received[i];
        int64_t version = !blocked && cache->docs[i].data ? previous->value[i] : -1;
        int rc = gp_ranger_fetch(config, i, version, version < 0 ? 0 : cache->activated[i],
                                 &doc->data, &doc->size, &update->http_status, reason, sizeof(reason));
        if (rc < 0) {
            snprintf(error, capacity, "%s: %s", names[i], reason);
            return rc;
        }
        if (rc > 0) downloaded = 1;
        inputs[i] = rc > 0 ? *doc : cache->docs[i];
    }

    if (!changed && !downloaded) return 0;
    if (downloaded) update->http_status = 200;
    if (gp_dsm_compile_snapshots_v2(inputs, config->service, service_def, update->group_source,
                                    &update->image, &update->size, &update->versions, error, capacity) != 0) {
        if (!error[0]) snprintf(error, capacity, "Ranger snapshot compilation failed");
        return -1;
    }
    for (int i = 0; i < GP_SNAPSHOT_COUNT; ++i) {
        int64_t version = update->versions.value[i];
        if (version >= 0 && version < previous->value[i]) {
            snprintf(error, capacity, "%s: regressing version", names[i]);
            return -1;
        }
        if (version != previous->value[i]) changed = 1;
    }
    return changed;
}

void gp_ranger_finish(GpRangerCache *cache, GpRangerUpdate *update, int64_t activated)
{
    for (int i = 0; i < GP_SNAPSHOT_COUNT; ++i) {
        GpDocument *doc = &update->received[i];
        if (activated > 0 && (doc->data || update->versions.value[i] < 0)) {
            free(cache->docs[i].data);
            cache->docs[i] = *doc;
            cache->activated[i] = doc->data ? activated : 0;
        } else {
            free(doc->data);
        }
    }
    if (activated > 0) cache->group_source = update->group_source;
    gp_dsm_free(update->image);
    memset(update, 0, sizeof(*update));
}

void gp_ranger_clear(GpRangerCache *cache)
{
    for (int i = 0; i < GP_SNAPSHOT_COUNT; ++i) free(cache->docs[i].data);
    memset(cache, 0, sizeof(*cache));
}
