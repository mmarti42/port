#ifndef SDP_AUTHZ_REFRESH_H
#define SDP_AUTHZ_REFRESH_H

#include "fetch.h"

/* Raw documents never leave the publisher. A 304 borrows the exact input
 * that produced the currently published generation. */
typedef struct {
    GpDocument docs[GP_SNAPSHOT_COUNT];
    int64_t activated[GP_SNAPSHOT_COUNT];
    int group_source;
} GpRangerCache;

typedef struct {
    GpDocument received[GP_SNAPSHOT_COUNT];
    GpVersions versions;
    int group_source;
    long http_status;
    void *image;
    size_t size;
} GpRangerUpdate;

/* 1: candidate, 0: unchanged, negative: block access. Always finish the
 * attempt, passing a positive activation time only after DSM publication. */
int gp_ranger_prepare(const GpRangerCache *cache, const GpRangerFetchConfig *config, const char *service_def,
                      const int *enabled, int group_source, const GpVersions *previous,
                      int blocked, GpRangerUpdate *update, char *error, size_t capacity);
void gp_ranger_finish(GpRangerCache *cache, GpRangerUpdate *update, int64_t activated);
void gp_ranger_clear(GpRangerCache *cache);

#endif
