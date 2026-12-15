#ifndef SDP_AUTHZ_SNAPSHOTS_H
#define SDP_AUTHZ_SNAPSHOTS_H

#include <stddef.h>
#include <stdint.h>

/* The order is shared by the publisher and the engine's C interface. */
enum GpSnapshotKind {
    GP_POLICIES, GP_ROLES, GP_TAGS, GP_USERSTORE, GP_SNAPSHOT_COUNT
};

enum GpGroupSource {
    GP_GROUPS_RANGER, GP_GROUPS_MERGE, GP_GROUPS_GREENPLUM
};

typedef struct {
    char *data;
    size_t size;
} GpDocument;

typedef struct {
    int64_t value[GP_SNAPSHOT_COUNT];
} GpVersions;

#endif
