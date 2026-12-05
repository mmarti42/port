#ifndef GP_DSM_PG_AUDIT_H
#define GP_DSM_PG_AUDIT_H

#include "audit_kafka.h"
#include "image.h"
#include "lib/stringinfo.h"

typedef int (*GpAuditSend)(const GpAuditKafkaConfig *, const char *, size_t, char *, size_t);

void gp_audit_register(void);
void gp_audit_start(void);
bool gp_audit_enabled(void);
void gp_audit_enqueue(const GpDsmAuditEvents *events);
int gp_audit_deliver(GpAuditSend send);
void gp_audit_stop(void);
void gp_audit_status(StringInfo out);

#endif
