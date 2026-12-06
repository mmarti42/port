#ifndef GP_DSM_PG_AUDIT_H
#define GP_DSM_PG_AUDIT_H

#include "audit_kafka.h"
#include "image.h"
#include "lib/stringinfo.h"

typedef int (*GpAuditSend)(const GpAuditKafkaConfig *, const char *, size_t, char *, size_t);

void gp_audit_register(void);
void gp_audit_start(void);
bool gp_audit_enabled(void);
bool gp_audit_can_deliver(void);
/* Empty (suppressed) batches return immediately. Every event in a nonempty
 * batch must receive a Kafka delivery report before the backend can proceed. */
void gp_audit_wait_for_ack(const GpDsmAuditEvents *events);
int gp_audit_deliver(GpAuditSend send);
void gp_audit_stop(void);
void gp_audit_status(StringInfo out);

#endif
