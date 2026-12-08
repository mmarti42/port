#ifndef GP_DSM_PG_AUDIT_H
#define GP_DSM_PG_AUDIT_H

#include "image.h"
#include "lib/stringinfo.h"

void gp_audit_register(void);
void gp_audit_status(StringInfo out);

#ifdef SDP_AUTHZ_WITH_KAFKA
#include "audit_kafka.h"

typedef int (*GpAuditSend)(const GpAuditKafkaConfig *, const char *, size_t, char *, size_t);
typedef void (*GpAuditClose)(void);
typedef struct GpAuditTransport
{
    GpAuditSend send;
    GpAuditClose close;
    GpAuditClose shutdown;
} GpAuditTransport;

void gp_audit_start(void);
bool gp_audit_enabled(void);
/* Empty (suppressed) batches return immediately. Every event in a nonempty
 * batch must receive a Kafka delivery report before the backend can proceed. */
void gp_audit_wait_for_ack(const GpDsmAuditEvents *events, const GpAuditTransport *transport);
#endif

#endif
