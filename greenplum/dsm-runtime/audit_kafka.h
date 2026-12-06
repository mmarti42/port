#ifndef GP_DSM_AUDIT_KAFKA_H
#define GP_DSM_AUDIT_KAFKA_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const char *brokers, *topic, *security_protocol, *sasl_mechanism;
    const char *principal, *keytab, *service_name, *ca_file, *username, *password;
    int timeout_ms;
} GpAuditKafkaConfig;

/* Call only in the publisher, after fork. documents is a JSON array with
 * stable event IDs. Each element becomes a separate Kafka record with a
 * null key. Return 1 while awaiting delivery; poll again with the same
 * batch. Return 0 after every record is acknowledged, or -1 on failure.
 * The transport copies all inputs. Its service threads inherit blocked
 * signals, own MIT/librdkafka clients and never call PostgreSQL. */
int gp_dsm_audit_kafka_send(const GpAuditKafkaConfig *config, const char *documents,
                            size_t length, char *error, size_t error_cap);
/* Cancel pending delivery without waiting for a KDC or broker. The library
 * stays loaded for the publisher process lifetime. Retry retained shared-memory
 * records with their original IDs if the prior outcome is ambiguous. */
void gp_dsm_audit_kafka_close(void);

#ifdef __cplusplus
}
#endif
#endif
