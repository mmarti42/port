#ifndef SDP_AUTHZ_SETTINGS_H
#define SDP_AUTHZ_SETTINGS_H

/* The module owns these GUC slots for the lifetime of the process. PostgreSQL
 * updates the SIGHUP slots on reload. Postmaster slots stay fixed until restart. */

typedef struct SdpAuthzSettings
{
    char *service;
    char *service_def;
    char *ranger_url;
    char *ranger_auth;
    char *ranger_user;
    char *ranger_password;
    char *ranger_principal;
    char *ranger_keytab;
    char *ranger_ca_file;
    bool ranger_roles;
    bool ranger_tags;
    bool ranger_userstore;
    int group_source;
    int refresh_ms;
    int ranger_timeout_ms;
    int ranger_max_bytes;
} SdpAuthzSettings;

extern const SdpAuthzSettings *sdp_authz_register_gucs(void);

#endif
