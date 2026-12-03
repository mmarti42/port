#ifndef GP_PDP_DSM_PG_H
#define GP_PDP_DSM_PG_H

extern void gp_dsm_register(void);
extern void gp_dsm_publisher(const char *service);
extern int gp_dsm_publisher_pid(void);
extern int gp_dsm_backend_check(const char *batch, uint32 *decision, int64 *policy,
                                uint32 *pid, char **reason);

#endif
