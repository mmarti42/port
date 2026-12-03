#ifndef GP_PDP_WORKER_H
#define GP_PDP_WORKER_H

#include <sys/un.h>

#ifdef GP_PDP_DSM_TEST
#define GP_PDP_ENGINE "C++ DSM"
#elif defined(GP_PDP_CPP_SHMEM_TEST)
#define GP_PDP_ENGINE "C++"
#define GP_PDP_LIBRARY "/opt/gp-pdp/libgp_pdp_cpp.so"
#else
#define GP_PDP_ENGINE "Go"
#define GP_PDP_LIBRARY "/opt/gp-pdp/libgp_pdp_go.so"
#endif

typedef struct GpPdpFiles
{
    const char *service;
    const char *policies;
    const char *roles;
    const char *tags;
    const char *userstore;
} GpPdpFiles;

extern void gp_pdp_serve(const GpPdpFiles *files, int timeout_ms);
extern bool gp_pdp_address(struct sockaddr_un *address);
extern int64 gp_pdp_now_ms(void);
extern bool gp_pdp_wait_io(int fd, short events, int64 deadline);
extern bool gp_pdp_transfer(int fd, void *buffer, size_t size, bool writing, int64 deadline);

#endif
