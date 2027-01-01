#ifndef SAGIT_HFS_COMPAT_H
#define SAGIT_HFS_COMPAT_H

#include <stddef.h>

struct workq_threadreq_s;
struct workq_threadreq_param_s;
#if __has_include(<pthread/workqueue_internal.h>)
#include <pthread/workqueue_internal.h>
#endif

#ifndef CP_ROOT_CRYPTOG1
#define CP_ROOT_CRYPTOG1 0x00000001U
#endif

#ifdef __cplusplus
extern "C" {
#endif
int sysctlbyname(const char *name, void *old_value, size_t *old_size,
    void *new_value, size_t new_size);
#ifdef __cplusplus
}
#endif

#endif
