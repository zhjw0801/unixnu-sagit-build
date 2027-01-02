#include <sys/mount.h>

/* This shim is included after hfs_iokit.cpp, so its VFS entry can stay private. */
extern "C" int
sagit_hfs_register(void)
{
    static vfstable_t sagit_hfs_handle = nullptr;
    if (sagit_hfs_handle != nullptr) {
        return 0;
    }

    struct vnodeopv_desc *op_descs[] = {
        &hfs_vnodeop_opv_desc,
        &hfs_specop_opv_desc,
#if FIFO
        &hfs_fifoop_opv_desc,
#endif
    };
#ifndef lengthof
#define lengthof(x) (sizeof(x) / sizeof(*x))
#endif
#ifndef VFS_TBLVNOP_SECLUDE_RENAME
#define VFS_TBLVNOP_SECLUDE_RENAME 0
#endif

#include "sagit_hfs_vfsentry.inc"
    int ret = vfs_fsadd(&SAGIT_HFS_VFSENTRY, &sagit_hfs_handle);
    if (ret == 0) {
        hfs_init_zones();
        hfs_sysctl_register();
    }
    return ret;
}
