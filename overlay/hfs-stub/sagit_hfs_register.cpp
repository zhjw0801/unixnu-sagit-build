#include <sys/mount.h>

/* This shim is included after hfs_iokit.cpp, so its VFS entry can stay private. */
extern "C" int
sagit_hfs_register(void)
{
#include "sagit_hfs_vfsentry.inc"
    vfstable_t handle = nullptr;
    return vfs_fsadd(&SAGIT_HFS_VFSENTRY, &handle);
}
