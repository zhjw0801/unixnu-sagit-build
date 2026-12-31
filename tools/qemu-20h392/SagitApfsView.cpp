// QEMU-only read-only data view over the pinned original disks.
// This filesystem only supports lookup, attributes and ordinary file reads.
#include <IOKit/IOLib.h>
#include <libkern/crypto/sha2.h>
#include <libkern/zlib.h>
#include <sys/buf.h>
#include <sys/disk.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/namei.h>
#include <sys/systm.h>
#include <sys/ubc.h>
#include <sys/uio.h>
#include <sys/vnode.h>
#include <sys/vnode_if.h>
#include <vfs/vfs_support.h>
#include "ApfsReader.hpp"
#include "FileTargets.hpp"

extern "C" {
uint64_t sagit_view_pageins;
uint64_t sagit_view_paged_bytes;
uint64_t sagit_view_zero_tail_bytes;
uint64_t sagit_view_pagein_errors;
}

namespace {
using namespace apfs;

constexpr uint32_t safetyFlags = MNT_RDONLY | MNT_NOEXEC | MNT_NODEV | MNT_NOSUID;

struct Volume {
    vnode_t device;
    vnode_t root;
    IOLock *lock;
    const char (*paths)[112];
    unsigned count;
    Reader reader;
    Reader::Cursor cursor;
    uint64_t stream;
    uint64_t cachedStart;
};

struct Entry {
    char path[112];
    InodeInfo info;
    File file;
};

static int (**operations)(void *);
static vfstable_t registration;

static bool readDisk(void *opaque, uint64_t offset, uint8_t *out, unsigned length)
{
    auto *volume = static_cast<Volume *>(opaque);
    if (!length || length > unitBytes || (offset | length) % 512)
        return false;
    buf_t buffer = nullptr;
    int error = buf_meta_bread(volume->device, offset / 512, length, NOCRED, &buffer);
    if (!buffer)
        return false;
    bool valid = !error && !buf_resid(buffer) && buf_count(buffer) == length && buf_dataptr(buffer);
    if (valid)
        memcpy(out, reinterpret_cast<const void *>(buf_dataptr(buffer)), length);
    buf_brelse(buffer);
    return valid;
}

static int newNode(mount_t mp, vnode_t parent, componentname *name, Entry *entry, vnode_t *out)
{
    vnode_fsparam param = {};
    param.vnfs_mp = mp;
    param.vnfs_vtype = (entry->info.mode & S_IFMT) == S_IFDIR ? VDIR : VREG;
    param.vnfs_str = "sagitapfs";
    param.vnfs_dvp = parent;
    param.vnfs_fsnode = entry;
    param.vnfs_vops = operations;
    param.vnfs_markroot = parent == nullptr;
    param.vnfs_filesize = entry->file.logicalSize;
    param.vnfs_cnp = name;
    param.vnfs_flags = VNFS_CANTCACHE | VNFS_NOCACHE;
    int error = vnode_create(VNCREATE_FLAVOR, VCREATESIZE, &param, out);
    if (error)
        IOFree(entry, sizeof(*entry));
    return error;
}

static int viewRoot(mount_t mp, vnode_t *out, vfs_context_t)
{
    auto *volume = static_cast<Volume *>(vfs_fsprivate(mp));
    if (!volume || !volume->root)
        return ENXIO;
    int error = vnode_getwithref(volume->root);
    if (!error)
        *out = volume->root;
    return error;
}

static void releaseVolume(Volume *volume)
{
    if (volume->lock)
        IOLockFree(volume->lock);
    IOFree(volume, sizeof(*volume));
}

static int mountView(mount_t mp, vnode_t device, user_addr_t data, vfs_context_t context)
{
    auto flags = vfs_flags(mp);
    if (!device || !data || (flags & safetyFlags) != safetyFlags || (flags & (MNT_ROOTFS | MNT_UPDATE)))
        return EROFS;
    // VFC_VFSLOCALARGS consumes the device path before calling VFS_MOUNT.
    uint8_t uuid[16];
    if (copyin(data, uuid, sizeof(uuid)))
        return EFAULT;
    uint32_t sector = 0, writable = 1;
    uint64_t sectors = 0;
    if (VNOP_IOCTL(device, DKIOCGETBLOCKSIZE, reinterpret_cast<caddr_t>(&sector), FREAD, context) ||
        VNOP_IOCTL(device, DKIOCGETBLOCKCOUNT, reinterpret_cast<caddr_t>(&sectors), FREAD, context) ||
        VNOP_IOCTL(device, DKIOCISWRITABLE, reinterpret_cast<caddr_t>(&writable), FREAD, context) ||
        writable || sector != 512)
        return ENXIO;

    bool os = sectors == 5488281088ULL / 512;
    if ((!os && sectors != 2743074816ULL / 512) || memcmp(uuid, os ? uuidOS : uuidSystemOS, 16))
        return EINVAL;
    auto *volume = static_cast<Volume *>(IOMallocZero(sizeof(Volume)));
    if (!volume)
        return ENOMEM;
    volume->device = device;
    volume->lock = IOLockAlloc();
    volume->paths = os ? pathsOS : pathsSystemOS;
    volume->count = os ? sizeof(pathsOS) / sizeof(pathsOS[0]) : sizeof(pathsSystemOS) / sizeof(pathsSystemOS[0]);
    auto &reader = volume->reader;
    reader.context = volume;
    reader.read = readDisk;
    auto *root = static_cast<Entry *>(IOMallocZero(sizeof(Entry)));
    if (!root || !volume->lock || !reader.open(os ? 17408 : 0, sectors * sector, uuid) ||
        !reader.inodeInfo(2, root->info) || (root->info.mode & S_IFMT) != S_IFDIR) {
        if (root)
            IOFree(root, sizeof(*root));
        releaseVolume(volume);
        return EIO;
    }
    vfs_getnewfsid(mp);
    vfs_setfsprivate(mp, volume);
    vfs_setflags(mp, safetyFlags | MNT_LOCAL);
    int error = newNode(mp, nullptr, nullptr, root, &volume->root);
    if (!error) {
        error = vnode_ref(volume->root);
        vnode_put(volume->root);
    }
    if (error) {
        vfs_setfsprivate(mp, nullptr);
        releaseVolume(volume);
    }
    return error;
}

static int unmountView(mount_t mp, int, vfs_context_t)
{
    auto *volume = static_cast<Volume *>(vfs_fsprivate(mp));
    if (!volume)
        return EINVAL;
    int error = vflush(mp, volume->root, 0);
    if (error)
        return error;
    if (vnode_isinuse(volume->root, 1))
        return EBUSY;
    error = vnode_getwithref(volume->root);
    if (error)
        return error;
    vnode_rele(volume->root);
    vnode_recycle(volume->root);
    vnode_put(volume->root);
    vfs_setfsprivate(mp, nullptr);
    releaseVolume(volume);
    return 0;
}

static int volumeAttributes(mount_t mp, struct vfs_attr *attrs, vfs_context_t)
{
    auto *volume = static_cast<Volume *>(vfs_fsprivate(mp));
    VFSATTR_RETURN(attrs, f_bsize, blockBytes);
    VFSATTR_RETURN(attrs, f_iosize, unitBytes);
    VFSATTR_RETURN(attrs, f_blocks, volume->reader.blocks);
    VFSATTR_RETURN(attrs, f_bfree, 0);
    VFSATTR_RETURN(attrs, f_bavail, 0);
    return 0;
}

static int lookupEntry(vnop_lookup_args *args)
{
    auto *name = args->a_cnp;
    auto parent = args->a_dvp;
    auto mp = vnode_mount(parent);
    auto *directory = static_cast<Entry *>(vnode_fsnode(parent));
    auto *volume = static_cast<Volume *>(vfs_fsprivate(mp));
    *args->a_vpp = nullptr;
    if (name->cn_nameiop != LOOKUP && (name->cn_flags & ISLASTCN))
        return EROFS;
    if (name->cn_namelen == 1 && name->cn_nameptr[0] == '.') {
        int error = vnode_get(parent);
        if (!error)
            *args->a_vpp = parent;
        return error;
    }
    if (name->cn_flags & ISDOTDOT) {
        *args->a_vpp = vnode_getparent(parent);
        return *args->a_vpp ? 0 : ENOENT;
    }
    size_t depth = strlen(directory->path);
    if (!name->cn_namelen || depth + 1 + name->cn_namelen >= sizeof(directory->path))
        return ENOENT;

    char path[sizeof(directory->path)];
    memcpy(path, directory->path, depth);
    path[depth++] = '/';
    memcpy(path + depth, name->cn_nameptr, name->cn_namelen);
    depth += name->cn_namelen;
    path[depth] = 0;
    // Limit the view to the audited paths. Even an allowed name must be
    // found through its real directory entry and inode on the selected disk.
    bool allowed = false, leaf = false;
    for (unsigned i = 0; i < volume->count; ++i) {
        const char *target = volume->paths[i];
        if (!strncmp(target, path, depth) && (target[depth] == '/' || !target[depth])) {
            allowed = true;
            leaf = !target[depth];
            break;
        }
    }
    if (!allowed)
        return ENOENT;
    auto *entry = static_cast<Entry *>(IOMallocZero(sizeof(Entry)));
    if (!entry)
        return ENOMEM;
    memcpy(entry->path, path, depth + 1);
    auto &reader = volume->reader;
    IOLockLock(volume->lock);
    uint64_t id;
    bool valid = reader.findEntry(directory->info.id, name->cn_nameptr, name->cn_namelen, id) &&
                 reader.inodeInfo(id, entry->info) &&
                 (entry->info.mode & S_IFMT) == (leaf ? S_IFREG : S_IFDIR) &&
                 (!leaf || reader.openFile(id, entry->file));
    IOLockUnlock(volume->lock);
    if (!valid) {
        IOFree(entry, sizeof(*entry));
        return EIO;
    }
    return newNode(mp, parent, name, entry, args->a_vpp);
}

static int entryAttributes(vnop_getattr_args *args)
{
    auto *entry = static_cast<Entry *>(vnode_fsnode(args->a_vp));
    auto *attrs = args->a_vap;
    VATTR_RETURN(attrs, va_type, vnode_vtype(args->a_vp));
    VATTR_RETURN(attrs, va_uid, entry->info.uid);
    VATTR_RETURN(attrs, va_gid, entry->info.gid);
    auto mask = vnode_isdir(args->a_vp) ? 0555 : 0444;
    VATTR_RETURN(attrs, va_mode, entry->info.mode & mask);
    VATTR_RETURN(attrs, va_fileid, entry->info.id);
    VATTR_RETURN(attrs, va_parentid, entry->info.parent);
    VATTR_RETURN(attrs, va_nlink, entry->info.links);
    VATTR_RETURN(attrs, va_data_size, entry->file.logicalSize);
    VATTR_RETURN(attrs, va_total_size, entry->file.logicalSize);
    VATTR_RETURN(attrs, va_data_alloc, entry->file.storedSize);
    VATTR_RETURN(attrs, va_total_alloc, entry->file.storedSize);
    VATTR_RETURN(attrs, va_iosize, unitBytes);
    VATTR_RETURN(attrs, va_flags, 0);
    return 0;
}

static int entryOpen(vnop_open_args *args)
{
    return (args->a_mode & (FWRITE | O_TRUNC)) ? EROFS : 0;
}

static int entryReclaim(vnop_reclaim_args *args)
{
    auto *entry = static_cast<Entry *>(vnode_fsnode(args->a_vp));
    vnode_clearfsnode(args->a_vp);
    if (entry)
        IOFree(entry, sizeof(*entry));
    return 0;
}

static int readData(vnode_t vp, uio_t uio)
{
    if (!vnode_isreg(vp))
        return EISDIR;
    auto *volume = static_cast<Volume *>(vfs_fsprivate(vnode_mount(vp)));
    auto *entry = static_cast<Entry *>(vnode_fsnode(vp));
    auto &file = entry->file;
    if (uio_offset(uio) < 0)
        return EINVAL;
    if (static_cast<uint64_t>(uio_offset(uio)) >= file.logicalSize || !uio_resid(uio))
        return 0;
    auto *buffer = static_cast<uint8_t *>(IOMallocData(unitBytes));
    if (!buffer)
        return ENOMEM;
    int error = 0;
    while (uio_resid(uio) && static_cast<uint64_t>(uio_offset(uio)) < file.logicalSize) {
        auto offset = static_cast<uint64_t>(uio_offset(uio));
        auto start = offset & ~uint64_t(unitBytes - 1);
        auto left = file.logicalSize - start;
        unsigned count = left < unitBytes ? static_cast<unsigned>(left) : unitBytes;
        unsigned skip = static_cast<unsigned>(offset - start);
        unsigned take = count - skip;
        if (take > uio_resid(uio))
            take = static_cast<unsigned>(uio_resid(uio));

        IOLockLock(volume->lock);
        auto &reader = volume->reader;
        auto &cursor = volume->cursor;
        if (volume->stream != file.stream) {
            volume->stream = 0;
            volume->cachedStart = UINT64_MAX;
            if (reader.prepare(file, cursor))
                volume->stream = file.stream;
        }
        if (volume->stream && volume->cachedStart != start) {
            volume->cachedStart = UINT64_MAX;
            if (reader.readUnit(file, cursor, static_cast<unsigned>(start / unitBytes), count))
                volume->cachedStart = start;
            else
                volume->stream = 0;
        }
        if (volume->stream)
            memcpy(buffer, reader.plain + skip, take);
        else
            error = EIO;
        IOLockUnlock(volume->lock);
        if (error)
            break;
        error = uiomove(reinterpret_cast<caddr_t>(buffer), take, uio);
        if (error)
            break;
    }
    IOFreeData(buffer, unitBytes);
    return error;
}

static int entryRead(vnop_read_args *args)
{
    return readData(args->a_vp, args->a_uio);
}

static int checkMapping(vnop_mmap_check_args *args)
{
    if (!vnode_isreg(args->a_vp) || (args->a_flags & (PROT_EXEC | PROT_WRITE)))
        return EACCES;
    return 0;
}

static int endMapping(vnop_mnomap_args *) { return 0; }

static int fillPages(vnop_pagein_args *args, upl_size_t count)
{
    vm_offset_t address = 0;
    auto uio = uio_create(1, args->a_f_offset, UIO_SYSSPACE, UIO_READ);
    if (!uio)
        return ENOMEM;
    if (ubc_upl_map(args->a_pl, &address) != KERN_SUCCESS) {
        uio_free(uio);
        return EIO;
    }
    address += args->a_pl_offset;
    int error = uio_addiov(uio, address, count);
    if (!error)
        error = readData(args->a_vp, uio);
    if (!error && uio_resid(uio))
        error = EIO;
    uio_free(uio);
    if (!error) {
        size_t padding = ((count + PAGE_MASK) & ~PAGE_MASK) - count;
        if (padding) {
            bzero(reinterpret_cast<void *>(address + count), padding);
            __atomic_fetch_add(&sagit_view_zero_tail_bytes, padding, __ATOMIC_RELAXED);
        }
    }
    if (ubc_upl_unmap(args->a_pl) != KERN_SUCCESS)
        return EIO;
    return error;
}

// XNU supplies the UPL for the v1 pager. Only commit the populated pages.
// A caller with UPL_NOCOMMIT owns the entire completion path itself.
static int pageIn(vnop_pagein_args *args)
{
    auto upl = args->a_pl;
    auto offset = args->a_pl_offset;
    if (!upl || !args->a_size || args->a_size > UINT32_MAX - offset)
        return EINVAL;
    auto size = static_cast<upl_size_t>(args->a_size);
    auto *entry = static_cast<Entry *>(vnode_fsnode(args->a_vp));
    auto start = static_cast<uint64_t>(args->a_f_offset);
    int error = EINVAL;
    upl_size_t copied = 0;
    if (!((start | offset | size) & PAGE_MASK) && start < entry->file.logicalSize) {
        auto left = entry->file.logicalSize - start;
        copied = left < size ? static_cast<upl_size_t>(left) : size;
        error = fillPages(args, copied);
    }
    if (!(args->a_flags & UPL_NOCOMMIT)) {
        upl_size_t commit = error ? 0 : (copied + PAGE_MASK) & ~PAGE_MASK;
        if (commit && ubc_upl_commit_range(upl, offset, commit, UPL_COMMIT_FREE_ON_EMPTY) != KERN_SUCCESS)
            error = EIO;
        if (size > commit)
            ubc_upl_abort_range(upl, offset + commit, size - commit, UPL_ABORT_ERROR | UPL_ABORT_FREE_ON_EMPTY);
    }
    if (error) {
        __atomic_fetch_add(&sagit_view_pagein_errors, 1, __ATOMIC_RELAXED);
    } else {
        __atomic_fetch_add(&sagit_view_pageins, 1, __ATOMIC_RELAXED);
        __atomic_fetch_add(&sagit_view_paged_bytes, copied, __ATOMIC_RELAXED);
    }
    return error;
}

static int startView(mount_t, int, vfs_context_t) { return 0; }
static int syncView(mount_t, int, vfs_context_t) { return 0; }
static int viewInit(struct vfsconf *) { return 0; }
static int noWrite(void *) { return EROFS; }
static int unsupported(void *) { return ENOTSUP; }

using Operation = int (*)(void *);
static vnodeopv_entry_desc entries[] = {
    {&vnop_default_desc, unsupported},
    {&vnop_open_desc, reinterpret_cast<Operation>(entryOpen)},
    {&vnop_close_desc, reinterpret_cast<Operation>(nop_close)},
    {&vnop_lookup_desc, reinterpret_cast<Operation>(lookupEntry)},
    {&vnop_getattr_desc, reinterpret_cast<Operation>(entryAttributes)},
    {&vnop_read_desc, reinterpret_cast<Operation>(entryRead)},
    {&vnop_mmap_check_desc, reinterpret_cast<Operation>(checkMapping)},
    {&vnop_mmap_desc, reinterpret_cast<Operation>(nop_mmap)},
    {&vnop_mnomap_desc, reinterpret_cast<Operation>(endMapping)},
    {&vnop_pagein_desc, reinterpret_cast<Operation>(pageIn)},
    {&vnop_reclaim_desc, reinterpret_cast<Operation>(entryReclaim)},
    {&vnop_inactive_desc, reinterpret_cast<Operation>(nop_inactive)},
    {&vnop_fsync_desc, reinterpret_cast<Operation>(nop_fsync)},
    {&vnop_write_desc, noWrite},
    {&vnop_create_desc, noWrite},
    {&vnop_setattr_desc, noWrite},
    {&vnop_remove_desc, noWrite},
    {&vnop_rename_desc, noWrite},
    {nullptr, nullptr}
};
static vnodeopv_desc descriptor = {&operations, entries};
static vnodeopv_desc *descriptors[] = {&descriptor, nullptr};
static vfsops fs;

} // namespace

extern "C" int sagit_apfs_view_register()
{
    fs.vfs_mount = mountView;
    fs.vfs_start = startView;
    fs.vfs_unmount = unmountView;
    fs.vfs_root = viewRoot;
    fs.vfs_getattr = volumeAttributes;
    fs.vfs_sync = syncView;
    fs.vfs_init = viewInit;
    vfs_fsentry entry = {};
    entry.vfe_vfsops = &fs;
    entry.vfe_vopcnt = 1;
    entry.vfe_opvdescs = descriptors;
    strlcpy(entry.vfe_fsname, "sagitapfs", sizeof(entry.vfe_fsname));
    entry.vfe_flags = VFS_TBLLOCALVOL | VFS_TBLTHREADSAFE | VFS_TBLNOTYPENUM | VFS_TBL64BITREADY;
    return vfs_fsadd(&entry, &registration);
}
