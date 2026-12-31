// QEMU-only client of IOMediaBSDClient. Observe whole media once BSD assigned names.
#include <IOKit/IOBSD.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOService.h>
#include <IOKit/storage/IOBlockStorageDevice.h>
#include <IOKit/storage/IOBlockStorageDriver.h>
#include <IOKit/storage/IOMedia.h>
#include <libkern/c++/OSString.h>
#include <libkern/crypto/sha2.h>

struct VMBlock {
    uint64_t offset;
    uint64_t bytes;
    uint32_t status;
    uint32_t magic;
    uint8_t digest[32];
};

struct VMMedia {
    uint64_t deviceID;
    uint64_t driverID;
    uint64_t mediaID;
    uint64_t bsdID;
    uint64_t size;
    uint64_t blockSize;
    uint64_t whole;
    uint64_t writable;
    uint64_t active;
    char name[24];
    VMBlock container;
    VMBlock volume;
    uint8_t volumeUUID[16];
};

static_assert(sizeof(VMBlock) == 56 && sizeof(VMMedia) == 224, "storage.py record layout");

extern "C" __attribute__((noinline)) void sagit_vm_media_checkpoint(const VMMedia *row)
{
    __asm__ volatile("" : : "r"(row) : "memory");
}

class SagitVirtioMediaProbe final : public IOService {
    OSDeclareDefaultStructors(SagitVirtioMediaProbe)
public:
    bool start(IOService *provider) override;
};

OSDefineMetaClassAndStructors(SagitVirtioMediaProbe, IOService)

static bool sample(IOMedia *media, IOService *client, IOBufferMemoryDescriptor *buffer,
                   VMBlock &block, uint8_t *volumeUUID)
{
    block.status = media->read(client, block.offset, buffer, nullptr, &block.bytes);
    if (block.status != kIOReturnSuccess || block.bytes != 4096)
        return false;

    auto bytes = static_cast<const uint8_t *>(buffer->getBytesNoCopy());
    memcpy(&block.magic, bytes + 32, sizeof(block.magic));
    if (volumeUUID)
        memcpy(volumeUUID, bytes + 240, 16);

    SHA256_CTX sha;
    SHA256_Init(&sha);
    SHA256_Update(&sha, bytes, 4096);
    SHA256_Final(block.digest, &sha);
    return true;
}

bool SagitVirtioMediaProbe::start(IOService *provider)
{
    auto media = OSDynamicCast(IOMedia, provider->getProvider());
    if (!media || !media->isWhole())
        return false;
    auto driver = OSDynamicCast(IOBlockStorageDriver, media->getProvider());
    auto device = driver ? driver->getProvider() : nullptr;
    if (!device || !device->metaCast("NativeVirtioBlock"))
        return false;

    VMMedia row = {};
    row.size = media->getSize();
    // Block offsets within the two pinned 20H392 raw images. The host independently
    // compares the bytes' digests and volume UUIDs, including the GPT offset on OS.
    if (row.size == 5488281088ULL) {
        row.container.offset = 34 * 512;
        row.volume.offset = 87614464;
    } else if (row.size == 2743074816ULL) {
        row.container.offset = 0;
        row.volume.offset = 14553088;
    } else {
        return false;
    }
    if (!IOService::start(provider))
        return false;

    row.deviceID = device->getRegistryEntryID();
    row.driverID = driver->getRegistryEntryID();
    row.mediaID = media->getRegistryEntryID();
    row.bsdID = provider->getRegistryEntryID();
    row.blockSize = media->getPreferredBlockSize();
    row.whole = media->isWhole();
    row.writable = media->isWritable();
    row.active = !media->isInactive();
    auto name = OSDynamicCast(OSString, media->getProperty(kIOBSDNameKey));
    if (name && name->getLength() < sizeof(row.name))
        memcpy(row.name, name->getCStringNoCopy(), name->getLength());

    row.container.status = kIOReturnNotReady;
    row.volume.status = kIOReturnNotReady;
    if (!row.writable && row.active && media->open(this, 0, kIOStorageAccessReader)) {
        auto buffer = IOBufferMemoryDescriptor::withCapacity(4096, kIODirectionIn);
        if (buffer) {
            if (sample(media, this, buffer, row.container, nullptr))
                sample(media, this, buffer, row.volume, row.volumeUUID);
            buffer->release();
        }
        media->close(this);
    }
    sagit_vm_media_checkpoint(&row);
    return true;
}
