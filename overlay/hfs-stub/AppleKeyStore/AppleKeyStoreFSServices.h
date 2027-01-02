#ifndef SAGIT_APPLE_KEYSTORE_FS_SERVICES_H
#define SAGIT_APPLE_KEYSTORE_FS_SERVICES_H

#include <stddef.h>
#include <stdint.h>
#include <sys/content_protection.h>
#include <sys/cprotect.h>
#include <sys/types.h>
#include <uuid/uuid.h>

/* The unencrypted Sagit seed has no AppleKeyStore filesystem service. */
#define kAKSFileSystemKeyServices "AppleKeyStoreFileSystemKeyServices"
#define AKS_RAW_KEY_WRAPPEDKEY 0x1U

#ifdef __cplusplus
extern "C" {
#endif

typedef struct aks_cred_s {
    uint64_t inode;
    pid_t pid;
    uid_t uid;
    uuid_t volume_uuid;
    uint16_t key_revision;
} *aks_cred_t;

typedef struct aks_wrapped_key_s {
    void *key;
    unsigned int key_len;
    cp_key_class_t dp_class;
} *aks_wrapped_key_t;

typedef struct aks_raw_key_s {
    void *key;
    unsigned int key_len;
    void *iv_key;
    unsigned int iv_key_len;
    uint32_t flags;
} *aks_raw_key_t;

typedef struct aks_file_system_key_services {
    int (*unwrap_key)(aks_cred_t access, const aks_wrapped_key_t wrapped_key_in,
        aks_raw_key_t key_out);
    int (*rewrap_key)(aks_cred_t access, cp_key_class_t dp_class,
        const aks_wrapped_key_t wrapped_key_in, aks_wrapped_key_t wrapped_key_out);
    int (*new_key)(aks_cred_t access, cp_key_class_t dp_class,
        aks_raw_key_t key_out, aks_wrapped_key_t wrapped_key_out);
    int (*backup_key)(aks_cred_t access, const aks_wrapped_key_t wrapped_key_in,
        aks_wrapped_key_t wrapped_key_out);
} aks_file_system_key_services_t;

#ifdef __cplusplus
}
#endif

#endif
