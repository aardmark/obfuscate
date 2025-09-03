#ifndef CRYPTO_H
#define CRYPTO_H

typedef enum {
    CRYPTO_OK = 0,
    CRYPTO_ENOENT,
    CRYPTO_EENT,
    CRYPTO_EACCESS,
    CRYPTO_ENOTFILE,
    CRYPTO_ECREATE,
    CRYPTO_EMAGIC,
    CRYPTO_EIO,
    CRYPTO_EUNKNOWN,
} crypto_err_t;

// Thread-local error variable (like errno)
extern _Thread_local crypto_err_t crypto_errno;

// Convert error code to human-readable message
const char *crypto_strerror(crypto_err_t err);

crypto_err_t encrypt_file(const char *file_path, char *created_file_name, const char *passphrase, bool delete);
int decrypt_file(const char *file_path, char *created_file_name, const char *passphrase, bool delete, bool overwrite);

#endif // CRYPTO_H
