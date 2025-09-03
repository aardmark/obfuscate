#include "crypto.h"
#include <linux/limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct {
    uint64_t data;
} ByteStream;

ByteStream byte_stream;

uint64_t hash(const unsigned char *s) {
    uint64_t hash = 1469598103934665603ULL; // FNV offset basis
    while (*s) {
        hash ^= *s++;
        hash *= 1099511628211ULL; // FNV prime
    }
    return hash;
}

void byte_stream_init(const unsigned char *data) {
    srand(hash(data));
    byte_stream.data = rand();
}

unsigned char byte_stream_next_byte() {
    if (byte_stream.data == 0) {
        byte_stream.data = rand();
    }
    unsigned char next_byte = byte_stream.data & 0xff;
    byte_stream.data = byte_stream.data >> 8;

    return next_byte;
}

bool exists(const char *file_path) {
    struct stat stat_buffer;
    return stat(file_path, &stat_buffer) == 0;
}

bool is_a_file(const char *file_path) {
    struct stat stat_buffer;
    if (stat(file_path, &stat_buffer) == -1) {
        return false;
    }

    return (stat_buffer.st_mode & S_IFMT) == S_IFREG;
}

const char *get_file_name(const char *file_path) {
    const char *file_name = file_path;
    file_name += strlen(file_path);
    while (--file_name != file_path) {
        if (*file_name == '/') {
            return ++file_name;
        }
    }

    return file_name;
}

void extract_file_name(char *file_name, const char *file_path) {
    const char *p = get_file_name(file_path);
    strcpy(file_name, p);
}

void extract_path(char *path, const char *file_path) {
    char *end = strrchr(file_path, '/');
    if (end == NULL) {
        *path = '\0';
        return;
    }
    while (file_path != end) {
        *path++ = *file_path++;
    }
    *path++ = '/';
    *path = '\0';
}

crypto_err_t check_file_path(const char *file_path) {
    if (access(file_path, F_OK) != 0) {
        return CRYPTO_ENOENT;
    }

    if (access(file_path, R_OK) != 0) {
        return CRYPTO_EACCESS;
    }

    if (!is_a_file(file_path)) {
        return CRYPTO_ENOTFILE;
    }

    return CRYPTO_OK;
}

crypto_err_t encrypt_file(const char *file_path, char *created_file_name, const char *passphrase, bool delete) {
    char path[PATH_MAX];
    char original_file_name[NAME_MAX];
    const char magic[3] = {'e', 'n', 'c'};

    crypto_err_t result = check_file_path(file_path);
    if (result != CRYPTO_OK) {
        return result;
    }

    // create output file
    extract_path(path, file_path);
    strcpy(created_file_name, path);
    char *file_part = created_file_name + strlen(path);
    strcpy(file_part, "encXXXXXX");

    int fp = mkstemp(created_file_name);
    if (fp == -1) {
        return CRYPTO_ECREATE;
    }
    FILE *outfile = fdopen(fp, "wb");
    if (outfile == NULL) {
        return CRYPTO_ECREATE;
    }

    // write magic string unencrypted
    fwrite(magic, 1, 3, outfile);

    byte_stream_init((unsigned char *)passphrase);
    unsigned char buffer[4096];
    size_t bytes_read;

    // write file name length encrypted
    extract_file_name(original_file_name, file_path);
    uint64_t original_file_name_size = strlen(original_file_name);
    unsigned char buf[8];
    for (int i = 0; i < 8; i++) {
        buf[7 - i] = ((unsigned char)(original_file_name_size & 0xFF)) ^ byte_stream_next_byte();
        original_file_name_size >>= 8;
    }
    fwrite(buf, 1, 8, outfile);

    // write file name encrypted
    original_file_name_size = strlen(original_file_name);
    for (size_t i = 0; i < original_file_name_size; i++) {
        original_file_name[i] ^= byte_stream_next_byte();
    }
    fwrite(original_file_name, 1, original_file_name_size, outfile);

    // write file contents encrypted
    FILE *infile = fopen(file_path, "rb");
    if (infile == NULL) {
        fclose(outfile);
        remove(created_file_name);
        return CRYPTO_ECREATE;
    }

    while ((bytes_read = fread(buffer, 1, sizeof(buffer), infile)) > 0) {
        for (size_t ix = 0; ix < bytes_read; ix++) {
            buffer[ix] ^= byte_stream_next_byte();
        }
        fwrite(buffer, 1, bytes_read, outfile);
    }

    fclose(outfile);
    fclose(infile);

    if (delete) {
        remove(file_path);
    }

    return EXIT_SUCCESS;
}

int decrypt_file(const char *file_path, char *created_file_name, const char *passphrase, bool delete, bool overwrite) {
    unsigned char buffer[4096];
    if (!is_a_file(file_path)) {
        return CRYPTO_ENOTFILE;
    }

    FILE *infile = fopen(file_path, "rb");
    if (infile == NULL) {
        return CRYPTO_EUNKNOWN;
    }

    // make sure it has the magic string (not encrypted)
    char magic[3] = {0};
    fread(magic, 1, 3, infile);
    if (!(magic[0] == 'e' && magic[1] == 'n' && magic[2] == 'c')) {
        return CRYPTO_EMAGIC;
    }

    byte_stream_init((unsigned char *)passphrase);
    // get the length of the file name (encrypted)
    unsigned char buf[8];
    if (fread(buf, 1, 8, infile) != 8) {
        fclose(infile);
        return CRYPTO_EIO;
    }
    for (int i = 7; i >= 0; i--) {
        buf[i] ^= byte_stream_next_byte();
    }
    uint64_t original_file_name_length = 0;
    for (int i = 0; i < 8; i++) {
        original_file_name_length = (original_file_name_length << 8) | (buf[i]);
    }

    extract_path(created_file_name, file_path);
    char *p = created_file_name + strlen(created_file_name);
    fread(p, 1, original_file_name_length, infile);
    for (uint64_t i = 0; i < original_file_name_length; i++) {
        *p++ ^= byte_stream_next_byte();
    }
    *p = '\0';

    // if we aren't overwriting the output file, make sure it doesn't exist
    if (!overwrite && exists(created_file_name)) {
        fclose(infile);
        return CRYPTO_EENT;
    }
    size_t bytes_read;
    FILE *outfile = fopen(created_file_name, "wb");
    while ((bytes_read = fread(buffer, 1, sizeof(buffer), infile)) > 0) {
        for (size_t ix = 0; ix < bytes_read; ix++) {
            buffer[ix] ^= byte_stream_next_byte();
        }
        fwrite(buffer, 1, bytes_read, outfile);
    }
    fclose(outfile);
    fclose(infile);

    if (delete) {
        remove(file_path);
    }

    return EXIT_SUCCESS;
}

_Thread_local crypto_err_t crypto_errno = CRYPTO_OK;

const char *crypto_strerror(crypto_err_t err) {
    switch (err) {
        case CRYPTO_OK:
            return "Success";
        case CRYPTO_ENOENT:
            return "File does not exist";
        case CRYPTO_EENT:
            return "File already exists";
        case CRYPTO_EACCESS:
            return "Insufficient permissions";
        case CRYPTO_ENOTFILE:
            return "Not a file";
        case CRYPTO_ECREATE:
            return "Could not create file";
        case CRYPTO_EMAGIC:
            return "Not an encrypted file";
        case CRYPTO_EIO:
            return "IO error";
        case CRYPTO_EUNKNOWN:
            return "Unknown error";
        default:
            return "Unrecognized error code";
    }
}
