#include "crypto.h"
#include <linux/limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef enum {
    ENCRYPT,
    DECRYPT,
} Command;

typedef struct {
    Command command;
    char *passphrase;
    char *file_path;
    bool delete;
    bool overwrite;
} Args;

int parse_arguments(Args *command, int argc, char **argv);
void usage(void);

int main(int argc, char **argv) {
    char output_file_path[PATH_MAX + NAME_MAX];
    Args args;
    if (parse_arguments(&args, argc, argv) == EXIT_FAILURE) {
        fprintf(stderr, "Invalid command line arguments\n");
        return EXIT_FAILURE;
    }

    switch (args.command) {
        case ENCRYPT: {
            printf("Encrypting %s...", args.file_path);
            int result = encrypt_file(args.file_path, output_file_path, args.passphrase, args.delete);
            if (result == CRYPTO_OK) {
                printf("done.\nEncrypted file written to '%s'.\n", output_file_path);
            } else {
                printf("failed.\n");
                fprintf(stderr, "Error: %s\n", crypto_strerror(result));
            }
            break;
        }
        case DECRYPT: {
            printf("Decrypting %s...", args.file_path);
            int result = decrypt_file(args.file_path, output_file_path, args.passphrase, args.delete, args.overwrite);
            if (result == EXIT_SUCCESS) {
                printf("done.\nDecrypted file written to %s.\n", output_file_path);
            } else {
                printf("failed.\n");
                fprintf(stderr, "Error: %s\n", crypto_strerror(result));
            }

            break;
        }
    }
    return EXIT_SUCCESS;
}

int parse_arguments(Args *args, int argc, char **argv) {
    // first position must be the command
    if (argv[1] == NULL || (!strcmp(argv[1], "encrypt") && !strcmp(argv[1], "decrypt"))) {
        fprintf(stderr, "Missing command\n");
        usage();
        return EXIT_FAILURE;
    }
    if (argv[2] == NULL) {
        usage();
        return EXIT_FAILURE;
    }
    args->command = strcmp(argv[1], "encrypt") == 0 ? ENCRYPT : DECRYPT;
    args->delete = false;
    args->overwrite = false;
    args->passphrase = NULL;
    args->file_path = NULL;

    for (int i = 2; i < argc; i++) {
        if ((strcmp(argv[i], "-p") == 0 || strcmp(argv[i], "--passphrase") == 0) && i + 1 < argc) {
            args->passphrase = argv[++i];
        } else if ((strcmp(argv[i], "-f") == 0 || strcmp(argv[i], "--file") == 0) && i + 1 < argc) {
            args->file_path = argv[++i];
        } else if (strcmp(argv[i], "-d") == 0 || strcmp(argv[i], "--delete") == 0) {
            args->delete = true;
        } else if (strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--overwrite") == 0) {
            args->overwrite = true;
        } else {
            usage();
            return EXIT_FAILURE;
        }
    }

    if (args->passphrase == NULL || args->file_path == NULL) {
        usage();
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}

void usage(void) {
    printf("Usage:\n");
    printf("crypto encrypt|decrypt [-d, --delete] [-o, --overwrite] -p, --passphrase <PASSPHRASE> -f, --file <FILE>\n");
}
