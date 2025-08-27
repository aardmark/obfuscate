#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    char *file_name = NULL;
    char *passphrase = NULL;
    char *output_file = "outfile.enc";

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-p") == 0 || strcmp(argv[i], "--passphrase") == 0) {
            passphrase = argv[++i];
        } else if ((strcmp(argv[i], "-f") == 0 || strcmp(argv[i], "--file") == 0) && i + 1 < argc) {
            file_name = argv[++i];
        } else {
            printf("Unknown option: %s\n", argv[i]);
        }
    }

    if (passphrase == NULL || file_name == NULL) {
        fprintf(stderr, "Invalid arguments");
        return 1;
    }

    printf("Filename is %s\n", file_name);
    printf("Passphrase is %s\n", passphrase);
    printf("Output is %s\n", output_file);

    unsigned char *p_ptr = (unsigned char *)passphrase;

    unsigned char buffer[4096];
    size_t bytes_read;

    FILE *infile = fopen(file_name, "rb");
    FILE *outfile = fopen(output_file, "wb");
    while ((bytes_read = fread(buffer, 1, sizeof(buffer), infile)) > 0) {
        for (int ix = 0; ix < bytes_read; ix++) {
            buffer[ix] ^= *(p_ptr++);
            if (*p_ptr == 0) {
                p_ptr = (unsigned char *)passphrase;
            }
        }
        fwrite(buffer, 1, bytes_read, outfile);
    }
    fclose(outfile);
    fclose(infile);

    return 0;
}
