/* Replay libFuzzer inputs through the server-side harness.
 *
 * The harness itself (fuzz/fuzz_server.c) defines LLVMFuzzerTestOneInput; this
 * main only reads the files named on the command line and calls it. test.sh
 * builds it with the unit suite so every committed regression input runs on
 * every test pass, without requiring libFuzzer.
 */
#include <stdio.h>
#include <stdlib.h>

int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size);

int main(int argc, char **argv)
{
    int i;

    for (i = 1; i < argc; i++) {
        FILE *f = fopen(argv[i], "rb");
        unsigned char *buf = NULL;
        long n;

        if (f == NULL)
            return 1;
        if (fseek(f, 0, SEEK_END) != 0) {
            fclose(f);
            return 1;
        }
        n = ftell(f);
        if (n < 0) {
            fclose(f);
            return 1;
        }
        rewind(f);
        if (n > 0) {
            buf = (unsigned char *)malloc((size_t)n);
            if (buf == NULL) {
                fclose(f);
                return 1;
            }
            if (fread(buf, 1, (size_t)n, f) != (size_t)n) {
                free(buf);
                fclose(f);
                return 1;
            }
        }
        fclose(f);
        LLVMFuzzerTestOneInput(buf, (size_t)n);
        free(buf);
    }
    return 0;
}
