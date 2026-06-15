#include "whisper.h"
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <crash_file>\n", argv[0]);
        return 1;
    }
    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror("fopen"); return 1; }
    fseek(f, 0, SEEK_END);
    long len = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (len <= 0) { fclose(f); return 1; }
    void *buf = malloc((size_t)len);
    if (!buf) { fclose(f); return 1; }
    fread(buf, 1, (size_t)len, f);
    fclose(f);

    struct whisper_context_params p = whisper_context_default_params();
    p.use_gpu = false;
    struct whisper_context *ctx =
        whisper_init_from_buffer_with_params(buf, (size_t)len, p);
    if (ctx) whisper_free(ctx);
    free(buf);
    return 0;
}
