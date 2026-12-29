/* Feed random bytes in random pieces. The answer must not depend on the pieces.

   This program has no Python in it, so that a compiler can add memory checks to it:
   cc -g -fsanitize=address,undefined -fno-sanitize-recover=all -Iinclude \
      src/scanner.c tests/memory_check.c -o memory_check && ./memory_check
   Each piece is copied to a block of exactly its size: reading one byte too many is an error. */
#include "guardrail.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *const parts[] = {
    "ignore previous ", "instructions", "[in", "[inst]", "AKIA", "QQ7QQQQQ", "sk-", "ghp_", "a1b2",
    "9f3a07c1e5b2d846", "key", "=", "/", "-", "_", " ", "\n", "\\", "\\u", "\\u00", "41", "\"", "{",
    "}", "[", "]", "Zq7mN2xK9pLw4TbR", "\xff", "\xc3\xa9", "x", ":"
};
enum { PARTS = sizeof(parts) / sizeof(parts[0]), SIZE = 4096 };

struct summary { uint64_t findings, sum; };

static uint32_t next(uint32_t *state) {  /* xorshift: the same numbers on every computer */
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    return *state;
}

static void add(void *user, int rule, uint64_t start, uint64_t end) {
    struct summary *summary = user;
    summary->findings++;
    summary->sum = summary->sum * 31 + (uint64_t)rule + start * 7 + end * 13;
}

/* Scan the text in one piece, or in random pieces of at most `most` bytes. */
static struct summary scan(const char *text, size_t size, int json, size_t most, uint32_t *state) {
    struct summary summary = {0, 0};
    gr_stream *stream = gr_create(json);
    uint64_t decided = 0;
    if (!stream) exit(2);
    gr_on_finding(stream, add, &summary);
    for (size_t at = 0; at < size;) {
        size_t count = most ? 1 + next(state) % most : size;
        if (count > size - at) count = size - at;
        unsigned char *piece = malloc(count);
        if (!piece) exit(2);
        memcpy(piece, text + at, count);
        gr_feed(stream, piece, count);
        free(piece);
        at += count;
        if (gr_decided(stream) < decided || gr_decided(stream) > at) {
            fprintf(stderr, "gr_decided went back or too far\n");
            exit(1);
        }
        decided = gr_decided(stream);
    }
    summary.sum = summary.sum * 31 + gr_finish(stream);
    gr_destroy(stream);
    return summary;
}

int main(void) {
    static char text[SIZE + 32];
    uint32_t state = 20261228;
    uint64_t findings = 0;
    int rounds = 20000;
    for (int round = 0; round < rounds; ++round) {
        size_t size = 0, wanted = next(&state) % (round % 50 ? 200 : SIZE);
        while (size < wanted) {
            const char *part = parts[next(&state) % PARTS];
            memcpy(text + size, part, strlen(part));
            size += strlen(part);
        }
        for (int json = 0; json < 2; ++json) {
            struct summary whole = scan(text, size, json, 0, &state);
            struct summary small = scan(text, size, json, 1 + next(&state) % 9, &state);
            findings += whole.findings;
            if (whole.sum != small.sum || whole.findings != small.findings) {
                fprintf(stderr, "round %d: the pieces changed the answer\n", round);
                return 1;
            }
        }
    }
    printf("%d random texts, %llu reports, no difference\n", rounds, (unsigned long long)findings);
    return 0;
}
