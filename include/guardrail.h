#ifndef GUARDRAIL_H
#define GUARDRAIL_H
#include <stddef.h>
#include <stdint.h>
#ifdef _WIN32
#define GR_API __declspec(dllexport)
#else
#define GR_API
#endif

/* The bits that gr_feed() and gr_finish() return. */
enum { GR_SECRET = 1, GR_INJECTION = 2, GR_JSON = 4, GR_DEPTH = 8 };

/* What a finding is about. GR_PHRASE is the first phrase, GR_PHRASE + 1 the second, and so on. */
enum {
    GR_SK_KEY = 1, GR_GITHUB_TOKEN, GR_AWS_KEY_ID, GR_HEX_KEY, GR_RANDOM_TOKEN,
    GR_JSON_BROKEN, GR_JSON_TOO_DEEP, GR_PHRASE
};

/* Called for each finding with the position of its first byte and of the byte after its last.
   A secret is reported twice: as soon as it is known, with end == GR_OPEN, because its token
   may go on, and once more when the token has ended. */
#define GR_OPEN UINT64_MAX
typedef void (*gr_report)(void *user, int rule, uint64_t start, uint64_t end);

typedef struct gr_stream gr_stream;
GR_API gr_stream *gr_create(int json_mode);
GR_API void gr_destroy(gr_stream *stream);
GR_API void gr_on_finding(gr_stream *stream, gr_report report, void *user);
GR_API unsigned gr_feed(gr_stream *stream, const unsigned char *bytes, size_t count);
GR_API unsigned gr_finish(gr_stream *stream);

/* Every byte before this position is decided: it is harmless, or it is part of a reported
   secret. The bytes after it belong to an unfinished token or an unfinished JSON escape. */
GR_API uint64_t gr_decided(const gr_stream *stream);

/* The name of a rule, or the text of a phrase. */
GR_API const char *gr_rule_name(int rule);
#endif
