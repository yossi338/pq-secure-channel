/* Benchmark shim: pqchannel-c device SDK, public API only (c/include/pqchannel.h).
 *
 * Inputs come from c/tests/kat/device_hello_v1.json via the generated header pqc_bench_vectors.h
 * (bench/mcu/targets.py): server keys, device ids, PSKs, timestamps and the recorded RNG byte
 * streams, so every connect reproduces a known hello; down messages for the open ops were sealed
 * by the Python SessionServer for the X-Wing + PSK session.
 *
 * Op order matters (one emulator pass, state carries over):
 *   connect_* ops (each with its own pqc_session); connect_xwing_psk last -> "s_main"
 *   snapshot (setup)  : copy of the connected X-Wing + PSK session
 *   seal_<n>          : seal n payload bytes on s_main (counters 1, 2, ...)
 *   session_restore   : the struct copy each open_<n> starts with (its cost is included in open_<n>)
 *   open_<n>          : restore the snapshot (empty replay window), open one down message of n bytes
 * The open ops restore state so they are repeatable for the host timer. */
#include <stdint.h>
#include <string.h>
#include "bench_shim.h"
#include "pqchannel.h"
#include "pqc_bench_vectors.h"

/* ---- deterministic RNG: replays a recorded byte stream ------------------------------------- */
typedef struct { const uint8_t *buf; uint32_t len, pos; } stream_rng;

static int rng_replay(void *ctx, uint8_t *out, size_t len)
{
  stream_rng *r = (stream_rng *)ctx;
  if (r->pos + len > r->len) return -1;
  memcpy(out, r->buf + r->pos, len);
  r->pos += (uint32_t)len;
  return 0;
}

#define HELLO_CAP PQC_HELLO_LEN(PQC_ENC_LEN_MLKEM1024, 16)

static pqc_session s_xw_none, s_768_none, s_768_psk, s_main, s_snap, s_open;
static uint8_t hello_xw_none[HELLO_CAP], hello_xw_psk[HELLO_CAP], hello_768_none[HELLO_CAP],
    hello_768_psk[HELLO_CAP];
static size_t len_xw_none, len_xw_psk, len_768_none, len_768_psk;
#ifndef PQC_CONFIG_NO_MLKEM1024
static pqc_session s_1024_psk;
static uint8_t hello_1024_psk[HELLO_CAP];
static size_t len_1024_psk;
#endif
#ifndef PQC_CONFIG_NO_X25519_ONLY
static pqc_session s_x25519;
static uint8_t hello_x25519[HELLO_CAP];
static size_t len_x25519;
#endif

#define CONNECT(sess, V, use_psk, out, outlen)                                                   \
  do {                                                                                           \
    stream_rng r = {V##_RNG, sizeof V##_RNG, 0};                                                 \
    return pqc_session_connect(&(sess), V##_PK, sizeof V##_PK, V##_ID, V##_ID_LEN,               \
                               (use_psk) ? V##_PSK : NULL, (use_psk) ? 32 : 0, V##_TS,           \
                               rng_replay, &r, out, sizeof out, &(outlen));                      \
  } while (0)

static int op_connect_xwing_none(void) { CONNECT(s_xw_none, V_XW_NONE, 0, hello_xw_none, len_xw_none); }
static int op_connect_mlkem768_none(void) { CONNECT(s_768_none, V_768, 0, hello_768_none, len_768_none); }
static int op_connect_mlkem768_psk(void) { CONNECT(s_768_psk, V_768, 1, hello_768_psk, len_768_psk); }
#ifndef PQC_CONFIG_NO_MLKEM1024
static int op_connect_mlkem1024_psk(void) { CONNECT(s_1024_psk, V_1024, 1, hello_1024_psk, len_1024_psk); }
#endif
#ifndef PQC_CONFIG_NO_X25519_ONLY
static int op_connect_x25519_none(void) { CONNECT(s_x25519, V_X25519, 0, hello_x25519, len_x25519); }
#endif
static int op_connect_xwing_psk(void) { CONNECT(s_main, V_XW_PSK, 1, hello_xw_psk, len_xw_psk); }

static int op_snapshot(void) { s_snap = s_main; return 0; }

/* ---- seal ----------------------------------------------------------------------------------- */
static uint8_t payload[1024];
static uint8_t sealed_16[16 + PQC_MESSAGE_OVERHEAD], sealed_64[64 + PQC_MESSAGE_OVERHEAD],
    sealed_256[256 + PQC_MESSAGE_OVERHEAD], sealed_1024[1024 + PQC_MESSAGE_OVERHEAD];

static int op_init(void)
{
  uint32_t i;
  for (i = 0; i < sizeof payload; i++) payload[i] = (uint8_t)(i * 7 + 3);
  return 0;
}

#define SEAL(n)                                                                                  \
  static int op_seal_##n(void)                                                                   \
  {                                                                                              \
    size_t len;                                                                                  \
    return pqc_session_seal(&s_main, payload, n, AAD_UP, sizeof AAD_UP, sealed_##n,             \
                            sizeof sealed_##n, &len);                                            \
  }
SEAL(16)
SEAL(64)
SEAL(256)
SEAL(1024)

/* ---- open ----------------------------------------------------------------------------------- */
static uint8_t opened_16[16], opened_64[64], opened_256[256], opened_1024[1024];

static int op_session_restore(void) { s_open = s_snap; return 0; }

#define OPEN(n)                                                                                  \
  static int op_open_##n(void)                                                                   \
  {                                                                                              \
    size_t len;                                                                                  \
    s_open = s_snap;                                                                             \
    return pqc_session_open(&s_open, DOWN_##n, sizeof DOWN_##n, AAD_DOWN, sizeof AAD_DOWN,      \
                            opened_##n, sizeof opened_##n, &len);                                \
  }
OPEN(16)
OPEN(64)
OPEN(256)
OPEN(1024)

const bench_op bench_ops[] = {
  {"init", op_init, BENCH_SETUP},
  {"connect_xwing_none", op_connect_xwing_none, 0},
  {"connect_mlkem768_none", op_connect_mlkem768_none, 0},
  {"connect_mlkem768_psk", op_connect_mlkem768_psk, 0},
#ifndef PQC_CONFIG_NO_MLKEM1024
  {"connect_mlkem1024_psk", op_connect_mlkem1024_psk, 0},
#endif
#ifndef PQC_CONFIG_NO_X25519_ONLY
  {"connect_x25519_none", op_connect_x25519_none, 0},
#endif
  {"connect_xwing_psk", op_connect_xwing_psk, 0},
  {"snapshot", op_snapshot, BENCH_SETUP},
  {"seal_16", op_seal_16, 0},
  {"seal_64", op_seal_64, 0},
  {"seal_256", op_seal_256, 0},
  {"seal_1024", op_seal_1024, 0},
  {"session_restore", op_session_restore, 0},
  {"open_16", op_open_16, 0},
  {"open_64", op_open_64, 0},
  {"open_256", op_open_256, 0},
  {"open_1024", op_open_1024, 0},
};
const uint32_t bench_n_ops = BENCH_COUNT(bench_ops);

/* hellos are compared in full (fixed-size buffers, zero tail beyond the hello length) */
const bench_out bench_outs[] = {
  {"hello_xwing_none", hello_xw_none, PQC_HELLO_LEN(PQC_ENC_LEN_XWING, V_XW_NONE_ID_LEN)},
  {"hello_xwing_psk", hello_xw_psk, PQC_HELLO_LEN(PQC_ENC_LEN_XWING, V_XW_PSK_ID_LEN)},
  {"hello_mlkem768_none", hello_768_none, PQC_HELLO_LEN(PQC_ENC_LEN_MLKEM768, V_768_ID_LEN)},
  {"hello_mlkem768_psk", hello_768_psk, PQC_HELLO_LEN(PQC_ENC_LEN_MLKEM768, V_768_ID_LEN)},
#ifndef PQC_CONFIG_NO_MLKEM1024
  {"hello_mlkem1024_psk", hello_1024_psk, PQC_HELLO_LEN(PQC_ENC_LEN_MLKEM1024, V_1024_ID_LEN)},
#endif
#ifndef PQC_CONFIG_NO_X25519_ONLY
  {"hello_x25519_none", hello_x25519, PQC_HELLO_LEN(PQC_ENC_LEN_X25519, V_X25519_ID_LEN)},
#endif
  {"sealed_16", sealed_16, sizeof sealed_16}, {"sealed_64", sealed_64, sizeof sealed_64},
  {"sealed_256", sealed_256, sizeof sealed_256}, {"sealed_1024", sealed_1024, sizeof sealed_1024},
  {"opened_16", opened_16, 16}, {"opened_64", opened_64, 64},
  {"opened_256", opened_256, 256}, {"opened_1024", opened_1024, 1024},
};
const uint32_t bench_n_outs = BENCH_COUNT(bench_outs);
