#ifndef YDSP_ENGINE_H
#define YDSP_ENGINE_H

#include "db.h"
#include "fde.h"

#include <stdio.h>

/*
 * Storage-engine operations. All of them treat the image file as a block
 * device behind the chosen FDE scheme: a record write re-encrypts its whole
 * sector, which is what the chained schemes require anyway (changing C_j
 * changes every mask downstream of block j in that sector).
 */

/* Create a fresh image: every sector is empty data slots plus the trailer
 * record, encrypted under `scheme`. */
int db_format(fde_worker *w, fde_scheme s, const char *path, uint64_t sectors);

/* Raw 128-byte record slot access (plaintext side of the FDE boundary). */
int db_read_record(fde_worker *w, fde_scheme s, const char *path, uint64_t rec,
                   uint8_t out[DB_REC_BYTES]);
int db_write_record(fde_worker *w, fde_scheme s, const char *path, uint64_t rec,
                    const uint8_t in[DB_REC_BYTES]);

/* Document-level access.
 * db_get returns 0 and fills `out`/`canaries` for an occupied record,
 * 1 for an empty slot, -1 on error. */
int db_get(fde_worker *w, fde_scheme s, const char *path, uint64_t rec,
           db_record *out, int *canaries);
int db_put(fde_worker *w, fde_scheme s, const char *path, uint64_t rec,
           const db_record *in_rec);

/* First empty data slot, or -1 if the image is full / unreadable. */
int db_first_free(fde_worker *w, fde_scheme s, const char *path, uint64_t *rec);

/* Scan every sector: report records whose canary blocks are corrupt and
 * corrupt sector trailers. Returns the number of bad slots, -1 on error. */
int db_verify(fde_worker *w, fde_scheme s, const char *path, FILE *out);

/* List occupied records, one line each. Returns 0/-1. */
int db_list(fde_worker *w, fde_scheme s, const char *path, FILE *out);

/* Populate the standard demo dataset (needs >= 2 sectors). */
int db_seed(fde_worker *w, fde_scheme s, const char *path);

#endif
