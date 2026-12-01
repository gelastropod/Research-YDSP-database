#ifndef YDSP_LTR_H
#define YDSP_LTR_H

#include "db.h"
#include "fde.h"

#include <stdio.h>

/*
 * CFTC Large Trader record format (public spec):
 *   https://www.cftc.gov/IndustryOversight/MarketSurveillance/
 *   LargeTraderReportingProgram/ltrformat.html
 *
 * One record = 80 fixed-width characters = exactly 5 AES blocks. Fields are
 * column-delimited, not block-aligned: each in-record block covers a fixed
 * column range (block j = columns 16j..16j+15).
 *
 * Sector packing: 51 records x 80 B = 4080 B; block 255 of each sector is a
 * trailer canary, same role as the rec8 trailer record.
 *
 *   record (80 B = 5 blocks)
 *   +---------+-----------+-----------+-----------+-----------+
 *   | 1-16    | 17-32     | 33-48     | 49-64     | 65-80     |
 *   | rpt firm| acct date | cmdty exp | strike pos| c2 exp2 rt|
 *   +---------+-----------+-----------+-----------+-----------+
 */

#define LTR_REC_BYTES        80u
#define LTR_REC_BLOCKS       (LTR_REC_BYTES / DB_BLOCK_BYTES)   /* 5 */
#define LTR_SLOTS_PER_SECTOR 51u
#define LTR_TRAILER_BLOCK    (DB_SECTOR_BLOCKS - 1u)            /* 255 */

/* Field regions, in column order. */
enum {
    LTR_RG_REPORT,      /*  1-2  report type: RP/DN/EP            */
    LTR_RG_FIRM,        /*  3-5  reporting firm                   */
    LTR_RG_RESV1,       /*  6-7  reserved (spaces)                */
    LTR_RG_ACCOUNT,     /*  8-19 account number, zero-fill RJ     */
    LTR_RG_DATE,        /* 20-27 report date YYYYMMDD             */
    LTR_RG_EXCHANGE,    /* 28-29 exchange code                    */
    LTR_RG_PUTCALL,     /* 30    C/P/blank                        */
    LTR_RG_COMMODITY1,  /* 31-35 commodity code                   */
    LTR_RG_EXPIRY1,     /* 36-43 expiration YYYYMMDD / YYYYMM+sp  */
    LTR_RG_STRIKE,      /* 44-50 signed numeric, RJ zero-fill     */
    LTR_RG_EXERCISE,    /* 51    A/E/blank                        */
    LTR_RG_LONG,        /* 52-58 long/buy/stopped count, RJ       */
    LTR_RG_SHORT,       /* 59-65 short/sell/issued count, RJ      */
    LTR_RG_COMMODITY2,  /* 66-70 exercise-into commodity          */
    LTR_RG_EXPIRY2,     /* 71-78 exercise-into expiration         */
    LTR_RG_RESV2,       /* 79    reserved (space)                 */
    LTR_RG_RECTYPE,     /* 80    A/C/D/blank                      */
    LTR_RG_COUNT
};

const char *ltr_region_name(int region);
int ltr_region_from_name(const char *name);

/* Start column (0-based) and length of a region. */
void ltr_region_span(int region, int *start, int *len);

/* Initialize a record to spec-defaults: spaces, report "RP", rectype 'A'. */
void ltr_new_record(uint8_t rec[LTR_REC_BYTES]);

/* Write `value` into a region using the spec's justification/padding. */
int ltr_set_field(uint8_t rec[LTR_REC_BYTES], int region, const char *value);

/*
 * Spec validation: returns 0 if the record is well-formed. On failure
 * returns 1 and, when non-NULL, sets *col to the first offending column and
 * *region to the failing region index (-1 for non-printable bytes).
 */
int ltr_parse(const uint8_t rec[LTR_REC_BYTES], int *region, int *col);

void ltr_describe(const uint8_t rec[LTR_REC_BYTES], FILE *out);
int ltr_record_empty(const uint8_t rec[LTR_REC_BYTES]);

/* record <-> (sector, slot, byte offset, block index) */
static inline uint64_t ltr_rec_sector(uint64_t rec) {
    return rec / LTR_SLOTS_PER_SECTOR;
}
static inline uint32_t ltr_rec_slot(uint64_t rec) {
    return (uint32_t)(rec % LTR_SLOTS_PER_SECTOR);
}
static inline uint64_t ltr_offset_of(uint64_t rec) {
    return ltr_rec_sector(rec) * DB_SECTOR_BYTES
         + (uint64_t)ltr_rec_slot(rec) * LTR_REC_BYTES;
}
static inline uint64_t ltr_block_of(uint64_t rec, uint32_t blockpos) {
    return ltr_rec_sector(rec) * DB_SECTOR_BLOCKS
         + ltr_rec_slot(rec) * LTR_REC_BLOCKS + blockpos;
}
static inline uint64_t ltr_capacity(uint64_t sectors) {
    return sectors * LTR_SLOTS_PER_SECTOR;
}

/* Storage-engine ops (plaintext side, through fde_*). */
int ltr_format(fde_worker *w, fde_scheme s, const char *path,
               uint64_t sectors);
int ltr_read_record(fde_worker *w, fde_scheme s, const char *path,
                    uint64_t rec, uint8_t out[LTR_REC_BYTES]);
int ltr_write_record(fde_worker *w, fde_scheme s, const char *path,
                     uint64_t rec, const uint8_t in[LTR_REC_BYTES]);
int ltr_seed(fde_worker *w, fde_scheme s, const char *path);
int ltr_verify(fde_worker *w, fde_scheme s, const char *path, FILE *out);
int ltr_list(fde_worker *w, fde_scheme s, const char *path, FILE *out);

#endif
