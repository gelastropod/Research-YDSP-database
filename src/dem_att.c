/*
 * dem_att - the attacker's tool. It reads and writes the raw ciphertext
 * image only. It has no keys and does not link the FDE code: everything it
 * does is what an attacker holding the "encrypted disk" could do.
 */
#include "db.h"
#include "ltr.h"
#include "raw.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *prog = "dem_att";

/* Active record geometry: rec8 (128 B docs) or ltr80 (80 B CFTC records). */
static int fmt_ltr;

static uint32_t att_rec_blocks(void) {
    return fmt_ltr ? LTR_REC_BLOCKS : DB_REC_BLOCKS;
}
static uint64_t att_rec_bytes(void) {
    return (uint64_t)att_rec_blocks() * DB_BLOCK_BYTES;
}
static uint32_t att_data_slots(void) {
    return fmt_ltr ? LTR_SLOTS_PER_SECTOR : DB_DATA_SLOTS;
}
static uint64_t att_rec_sector(uint64_t rec) {
    return rec / att_data_slots();
}
static uint32_t att_rec_slot(uint64_t rec) {
    return (uint32_t)(rec % att_data_slots());
}
static uint64_t att_rec_offset(uint64_t rec) {
    return att_rec_sector(rec) * DB_SECTOR_BYTES
         + (uint64_t)att_rec_slot(rec) * att_rec_bytes();
}
static uint64_t att_rec_block(uint64_t rec, uint32_t blockpos) {
    return att_rec_sector(rec) * DB_SECTOR_BLOCKS
         + att_rec_slot(rec) * att_rec_blocks() + blockpos;
}

/* Human-readable location of an absolute block index. */
static void loc_describe(uint64_t block, char *out, size_t n) {
    uint64_t sec = block / DB_SECTOR_BLOCKS;
    uint32_t w = (uint32_t)(block % DB_SECTOR_BLOCKS);
    if (fmt_ltr) {
        if (w == LTR_TRAILER_BLOCK) {
            snprintf(out, n, "sector %llu trailer",
                     (unsigned long long)sec);
        } else {
            snprintf(out, n, "sector %llu rec %llu b%u",
                     (unsigned long long)sec,
                     (unsigned long long)(sec * LTR_SLOTS_PER_SECTOR + w / 5),
                     (unsigned)(w % 5));
        }
    } else {
        uint32_t slot = w / DB_REC_BLOCKS, f = w % DB_REC_BLOCKS;
        if (slot == DB_TRAILER_SLOT) {
            snprintf(out, n, "sector %llu trailer-rec b%u",
                     (unsigned long long)sec, (unsigned)f);
        } else {
            snprintf(out, n, "sector %llu rec %llu %s",
                     (unsigned long long)sec,
                     (unsigned long long)(sec * DB_DATA_SLOTS + slot),
                     db_field_name((int)f));
        }
    }
}

static void usage(void) {
    fprintf(stderr,
        "usage (all commands accept --fmt rec8|ltr80):\n"
        "  %s dump IMG [--sector S] [--count K]      tag view of ct blocks\n"
        "  %s infer IMG [--field F] [--self R]       cluster equal ct blocks\n"
        "  %s transplant IMG --from A --to B (--field F | --blockpos B) [--blocks K]\n"
        "  %s corrupt IMG --record R (--field F | --blockpos B) [--fill X | --flip]\n"
        "  %s rollback SNAP IMG (--record R | --sector S | --all)\n"
        "  %s diff SNAP IMG                          changed-block map\n",
        prog, prog, prog, prog, prog, prog);
}

static const char *opt_str(int argc, char **argv, const char *name) {
    for (int i = 0; i + 1 < argc; ++i) {
        if (strcmp(argv[i], name) == 0) {
            return argv[i + 1];
        }
    }
    return NULL;
}

static int opt_flag(int argc, char **argv, const char *name) {
    for (int i = 0; i < argc; ++i) {
        if (strcmp(argv[i], name) == 0) {
            return 1;
        }
    }
    return 0;
}

static int opt_u64(int argc, char **argv, const char *name, uint64_t *out) {
    const char *s = opt_str(argc, argv, name);
    char *end;
    unsigned long long v;
    if (s == NULL) {
        return 0;
    }
    v = strtoull(s, &end, 10);
    if (end == s || *end != 0) {
        return -1;
    }
    *out = (uint64_t)v;
    return 1;
}

/* ---- tag table: map each distinct 16-byte block to a two-char tag ---- */

typedef struct {
    uint8_t value[DB_BLOCK_BYTES];
    uint64_t count;
} tag_entry;

static tag_entry *tags;
static size_t n_tags, cap_tags;

static uint64_t tag_index(const uint8_t block[DB_BLOCK_BYTES]) {
    size_t i;
    for (i = 0; i < n_tags; ++i) {
        if (memcmp(tags[i].value, block, DB_BLOCK_BYTES) == 0) {
            ++tags[i].count;
            return i;
        }
    }
    if (n_tags == cap_tags) {
        size_t ncap = cap_tags == 0 ? 256 : cap_tags * 2;
        tag_entry *nt = realloc(tags, ncap * sizeof(*nt));
        if (nt == NULL) {
            fprintf(stderr, "out of memory\n");
            exit(1);
        }
        tags = nt;
        cap_tags = ncap;
    }
    memcpy(tags[n_tags].value, block, DB_BLOCK_BYTES);
    tags[n_tags].count = 1;
    return n_tags++;
}

static void tag_name(uint64_t idx, char out[3]) {
    if (idx < 26) {
        out[0] = (char)('A' + idx);
        out[1] = ' ';
    } else if (idx < 26 + 26 * 26) {
        idx -= 26;
        out[0] = (char)('a' + idx / 26);
        out[1] = (char)('a' + idx % 26);
    } else {
        out[0] = '#';
        out[1] = '#';
    }
    out[2] = 0;
}

/* ---- dump ---- */

static int cmd_dump(const char *img, int argc, char **argv) {
    uint64_t sectors, first = 0, count = 0;
    uint8_t sector[DB_SECTOR_BYTES];
    uint8_t block[DB_BLOCK_BYTES];
    int have_sector, have_count;

    if (raw_sector_count(img, &sectors) != 0) {
        fprintf(stderr, "dump: cannot open %s\n", img);
        return 1;
    }
    have_sector = opt_u64(argc, argv, "--sector", &first);
    have_count = opt_u64(argc, argv, "--count", &count);
    if (have_sector < 0 || have_count < 0 ||
        (have_sector && first >= sectors)) {
        fprintf(stderr, "dump: bad --sector/--count\n");
        return 1;
    }
    if (!have_count || first + count > sectors) {
        count = sectors - first;
    }

    printf("image %s: %llu sector(s); identical ciphertext => identical "
           "tag\n", img, (unsigned long long)sectors);
    for (uint64_t s = first; s < first + count; ++s) {
        if (raw_read_sector(img, s, sector) != 0) {
            fprintf(stderr, "dump: read failed at sector %llu\n",
                    (unsigned long long)s);
            return 1;
        }
        printf("sector %llu\n", (unsigned long long)s);
        if (fmt_ltr) {
            printf("  slot rec  c1-16 c17-32 c33-48 c49-64 c65-80\n");
            for (uint32_t slot = 0; slot < LTR_SLOTS_PER_SECTOR; ++slot) {
                printf("  %3u  %4llu ", (unsigned)slot,
                       (unsigned long long)(s * LTR_SLOTS_PER_SECTOR + slot));
                for (uint32_t f = 0; f < LTR_REC_BLOCKS; ++f) {
                    char tag[3];
                    memcpy(block, sector + slot * LTR_REC_BYTES
                                + f * DB_BLOCK_BYTES, DB_BLOCK_BYTES);
                    tag_name(tag_index(block), tag);
                    printf(" %-5s ", tag);
                }
                printf("\n");
            }
            printf("  TRLR block %u          ", (unsigned)LTR_TRAILER_BLOCK);
            {
                char tag[3];
                memcpy(block, sector + LTR_TRAILER_BLOCK * DB_BLOCK_BYTES,
                       DB_BLOCK_BYTES);
                tag_name(tag_index(block), tag);
                printf("%s\n", tag);
            }
            continue;
        }
        printf("  slot rec  magic id   user  role  bal   ctry  note  tail\n");
        for (uint32_t slot = 0; slot < DB_SLOTS_PER_SECTOR; ++slot) {
            printf("  %3u  ", (unsigned)slot);
            if (slot == DB_TRAILER_SLOT) {
                printf("TRLR ");
            } else {
                printf("%4llu ",
                       (unsigned long long)(s * DB_DATA_SLOTS + slot));
            }
            for (uint32_t f = 0; f < DB_REC_BLOCKS; ++f) {
                char tag[3];
                memcpy(block,
                       sector + slot * DB_REC_BYTES + f * DB_BLOCK_BYTES,
                       DB_BLOCK_BYTES);
                tag_name(tag_index(block), tag);
                printf(" %-4s ", tag);
            }
            printf("\n");
        }
    }
    printf("distinct block values: %llu\n", (unsigned long long)n_tags);
    printf("repeated values:");
    {
        int shown = 0;
        for (size_t i = 0; i < n_tags && shown < 24; ++i) {
            if (tags[i].count > 1) {
                char tag[3];
                tag_name(i, tag);
                printf(" %s(x%llu)", tag, (unsigned long long)tags[i].count);
                ++shown;
            }
        }
    }
    printf("\n");
    return 0;
}

/* ---- infer ---- */

static void print_cluster_members(const char *img, uint64_t rec_bytes,
                                  uint64_t slots_per_sector, uint64_t intra_off,
                                  const uint8_t *want, size_t want_len,
                                  uint64_t cap) {
    uint64_t sectors, shown = 0;
    uint8_t sector[DB_SECTOR_BYTES];
    if (raw_sector_count(img, &sectors) != 0) {
        return;
    }
    for (uint64_t s = 0; s < sectors; ++s) {
        if (raw_read_sector(img, s, sector) != 0) {
            return;
        }
        for (uint32_t slot = 0; slot < slots_per_sector; ++slot) {
            const uint8_t *b = sector + slot * rec_bytes + intra_off;
            if (memcmp(b, want, want_len) == 0) {
                if (shown < cap) {
                    printf(" %llu",
                           (unsigned long long)(s * slots_per_sector + slot));
                } else if (shown == cap) {
                    printf(" ...");
                }
                ++shown;
            }
        }
    }
    printf(" (%llu records)\n", (unsigned long long)shown);
}

static int infer_field(const char *img, uint64_t field, int self_given,
                       uint64_t self) {
    uint64_t sectors;
    uint8_t sector[DB_SECTOR_BYTES];
    uint8_t selfblock[DB_BLOCK_BYTES];
    size_t base;
    int have_self = 0;

    if (raw_sector_count(img, &sectors) != 0) {
        return -1;
    }
    n_tags = 0;
    for (uint64_t s = 0; s < sectors; ++s) {
        if (raw_read_sector(img, s, sector) != 0) {
            return -1;
        }
        for (uint32_t slot = 0; slot < DB_DATA_SLOTS; ++slot) {
            uint64_t rec = s * DB_DATA_SLOTS + slot;
            const uint8_t *b = sector + slot * DB_REC_BYTES
                             + field * DB_BLOCK_BYTES;
            if (self_given && rec == self) {
                memcpy(selfblock, b, DB_BLOCK_BYTES);
                have_self = 1;
            }
            tag_index(b);
        }
    }
    printf("field %-8s: %llu distinct ciphertext value(s) over %llu slots\n",
           db_field_name((int)field), (unsigned long long)n_tags,
           (unsigned long long)(sectors * DB_DATA_SLOTS));
    /* clusters sorted by size, biggest first (selection walk) */
    base = n_tags;
    {
        int *done = calloc(base == 0 ? 1 : base, sizeof(int));
        if (done == NULL) {
            return -1;
        }
        for (size_t k = 0; k < base; ++k) {
            size_t best = base;
            for (size_t i = 0; i < base; ++i) {
                if (!done[i] &&
                    (best == base || tags[i].count > tags[best].count)) {
                    best = i;
                }
            }
            if (best == base || tags[best].count < 2) {
                break;
            }
            done[best] = 1;
            printf("  cluster of %-4llu members:",
                   (unsigned long long)tags[best].count);
            print_cluster_members(img, DB_REC_BYTES, DB_DATA_SLOTS,
                                  field * DB_BLOCK_BYTES, tags[best].value,
                                  DB_BLOCK_BYTES, 40);
        }
        free(done);
    }
    if (self_given && have_self) {
        printf("  your record %llu shares its '%s' ciphertext with:",
               (unsigned long long)self, db_field_name((int)field));
        print_cluster_members(img, DB_REC_BYTES, DB_DATA_SLOTS,
                              field * DB_BLOCK_BYTES, selfblock,
                              DB_BLOCK_BYTES, 60);
    }
    return 0;
}

/* ---- infer for ltr80: cluster block `bpos` (0..4) of each record ---- */

static int infer_ltr_block(const char *img, uint64_t bpos, int self_given,
                           uint64_t self) {
    uint64_t sectors;
    uint8_t sector[DB_SECTOR_BYTES];
    uint8_t selfblock[DB_BLOCK_BYTES];
    size_t base;
    int have_self = 0;

    if (raw_sector_count(img, &sectors) != 0) {
        return -1;
    }
    n_tags = 0;
    for (uint64_t s = 0; s < sectors; ++s) {
        if (raw_read_sector(img, s, sector) != 0) {
            return -1;
        }
        for (uint32_t slot = 0; slot < LTR_SLOTS_PER_SECTOR; ++slot) {
            uint64_t rec = s * LTR_SLOTS_PER_SECTOR + slot;
            const uint8_t *b = sector + slot * LTR_REC_BYTES
                             + bpos * DB_BLOCK_BYTES;
            if (self_given && rec == self) {
                memcpy(selfblock, b, DB_BLOCK_BYTES);
                have_self = 1;
            }
            tag_index(b);
        }
    }
    printf("blockpos %llu (cols %llu-%llu): %llu distinct value(s) over "
           "%llu slots\n",
           (unsigned long long)bpos,
           (unsigned long long)(bpos * DB_BLOCK_BYTES + 1),
           (unsigned long long)((bpos + 1) * DB_BLOCK_BYTES),
           (unsigned long long)n_tags,
           (unsigned long long)(sectors * LTR_SLOTS_PER_SECTOR));
    base = n_tags;
    {
        int *done = calloc(base == 0 ? 1 : base, sizeof(int));
        if (done == NULL) {
            return -1;
        }
        for (size_t k = 0; k < base; ++k) {
            size_t best = base;
            for (size_t i = 0; i < base; ++i) {
                if (!done[i] &&
                    (best == base || tags[i].count > tags[best].count)) {
                    best = i;
                }
            }
            if (best == base || tags[best].count < 2) {
                break;
            }
            done[best] = 1;
            printf("  cluster of %-4llu members:",
                   (unsigned long long)tags[best].count);
            print_cluster_members(img, LTR_REC_BYTES, LTR_SLOTS_PER_SECTOR,
                                  bpos * DB_BLOCK_BYTES, tags[best].value,
                                  DB_BLOCK_BYTES, 40);
        }
        free(done);
    }
    if (self_given && have_self) {
        printf("  your record %llu shares this block ciphertext with:",
               (unsigned long long)self);
        print_cluster_members(img, LTR_REC_BYTES, LTR_SLOTS_PER_SECTOR,
                              bpos * DB_BLOCK_BYTES, selfblock,
                              DB_BLOCK_BYTES, 60);
    }
    return 0;
}

/* ---- infer for ltr80: whole-record equality ---- */

static int infer_ltr_whole(const char *img) {
    uint64_t sectors;
    uint8_t sector[DB_SECTOR_BYTES];

    if (raw_sector_count(img, &sectors) != 0) {
        return -1;
    }
    /* whole-record clustering */
    {
        typedef struct {
            uint8_t value[LTR_REC_BYTES];
            uint64_t count;
        } rec_entry;
        rec_entry *recs = NULL;
        size_t n_recs = 0, cap = 0;
        for (uint64_t s = 0; s < sectors; ++s) {
            if (raw_read_sector(img, s, sector) != 0) {
                free(recs);
                return -1;
            }
            for (uint32_t slot = 0; slot < LTR_SLOTS_PER_SECTOR; ++slot) {
                const uint8_t *b = sector + slot * LTR_REC_BYTES;
                size_t i;
                for (i = 0; i < n_recs; ++i) {
                    if (memcmp(recs[i].value, b, LTR_REC_BYTES) == 0) {
                        ++recs[i].count;
                        break;
                    }
                }
                if (i == n_recs) {
                    if (n_recs == cap) {
                        size_t ncap = cap == 0 ? 64 : cap * 2;
                        rec_entry *nr = realloc(recs,
                                                ncap * sizeof(*nr));
                        if (nr == NULL) {
                            free(recs);
                            fprintf(stderr, "out of memory\n");
                            exit(1);
                        }
                        recs = nr;
                        cap = ncap;
                    }
                    memcpy(recs[n_recs].value, b, LTR_REC_BYTES);
                    recs[n_recs].count = 1;
                    ++n_recs;
                }
            }
        }
        printf("whole records: %llu distinct value(s) over %llu slots\n",
               (unsigned long long)n_recs,
               (unsigned long long)(sectors * LTR_SLOTS_PER_SECTOR));
        for (size_t i = 0; i < n_recs; ++i) {
            if (recs[i].count > 1) {
                printf("  cluster of %-4llu members:",
                       (unsigned long long)recs[i].count);
                print_cluster_members(img, LTR_REC_BYTES,
                                      LTR_SLOTS_PER_SECTOR, 0,
                                      recs[i].value, LTR_REC_BYTES, 40);
            }
        }
        free(recs);
    }
    return 0;
}

static int cmd_infer(const char *img, int argc, char **argv) {
    const char *fname = opt_str(argc, argv, "--field");
    uint64_t self = 0;
    int self_given;
    int field;

    self_given = opt_u64(argc, argv, "--self", &self) == 1;

    if (fmt_ltr) {
        uint64_t bpos = 0;
        int have_bpos = opt_u64(argc, argv, "--blockpos", &bpos);
        if (opt_flag(argc, argv, "--whole")) {
            return infer_ltr_whole(img) == 0 ? 0 : 1;
        }
        if (have_bpos == 1) {
            if (bpos >= LTR_REC_BLOCKS) {
                fprintf(stderr, "infer: --blockpos must be 0..%u\n",
                        (unsigned)(LTR_REC_BLOCKS - 1));
                return 1;
            }
            return infer_ltr_block(img, bpos, self_given, self) == 0
                   ? 0 : 1;
        }
        /* overview: distinct counts per block position + whole record */
        for (bpos = 0; bpos < LTR_REC_BLOCKS; ++bpos) {
            if (infer_ltr_block(img, bpos, 0, 0) != 0) {
                return 1;
            }
        }
        return infer_ltr_whole(img) == 0 ? 0 : 1;
    }

    if (fname != NULL) {
        field = db_field_from_name(fname);
        if (field < 0) {
            fprintf(stderr, "infer: unknown field '%s'\n", fname);
            return 1;
        }
        return infer_field(img, (uint64_t)field, self_given, self) == 0
               ? 0 : 1;
    }
    for (field = 0; field < DB_FIELD_COUNT; ++field) {
        if (infer_field(img, (uint64_t)field, self_given, self) != 0) {
            return 1;
        }
    }
    return 0;
}

/* ---- transplant ---- */

static int cmd_transplant(const char *img, int argc, char **argv) {
    uint64_t from = 0, to = 0, blocks = 1;
    const char *fname;
    int field;
    uint8_t buf[DB_REC_BYTES];
    uint64_t sectors, max_block;

    if (opt_u64(argc, argv, "--from", &from) != 1 ||
        opt_u64(argc, argv, "--to", &to) != 1) {
        fprintf(stderr, "transplant: need --from and --to\n");
        return 1;
    }
    if (fmt_ltr) {
        uint64_t bpos = 0, src_off, dst_off, len;
        int have_bpos = opt_u64(argc, argv, "--blockpos", &bpos);
        int have_blocks = opt_u64(argc, argv, "--blocks", &blocks);
        if (have_bpos < 0 || have_blocks < 0 ||
            bpos >= LTR_REC_BLOCKS || blocks == 0 ||
            bpos + blocks > LTR_REC_BLOCKS) {
            fprintf(stderr, "transplant: bad --blockpos/--blocks\n");
            return 1;
        }
        if (!have_blocks) {
            blocks = LTR_REC_BLOCKS - bpos;   /* default: whole record */
        }
        if (raw_sector_count(img, &sectors) != 0) {
            fprintf(stderr, "transplant: cannot open %s\n", img);
            return 1;
        }
        max_block = sectors * DB_SECTOR_BLOCKS;
        if (att_rec_block(from, (uint32_t)bpos) + blocks > max_block ||
            att_rec_block(to, (uint32_t)bpos) + blocks > max_block) {
            fprintf(stderr, "transplant: out of range\n");
            return 1;
        }
        src_off = att_rec_offset(from) + bpos * DB_BLOCK_BYTES;
        dst_off = att_rec_offset(to) + bpos * DB_BLOCK_BYTES;
        len = blocks * DB_BLOCK_BYTES;
        if (len > sizeof(buf) ||
            raw_read(img, src_off, buf, len) != 0 ||
            raw_write(img, dst_off, buf, len) != 0) {
            fprintf(stderr, "transplant: I/O failed\n");
            return 1;
        }
        printf("transplanted %llu ct block(s): rec %llu b%llu -> rec %llu\n",
               (unsigned long long)blocks, (unsigned long long)from,
               (unsigned long long)bpos, (unsigned long long)to);
        return 0;
    }
    fname = opt_str(argc, argv, "--field");
    field = db_field_from_name(fname);
    if (field < 0) {
        fprintf(stderr, "transplant: need a valid --field "
                "(magic|id|user|role|balance|country|note|tail)\n");
        return 1;
    }
    if (opt_u64(argc, argv, "--blocks", &blocks) < 0 ||
        blocks == 0 || (uint64_t)field + blocks > DB_REC_BLOCKS) {
        fprintf(stderr, "transplant: bad --blocks\n");
        return 1;
    }
    if (raw_sector_count(img, &sectors) != 0) {
        fprintf(stderr, "transplant: cannot open %s\n", img);
        return 1;
    }
    max_block = sectors * DB_SECTOR_BLOCKS;
    if (db_block_of(from, (uint32_t)field) + blocks > max_block ||
        db_block_of(to, (uint32_t)field) + blocks > max_block) {
        fprintf(stderr, "transplant: out of range\n");
        return 1;
    }
    if (blocks > DB_REC_BYTES / DB_BLOCK_BYTES) {
        return 1;
    }
    if (raw_read(img, db_block_of(from, (uint32_t)field) * DB_BLOCK_BYTES,
                 buf, blocks * DB_BLOCK_BYTES) != 0 ||
        raw_write(img, db_block_of(to, (uint32_t)field) * DB_BLOCK_BYTES,
                  buf, blocks * DB_BLOCK_BYTES) != 0) {
        fprintf(stderr, "transplant: I/O failed\n");
        return 1;
    }
    printf("transplanted %llu ct block(s): rec %llu '%s' -> rec %llu\n",
           (unsigned long long)blocks, (unsigned long long)from,
           db_field_name(field), (unsigned long long)to);
    return 0;
}

/* ---- corrupt ---- */

static int cmd_corrupt(const char *img, int argc, char **argv) {
    uint64_t rec = 0, fill = 0x5a;
    uint8_t buf[DB_BLOCK_BYTES];
    uint64_t block;
    char desc[64];

    if (opt_u64(argc, argv, "--record", &rec) != 1) {
        fprintf(stderr, "corrupt: need --record\n");
        return 1;
    }
    if (fmt_ltr) {
        uint64_t bpos = 0;
        if (opt_u64(argc, argv, "--blockpos", &bpos) != 1 ||
            bpos >= LTR_REC_BLOCKS) {
            fprintf(stderr, "corrupt: ltr80 needs --blockpos 0..%u\n",
                    (unsigned)(LTR_REC_BLOCKS - 1));
            return 1;
        }
        block = att_rec_block(rec, (uint32_t)bpos);
        snprintf(desc, sizeof(desc), "blockpos %llu",
                 (unsigned long long)bpos);
    } else {
        const char *fname = opt_str(argc, argv, "--field");
        int field = db_field_from_name(fname);
        if (field < 0) {
            fprintf(stderr, "corrupt: need a valid --field\n");
            return 1;
        }
        block = db_block_of(rec, (uint32_t)field);
        snprintf(desc, sizeof(desc), "field '%s'", db_field_name(field));
    }
    if (raw_read_block(img, block, buf) != 0) {
        fprintf(stderr, "corrupt: cannot read block\n");
        return 1;
    }
    if (opt_flag(argc, argv, "--flip")) {
        for (size_t i = 0; i < DB_BLOCK_BYTES; ++i) {
            buf[i] ^= 0xff;
        }
    } else {
        if (opt_u64(argc, argv, "--fill", &fill) < 0 || fill > 0xff) {
            fprintf(stderr, "corrupt: bad --fill\n");
            return 1;
        }
        memset(buf, (int)fill, DB_BLOCK_BYTES);
    }
    if (raw_write_block(img, block, buf) != 0) {
        fprintf(stderr, "corrupt: write failed\n");
        return 1;
    }
    printf("corrupted rec %llu %s (block %llu)\n",
           (unsigned long long)rec, desc, (unsigned long long)block);
    return 0;
}

/* ---- rollback ---- */

static int cmd_rollback(const char *snap, const char *img,
                        int argc, char **argv) {
    uint64_t rec = 0, sector = 0;
    uint8_t buf[DB_SECTOR_BYTES];

    if (opt_flag(argc, argv, "--all")) {
        if (raw_copy(snap, img) != 0) {
            fprintf(stderr, "rollback: copy failed\n");
            return 1;
        }
        printf("rolled back the whole image to %s\n", snap);
        return 0;
    }
    if (opt_u64(argc, argv, "--record", &rec) == 1) {
        uint64_t off = att_rec_offset(rec);
        if (raw_read(snap, off, buf, att_rec_bytes()) != 0 ||
            raw_write(img, off, buf, att_rec_bytes()) != 0) {
            fprintf(stderr, "rollback: record copy failed\n");
            return 1;
        }
        printf("restored rec %llu ciphertext from %s\n",
               (unsigned long long)rec, snap);
        return 0;
    }
    if (opt_u64(argc, argv, "--sector", &sector) == 1) {
        if (raw_read(snap, sector * DB_SECTOR_BYTES, buf,
                     DB_SECTOR_BYTES) != 0 ||
            raw_write(img, sector * DB_SECTOR_BYTES, buf,
                      DB_SECTOR_BYTES) != 0) {
            fprintf(stderr, "rollback: sector copy failed\n");
            return 1;
        }
        printf("restored sector %llu ciphertext from %s\n",
               (unsigned long long)sector, snap);
        return 0;
    }
    fprintf(stderr, "rollback: need --record, --sector or --all\n");
    return 1;
}

/* ---- diff ---- */

static int cmd_diff(const char *snap, const char *img) {
    uint64_t s1, s2, nsec;
    uint8_t a[DB_SECTOR_BYTES], b[DB_SECTOR_BYTES];
    int in_run = 0;
    uint64_t run_start = 0;

    if (raw_sector_count(snap, &s1) != 0 ||
        raw_sector_count(img, &s2) != 0) {
        fprintf(stderr, "diff: cannot open inputs\n");
        return 1;
    }
    nsec = s1 < s2 ? s1 : s2;
    for (uint64_t s = 0; s < nsec; ++s) {
        if (raw_read_sector(snap, s, a) != 0 ||
            raw_read_sector(img, s, b) != 0) {
            fprintf(stderr, "diff: read failed\n");
            return 1;
        }
        for (uint32_t j = 0; j < DB_SECTOR_BLOCKS; ++j) {
            int same = memcmp(a + j * DB_BLOCK_BYTES,
                              b + j * DB_BLOCK_BYTES, DB_BLOCK_BYTES) == 0;
            if (!same && !in_run) {
                in_run = 1;
                run_start = j;
            } else if (same && in_run) {
                char loc[96];
                in_run = 0;
                loc_describe(s * DB_SECTOR_BLOCKS + run_start, loc,
                             sizeof(loc));
                printf("  sector %llu blocks %llu..%llu (starts at %s)\n",
                       (unsigned long long)s,
                       (unsigned long long)run_start,
                       (unsigned long long)(j - 1), loc);
            }
        }
        if (in_run) {
            printf("  sector %llu blocks %llu..255 (to end of sector)\n",
                   (unsigned long long)s, (unsigned long long)run_start);
            in_run = 0;
        }
    }
    if (s1 != s2) {
        printf("  images differ in sector count: %llu vs %llu\n",
               (unsigned long long)s1, (unsigned long long)s2);
    }
    printf("diff complete\n");
    return 0;
}

int main(int argc, char **argv) {
    const char *cmd;
    const char *img;
    const char *fmt;

    if (argc < 3) {
        usage();
        return 1;
    }
    cmd = argv[1];

    fmt = opt_str(argc, argv, "--fmt");
    if (fmt != NULL) {
        if (strcmp(fmt, "ltr80") == 0) {
            fmt_ltr = 1;
        } else if (strcmp(fmt, "rec8") != 0) {
            fprintf(stderr, "unknown --fmt '%s' (rec8|ltr80)\n", fmt);
            return 1;
        }
    }

    if (strcmp(cmd, "rollback") == 0 || strcmp(cmd, "diff") == 0) {
        if (argc < 4) {
            usage();
            return 1;
        }
        if (strcmp(cmd, "rollback") == 0) {
            return cmd_rollback(argv[2], argv[3], argc, argv);
        }
        return cmd_diff(argv[2], argv[3]);
    }

    img = argv[2];
    if (strcmp(cmd, "dump") == 0)       return cmd_dump(img, argc, argv);
    if (strcmp(cmd, "infer") == 0)      return cmd_infer(img, argc, argv);
    if (strcmp(cmd, "transplant") == 0) return cmd_transplant(img, argc, argv);
    if (strcmp(cmd, "corrupt") == 0)    return cmd_corrupt(img, argc, argv);

    usage();
    return 1;
}
