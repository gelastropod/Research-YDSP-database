#include "ltr.h"
#include "disk.h"
#include "raw.h"

#include <stdio.h>
#include <string.h>

/* Region flags: RJ = write right-justified zero-padded,
 *               DG = digits only,
 *               DS = digits or spaces,
 *               SP = must be spaces,
 *               CC = must match the choice set,
 *               SN = signed numeric (digits, last char may encode sign) */
#define RF_RJ 0x01
#define RF_DG 0x02
#define RF_DS 0x04
#define RF_SP 0x08
#define RF_CC 0x10
#define RF_SN 0x20

static const struct {
    int start;
    int len;
    const char *name;
    int flags;
    const char *choices;
} regions[LTR_RG_COUNT] = {
    { 0, 2, "report",      RF_CC,       "RP:DN:EP" },
    { 2, 3, "firm",        RF_DG,       NULL },
    { 5, 2, "resv1",       RF_SP,       NULL },
    { 7, 12, "account",    RF_RJ|RF_DG, NULL },
    {19, 8, "date",        RF_DG,       NULL },
    {27, 2, "exchange",    0,           NULL },
    {29, 1, "putcall",     RF_CC,       "C:P: " },
    {30, 5, "commodity",   0,           NULL },
    {35, 8, "expiration",  RF_DS,       NULL },
    {43, 7, "strike",      RF_RJ|RF_SN, NULL },
    {50, 1, "exercise",    RF_CC,       "A:E: " },
    {51, 7, "long",        RF_RJ|RF_DG, NULL },
    {58, 7, "short",       RF_RJ|RF_DG, NULL },
    {65, 5, "commodity2",  0,           NULL },
    {70, 8, "expiration2", RF_DS,       NULL },
    {78, 1, "resv2",       RF_SP,       NULL },
    {79, 1, "rectype",     RF_CC,       "A:C:D: " },
};

const char *ltr_region_name(int region) {
    return (region >= 0 && region < LTR_RG_COUNT) ? regions[region].name : "?";
}

int ltr_region_from_name(const char *name) {
    if (name == NULL) {
        return -1;
    }
    for (int i = 0; i < LTR_RG_COUNT; ++i) {
        if (strcmp(name, regions[i].name) == 0) {
            return i;
        }
    }
    return -1;
}

void ltr_region_span(int region, int *start, int *len) {
    if (region < 0 || region >= LTR_RG_COUNT) {
        if (start != NULL) *start = -1;
        if (len != NULL) *len = 0;
        return;
    }
    if (start != NULL) *start = regions[region].start;
    if (len != NULL) *len = regions[region].len;
}

void ltr_new_record(uint8_t rec[LTR_REC_BYTES]) {
    memset(rec, ' ', LTR_REC_BYTES);
    memcpy(rec + regions[LTR_RG_REPORT].start, "RP", 2);
    rec[regions[LTR_RG_RECTYPE].start] = 'A';
}

int ltr_set_field(uint8_t rec[LTR_REC_BYTES], int region, const char *value) {
    int start, len;
    size_t n;
    if (region < 0 || region >= LTR_RG_COUNT || value == NULL) {
        return -1;
    }
    start = regions[region].start;
    len = regions[region].len;
    n = strlen(value);
    if (regions[region].flags & RF_RJ) {
        /* right-justified, zero-padded */
        int pad = (int)n > len ? 0 : len - (int)n;
        int i;
        for (i = 0; i < pad; ++i) {
            rec[start + i] = '0';
        }
        for (i = 0; i < len - pad; ++i) {
            rec[start + pad + i] = (uint8_t)value[i];
        }
    } else {
        /* left-justified, space-padded */
        int i;
        for (i = 0; i < len; ++i) {
            rec[start + i] = i < (int)n ? (uint8_t)value[i] : ' ';
        }
    }
    return 0;
}

static int is_digit_str(const uint8_t *f, int len) {
    for (int i = 0; i < len; ++i) {
        if (f[i] < '0' || f[i] > '9') {
            return 0;
        }
    }
    return 1;
}

static int is_digit_or_space(const uint8_t *f, int len) {
    for (int i = 0; i < len; ++i) {
        if (f[i] != ' ' && (f[i] < '0' || f[i] > '9')) {
            return 0;
        }
    }
    return 1;
}

static int is_spaces(const uint8_t *f, int len) {
    for (int i = 0; i < len; ++i) {
        if (f[i] != ' ') {
            return 0;
        }
    }
    return 1;
}

/* last char of a signed numeric: digit or the spec's sign letters */
static int is_signed_numeric(const uint8_t *f, int len) {
    static const char *sign_chars = "{}ABCDEFGHIJKLMNOPQR";
    int i;
    for (i = 0; i + 1 < len; ++i) {
        if (f[i] < '0' || f[i] > '9') {
            return 0;
        }
    }
    if (f[len - 1] >= '0' && f[len - 1] <= '9') {
        return 1;
    }
    return strchr(sign_chars, f[len - 1]) != NULL;
}

static int is_choice(const uint8_t *f, int len, const char *choices) {
    const char *p = choices;
    while (*p != 0) {
        const char *colon = strchr(p, ':');
        int n = colon == NULL ? (int)strlen(p) : (int)(colon - p);
        if (n == len && memcmp(f, p, (size_t)len) == 0) {
            return 1;
        }
        p = colon == NULL ? p + n : colon + 1;
    }
    return 0;
}

int ltr_parse(const uint8_t rec[LTR_REC_BYTES], int *region, int *col) {
    int r, c, ok = 1;
    for (c = 0; c < (int)LTR_REC_BYTES; ++c) {
        if (rec[c] < 0x20 || rec[c] > 0x7e) {
            if (region != NULL) *region = -1;
            if (col != NULL) *col = c;
            return 1;
        }
    }
    for (r = 0; r < LTR_RG_COUNT; ++r) {
        const uint8_t *f = rec + regions[r].start;
        int len = regions[r].len;
        int flags = regions[r].flags;
        if ((flags & RF_SP) && !is_spaces(f, len)) {
            ok = 0;
        } else if ((flags & RF_CC) && !is_choice(f, len, regions[r].choices)) {
            ok = 0;
        } else if ((flags & RF_DG) && !is_digit_str(f, len)) {
            ok = 0;
        } else if ((flags & RF_DS) && !is_digit_or_space(f, len)) {
            ok = 0;
        } else if ((flags & RF_SN) && !is_signed_numeric(f, len)) {
            ok = 0;
        }
        if (!ok) {
            int bad = regions[r].start;
            for (int i = 0; i < len; ++i) {
                int ch = f[i];
                int digit_ok = (flags & (RF_DG|RF_DS)) && ch == ' ';
                if ((flags & (RF_DG|RF_SN)) && ch == ' ') {
                    digit_ok = 0;
                }
                if (!digit_ok && (ch < 0x20 || ch > 0x7e)) {
                    bad = regions[r].start + i;
                    break;
                }
            }
            if (region != NULL) *region = r;
            if (col != NULL) *col = bad;
            return 1;
        }
    }
    return 0;
}

static void slice(const uint8_t rec[LTR_REC_BYTES], int region,
                  char out[], size_t n) {
    int start = regions[region].start;
    int len = regions[region].len;
    int i;
    for (i = 0; i < len && (size_t)i + 1 < n; ++i) {
        out[i] = (char)rec[start + i];
    }
    out[i] = 0;
}

void ltr_describe(const uint8_t rec[LTR_REC_BYTES], FILE *out) {
    char buf[16];
    int region, col;
    int status = ltr_parse(rec, &region, &col);
    static const int show[] = {
        LTR_RG_REPORT, LTR_RG_FIRM, LTR_RG_ACCOUNT, LTR_RG_DATE,
        LTR_RG_EXCHANGE, LTR_RG_PUTCALL, LTR_RG_COMMODITY1, LTR_RG_EXPIRY1,
        LTR_RG_STRIKE, LTR_RG_EXERCISE, LTR_RG_LONG, LTR_RG_SHORT,
        LTR_RG_COMMODITY2, LTR_RG_EXPIRY2, LTR_RG_RECTYPE
    };
    for (size_t i = 0; i < sizeof(show) / sizeof(show[0]); ++i) {
        slice(rec, show[i], buf, sizeof(buf));
        fprintf(out, "  %-11s \"%s\"\n", ltr_region_name(show[i]), buf);
    }
    if (status == 0) {
        fprintf(out, "  parse:      OK\n");
    } else {
        fprintf(out, "  parse:      INVALID (%s @ col %d)\n",
                region < 0 ? "non-printable" : ltr_region_name(region), col);
    }
}

int ltr_record_empty(const uint8_t rec[LTR_REC_BYTES]) {
    uint8_t acc = 0;
    for (size_t i = 0; i < LTR_REC_BYTES; ++i) {
        acc |= rec[i];
    }
    return acc == 0;
}

/* ---- engine layer ---- */

int ltr_format(fde_worker *w, fde_scheme s, const char *path,
               uint64_t sectors) {
    uint8_t pt[DB_SECTOR_BYTES];
    memset(pt, 0, sizeof(pt));
    memcpy(pt + LTR_TRAILER_BLOCK * DB_BLOCK_BYTES, db_sect_end,
           DB_BLOCK_BYTES);
    if (raw_create(path, sectors) != 0) {
        return -1;
    }
    for (uint64_t sec = 0; sec < sectors; ++sec) {
        if (ydisk_write_sector(w, s, path, sec, pt) != 0) {
            return -1;
        }
    }
    return 0;
}

int ltr_read_record(fde_worker *w, fde_scheme s, const char *path,
                    uint64_t rec, uint8_t out[LTR_REC_BYTES]) {
    uint8_t pt[DB_SECTOR_BYTES];
    if (ydisk_read_sector(w, s, path, ltr_rec_sector(rec), pt) != 0) {
        return -1;
    }
    memcpy(out, pt + (size_t)ltr_rec_slot(rec) * LTR_REC_BYTES, LTR_REC_BYTES);
    return 0;
}

int ltr_write_record(fde_worker *w, fde_scheme s, const char *path,
                     uint64_t rec, const uint8_t in[LTR_REC_BYTES]) {
    uint8_t pt[DB_SECTOR_BYTES];
    uint64_t sec = ltr_rec_sector(rec);
    if (ydisk_read_sector(w, s, path, sec, pt) != 0) {
        return -1;
    }
    memcpy(pt + (size_t)ltr_rec_slot(rec) * LTR_REC_BYTES, in, LTR_REC_BYTES);
    return ydisk_write_sector(w, s, path, sec, pt);
}

int ltr_verify(fde_worker *w, fde_scheme s, const char *path, FILE *out) {
    uint64_t sectors;
    uint8_t pt[DB_SECTOR_BYTES];
    int bad = 0;
    if (raw_sector_count(path, &sectors) != 0) {
        return -1;
    }
    for (uint64_t sec = 0; sec < sectors; ++sec) {
        if (ydisk_read_sector(w, s, path, sec, pt) != 0) {
            return -1;
        }
        for (uint32_t slot = 0; slot < LTR_SLOTS_PER_SECTOR; ++slot) {
            const uint8_t *rec = pt + slot * LTR_REC_BYTES;
            int region, col;
            if (ltr_record_empty(rec)) {
                continue;
            }
            if (ltr_parse(rec, &region, &col) != 0) {
                ++bad;
                fprintf(out, "  rec %llu (sector %llu slot %u): invalid %s "
                        "@ col %d\n",
                        (unsigned long long)(sec * LTR_SLOTS_PER_SECTOR + slot),
                        (unsigned long long)sec, (unsigned)slot,
                        region < 0 ? "non-printable" : ltr_region_name(region),
                        col);
            }
        }
        if (memcmp(pt + LTR_TRAILER_BLOCK * DB_BLOCK_BYTES, db_sect_end,
                   DB_BLOCK_BYTES) != 0) {
            ++bad;
            fprintf(out, "  sector %llu: corrupt trailer\n",
                    (unsigned long long)sec);
        }
    }
    if (bad == 0) {
        fprintf(out, "verify: all records parse, trailer intact\n");
    } else {
        fprintf(out, "verify: %d corrupt record(s)/trailer(s)\n", bad);
    }
    return bad;
}

int ltr_list(fde_worker *w, fde_scheme s, const char *path, FILE *out) {
    uint64_t sectors;
    uint8_t pt[DB_SECTOR_BYTES];
    uint64_t shown = 0;
    if (raw_sector_count(path, &sectors) != 0) {
        return -1;
    }
    for (uint64_t sec = 0; sec < sectors; ++sec) {
        if (ydisk_read_sector(w, s, path, sec, pt) != 0) {
            return -1;
        }
        for (uint32_t slot = 0; slot < LTR_SLOTS_PER_SECTOR; ++slot) {
            const uint8_t *rec = pt + slot * LTR_REC_BYTES;
            char acct[13], exch[3], cmdty[6], expiry[9], lng[8], sht[8];
            if (ltr_record_empty(rec)) {
                continue;
            }
            slice(rec, LTR_RG_ACCOUNT, acct, sizeof(acct));
            slice(rec, LTR_RG_EXCHANGE, exch, sizeof(exch));
            slice(rec, LTR_RG_COMMODITY1, cmdty, sizeof(cmdty));
            slice(rec, LTR_RG_EXPIRY1, expiry, sizeof(expiry));
            slice(rec, LTR_RG_LONG, lng, sizeof(lng));
            slice(rec, LTR_RG_SHORT, sht, sizeof(sht));
            fprintf(out, "  rec %-4llu acct %-12s %-3s %-5s %-9s "
                    "long %-8s short %-8s %s\n",
                    (unsigned long long)(sec * LTR_SLOTS_PER_SECTOR + slot),
                    acct, exch, cmdty, expiry, lng, sht,
                    ltr_parse(rec, NULL, NULL) == 0 ? "" : "[INVALID]");
            ++shown;
        }
    }
    fprintf(out, "%llu record(s)\n", (unsigned long long)shown);
    return 0;
}

/* ---- demo dataset: a large-trader positions file ---- */

int ltr_seed(fde_worker *w, fde_scheme s, const char *path) {
    /* exchange, commodity, expiration, strike */
    static const char *const contracts[][4] = {
        {"CME", "ES",  "20261218", "0045000"},
        {"CME", "NQ",  "20261218", "0018500"},
        {"NYM", "CL",  "20270115", "0000000"},
        {"CBT", "ZC",  "20270312", "0000000"},
        {"CBT", "ZS",  "20270312", "0000000"},
        {"NYM", "GC",  "20270226", "0000000"},
        {"NYM", "NG",  "20270127", "0000000"},
        {"CBT", "ZW",  "20270312", "0000000"},
    };
    static const char *const longs[] = {
        "0001500", "0002500", "0000750", "0005000", "0001200", "0003300"
    };
    static const char *const shorts[] = {
        "0000200", "0000000", "0000850", "0000400"
    };
    static const uint64_t n_accounts = 29;      /* 2 records each = 58 */
    uint64_t sectors;

    if (raw_sector_count(path, &sectors) != 0 || sectors < 2) {
        return -1;
    }
    for (uint64_t a = 0; a < n_accounts; ++a) {
        char account[16];
        snprintf(account, sizeof(account), "%011llu",
                 (unsigned long long)(a < 15 ? 101 + a : 201 + a - 15));
        for (uint64_t k = 0; k < 2; ++k) {
            uint64_t recno = a * 2 + k;
            const char *const *c = contracts[(a + 3 * k) % 8];
            int is_option = (a % 5 == 0 && k == 0);
            uint8_t rec[LTR_REC_BYTES];
            char num[16];

            if (recno >= ltr_capacity(sectors)) {
                return -1;
            }
            ltr_new_record(rec);
            ltr_set_field(rec, LTR_RG_FIRM, "042");
            ltr_set_field(rec, LTR_RG_ACCOUNT, account);
            ltr_set_field(rec, LTR_RG_DATE, "20261130");
            ltr_set_field(rec, LTR_RG_EXCHANGE, c[0]);
            ltr_set_field(rec, LTR_RG_PUTCALL, is_option ? "C" : " ");
            ltr_set_field(rec, LTR_RG_COMMODITY1, c[1]);
            ltr_set_field(rec, LTR_RG_EXPIRY1, c[2]);
            ltr_set_field(rec, LTR_RG_STRIKE, c[3]);
            ltr_set_field(rec, LTR_RG_EXERCISE, is_option ? "A" : " ");
            snprintf(num, sizeof(num), "%s",
                     longs[(a * 2 + k) % 6]);
            ltr_set_field(rec, LTR_RG_LONG, num);
            snprintf(num, sizeof(num), "%s",
                     shorts[(a + k) % 4]);
            ltr_set_field(rec, LTR_RG_SHORT, num);
            if (ltr_write_record(w, s, path, recno, rec) != 0) {
                return -1;
            }
        }
    }
    return 0;
}
