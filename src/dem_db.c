/*
 * dem_db - the legitimate database client. Holds the (demo) keys and talks
 * to the image only through fde_encrypt/fde_decrypt.
 */
#include "db.h"
#include "disk.h"
#include "engine.h"
#include "fde.h"
#include "ltr.h"
#include "raw.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *prog = "dem_db";

static void usage(void) {
    fprintf(stderr,
        "usage:\n"
        "  %s create IMG --scheme S [--sectors N]   format a new image\n"
        "  %s seed   IMG --scheme S                 write the demo dataset\n"
        "  %s put    IMG --scheme S [--id N] [--user U] [--role R]\n"
        "            [--balance B] [--country C] [--note T] [--key K]\n"
        "  %s get    IMG --scheme S --id N          decrypt and show record\n"
        "  %s list   IMG --scheme S                 list records\n"
        "  %s verify IMG --scheme S                 check record canaries\n"
        "  %s snap   IMG OUT                        raw-copy the image\n"
        "schemes: ecb xts ctr-aes ctr-blake3 cbc-aes cbc-blake3 xex-sha3\n"
        "         xex-blake2b xex-blake3 xex-siphash xex-kmac xex-blake2s\n"
        "         xex-hmac-sha256 xex-cmac xex-ghash\n"
        "formats: rec8 (default, 128 B docs) | ltr80 (CFTC 80 B records)\n"
        "  ltr80 put fields: --report --firm --account --date --exchange\n"
        "  --putcall --commodity --expiration --strike --exercise --long\n"
        "  --short --commodity2 --expiration2 --rectype\n",
        prog, prog, prog, prog, prog, prog, prog);
}

static int scheme_from_name(const char *name, fde_scheme *out) {
    static const struct {
        const char *name;
        fde_scheme scheme;
    } table[] = {
        {"ecb",             FDE_ECB},
        {"xts",             FDE_XTS},
        {"ctr-aes",         FDE_RATCHET_CTR_AES},
        {"ctr-blake3",      FDE_RATCHET_CTR_BLAKE3},
        {"cbc-aes",         FDE_RATCHET_CBC_AES},
        {"cbc-blake3",      FDE_RATCHET_CBC_BLAKE3},
        {"xex-sha3",        FDE_RATCHET_XEX_SHA3},
        {"xex-blake2b",     FDE_RATCHET_XEX_BLAKE2B},
        {"xex-blake3",      FDE_RATCHET_XEX_BLAKE3},
        {"xex-siphash",     FDE_RATCHET_XEX_SIPHASH},
        {"xex-kmac",        FDE_RATCHET_XEX_KMAC},
        {"xex-blake2s",     FDE_RATCHET_XEX_BLAKE2S},
        {"xex-hmac-sha256", FDE_RATCHET_XEX_HMAC_SHA256},
        {"xex-cmac",        FDE_RATCHET_XEX_CMAC},
        {"xex-ghash",       FDE_RATCHET_XEX_GHASH},
    };
    if (name == NULL) {
        return -1;
    }
    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); ++i) {
        if (strcmp(name, table[i].name) == 0) {
            *out = table[i].scheme;
            return 0;
        }
    }
    return -1;
}

/* Fetch the value following `--name`; NULL if absent. */
static const char *opt_str(int argc, char **argv, const char *name) {
    for (int i = 0; i + 1 < argc; ++i) {
        if (strcmp(argv[i], name) == 0) {
            return argv[i + 1];
        }
    }
    return NULL;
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

static fde_worker *open_worker(void) {
    fde_keys keys;
    fde_default_keys(&keys);
    return fde_worker_new(&keys);
}

static int use_ltr; /* --fmt ltr80 */

static int cmd_create(const char *img, fde_scheme s, int argc, char **argv) {
    uint64_t sectors = 4;
    fde_worker *w;
    int rc;
    if (opt_u64(argc, argv, "--sectors", &sectors) < 0 || sectors == 0) {
        fprintf(stderr, "create: bad --sectors\n");
        return 1;
    }
    w = open_worker();
    if (w == NULL) {
        fprintf(stderr, "create: worker init failed\n");
        return 1;
    }
    rc = use_ltr ? ltr_format(w, s, img, sectors)
                 : db_format(w, s, img, sectors);
    fde_worker_free(w);
    if (rc != 0) {
        fprintf(stderr, "create: format failed\n");
        return 1;
    }
    printf("created %s: %llu sector(s), %llu data slots, scheme %s\n",
           img, (unsigned long long)sectors,
           (unsigned long long)(use_ltr ? ltr_capacity(sectors)
                                       : db_capacity(sectors)),
           fde_scheme_name(s));
    return 0;
}

static int cmd_seed(const char *img, fde_scheme s) {
    fde_worker *w = open_worker();
    int rc;
    if (w == NULL) {
        fprintf(stderr, "seed: worker init failed\n");
        return 1;
    }
    rc = use_ltr ? ltr_seed(w, s, img) : db_seed(w, s, img);
    fde_worker_free(w);
    if (rc != 0) {
        fprintf(stderr, "seed: failed (image needs >= 2 sectors)\n");
        return 1;
    }
    printf("seeded demo dataset into %s\n", img);
    return 0;
}

static void print_record(uint64_t rec, const db_record *r, int canaries) {
    char id[17], user[17], role[17], bal[17], ctry[17], note[17];
    db_field_string(r->id, id);
    db_field_string(r->user, user);
    db_field_string(r->role, role);
    db_field_string(r->balance, bal);
    db_field_string(r->country, ctry);
    db_field_string(r->note, note);
    printf("record %llu (sector %llu slot %u)\n",
           (unsigned long long)rec,
           (unsigned long long)db_rec_sector(rec),
           (unsigned)db_rec_slot(rec));
    printf("  id:      \"%s\"\n", id);
    printf("  user:    \"%s\"\n", user);
    printf("  role:    \"%s\"\n", role);
    printf("  balance: \"%s\"\n", bal);
    printf("  country: \"%s\"\n", ctry);
    printf("  note:    \"%s\"\n", note);
    printf("  magic:   %s\n", (canaries & DB_CANARY_MAGIC_OK) ? "ok" : "CORRUPT");
    printf("  tail:    %s\n", (canaries & DB_CANARY_TAIL_OK) ? "ok" : "CORRUPT");
}

static int cmd_get(const char *img, fde_scheme s, int argc, char **argv) {
    uint64_t rec = 0;
    db_record r;
    int canaries = 0;
    int rc;
    fde_worker *w;
    if (opt_u64(argc, argv, "--id", &rec) != 1) {
        fprintf(stderr, "get: missing --id\n");
        return 1;
    }
    w = open_worker();
    if (w == NULL) {
        fprintf(stderr, "get: worker init failed\n");
        return 1;
    }
    if (use_ltr) {
        uint8_t ltr[LTR_REC_BYTES];
        printf("record %llu (sector %llu slot %u)\n",
               (unsigned long long)rec,
               (unsigned long long)ltr_rec_sector(rec),
               (unsigned)ltr_rec_slot(rec));
        rc = ltr_read_record(w, s, img, rec, ltr);
        fde_worker_free(w);
        if (rc != 0) {
            fprintf(stderr, "get: read failed\n");
            return 1;
        }
        if (ltr_record_empty(ltr)) {
            printf("record %llu is empty\n", (unsigned long long)rec);
            return 0;
        }
        ltr_describe(ltr, stdout);
        return 0;
    }
    rc = db_get(w, s, img, rec, &r, &canaries);
    fde_worker_free(w);
    if (rc < 0) {
        fprintf(stderr, "get: read failed\n");
        return 1;
    }
    if (rc == 1) {
        printf("record %llu is empty\n", (unsigned long long)rec);
        return 0;
    }
    print_record(rec, &r, canaries);
    return 0;
}

static int cmd_put_ltr(const char *img, fde_scheme s, int argc, char **argv) {
    static const struct {
        const char *flag;
        int region;
    } ltr_flags[] = {
        {"--report", LTR_RG_REPORT}, {"--firm", LTR_RG_FIRM},
        {"--account", LTR_RG_ACCOUNT}, {"--date", LTR_RG_DATE},
        {"--exchange", LTR_RG_EXCHANGE}, {"--putcall", LTR_RG_PUTCALL},
        {"--commodity", LTR_RG_COMMODITY1},
        {"--expiration", LTR_RG_EXPIRY1}, {"--strike", LTR_RG_STRIKE},
        {"--exercise", LTR_RG_EXERCISE}, {"--long", LTR_RG_LONG},
        {"--short", LTR_RG_SHORT}, {"--commodity2", LTR_RG_COMMODITY2},
        {"--expiration2", LTR_RG_EXPIRY2}, {"--rectype", LTR_RG_RECTYPE},
    };
    uint64_t rec = 0;
    uint8_t buf[LTR_REC_BYTES];
    fde_worker *w;

    if (opt_u64(argc, argv, "--id", &rec) != 1) {
        fprintf(stderr, "put: ltr80 requires --id\n");
        return 1;
    }
    w = open_worker();
    if (w == NULL) {
        fprintf(stderr, "put: worker init failed\n");
        return 1;
    }
    if (ltr_read_record(w, s, img, rec, buf) != 0 ||
        ltr_record_empty(buf)) {
        ltr_new_record(buf);
    }
    for (size_t i = 0; i < sizeof(ltr_flags) / sizeof(ltr_flags[0]); ++i) {
        const char *v = opt_str(argc, argv, ltr_flags[i].flag);
        if (v != NULL) {
            ltr_set_field(buf, ltr_flags[i].region, v);
        }
    }
    if (ltr_write_record(w, s, img, rec, buf) != 0) {
        fprintf(stderr, "put: write failed\n");
        fde_worker_free(w);
        return 1;
    }
    fde_worker_free(w);
    printf("wrote record %llu\n", (unsigned long long)rec);
    return 0;
}

static int cmd_put(const char *img, fde_scheme s, int argc, char **argv) {
    uint64_t rec = 0;
    int have_id;
    db_record r;
    fde_worker *w;
    const char *key = opt_str(argc, argv, "--key");
    const char *user = opt_str(argc, argv, "--user");
    const char *role = opt_str(argc, argv, "--role");
    const char *bal = opt_str(argc, argv, "--balance");
    const char *ctry = opt_str(argc, argv, "--country");
    const char *note = opt_str(argc, argv, "--note");
    char idbuf[32];

    if (use_ltr) {
        return cmd_put_ltr(img, s, argc, argv);
    }
    have_id = opt_u64(argc, argv, "--id", &rec);
    if (have_id < 0) {
        fprintf(stderr, "put: bad --id\n");
        return 1;
    }
    w = open_worker();
    if (w == NULL) {
        fprintf(stderr, "put: worker init failed\n");
        return 1;
    }
    if (!have_id && db_first_free(w, s, img, &rec) != 0) {
        fprintf(stderr, "put: no free slot\n");
        fde_worker_free(w);
        return 1;
    }
    /* Merge onto the existing slot contents. */
    memset(&r, 0, sizeof(r));
    db_get(w, s, img, rec, &r, NULL);
    if (key != NULL) {
        db_str_field(r.id, key);
    } else {
        db_field_string(r.id, idbuf);
        if (idbuf[0] == 0) {
            snprintf(idbuf, sizeof(idbuf), "u%04llu",
                     (unsigned long long)rec);
            db_str_field(r.id, idbuf);
        }
    }
    if (user != NULL) db_str_field(r.user, user);
    if (role != NULL) db_str_field(r.role, role);
    if (bal != NULL) db_str_field(r.balance, bal);
    if (ctry != NULL) db_str_field(r.country, ctry);
    if (note != NULL) db_str_field(r.note, note);
    if (db_put(w, s, img, rec, &r) != 0) {
        fprintf(stderr, "put: write failed\n");
        fde_worker_free(w);
        return 1;
    }
    fde_worker_free(w);
    printf("wrote record %llu\n", (unsigned long long)rec);
    return 0;
}

static int cmd_list(const char *img, fde_scheme s) {
    fde_worker *w = open_worker();
    int rc;
    if (w == NULL) {
        fprintf(stderr, "list: worker init failed\n");
        return 1;
    }
    rc = use_ltr ? ltr_list(w, s, img, stdout)
                 : db_list(w, s, img, stdout);
    fde_worker_free(w);
    return rc == 0 ? 0 : 1;
}

static int cmd_verify(const char *img, fde_scheme s) {
    fde_worker *w = open_worker();
    int rc;
    if (w == NULL) {
        fprintf(stderr, "verify: worker init failed\n");
        return 1;
    }
    rc = use_ltr ? ltr_verify(w, s, img, stdout)
                 : db_verify(w, s, img, stdout);
    fde_worker_free(w);
    if (rc < 0) {
        fprintf(stderr, "verify: failed\n");
        return 1;
    }
    return rc == 0 ? 0 : 2;
}

int main(int argc, char **argv) {
    const char *cmd;
    const char *img;
    fde_scheme scheme;

    if (argc < 3) {
        usage();
        return 1;
    }
    cmd = argv[1];
    img = argv[2];

    if (strcmp(cmd, "snap") == 0) {
        if (argc < 4 || raw_copy(img, argv[3]) != 0) {
            fprintf(stderr, "snap: copy failed\n");
            return 1;
        }
        return 0;
    }

    if (scheme_from_name(opt_str(argc, argv, "--scheme"), &scheme) != 0) {
        fprintf(stderr, "%s: missing or unknown --scheme\n", cmd);
        usage();
        return 1;
    }
    {
        const char *fmt = opt_str(argc, argv, "--fmt");
        if (fmt == NULL || strcmp(fmt, "rec8") == 0) {
            use_ltr = 0;
        } else if (strcmp(fmt, "ltr80") == 0) {
            use_ltr = 1;
        } else {
            fprintf(stderr, "unknown --fmt '%s' (rec8|ltr80)\n", fmt);
            return 1;
        }
    }

    if (strcmp(cmd, "create") == 0) return cmd_create(img, scheme, argc, argv);
    if (strcmp(cmd, "seed") == 0)   return cmd_seed(img, scheme);
    if (strcmp(cmd, "get") == 0)    return cmd_get(img, scheme, argc, argv);
    if (strcmp(cmd, "put") == 0)    return cmd_put(img, scheme, argc, argv);
    if (strcmp(cmd, "list") == 0)   return cmd_list(img, scheme);
    if (strcmp(cmd, "verify") == 0) return cmd_verify(img, scheme);

    usage();
    return 1;
}
