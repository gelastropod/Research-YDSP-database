#include "engine.h"
#include "disk.h"
#include "raw.h"

#include <string.h>

int db_format(fde_worker *w, fde_scheme s, const char *path, uint64_t sectors) {
    uint8_t pt[DB_SECTOR_BYTES];
    memset(pt, 0, sizeof(pt));
    db_trailer_write(pt + DB_TRAILER_SLOT * DB_REC_BYTES);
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

int db_read_record(fde_worker *w, fde_scheme s, const char *path, uint64_t rec,
                   uint8_t out[DB_REC_BYTES]) {
    uint8_t pt[DB_SECTOR_BYTES];
    if (ydisk_read_sector(w, s, path, db_rec_sector(rec), pt) != 0) {
        return -1;
    }
    memcpy(out, pt + (size_t)db_rec_slot(rec) * DB_REC_BYTES, DB_REC_BYTES);
    return 0;
}

int db_write_record(fde_worker *w, fde_scheme s, const char *path, uint64_t rec,
                    const uint8_t in[DB_REC_BYTES]) {
    uint8_t pt[DB_SECTOR_BYTES];
    uint64_t sec = db_rec_sector(rec);
    if (ydisk_read_sector(w, s, path, sec, pt) != 0) {
        return -1;
    }
    memcpy(pt + (size_t)db_rec_slot(rec) * DB_REC_BYTES, in, DB_REC_BYTES);
    return ydisk_write_sector(w, s, path, sec, pt);
}

int db_get(fde_worker *w, fde_scheme s, const char *path, uint64_t rec,
           db_record *out, int *canaries) {
    uint8_t buf[DB_REC_BYTES];
    if (db_read_record(w, s, path, rec, buf) != 0) {
        return -1;
    }
    if (canaries != NULL) {
        *canaries = db_check_record(buf);
    }
    if (db_record_empty(buf)) {
        return 1;
    }
    if (out != NULL) {
        db_record_unpack(buf, out);
    }
    return 0;
}

int db_put(fde_worker *w, fde_scheme s, const char *path, uint64_t rec,
           const db_record *in_rec) {
    uint8_t buf[DB_REC_BYTES];
    db_record_pack(in_rec, buf);
    return db_write_record(w, s, path, rec, buf);
}

int db_first_free(fde_worker *w, fde_scheme s, const char *path,
                  uint64_t *rec) {
    uint64_t sectors;
    uint8_t pt[DB_SECTOR_BYTES];
    if (rec == NULL || raw_sector_count(path, &sectors) != 0) {
        return -1;
    }
    for (uint64_t sec = 0; sec < sectors; ++sec) {
        if (ydisk_read_sector(w, s, path, sec, pt) != 0) {
            return -1;
        }
        for (uint32_t slot = 0; slot < DB_DATA_SLOTS; ++slot) {
            if (db_record_empty(pt + slot * DB_REC_BYTES)) {
                *rec = sec * DB_DATA_SLOTS + slot;
                return 0;
            }
        }
    }
    return -1;
}

int db_verify(fde_worker *w, fde_scheme s, const char *path, FILE *out) {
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
        for (uint32_t slot = 0; slot < DB_DATA_SLOTS; ++slot) {
            const uint8_t *rec = pt + slot * DB_REC_BYTES;
            uint64_t recno = sec * DB_DATA_SLOTS + slot;
            int flags;
            if (db_record_empty(rec)) {
                continue;
            }
            flags = db_check_record(rec);
            if (flags != DB_CANARY_OK) {
                ++bad;
                fprintf(out,
                        "  rec %llu (sector %llu slot %u): %s%s\n",
                        (unsigned long long)recno,
                        (unsigned long long)sec, (unsigned)slot,
                        (flags & DB_CANARY_MAGIC_OK) ? "" : "bad magic ",
                        (flags & DB_CANARY_TAIL_OK) ? "" : "bad tail");
            }
        }
        if (!db_check_trailer(pt + DB_TRAILER_SLOT * DB_REC_BYTES)) {
            ++bad;
            fprintf(out, "  sector %llu: corrupt trailer\n",
                    (unsigned long long)sec);
        }
    }
    if (bad == 0) {
        fprintf(out, "verify: all canaries intact\n");
    } else {
        fprintf(out, "verify: %d corrupt slot(s)\n", bad);
    }
    return bad;
}

int db_list(fde_worker *w, fde_scheme s, const char *path, FILE *out) {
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
        for (uint32_t slot = 0; slot < DB_DATA_SLOTS; ++slot) {
            const uint8_t *buf = pt + slot * DB_REC_BYTES;
            db_record r;
            int flags;
            char id[17], user[17], role[17], bal[17], ctry[17];
            if (db_record_empty(buf)) {
                continue;
            }
            db_record_unpack(buf, &r);
            flags = db_check_record(buf);
            db_field_string(r.id, id);
            db_field_string(r.user, user);
            db_field_string(r.role, role);
            db_field_string(r.balance, bal);
            db_field_string(r.country, ctry);
            fprintf(out, "  rec %-4llu %-16s %-16s %-16s %-16s %-8s %s\n",
                    (unsigned long long)(sec * DB_DATA_SLOTS + slot),
                    id, user, role, bal, ctry,
                    flags == DB_CANARY_OK ? "" : "[CANARY CORRUPT]");
            ++shown;
        }
    }
    fprintf(out, "%llu record(s)\n", (unsigned long long)shown);
    return 0;
}

int db_seed(fde_worker *w, fde_scheme s, const char *path) {
    static const char *const countries[] = {"SG", "US", "DE", "FR"};
    static const char *const balances[] = {"100", "250", "100", "500",
                                           "100", "750"};
    static const uint64_t admins[] = {1, 17, 29, 41};
    static const uint64_t n_records = 50;
    uint64_t sectors;

    if (raw_sector_count(path, &sectors) != 0 || sectors < 2) {
        return -1;
    }
    if (n_records > db_capacity(sectors)) {
        return -1;
    }
    for (uint64_t i = 0; i < n_records; ++i) {
        db_record r;
        char id[32];
        int is_admin = 0;
        memset(&r, 0, sizeof(r));
        snprintf(id, sizeof(id), "u%04llu", (unsigned long long)i);
        db_str_field(r.id, id);
        for (size_t k = 0; k < sizeof(admins) / sizeof(admins[0]); ++k) {
            if (admins[k] == i) {
                is_admin = 1;
            }
        }
        if (i == 0) {
            db_str_field(r.user, "mallory");
            db_str_field(r.role, "user");
            db_str_field(r.balance, "100");
            db_str_field(r.country, "SG");
            db_str_field(r.note, "attacker");
        } else if (i == 1) {
            db_str_field(r.user, "victim");
            db_str_field(r.role, "admin");
            db_str_field(r.balance, "9000");
            db_str_field(r.country, "US");
            db_str_field(r.note, "target");
        } else {
            char user[32];
            snprintf(user, sizeof(user), "user%03llu",
                     (unsigned long long)i);
            db_str_field(r.user, user);
            db_str_field(r.role, is_admin ? "admin" : "user");
            db_str_field(r.balance,
                         balances[i % (sizeof(balances) / sizeof(balances[0]))]);
            db_str_field(r.country,
                         countries[i % (sizeof(countries) / sizeof(countries[0]))]);
            db_str_field(r.note, "member");
        }
        if (db_put(w, s, path, i, &r) != 0) {
            return -1;
        }
    }
    return 0;
}
