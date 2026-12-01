#include "db.h"

#include <string.h>

const uint8_t db_rec_magic[DB_BLOCK_BYTES] = {
    '#','Y','D','S','P','-','R','E','C','-','M','A','G','I','C','!'
};
const uint8_t db_rec_tail[DB_BLOCK_BYTES] = {
    '#','Y','D','S','P','-','R','E','C','-','T','A','I','L','!','!'
};
const uint8_t db_sect_end[DB_BLOCK_BYTES] = {
    '#','Y','D','S','P','-','S','E','C','T','O','R','-','E','N','D'
};

static const char *const field_names[DB_FIELD_COUNT] = {
    "magic", "id", "user", "role", "balance", "country", "note", "tail"
};

const char *db_field_name(int field) {
    return (field >= 0 && field < DB_FIELD_COUNT) ? field_names[field] : "?";
}

int db_field_from_name(const char *name) {
    if (name == NULL) {
        return -1;
    }
    for (int i = 0; i < DB_FIELD_COUNT; ++i) {
        if (strcmp(name, field_names[i]) == 0) {
            return i;
        }
    }
    return -1;
}

void db_str_field(uint8_t out[DB_BLOCK_BYTES], const char *value) {
    size_t n;
    memset(out, 0, DB_BLOCK_BYTES);
    if (value == NULL) {
        return;
    }
    n = strlen(value);
    if (n > DB_BLOCK_BYTES) {
        n = DB_BLOCK_BYTES;
    }
    memcpy(out, value, n);
}

void db_field_string(const uint8_t field[DB_BLOCK_BYTES],
                     char out[DB_BLOCK_BYTES + 1]) {
    int last = -1;
    for (int i = 0; i < (int)DB_BLOCK_BYTES; ++i) {
        int printable = field[i] >= 0x20 && field[i] < 0x7f;
        out[i] = printable ? (char)field[i] : '.';
        if (field[i] != 0) {
            last = i;
        }
    }
    out[last + 1] = 0;
}

void db_record_pack(const db_record *rec, uint8_t out[DB_REC_BYTES]) {
    memcpy(out + DB_F_MAGIC * DB_BLOCK_BYTES, db_rec_magic, DB_BLOCK_BYTES);
    memcpy(out + DB_F_ID * DB_BLOCK_BYTES, rec->id, DB_BLOCK_BYTES);
    memcpy(out + DB_F_USER * DB_BLOCK_BYTES, rec->user, DB_BLOCK_BYTES);
    memcpy(out + DB_F_ROLE * DB_BLOCK_BYTES, rec->role, DB_BLOCK_BYTES);
    memcpy(out + DB_F_BALANCE * DB_BLOCK_BYTES, rec->balance, DB_BLOCK_BYTES);
    memcpy(out + DB_F_COUNTRY * DB_BLOCK_BYTES, rec->country, DB_BLOCK_BYTES);
    memcpy(out + DB_F_NOTE * DB_BLOCK_BYTES, rec->note, DB_BLOCK_BYTES);
    memcpy(out + DB_F_TAIL * DB_BLOCK_BYTES, db_rec_tail, DB_BLOCK_BYTES);
}

void db_record_unpack(const uint8_t buf[DB_REC_BYTES], db_record *rec) {
    memcpy(rec->id, buf + DB_F_ID * DB_BLOCK_BYTES, DB_BLOCK_BYTES);
    memcpy(rec->user, buf + DB_F_USER * DB_BLOCK_BYTES, DB_BLOCK_BYTES);
    memcpy(rec->role, buf + DB_F_ROLE * DB_BLOCK_BYTES, DB_BLOCK_BYTES);
    memcpy(rec->balance, buf + DB_F_BALANCE * DB_BLOCK_BYTES, DB_BLOCK_BYTES);
    memcpy(rec->country, buf + DB_F_COUNTRY * DB_BLOCK_BYTES, DB_BLOCK_BYTES);
    memcpy(rec->note, buf + DB_F_NOTE * DB_BLOCK_BYTES, DB_BLOCK_BYTES);
}

int db_check_record(const uint8_t buf[DB_REC_BYTES]) {
    int flags = 0;
    if (memcmp(buf + DB_F_MAGIC * DB_BLOCK_BYTES, db_rec_magic,
               DB_BLOCK_BYTES) == 0) {
        flags |= DB_CANARY_MAGIC_OK;
    }
    if (memcmp(buf + DB_F_TAIL * DB_BLOCK_BYTES, db_rec_tail,
               DB_BLOCK_BYTES) == 0) {
        flags |= DB_CANARY_TAIL_OK;
    }
    return flags;
}

int db_record_empty(const uint8_t buf[DB_REC_BYTES]) {
    uint8_t acc = 0;
    for (size_t i = 0; i < DB_REC_BYTES; ++i) {
        acc |= buf[i];
    }
    return acc == 0;
}

void db_trailer_write(uint8_t out[DB_REC_BYTES]) {
    for (size_t i = 0; i < DB_REC_BLOCKS; ++i) {
        memcpy(out + i * DB_BLOCK_BYTES, db_sect_end, DB_BLOCK_BYTES);
    }
}

int db_check_trailer(const uint8_t buf[DB_REC_BYTES]) {
    for (size_t i = 0; i < DB_REC_BLOCKS; ++i) {
        if (memcmp(buf + i * DB_BLOCK_BYTES, db_sect_end, DB_BLOCK_BYTES) != 0) {
            return 0;
        }
    }
    return 1;
}
