/*
 * Host unit tests for the journal record format, recovery, rotation and write-failure
 * handling (Stage 6 #7, D-048). The Python sloplog integration suite runs this binary
 * before starting sloplogd.
 */

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "journal.h"

static int failures;

static void check(int condition, const char *what)
{
    if (condition) {
        (void)printf("journal-test: PASS: %s\n", what);
    } else {
        failures++;
        (void)printf("journal-test: FAIL: %s\n", what);
    }
}

static int make_path(char *buffer, size_t capacity, const char *dir,
                     const char *name)
{
    int n = snprintf(buffer, capacity, "%s/%s", dir, name);

    return n > 0 && (size_t)n < capacity ? 0 : -1;
}

static void remove_file(const char *dir, const char *name)
{
    char path[JOURNAL_PATH_MAX];

    if (make_path(path, sizeof path, dir, name) == 0)
        (void)unlink(path);
}

static void clean_store(const char *dir)
{
    remove_file(dir, "journal.log");
    remove_file(dir, "journal.log.1");
    remove_file(dir, "journal.log.2");
    remove_file(dir, "journal.log.3");
}

static void fill_record(struct journal_record *record, unsigned long long seq,
                        const char *service, const char *ident, const char *data)
{
    memset(record, 0, sizeof *record);
    record->seq = seq;
    record->timestamp_ns = 1234567890123456789ULL;
    record->pid = 4242;
    record->uid = 1000;
    record->gid = 1000;
    record->origin = JOURNAL_ORIGIN_DEVLOG;
    record->stream = JOURNAL_STREAM_ERR;
    (void)snprintf(record->service, sizeof record->service, "%s", service);
    (void)snprintf(record->ident, sizeof record->ident, "%s", ident);
    while (record->len < JOURNAL_DATA_MAX && data[record->len] != '\0') {
        record->data[record->len] = data[record->len];
        record->len++;
    }
}

struct walk_state {
    unsigned int count;
    unsigned long long first_seq;
    unsigned long long last_seq;
    unsigned long long total_bytes;
};

static int walk_count(const struct journal_record *record, void *context)
{
    struct walk_state *state = context;

    if (state->count == 0)
        state->first_seq = record->seq;
    state->last_seq = record->seq;
    state->count++;
    state->total_bytes += record->len;
    return 0;
}

static unsigned int walk_records(const struct journal_store *store,
                                 const char *service, struct walk_state *state)
{
    memset(state, 0, sizeof *state);
    if (journal_walk(store, 0, service, NULL, walk_count, state) != 0)
        return 0;
    return state->count;
}

/* Append without a sync, as sloplogd does within one round. */
static void append_text(struct journal_store *store, const char *service,
                        const char *text)
{
    struct journal_record record;

    fill_record(&record, 0, service, "", text);
    record.origin = JOURNAL_ORIGIN_MANAGED;
    record.stream = JOURNAL_STREAM_OUT;
    record.uid = 0;
    record.gid = 0;
    if (journal_append(store, &record) != 0)
        (void)printf("journal-test: append failed: errno %d\n", errno);
}

static void add_text(struct journal_store *store, const char *service,
                     const char *text)
{
    append_text(store, service, text);
    if (journal_sync(store) != 0)
        (void)printf("journal-test: sync failed: errno %d\n", errno);
}

static void test_format(void)
{
    static const char vector[] = "123456789";
    struct journal_record input;
    struct journal_record output;
    unsigned char buffer[JOURNAL_RECORD_MAX];
    size_t length = 0;
    size_t used = 0;

    check(journal_crc32c(vector, sizeof vector - 1) == 0xe3069283U,
          "CRC32C matches the Castagnoli check vector");
    fill_record(&input, 77, "alpha", "sender", "payload");
    check(journal_encode(&input, buffer, sizeof buffer, &length) == 0,
          "encode a record");
    check(length == JOURNAL_HEADER_SIZE + 5 + 6 + 7,
          "encoded length counts every field");
    check(memcmp(buffer, "SLOPJNL1", 8) == 0, "record starts with the magic");
    check(journal_decode(buffer, length, &output, &used) == 0 &&
              used == length,
          "decode a complete record");
    check(output.seq == 77 && output.pid == 4242 && output.uid == 1000 &&
              output.gid == 1000 && output.origin == JOURNAL_ORIGIN_DEVLOG &&
              output.stream == JOURNAL_STREAM_ERR,
          "decoded fixed fields match");
    check(strcmp(output.service, "alpha") == 0 &&
              strcmp(output.ident, "sender") == 0 &&
              output.len == 7 && memcmp(output.data, "payload", 7) == 0,
          "decoded variable fields match");

    buffer[20] ^= 0x01;
    errno = 0;
    check(journal_decode(buffer, length, &output, &used) == -1 &&
              errno == EINVAL,
          "a changed payload byte fails the checksum");
    buffer[20] ^= 0x01;
    errno = 0;
    check(journal_decode(buffer, length - 1, &output, &used) == -1 &&
              errno == EINVAL,
          "a truncated record is rejected");
}

static void test_recovery(const char *dir)
{
    struct journal_store store;
    struct walk_state state;
    char path[JOURNAL_PATH_MAX];
    struct stat st;
    off_t valid_size;
    int fd;

    clean_store(dir);
    check(journal_open(&store, dir, 1024 * 1024, 4) == 0,
          "open a fresh journal");
    if (store.fd < 0)
        return;
    add_text(&store, "alpha", "one");
    add_text(&store, "beta", "two");
    add_text(&store, "alpha", "three");
    check(store.next_seq == 4, "sequence numbers start at one and advance");
    check(walk_records(&store, NULL, &state) == 3, "three records are readable");
    check(walk_records(&store, "alpha", &state) == 2,
          "service filtering keeps only managed alpha records");
    check(walk_records(&store, "missing", &state) == 0,
          "an unknown service matches nothing");
    journal_close(&store);

    if (make_path(path, sizeof path, dir, "journal.log") != 0)
        return;
    check(stat(path, &st) == 0 && (st.st_mode & 0777) == 0600,
          "the active journal file is mode 0600");
    valid_size = st.st_size;

    /* A truncated tail must be cut back, not treated as a record. */
    fd = open(path, O_WRONLY | O_APPEND | O_CLOEXEC);
    check(fd >= 0, "open the journal to append garbage");
    if (fd >= 0) {
        check(write(fd, "SLOPJNL1\x00\x00", 10) == 10,
              "append a truncated header");
        (void)close(fd);
    }
    check(journal_open(&store, dir, 1024 * 1024, 4) == 0,
          "reopen after a truncated tail");
    check(store.next_seq == 4, "truncated tail keeps the next sequence");
    check(walk_records(&store, NULL, &state) == 3,
          "truncated tail keeps the three good records");
    check(stat(path, &st) == 0 && st.st_size == valid_size,
          "the truncated tail was removed from the file");

    /* Damage the last payload byte: that record must be dropped with the tail. */
    add_text(&store, "alpha", "four");
    journal_close(&store);
    fd = open(path, O_RDWR | O_CLOEXEC);
    check(fd >= 0, "open the journal to corrupt the last record");
    if (fd >= 0) {
        unsigned char byte;
        off_t last = lseek(fd, 0, SEEK_END);

        check(last > 0 && lseek(fd, last - 1, SEEK_SET) == last - 1 &&
                  read(fd, &byte, 1) == 1,
              "read the last payload byte");
        byte ^= 0x80;
        check(lseek(fd, last - 1, SEEK_SET) == last - 1 &&
                  write(fd, &byte, 1) == 1,
              "corrupt the last payload byte");
        (void)close(fd);
    }
    check(journal_open(&store, dir, 1024 * 1024, 4) == 0,
          "reopen after a corrupt tail");
    check(store.next_seq == 4, "corrupt tail drops the damaged record");
    check(walk_records(&store, NULL, &state) == 3,
          "records before the corrupt tail survive");
    add_text(&store, "alpha", "five");
    check(store.next_seq == 5, "appending after recovery uses the next sequence");
    check(walk_records(&store, NULL, &state) == 4,
          "the journal is readable after recovery and append");
    journal_close(&store);

    /* The first record must still be a valid file record after a reopen. */
    check(journal_open(&store, dir, 1024 * 1024, 4) == 0,
          "reopen the recovered journal once more");
    check(walk_records(&store, NULL, &state) == 4,
          "all recovered records survive a second reopen");
    journal_close(&store);
}

static void test_rotation(const char *dir)
{
    struct journal_store store;
    struct walk_state state;
    char path[JOURNAL_PATH_MAX];
    struct stat st;
    unsigned int i;

    clean_store(dir);
    check(journal_open(&store, dir, 400, 3) == 0,
          "open a journal with a 400-byte limit and three files");
    if (store.fd < 0)
        return;
    for (i = 0; i < 8; i++) {
        char text[128];

        memset(text, 'x', sizeof text);
        text[sizeof text - 1] = '\0';
        add_text(&store, "rotate", text);
    }
    check(walk_records(&store, NULL, &state) == 6,
          "rotation keeps six records across three files");
    check(state.first_seq == 3 && state.last_seq == 8,
          "rotation drops the oldest records first");
    if (make_path(path, sizeof path, dir, "journal.log") == 0)
        check(stat(path, &st) == 0 && (st.st_mode & 0777) == 0600,
              "the rotated active file is mode 0600");
    if (make_path(path, sizeof path, dir, "journal.log.1") == 0)
        check(stat(path, &st) == 0, "journal.log.1 exists");
    if (make_path(path, sizeof path, dir, "journal.log.2") == 0)
        check(stat(path, &st) == 0, "journal.log.2 exists");
    if (make_path(path, sizeof path, dir, "journal.log.3") == 0) {
        errno = 0;
        check(stat(path, &st) != 0 && errno == ENOENT,
              "journal.log.3 is not kept");
    }
    journal_close(&store);

    check(journal_open(&store, dir, 400, 3) == 0, "reopen the rotated journal");
    check(walk_records(&store, NULL, &state) == 6,
          "rotated records survive a reopen in order");
    check(store.next_seq == 9, "rotation preserves the next sequence");
    journal_close(&store);
}

static void test_write_failure(const char *dir)
{
    struct journal_store store;
    struct walk_state state;
    char path[JOURNAL_PATH_MAX];
    struct stat before;
    struct stat after;

    clean_store(dir);
    check(journal_open(&store, dir, 1024 * 1024, 4) == 0,
          "open a journal for write-failure tests");
    if (store.fd < 0)
        return;
    add_text(&store, "fault", "one");
    if (make_path(path, sizeof path, dir, "journal.log") == 0)
        (void)stat(path, &before);
    journal_test_fail_next_write(ENOSPC);
    {
        struct journal_record record;

        fill_record(&record, 0, "fault", "", "two");
        record.origin = JOURNAL_ORIGIN_MANAGED;
        record.stream = JOURNAL_STREAM_OUT;
        errno = 0;
        check(journal_append(&store, &record) == -1 && errno == ENOSPC,
              "an injected ENOSPC write fails the append");
    }
    check(store.disk_drops == 1, "a failed write increments disk_drops");
    check(store.next_seq == 2, "a failed write keeps the sequence");
    if (make_path(path, sizeof path, dir, "journal.log") == 0) {
        (void)stat(path, &after);
        check(after.st_size == before.st_size,
              "a failed write is truncated back");
    }
    check(walk_records(&store, NULL, &state) == 1,
          "a failed write leaves the earlier record intact");

    journal_test_fail_next_fsync(EIO);
    {
        struct journal_record record;

        fill_record(&record, 0, "fault", "", "three");
        record.origin = JOURNAL_ORIGIN_MANAGED;
        record.stream = JOURNAL_STREAM_OUT;
        errno = 0;
        check(journal_append(&store, &record) == 0 &&
                  journal_sync(&store) == -1 && errno == EIO,
              "an injected fsync failure fails the sync");
    }
    check(store.disk_drops == 2, "a failed fsync increments disk_drops");
    add_text(&store, "fault", "four");
    check(store.next_seq == 4,
          "the journal recovers after write failures, without using a number twice");
    check(walk_records(&store, NULL, &state) == 2,
          "records written after a failure are readable");
    journal_close(&store);
}

static off_t file_size(const char *path)
{
    struct stat st;

    return stat(path, &st) == 0 ? st.st_size : -1;
}

static int write_file(const char *path, const char *data, size_t length)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    int status;

    if (fd < 0)
        return -1;
    status = length == 0 || write(fd, data, length) == (ssize_t)length ? 0 : -1;
    return close(fd) == 0 ? status : -1;
}

/* Several records share one fsync (sloplogd-001). */
/* The sync before a rotation can fail. If the next record then has room, nothing is rotated: the
 * records that were safe stay, in a journal of one file and in the oldest of several. */
static void test_room_after_failure(const char *dir, unsigned int files)
{
    struct journal_store store;
    struct walk_state state;
    char big[3971];
    unsigned long long last;

    memset(big, 'x', sizeof big - 1);
    big[sizeof big - 1] = '\0';
    clean_store(dir);
    check(journal_open(&store, dir, 8192, files) == 0, "open a journal for a failed sync before a rotation");
    if (store.fd < 0)
        return;
    if (files > 1) { /* the oldest file, which a rotation would remove */
        add_text(&store, "old", big);
        add_text(&store, "old", big);
    }
    add_text(&store, "test", big);
    append_text(&store, "test", big);
    journal_test_fail_next_fsync(EIO);
    append_text(&store, "test", "this one has room when the second one is gone, and needs it "
                "only as long as that is there; so it is long enough: 0123456789012345678901234567890123456789");
    last = store.next_seq - 1;
    check(store.disk_drops == 1, "only the record that was not synced is lost");
    check(journal_sync(&store) == 0, "sync after the failure");
    journal_close(&store);
    check(journal_open(&store, dir, 8192, files) == 0, "open that journal again");
    check(walk_records(&store, NULL, &state) == (files > 1 ? 4U : 2U) && state.first_seq == 1 &&
              state.last_seq == last,
          "what was safe before a failed sync stays when the next record has room");
    journal_close(&store);
}

static void test_batch(const char *dir)
{
    struct journal_store store;
    struct walk_state state;
    char path[JOURNAL_PATH_MAX];
    char bytes[1024];
    off_t end[4];
    off_t size;
    unsigned int whole;
    int good = 1;
    int fd;

    clean_store(dir);
    check(journal_open(&store, dir, 1024 * 1024, 4) == 0,
          "open a journal for the batch tests");
    if (store.fd < 0 || make_path(path, sizeof path, dir, "journal.log") != 0)
        return;
    add_text(&store, "batch", "safe");
    end[0] = file_size(path);
    append_text(&store, "batch", "two");
    append_text(&store, "batch", "three");
    append_text(&store, "batch", "four");
    journal_test_fail_next_fsync(EIO);
    errno = 0;
    check(journal_sync(&store) == -1 && errno == EIO,
          "one sync covers the whole batch");
    check(store.disk_drops == 3, "a failed sync counts every record of the batch");
    check(file_size(path) == end[0] && walk_records(&store, NULL, &state) == 1,
          "a failed sync keeps what was safe before the batch");
    check(journal_sync(&store) == 0 && store.disk_drops == 3,
          "a sync without new records does nothing");

    /* A power cut may leave any part of a batch that was not synced. */
    append_text(&store, "batch", "five");
    end[1] = file_size(path);
    append_text(&store, "batch", "six");
    end[2] = file_size(path);
    append_text(&store, "batch", "seven");
    end[3] = file_size(path);
    check(journal_sync(&store) == 0, "sync a batch of three records");
    journal_close(&store);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    check(fd >= 0 && end[3] <= (off_t)sizeof bytes &&
              read(fd, bytes, sizeof bytes) == (ssize_t)end[3],
          "read the journal with the batch");
    if (fd >= 0)
        (void)close(fd);
    for (size = end[3]; size >= end[0]; size--) {
        whole = 0;
        while (whole < 3 && end[whole + 1] <= size)
            whole++;
        if (write_file(path, bytes, (size_t)size) != 0 ||
            journal_open(&store, dir, 1024 * 1024, 4) != 0) {
            good = 0;
            break;
        }
        if (walk_records(&store, NULL, &state) != whole + 1 ||
            file_size(path) != end[whole])
            good = 0;
        journal_close(&store);
    }
    check(good, "a batch cut at any byte keeps every complete record");

    /* Rotation closes the file, so it syncs first. */
    clean_store(dir);
    check(journal_open(&store, dir, 400, 3) == 0,
          "open a small journal for a batch across a rotation");
    if (store.fd < 0)
        return;
    while (file_size(path) < 350)
        append_text(&store, "batch", "before the rotation");
    whole = (unsigned int)store.next_seq - 1;
    journal_test_fail_next_fsync(EIO);
    append_text(&store, "batch", "after the rotation, and long enough to need it");
    check(store.disk_drops == whole, "rotation syncs the records before it");
    check(journal_sync(&store) == 0 && walk_records(&store, NULL, &state) == 1 &&
              state.first_seq == whole + 1,
          "a failed sync at a rotation does not lose the next record");
    journal_close(&store);
    test_room_after_failure(dir, 1);
    test_room_after_failure(dir, 2);
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        (void)fprintf(stderr, "usage: journal-test DIR\n");
        return 2;
    }
    if (mkdir(argv[1], 0700) != 0 && errno != EEXIST) {
        (void)fprintf(stderr, "journal-test: cannot create %s: errno %d\n",
                      argv[1], errno);
        return 1;
    }
    test_format();
    test_recovery(argv[1]);
    test_rotation(argv[1]);
    test_write_failure(argv[1]);
    test_batch(argv[1]);
    if (failures != 0) {
        (void)printf("journal-test: FAIL (%d checks)\n", failures);
        return 1;
    }
    (void)printf("journal-test: PASS\n");
    return 0;
}
