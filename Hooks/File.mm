// ============================================================================
//  File.mm — C file APIs used by iSS FileChecker:
//    stat / fopen / access  -> hide iSS's suspicious paths (Paths.mm)
//    statfs / statvfs / getfsstat -> report "/" as read-only
// ============================================================================

#import "File.h"
#import "Paths.h"
#import "Rebind.h"
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/statvfs.h>

namespace File {

static int   (*orig_stat)(const char *, struct stat *);
static FILE *(*orig_fopen)(const char *, const char *);
static int   (*orig_access)(const char *, int);
static int   (*orig_statfs)(const char *, struct statfs *);
static int   (*orig_statvfs)(const char *, struct statvfs *);
static int   (*orig_getfsstat)(struct statfs *, int, int);

static int hooked_stat(const char *path, struct stat *buf) {
    if (Paths::isJailbreak(path)) { errno = ENOENT; return -1; }
    return orig_stat(path, buf);
}

static FILE *hooked_fopen(const char *path, const char *mode) {
    if (Paths::isJailbreak(path)) { errno = ENOENT; return NULL; }
    return orig_fopen(path, mode);
}

static int hooked_access(const char *path, int mode) {
    if (Paths::isJailbreak(path)) { errno = ENOENT; return -1; }
    return orig_access(path, mode);
}

static int hooked_statfs(const char *path, struct statfs *buf) {
    int r = orig_statfs(path, buf);
    if (r == 0 && buf && path && strcmp(path, "/") == 0) buf->f_flags |= MNT_RDONLY;
    return r;
}

static int hooked_statvfs(const char *path, struct statvfs *buf) {
    int r = orig_statvfs(path, buf);
    if (r == 0 && buf && path && strcmp(path, "/") == 0) buf->f_flag |= ST_RDONLY;
    return r;
}

static int hooked_getfsstat(struct statfs *buf, int bufsize, int flags) {
    int r = orig_getfsstat(buf, bufsize, flags);
    if (r > 0 && buf) {
        int n = r < bufsize / (int)sizeof(struct statfs) ? r : bufsize / (int)sizeof(struct statfs);
        for (int i = 0; i < n; i++)
            if (strcmp(buf[i].f_mntonname, "/") == 0) buf[i].f_flags |= MNT_RDONLY;
    }
    return r;
}

void install() {
    struct rebinding rb[] = {
        {"stat",      (void *)hooked_stat,      (void **)&orig_stat},
        {"fopen",     (void *)hooked_fopen,     (void **)&orig_fopen},
        {"access",    (void *)hooked_access,    (void **)&orig_access},
        {"statfs",    (void *)hooked_statfs,    (void **)&orig_statfs},
        {"statvfs",   (void *)hooked_statvfs,   (void **)&orig_statvfs},
        {"getfsstat", (void *)hooked_getfsstat, (void **)&orig_getfsstat},
    };
    Rebind::app(rb, sizeof(rb) / sizeof(rb[0]));
}

} // namespace File
