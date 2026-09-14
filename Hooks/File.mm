// ============================================================================
//  File.mm — File-system C-level hooks
//  Bypasses iSS FileChecker (stat, fopen, access, openat, statvfs, statfs,
//  getfsstat, getattrlist, etc.) and dlopen-based library detection.
// ============================================================================

#import "File.h"
#import "Paths.h"
#import "DYLD.h"
#import <Foundation/Foundation.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <dirent.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/mount.h>
#include <sys/attr.h>
#include <dlfcn.h>
#include <os/lock.h>
#import "../fishhook.h"

namespace File {

static int       (*orig_stat)(const char *, struct stat *);
static FILE *    (*orig_fopen)(const char *, const char *);
static int       (*orig_access)(const char *, int);
static int       (*orig_openat)(int, const char *, int, mode_t);
static int       (*orig_fstatat)(int, const char *, struct stat *, int);
static ssize_t   (*orig_readlink)(const char *, char *, size_t);
static int       (*orig_open)(const char *, int, ...);
static int       (*orig_lstat)(const char *, struct stat *);
static void *    (*orig_dlopen)(const char *, int);
static DIR *     (*orig_opendir)(const char *);
static int       (*orig_fcntl)(int, int, ...);
static int       (*orig_fstat)(int, struct stat *);
static int       (*orig_fstat64)(int, struct stat *);
static int       (*orig_faccessat)(int, const char *, int, int);
static struct dirent *(*orig_readdir)(DIR *);
static int       (*orig_statfs)(const char *, struct statfs *);
static int       (*orig_statvfs)(const char *, struct statvfs *);
static int       (*orig_getfsstat)(struct statfs *, int, int);
static int       (*orig_unlink)(const char *);
static int       (*orig_unlinkat)(int, const char *, int);
static int       (*orig_getattrlist)(const char *, struct attrlist *, void *, size_t, unsigned int);
static int       (*orig_getattrlistbulk)(int, struct attrlist *, void *, size_t, uint64_t);
static ssize_t   (*orig_pread)(int, void *, size_t, off_t);
static ssize_t   (*orig_read)(int, void *, size_t);

static os_unfair_lock open_lock = OS_UNFAIR_LOCK_INIT;

static bool isRestrictedWriteProbe(const char *path, int flags) {
    if (!path || !(flags & O_CREAT) || path[0] != '/') return false;
    NSString *nsPath = [NSString stringWithUTF8String:path];
    NSString *parent = [nsPath stringByDeletingLastPathComponent];
    return [parent isEqualToString:@"/"] || [parent isEqualToString:@"/root"] ||
           [parent isEqualToString:@"/private"] || [parent isEqualToString:@"/jb"];
}

static int hooked_stat(const char *path, struct stat *buf) {
    if (!path) return -1;
    NSString *nsPath = [NSString stringWithUTF8String:path ?: ""];
    if ([Paths::suspicious containsObject:nsPath] || Paths::isJailbreak(path)) {
        errno = ENOENT;
        return -1;
    }
    return orig_stat(path, buf);
}

static FILE *hooked_fopen(const char *path, const char *mode) {
    if (!path) { errno = EINVAL; return NULL; }
    NSString *nsPath = [NSString stringWithUTF8String:path];
    if ([Paths::suspicious containsObject:nsPath] || Paths::isJailbreak(path)) {
        errno = ENOENT;
        return NULL;
    }
    return orig_fopen(path, mode);
}

static int hooked_access(const char *path, int mode) {
    if (!path) return -1;
    NSString *nsPath = [NSString stringWithUTF8String:path ?: ""];
    if ([Paths::suspicious containsObject:nsPath] || Paths::isJailbreak(path)) {
        errno = ENOENT;
        return -1;
    }
    return orig_access(path, mode);
}

static int hooked_openat(int fd, const char *path, int flags, mode_t mode) {
    if (!path) return -1;
    NSString *nsPath = [NSString stringWithUTF8String:path ?: ""];
    if ([Paths::suspicious containsObject:nsPath] || Paths::isJailbreak(path) ||
        isRestrictedWriteProbe(path, flags)) { errno = ENOENT; return -1; }
    return orig_openat(fd, path, flags, mode);
}

static int hooked_fstatat(int fd, const char *path, struct stat *buf, int flags) {
    if (!path) return -1;
    NSString *nsPath = [NSString stringWithUTF8String:path ?: ""];
    if ([Paths::suspicious containsObject:nsPath] || Paths::isJailbreak(path)) {
        errno = ENOENT;
        return -1;
    }
    return orig_fstatat(fd, path, buf, flags);
}

static ssize_t hooked_readlink(const char *path, char *buf, size_t size) {
    if (!path) return -1;
    NSString *nsPath = [NSString stringWithUTF8String:path ?: ""];
    if ([Paths::suspicious containsObject:nsPath] || Paths::isJailbreak(path)) { errno = ENOENT; return -1; }
    return orig_readlink(path, buf, size);
}

static int hooked_open(const char *pathname, int flags, ...) {
    os_unfair_lock_lock(&open_lock);
    if (!pathname || Paths::isJailbreak(pathname) || isRestrictedWriteProbe(pathname, flags)) {
        errno = ENOENT;
        os_unfair_lock_unlock(&open_lock);
        return -1;
    }
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list args; va_start(args, flags);
        mode = (mode_t)va_arg(args, int);
        va_end(args);
    }
    int result = orig_open(pathname, flags, mode);
    os_unfair_lock_unlock(&open_lock);
    return result;
}

static int hooked_lstat(const char *path, struct stat *buf) {
    if (!path) return -1;
    NSString *nsPath = [NSString stringWithUTF8String:path ?: ""];
    if ([Paths::suspicious containsObject:nsPath] || Paths::isJailbreak(path)) {
        errno = ENOENT; return -1;
    }
    return orig_lstat(path, buf);
}

// Bypasses iSS dlopen-based library detection
static void *hooked_dlopen(const char *path, int mode) {
    if (path && DYLD::isSuspicious(path)) {
        NSLog(@"[iSSBypass] Blocked dlopen: %s", path);
        return NULL;
    }
    return orig_dlopen(path, mode);
}

static DIR *hooked_opendir(const char *name) {
    NSString *nsPath = [NSString stringWithUTF8String:name];
    if ([Paths::suspicious containsObject:nsPath] || Paths::isJailbreak(name)) {
        errno = ENOENT; return NULL;
    }
    return orig_opendir(name);
}

static int hooked_fcntl(int fd, int cmd, ...) {
    va_list args; va_start(args, cmd);
    void *arg = va_arg(args, void *); va_end(args);
    int result = orig_fcntl(fd, cmd, arg);
    if (cmd == F_GETPATH && result == 0) {
        char *path = static_cast<char *>(arg);
        const char *jb[] = {"/var/jb", "/jb", "/private/var/jb"};
        for (auto p : jb) {
            if (strstr(path, p)) {
                memset(path, 0, strlen(p));
                errno = ENOENT; return -1;
            }
        }
    }
    return result;
}

static int hooked_fstat(int fd, struct stat *buf) {
    int result = orig_fstat(fd, buf);
    if (result == 0) {
        char path[PATH_MAX];
        if (fcntl(fd, F_GETPATH, path) != -1) {
            if (strstr(path, "/jb") || strstr(path, "Dopamine"))
                memset(buf, 0, sizeof(struct stat));
        }
    }
    return result;
}

static int hooked_fstat64(int fd, struct stat *buf) {
    int result = orig_fstat64(fd, buf);
    if (result == 0) {
        char path[PATH_MAX];
        if (fcntl(fd, F_GETPATH, path) != -1) {
            if (strstr(path, "/jb") || strstr(path, "Dopamine"))
                memset(buf, 0, sizeof(struct stat));
        }
    }
    return result;
}

static int hooked_faccessat(int fd, const char *path, int mode, int flags) {
    if (!path) return -1;
    NSString *nsPath = [NSString stringWithUTF8String:path ?: ""];
    if ([Paths::suspicious containsObject:nsPath] || Paths::isJailbreak(path)) {
        errno = ENOENT; return -1;
    }
    return orig_faccessat(fd, path, mode, flags);
}

static struct dirent *hooked_readdir(DIR *dirp) {
    static const char *hidden[] = {
        "libhooker", "ellekit", "substrate", "MobileSubstrate",
        "TweakInject", "Dopamine", "jb-", ".jb_", ".jbroot-",
        "RootHide", "palera1n"
    };
    struct dirent *entry;
    while ((entry = orig_readdir(dirp)) != NULL) {
        bool blocked = false;
        for (size_t i = 0; i < sizeof(hidden) / sizeof(hidden[0]); i++) {
            if (strstr(entry->d_name, hidden[i])) { blocked = true; break; }
        }
        if (!blocked) {
            NSString *name = [NSString stringWithUTF8String:entry->d_name];
            blocked = [Paths::suspicious containsObject:name] || Paths::isJailbreak(entry->d_name);
        }
        if (!blocked) break;
    }
    return entry;
}

static int hooked_statfs(const char *path, struct statfs *buf) {
    if (!path) return -1;
    NSString *nsPath = [NSString stringWithUTF8String:path ?: ""];
    if ([Paths::suspicious containsObject:nsPath] || Paths::isJailbreak(path)) {
        errno = ENOENT; return -1;
    }
    int result = orig_statfs(path, buf);
    if (result == 0 && strcmp(path, "/") == 0) buf->f_flags |= MNT_RDONLY;
    return result;
}

static int hooked_statvfs(const char *path, struct statvfs *buf) {
    if (!path) return -1;
    NSString *nsPath = [NSString stringWithUTF8String:path ?: ""];
    if ([Paths::suspicious containsObject:nsPath] || Paths::isJailbreak(path)) {
        errno = ENOENT; return -1;
    }
    int result = orig_statvfs(path, buf);
    if (result == 0 && strcmp(path, "/") == 0) buf->f_flag |= ST_RDONLY;
    return result;
}

static int hooked_getfsstat(struct statfs *buf, int bufsize, int flags) {
    int result = orig_getfsstat(buf, bufsize, flags);
    if (result > 0 && buf) {
        int capacity = bufsize / (int)sizeof(struct statfs);
        int count = result < capacity ? result : capacity;
        for (int i = 0; i < count; i++) {
            if ((buf[i].f_flags & MNT_ROOTFS) || strcmp(buf[i].f_mntonname, "/") == 0)
                buf[i].f_flags |= MNT_RDONLY;
        }
    }
    return result;
}

static int hooked_unlink(const char *pathname) {
    NSString *nsPath = [NSString stringWithUTF8String:pathname];
    if ([Paths::suspicious containsObject:nsPath] || Paths::isJailbreak(pathname)) {
        errno = EPERM; return -1;
    }
    return orig_unlink(pathname);
}

static int hooked_unlinkat(int fd, const char *path, int flags) {
    NSString *nsPath = [NSString stringWithUTF8String:path];
    if ([Paths::suspicious containsObject:nsPath] || Paths::isJailbreak(path)) {
        errno = EPERM; return -1;
    }
    return orig_unlinkat(fd, path, flags);
}

static int hooked_getattrlist(const char *path, struct attrlist *al, void *buf, size_t bufSize, unsigned int opts) {
    if (!path || !al) { errno = EINVAL; return -1; }
    if (Paths::isJailbreak(path)) { errno = ENOENT; return -1; }
    int result = orig_getattrlist(path, al, buf, bufSize, opts);
    if (result == 0 && (al->commonattr & ATTR_CMN_NAME)) {
        char *namePtr = ((char *)buf) + sizeof(u_int32_t);
        NSString *fileName = [NSString stringWithUTF8String:namePtr];
        if ([Paths::suspicious containsObject:fileName])
            memset(namePtr, 0, strlen(namePtr));
    }
    return result;
}

static int hooked_getattrlistbulk(int dirfd, struct attrlist *al, void *buf, size_t bufSize, uint64_t flags) {
    int count = orig_getattrlistbulk(dirfd, al, buf, bufSize, flags);
    if (count > 0) {
        char *cur = (char *)buf;
        int filtered = 0;
        for (int i = 0; i < count; i++) {
            u_int32_t len = *(u_int32_t *)cur;
            char *name = cur + sizeof(u_int32_t);
            if (!Paths::isJailbreak(name)) {
                memmove((char *)buf + filtered * len, cur, len);
                filtered++;
            }
            cur += len;
        }
        return filtered;
    }
    return count;
}

static ssize_t hooked_pread(int fd, void *buf, size_t nbyte, off_t offset) {
    char path[PATH_MAX];
    if (fcntl(fd, F_GETPATH, path) != -1 && Paths::isJailbreak(path)) {
        errno = EPERM; return -1;
    }
    return orig_pread(fd, buf, nbyte, offset);
}

static ssize_t hooked_read(int fd, void *buf, size_t nbyte) {
    char path[PATH_MAX];
    if (fcntl(fd, F_GETPATH, path) != -1 && Paths::isJailbreak(path)) {
        errno = EPERM; return -1;
    }
    return orig_read(fd, buf, nbyte);
}

void install() {
    struct rebinding rb[] = {
        {"stat",            (void *)hooked_stat,            (void **)&orig_stat},
        {"fopen",           (void *)hooked_fopen,           (void **)&orig_fopen},
        {"access",          (void *)hooked_access,          (void **)&orig_access},
        {"openat",          (void *)hooked_openat,          (void **)&orig_openat},
        {"open",            (void *)hooked_open,            (void **)&orig_open},
        {"fstatat",         (void *)hooked_fstatat,         (void **)&orig_fstatat},
        {"readlink",        (void *)hooked_readlink,        (void **)&orig_readlink},
        {"lstat",           (void *)hooked_lstat,           (void **)&orig_lstat},
        {"fstat",           (void *)hooked_fstat,           (void **)&orig_fstat},
        {"fstat64",         (void *)hooked_fstat64,         (void **)&orig_fstat64},
        {"fcntl",           (void *)hooked_fcntl,           (void **)&orig_fcntl},
        {"opendir",         (void *)hooked_opendir,         (void **)&orig_opendir},
        {"readdir",         (void *)hooked_readdir,         (void **)&orig_readdir},
        {"statfs",          (void *)hooked_statfs,          (void **)&orig_statfs},
        {"statvfs",         (void *)hooked_statvfs,         (void **)&orig_statvfs},
        {"getfsstat",       (void *)hooked_getfsstat,       (void **)&orig_getfsstat},
        {"faccessat",       (void *)hooked_faccessat,       (void **)&orig_faccessat},
        {"unlink",          (void *)hooked_unlink,          (void **)&orig_unlink},
        {"unlinkat",        (void *)hooked_unlinkat,        (void **)&orig_unlinkat},
        {"getattrlist",     (void *)hooked_getattrlist,     (void **)&orig_getattrlist},
        {"getattrlistbulk", (void *)hooked_getattrlistbulk, (void **)&orig_getattrlistbulk},
        {"pread",           (void *)hooked_pread,           (void **)&orig_pread},
        {"read",            (void *)hooked_read,            (void **)&orig_read},
        {"dlopen",          (void *)hooked_dlopen,          (void **)&orig_dlopen},
    };
    rebind_symbols(rb, sizeof(rb) / sizeof(rb[0]));
}

} // namespace File
