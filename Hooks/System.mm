// ============================================================================
//  System.mm — System info / environment / debug / fork hooks
//  Bypasses iSS DebuggerChecker (sysctl P_TRACED, ttys, fork()) and DYLD env.
// ============================================================================

#import "System.h"
#import <Foundation/Foundation.h>
#include <sys/utsname.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <stdio.h>
#include <limits.h>
#import "../fishhook.h"

extern "C" char ***_NSGetEnviron(void);

namespace System {

static int    (*orig_uname)(struct utsname *);
static int    (*orig_getxattr)(const char *, const char *, void *, size_t, u_int32_t);
static int    (*orig_isatty)(int);
static pid_t  (*orig_fork)(void);

static int hooked_uname(struct utsname *uts) {
    int result = orig_uname(uts);
    if (result == 0) {
        strncpy(uts->version, "Darwin Kernel Version 23.5.0...", sizeof(uts->version) - 1);
        strncpy(uts->release, "23.5.0", sizeof(uts->release) - 1);
        strncpy(uts->sysname, "Darwin", sizeof(uts->sysname) - 1);
        memset(uts->version + strlen(uts->version), 0, sizeof(uts->version) - strlen(uts->version));
    }
    return result;
}

static int hooked_getxattr(const char *path, const char *name, void *value, size_t size, u_int32_t pos) {
    if (strcmp(name, "com.apple.rootless") == 0) return -1;
    return orig_getxattr(path, name, value, size, pos);
}

static int hooked_isatty(int fd) {
    char path[PATH_MAX];
    if (fcntl(fd, F_GETPATH, path) != -1) {
        const char *dangerous[] = {"/dev/ttys", "/var/jb", "com.apple.dyld_debug"};
        for (size_t i = 0; i < sizeof(dangerous) / sizeof(dangerous[0]); i++) {
            if (strstr(path, dangerous[i])) return 0;
        }
    }
    if (fd == STDIN_FILENO || fd == STDOUT_FILENO || fd == STDERR_FILENO) return 0;
    return orig_isatty(fd);
}

// iSS JailbreakChecker calls fork() — on stock iOS fork returns -1,
// on jailbroken it succeeds. We make it always fail.
static pid_t hooked_fork(void) {
    NSLog(@"[iSSBypass] Blocked fork()");
    errno = EAGAIN;
    return -1;
}

static void hookEnviron() {
    char ***env = _NSGetEnviron();
    static char *disguise = strdup("DISGUISE_ENV=1");
    for (int i = 0; (*env)[i] != NULL; i++) {
        if (strstr((*env)[i], "DYLD_") || strstr((*env)[i], "DOPAMINE") || strstr((*env)[i], "TROLLSTORE"))
            (*env)[i] = disguise;
    }
}

void install() {
    hookEnviron();

    struct rebinding rb[] = {
        {"uname",    (void *)hooked_uname,    (void **)&orig_uname},
        {"getxattr", (void *)hooked_getxattr, (void **)&orig_getxattr},
        {"isatty",   (void *)hooked_isatty,   (void **)&orig_isatty},
        {"fork",     (void *)hooked_fork,     (void **)&orig_fork},
    };
    rebind_symbols(rb, sizeof(rb) / sizeof(rb[0]));
}

} // namespace System
