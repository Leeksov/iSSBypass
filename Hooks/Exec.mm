// ============================================================================
//  Exec.mm — Execution & runtime lookup hooks
//  Blocks shell-out to Cydia/apt/sshd, jailbreak-named popen, suspect syscalls,
//  and iSS RuntimeHookChecker dladdr-based detection.
// ============================================================================

#import "Exec.h"
#import "Paths.h"
#import "DYLD.h"
#import <Foundation/Foundation.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <dlfcn.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#import "../fishhook.h"

namespace Exec {

static int   (*orig_system)(const char *);
static FILE *(*orig_popen)(const char *, const char *);
static int   (*orig_syscall)(int, ...);
static int   (*orig_dladdr)(const void *, Dl_info *);

static int hooked_system(const char *cmd) {
    if (cmd) {
        NSString *nsCmd = [NSString stringWithUTF8String:cmd];
        if ([nsCmd containsString:@"Cydia"] || [nsCmd containsString:@"apt-get"] ||
            [nsCmd containsString:@"/Applications/"] || [nsCmd containsString:@"sshd"])
            return -1;
    }
    return orig_system(cmd);
}

static FILE *hooked_popen(const char *cmd, const char *mode) {
    if (cmd) {
        NSString *nsCmd = [NSString stringWithUTF8String:cmd];
        if ([nsCmd containsString:@"jailbreak"] || [nsCmd containsString:@"Dopamine"])
            return NULL;
    }
    return orig_popen(cmd, mode);
}

static int hooked_syscall(int number, ...) {
    va_list args; va_start(args, number);
    const char *path = NULL;

    switch (number) {
        case SYS_open:
            path = va_arg(args, const char *);
            if (Paths::isJailbreak(path)) { va_end(args); errno = ENOENT; return -1; }
            break;
        case SYS_openat:
            va_arg(args, int);
            path = va_arg(args, const char *);
            if (Paths::isJailbreak(path)) { va_end(args); errno = ENOENT; return -1; }
            break;
        case SYS_stat: case SYS_lstat:
            path = va_arg(args, const char *);
            if (Paths::isJailbreak(path)) { va_end(args); errno = ENOENT; return -1; }
            break;
    }
    va_end(args);

    va_start(args, number);
    int ret = 0;
    switch (number) {
        case SYS_open: {
            const char *p = va_arg(args, const char *);
            int f = va_arg(args, int); mode_t m = (mode_t)va_arg(args, int);
            ret = orig_syscall(number, p, f, m); break;
        }
        case SYS_openat: {
            int fd = va_arg(args, int); const char *p = va_arg(args, const char *);
            int f = va_arg(args, int); mode_t m = (mode_t)va_arg(args, int);
            ret = orig_syscall(number, fd, p, f, m); break;
        }
        case SYS_stat: {
            const char *p = va_arg(args, const char *);
            struct stat *b = va_arg(args, struct stat *);
            ret = orig_syscall(number, p, b); break;
        }
        default: ret = orig_syscall(number, args);
    }
    va_end(args);
    return ret;
}

// Bypasses iSS RuntimeHookChecker (dladdr-based detection)
static int hooked_dladdr(const void *addr, Dl_info *info) {
    int result = orig_dladdr(addr, info);
    if (result != 0 && info && info->dli_fname) {
        if (DYLD::isSuspicious(info->dli_fname)) {
            memset(info, 0, sizeof(Dl_info));
            return 0;
        }
    }
    return result;
}

void install() {
    struct rebinding rb[] = {
        {"system",  (void *)hooked_system,  (void **)&orig_system},
        {"popen",   (void *)hooked_popen,   (void **)&orig_popen},
        {"syscall", (void *)hooked_syscall, (void **)&orig_syscall},
        {"dladdr",  (void *)hooked_dladdr,  (void **)&orig_dladdr},
    };
    rebind_symbols(rb, sizeof(rb) / sizeof(rb[0]));
}

} // namespace Exec
