// ============================================================================
//  Misc.mm — realpath / copyfile_state_get / objc_getClass
//  realpath/copyfile filter JB paths; objc_getClass blocks ShadowRuleset.
// ============================================================================

#import "Misc.h"
#import "Paths.h"
#import <Foundation/Foundation.h>
#include <stdlib.h>
#include <copyfile.h>
#include <fcntl.h>
#include <errno.h>
#include <string.h>
#include <objc/runtime.h>
#include <limits.h>
#import "../fishhook.h"

namespace Misc {

static char *(*orig_realpath)(const char *, char *);
static int   (*orig_copyfile_state_get)(copyfile_state_t, uint32_t, void *);
static Class (*orig_objc_getClass)(const char *);

static char *hooked_realpath(const char *path, char *resolved) {
    if (Paths::isJailbreak(path)) { errno = ENOENT; return NULL; }
    return orig_realpath(path, resolved);
}

static int hooked_copyfile_state_get(copyfile_state_t state, uint32_t flag, void *dst) {
    int result = orig_copyfile_state_get(state, flag, dst);
    if (result == 0 && flag == COPYFILE_STATE_SRC_FD) {
        int fd = *(int *)dst;
        char path[PATH_MAX];
        if (fcntl(fd, F_GETPATH, path) != -1 && Paths::isJailbreak(path)) return -1;
    }
    return result;
}

// Bypasses iSS objc_getClass("ShadowRuleset") check
static Class hooked_objc_getClass(const char *name) {
    if (strcmp(name, "ShadowRuleset") == 0) {
        NSLog(@"[iSSBypass] Blocked objc_getClass: ShadowRuleset");
        return NULL;
    }
    return orig_objc_getClass(name);
}

void install() {
    struct rebinding rb[] = {
        {"realpath",           (void *)hooked_realpath,           (void **)&orig_realpath},
        {"copyfile_state_get", (void *)hooked_copyfile_state_get, (void **)&orig_copyfile_state_get},
        {"objc_getClass",      (void *)hooked_objc_getClass,      (void **)&orig_objc_getClass},
    };
    rebind_symbols(rb, sizeof(rb) / sizeof(rb[0]));
}

} // namespace Misc
