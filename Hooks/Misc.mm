// ============================================================================
//  Misc.mm — iSS JailbreakChecker.checkSuspiciousObjCClasses (objc_getClass)
//  and checkFork (dlsym(RTLD_DEFAULT, "fork")).
// ============================================================================

#import "Misc.h"
#import "Rebind.h"
#include <string.h>
#include <errno.h>
#include <dlfcn.h>
#include <unistd.h>
#include <objc/runtime.h>

namespace Misc {

// checkSuspiciousObjCClasses: "ShadowRuleset" + the bypass-tool list
static const char *kClasses[] = {
    "ShadowRuleset", "UnSub", "Choicy", "Liberty", "FlyJB", "ABypass", "VnodeBypass", "HideJB",
};

static Class (*orig_objc_getClass)(const char *);
static void *(*orig_dlsym)(void *, const char *);

static Class hooked_objc_getClass(const char *name) {
    if (name)
        for (const char *c : kClasses) if (strcmp(name, c) == 0) return Nil;
    return orig_objc_getClass(name);
}

// checkFork resolves fork through dlsym; hand back a fork that fails like
// it does in a stock sandbox.
static pid_t fake_fork(void) { errno = EPERM; return -1; }

static void *hooked_dlsym(void *handle, const char *symbol) {
    if (symbol && strcmp(symbol, "fork") == 0) return (void *)fake_fork;
    return orig_dlsym(handle, symbol);
}

void install() {
    struct rebinding rb[] = {
        {"objc_getClass", (void *)hooked_objc_getClass, (void **)&orig_objc_getClass},
        {"dlsym",         (void *)hooked_dlsym,         (void **)&orig_dlsym},
    };
    Rebind::app(rb, sizeof(rb) / sizeof(rb[0]));
}

} // namespace Misc
