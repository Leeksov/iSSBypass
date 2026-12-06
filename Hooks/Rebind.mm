// ============================================================================
//  Rebind.mm — fishhook restricted to the app bundle's images
// ============================================================================
#import "Rebind.h"
#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <string.h>
#include <stdlib.h>
#include <mach-o/dyld.h>
#include <os/lock.h>

namespace Rebind {

static char gBundle[1024], gBundleAlt[1040];
static struct rebinding *gAll;      // every rebinding registered so far
static size_t gAllCount;
static os_unfair_lock gLock = OS_UNFAIR_LOCK_INIT;

static bool inBundle(const struct mach_header *mh) {
    Dl_info info;
    if (!dladdr(mh, &info) || !info.dli_fname) return false;
    return strncmp(info.dli_fname, gBundle, strlen(gBundle)) == 0 ||
           strncmp(info.dli_fname, gBundleAlt, strlen(gBundleAlt)) == 0;
}

static void onImage(const struct mach_header *mh, intptr_t slide) {
    if (!inBundle(mh)) return;
    os_unfair_lock_lock(&gLock);
    if (gAllCount) rebind_symbols_image((void *)mh, slide, gAll, gAllCount);
    os_unfair_lock_unlock(&gLock);
}

void app(struct rebinding *rebindings, size_t count) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        const char *p = [[[NSBundle mainBundle] bundlePath] fileSystemRepresentation];
        if (!p) return;
        snprintf(gBundle, sizeof(gBundle), "%s/", p);
        // dyld reports /private/var/..., NSBundle may report /var/... (or vice versa)
        if (strncmp(p, "/private/", 9) == 0) snprintf(gBundleAlt, sizeof(gBundleAlt), "%s/", p + 8);
        else snprintf(gBundleAlt, sizeof(gBundleAlt), "/private%s/", p);
    });
    if (!gBundle[0]) return;

    // Originals come from dlsym so they are valid even if no bundle image
    // imports the symbol (the hook can still be reached e.g. via dlsym).
    for (size_t i = 0; i < count; i++)
        if (rebindings[i].replaced && !*rebindings[i].replaced)
            *rebindings[i].replaced = dlsym(RTLD_DEFAULT, rebindings[i].name);

    // Apply the new rebindings to bundle images that are already loaded.
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const struct mach_header *mh = _dyld_get_image_header(i);
        if (mh && inBundle(mh)) rebind_symbols_image((void *)mh, _dyld_get_image_vmaddr_slide(i), rebindings, count);
    }

    // Remember them for bundle images loaded later (dlopen'ed frameworks).
    os_unfair_lock_lock(&gLock);
    bool first = gAllCount == 0;
    struct rebinding *grown = (struct rebinding *)realloc(gAll, sizeof(struct rebinding) * (gAllCount + count));
    if (grown) {
        gAll = grown;
        memcpy(gAll + gAllCount, rebindings, sizeof(struct rebinding) * count);
        // later images must not overwrite the captured originals
        for (size_t i = 0; i < count; i++) gAll[gAllCount + i].replaced = NULL;
        gAllCount += count;
    }
    os_unfair_lock_unlock(&gLock);
    if (first) {
        // Registering also replays existing images; the per-image rebind is
        // idempotent (slot already points at the replacement).
        _dyld_register_func_for_add_image(onImage);
    }
}

} // namespace Rebind

