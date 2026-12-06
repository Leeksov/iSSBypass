// ============================================================================
//  DYLD.mm — hides libraries from iSS checkDYLD (Jailbreak + RE checkers).
//  Lists copied verbatim from IOSSecuritySuite 2.3.0; matching is
//  case-insensitive substring, exactly like iSS. The image list seen by the
//  app is filtered and re-indexed, so count/name/header/slide stay consistent.
// ============================================================================

#import "DYLD.h"
#import "Rebind.h"
#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <os/lock.h>

namespace DYLD {

// JailbreakChecker.suspiciousLibrariesLowercase
// + ReverseEngineeringToolsChecker.checkDYLD (FridaGadget, frida, cynject, libcycript)
static const char *kLibs[] = {
    "systemhook.dylib", "roothideinit.dylib", "libellekit.dylib", "libhooker.dylib", "libblackjack.dylib",
    "substrateloader.dylib", "mobilesubstrate.dylib", "tweakinject.dylib", "cydiasubstrate",
    "substrateinserter", "substratebootstrap", "libsubstitute.dylib", "substitute",
    "sslkillswitch2.dylib", "sslkillswitch.dylib",
    "fridagadget", "frida", "libcycript", "cycript", "cynject",
    "abypass", "flyjb", "shadow", "liberty", "choicy", "unsub", "vnodebypass", "hidejb", "/.file",
    "preferenceloader", "rocketbootstrap", "weeloader", "customwidgeticons", "cephei", "electra",
    "appsyncunified-frontboard.dylib", "libhooker",
};

static bool containsCI(const char *hay, const char *needle) {
    size_t n = strlen(needle);
    for (const char *p = hay; *p; p++) if (strncasecmp(p, needle, n) == 0) return true;
    return false;
}

bool isSuspicious(const char *name) {
    if (!name) return false;
    for (size_t i = 0; i < sizeof(kLibs) / sizeof(kLibs[0]); i++)
        if (containsCI(name, kLibs[i])) return true;
    return false;
}

static uint32_t (*orig_dyld_image_count)(void);
static const char *(*orig_dyld_get_image_name)(uint32_t);
static const struct mach_header *(*orig_dyld_get_image_header)(uint32_t);
static intptr_t (*orig_dyld_get_image_vmaddr_slide)(uint32_t);

static os_unfair_lock gLock = OS_UNFAIR_LOCK_INIT;
static uint32_t *gMap, gVisible, gRealSeen = UINT32_MAX;   // visible idx -> real idx

static void rebuildLocked() {
    uint32_t real = orig_dyld_image_count();
    if (real == gRealSeen) return;
    uint32_t *map = (uint32_t *)realloc(gMap, sizeof(uint32_t) * (real ? real : 1));
    if (!map) return;
    gMap = map;
    uint32_t v = 0;
    for (uint32_t i = 0; i < real; i++)
        if (!isSuspicious(orig_dyld_get_image_name(i))) gMap[v++] = i;
    gVisible = v;
    gRealSeen = real;
}

static bool mapIndex(uint32_t idx, uint32_t *out) {
    os_unfair_lock_lock(&gLock);
    rebuildLocked();
    bool ok = idx < gVisible;
    if (ok) *out = gMap[idx];
    os_unfair_lock_unlock(&gLock);
    return ok;
}

static uint32_t hooked_dyld_image_count(void) {
    os_unfair_lock_lock(&gLock);
    rebuildLocked();
    uint32_t v = gVisible;
    os_unfair_lock_unlock(&gLock);
    return v;
}

static const char *hooked_dyld_get_image_name(uint32_t idx) {
    uint32_t r; return mapIndex(idx, &r) ? orig_dyld_get_image_name(r) : NULL;
}

static const struct mach_header *hooked_dyld_get_image_header(uint32_t idx) {
    uint32_t r; return mapIndex(idx, &r) ? orig_dyld_get_image_header(r) : NULL;
}

static intptr_t hooked_dyld_get_image_vmaddr_slide(uint32_t idx) {
    uint32_t r; return mapIndex(idx, &r) ? orig_dyld_get_image_vmaddr_slide(r) : 0;
}

void install() {
    struct rebinding rb[] = {
        {"_dyld_image_count",            (void *)hooked_dyld_image_count,            (void **)&orig_dyld_image_count},
        {"_dyld_get_image_name",         (void *)hooked_dyld_get_image_name,         (void **)&orig_dyld_get_image_name},
        {"_dyld_get_image_header",       (void *)hooked_dyld_get_image_header,       (void **)&orig_dyld_get_image_header},
        {"_dyld_get_image_vmaddr_slide", (void *)hooked_dyld_get_image_vmaddr_slide, (void **)&orig_dyld_get_image_vmaddr_slide},
    };
    Rebind::app(rb, sizeof(rb) / sizeof(rb[0]));
}

} // namespace DYLD
