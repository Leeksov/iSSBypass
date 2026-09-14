// ============================================================================
//  DYLD.mm — Hides suspicious libs from iSS dyld image inspection
// ============================================================================

#import "DYLD.h"
#import <Foundation/Foundation.h>
#import "../fishhook.h"

namespace DYLD {

static const char* (*orig_dyld_get_image_name)(uint32_t);
static uint32_t (*orig_dyld_image_count)(void);
static const struct mach_header* (*orig_dyld_get_image_header)(uint32_t);
static intptr_t (*orig_dyld_get_image_vmaddr_slide)(uint32_t);

// Libraries detected by iSS JailbreakChecker + ReverseEngineeringToolsChecker
static NSArray *suspiciousList() {
    static NSArray *list;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        list = @[
            // Substrate / Substitute / Hooking
            @"systemhook.dylib", @"roothideinit.dylib",
            @"substrateloader.dylib", @"mobilesubstrate.dylib",
            @"tweakinject.dylib", @"cydiasubstrate", @"cynject",
            @"substrateinserter", @"substratebootstrap",
            @"libhooker", @"substitute", @"libsubstitute.dylib",
            @"ellekit", @"libellekit.dylib", @"libblackjack.dylib",
            @"libkrw", @"libroot",
            @"libdopamine-tweak.dylib",
            @"libjailbreak-updater.dylib",
            @"amfid_payload.dylib",
            @"pspawn_payload",
            // SSL bypass tools
            @"sslkillswitch2.dylib", @"sslkillswitch.dylib", @"sslkillswitch3.dylib",
            // Reverse engineering (iSS ReverseEngineeringToolsChecker)
            @"fridagadget", @"frida", @"libcycript", @"cycript",
            // Tweaks & anti-detection
            @"shadow", @"abypass", @"flyjb", @"liberty",
            @"choicy", @"unsub", @"vnodebypass", @"hidejb", @"/.file",
            @"cephei", @"preferenceloader",
            @"rocketbootstrap", @"weeloader",
            @"customwidgeticons", @"flex",
            @"electra", @"appsyncunified-frontboard.dylib",
            @"coc.dylib", @"dopamine",
            @"libjailbreak", @"sandbox", @"basebin",
            @"trustcachectl",
        ];
    });
    return list;
}

bool isSuspicious(const char *name) {
    if (!name) return false;
    NSString *imageName = [[NSString stringWithUTF8String:name] lowercaseString];
    for (NSString *lib in suspiciousList()) {
        if ([imageName containsString:lib]) return true;
    }
    return false;
}

static const char *hooked_dyld_get_image_name(uint32_t idx) {
    static NSString *appPath;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{ appPath = [[NSBundle mainBundle] executablePath]; });
    if (idx == 0) return [appPath UTF8String];
    const char *original = orig_dyld_get_image_name(idx);
    if (isSuspicious(original)) {
        NSLog(@"[iSSBypass] Blocked dyld image: %s", original);
        return "/usr/lib/libc++.1.dylib";
    }
    return original;
}

static uint32_t hooked_dyld_image_count() { return orig_dyld_image_count(); }

static const struct mach_header *hooked_dyld_get_image_header(uint32_t idx) {
    return isSuspicious(orig_dyld_get_image_name(idx))
        ? orig_dyld_get_image_header(0)
        : orig_dyld_get_image_header(idx);
}

static intptr_t hooked_dyld_get_image_vmaddr_slide(uint32_t idx) {
    return isSuspicious(orig_dyld_get_image_name(idx))
        ? orig_dyld_get_image_vmaddr_slide(0)
        : orig_dyld_get_image_vmaddr_slide(idx);
}

void install() {
    struct rebinding rb[] = {
        {"_dyld_get_image_name",        (void *)hooked_dyld_get_image_name,        (void **)&orig_dyld_get_image_name},
        {"_dyld_image_count",           (void *)hooked_dyld_image_count,           (void **)&orig_dyld_image_count},
        {"_dyld_get_image_header",      (void *)hooked_dyld_get_image_header,      (void **)&orig_dyld_get_image_header},
        {"_dyld_get_image_vmaddr_slide",(void *)hooked_dyld_get_image_vmaddr_slide,(void **)&orig_dyld_get_image_vmaddr_slide},
    };
    rebind_symbols(rb, sizeof(rb) / sizeof(rb[0]));
}

} // namespace DYLD
