// ============================================================================
//  iSSBypass — IOSSecuritySuite Bypass
//  Hides exactly what IOSSecuritySuite v2.3.0 checks, using iSS's own lists.
//
//  Authors:
//    Leeksov — bypass & UI    (https://t.me/leeksov_coding)
//    Markuz  — legacy code    (https://t.me/markuz_coding)
//
//  Tweak.mm — entry point only.
//  C hooks are GOT rebinds limited to the app bundle's images (Rebind.mm);
//  ObjC hooks are method swizzles with exact-match lists.
// ============================================================================

#import <Foundation/Foundation.h>

#import "Hooks/Paths.h"
#import "Hooks/Prefs.h"
#import "Hooks/DYLD.h"
#import "Hooks/Network.h"
#import "Hooks/File.h"
#import "Hooks/Process.h"
#import "Hooks/Misc.h"
#import "Hooks/ObjC.h"

__attribute__((constructor)) static void iSSBypassInit() {
    Prefs::ensureFile();
    if (!Prefs::isTweakEnabled()) return;

    Paths::init();

    DYLD::install();      // checkDYLD (jailbreak + RE)
    File::install();      // stat / fopen / access / statfs / statvfs / getfsstat
    Process::install();   // sysctl P_TRACED / P_SELECT
    Network::install();   // opened ports + proxy
    Misc::install();      // objc_getClass classes + dlsym("fork")
    ObjC::install();      // NSFileManager + canOpenURL
}
