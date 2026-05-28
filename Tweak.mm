// ============================================================================
//  iSSBypass — IOSSecuritySuite Bypass
//  Bypasses all detection vectors from IOSSecuritySuite v2.2.0
//
//  Authors:
//    Leeksov — bypass & UI    (https://t.me/leeksov_coding)
//    Markuz  — legacy code    (https://t.me/markuz_coding)
//
//  Tweak.mm — entry point only.
//  Hook implementations live in Hooks/*.mm grouped by responsibility.
// ============================================================================

#import <Foundation/Foundation.h>

#import "Hooks/Paths.h"
#import "Hooks/Prefs.h"
#import "Hooks/DYLD.h"
#import "Hooks/Network.h"
#import "Hooks/File.h"
#import "Hooks/Process.h"
#import "Hooks/System.h"
#import "Hooks/Exec.h"
#import "Hooks/Logging.h"
#import "Hooks/Misc.h"
#import "Hooks/ObjC.h"

__attribute__((constructor)) static void iSSBypassInit() {
    Prefs::ensureFile();

    if (!Prefs::isTweakEnabled()) {
        NSLog(@"[iSSBypass] Disabled for %@, skipping", [[NSBundle mainBundle] bundleIdentifier]);
        return;
    }

    NSLog(@"[iSSBypass] Enabled for %@, initializing hooks...", [[NSBundle mainBundle] bundleIdentifier]);

    Paths::init();

    DYLD::install();
    File::install();
    Process::install();
    System::install();
    Network::install();
    Exec::install();
    Logging::install();
    Misc::install();
    ObjC::install();

    NSLog(@"[iSSBypass] All hooks initialized successfully");
}
