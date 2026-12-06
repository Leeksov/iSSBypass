// ============================================================================
//  Prefs.mm — Tweak preferences read by Tweak.mm init
// ============================================================================

#import "Prefs.h"
#import <Foundation/Foundation.h>
#import "../iSSPrefsPath.h"

namespace Prefs {

bool isTweakEnabled() {
    NSDictionary *prefs = ISSReadPrefs();
    if (![[prefs objectForKey:@"iSSBypassActive"] boolValue]) return false;
    NSString *currentBundleID = [[NSBundle mainBundle] bundleIdentifier];
    if (!currentBundleID) return false;
    NSDictionary *enabledApps = [prefs objectForKey:@"enabledApps"];
    return [[enabledApps objectForKey:currentBundleID] boolValue];
}

void ensureFile() {
    // Only unsandboxed processes can create it; sandboxed ones just fail silently.
    NSString *path = ISSPrefsPath();
    NSFileManager *fm = [NSFileManager defaultManager];
    if ([fm fileExistsAtPath:path]) {
        // Legacy real-/var/mobile copy is visible to sandboxed apps via stat(): remove it.
        if (![path isEqualToString:ISS_PREFS_LEGACY]) [fm removeItemAtPath:ISS_PREFS_LEGACY error:nil];
        return;
    }
    NSDictionary *legacy = [NSDictionary dictionaryWithContentsOfFile:ISS_PREFS_LEGACY];
    NSDictionary *initial = legacy ?: @{@"iSSBypassActive": @NO, @"enabledApps": @{}};
    if ([initial writeToFile:path atomically:YES]) {
        [fm setAttributes:@{NSFileOwnerAccountName: @"mobile",
                            NSFileGroupOwnerAccountName: @"mobile",
                            NSFilePosixPermissions: @0644}
             ofItemAtPath:path error:nil];
    }
}

} // namespace Prefs
