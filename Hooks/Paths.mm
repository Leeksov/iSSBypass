// ============================================================================
//  Paths.mm — paths probed by IOSSecuritySuite 2.3.0, copied verbatim from
//  JailbreakChecker.swift and ReverseEngineeringToolsChecker.swift.
//  Matching is exact (trailing '/' ignored), so the app's own file I/O is
//  never affected.
// ============================================================================

#import "Paths.h"

namespace Paths {

NSSet<NSString *> *suspicious = nil;

void init() {
    if (suspicious) return;
    NSArray *list = @[
        // ---- JailbreakChecker.checkExistenceOfSuspiciousFiles ----
        @"/var/jb", @"/var/jb/usr/bin", @"/var/jb/Library/LaunchDaemons", @"/var/jb/etc/rc.d",
        @"/var/Liy/.procursus_strapped", @"/var/Liy",
        @"/Applications/Dopamine.app", @"/var/mobile/Library/Preferences/com.opa334.Dopamine.plist",
        @"/Applications/palera1nLoader.app", @"/usr/bin/palera1n-helper",
        @"/var/mobile/Library/Preferences/com.samiiau.loader.plist",
        @"/var/mobile/Library/Preferences/com.roothide.pref.plist",
        @"/usr/lib/libellekit.dylib", @"/var/jb/usr/lib/libellekit.dylib",
        @"/var/mobile/Library/Preferences/ABPattern", @"/usr/lib/ABDYLD.dylib", @"/usr/lib/ABSubLoader.dylib",
        @"/usr/sbin/frida-server", @"/usr/lib/frida",
        @"/etc/apt/sources.list.d/electra.list", @"/etc/apt/sources.list.d/sileo.sources",
        @"/.bootstrapped_electra", @"/usr/lib/libjailbreak.dylib", @"/jb/lzma",
        @"/.cydia_no_stash", @"/.installed_unc0ver", @"/jb/offsets.plist",
        @"/usr/share/jailbreak/injectme.plist", @"/etc/apt/undecimus/undecimus.list",
        @"/var/lib/dpkg/info/mobilesubstrate.md5sums", @"/jb/jailbreakd.plist",
        @"/jb/amfid_payload.dylib", @"/jb/libjailbreak.dylib",
        @"/var/binpack", @"/var/binpack/Applications/loader.app",
        @"/Library/MobileSubstrate/MobileSubstrate.dylib", @"/Library/MobileSubstrate/CydiaSubstrate.dylib",
        @"/Library/MobileSubstrate/DynamicLibraries",
        @"/Library/MobileSubstrate/DynamicLibraries/SSLKillSwitch2.plist",
        @"/Library/MobileSubstrate/DynamicLibraries/PreferenceLoader.plist",
        @"/Library/MobileSubstrate/DynamicLibraries/PreferenceLoader.dylib",
        @"/Library/MobileSubstrate/DynamicLibraries/Veency.plist",
        @"/Library/MobileSubstrate/DynamicLibraries/LiveClock.plist",
        @"/usr/lib/libhooker.dylib", @"/usr/lib/libsubstitute.dylib", @"/usr/lib/substrate", @"/usr/lib/TweakInject",
        @"/usr/libexec/cydia/firmware.sh", @"/var/lib/cydia", @"/etc/apt", @"/private/var/lib/apt",
        @"/var/log/apt", @"/Applications/Cydia.app", @"/Applications/Sileo.app", @"/Applications/Zebra.app",
        @"/private/var/stash", @"/private/var/lib/cydia", @"/private/var/cache/apt",
        @"/private/var/log/syslog", @"/private/var/tmp/cydia.log",
        @"/Library/PreferenceBundles/LibertyPref.bundle", @"/Library/PreferenceBundles/ShadowPreferences.bundle",
        @"/Library/PreferenceBundles/ABypassPrefs.bundle", @"/Library/PreferenceBundles/FlyJBPrefs.bundle",
        @"/Library/PreferenceBundles/Cephei.bundle", @"/Library/PreferenceBundles/SubstitutePrefs.bundle",
        @"/Library/PreferenceBundles/libhbangprefs.bundle",
        @"/Applications/Icy.app", @"/Applications/MxTube.app", @"/Applications/RockApp.app",
        @"/Applications/blackra1n.app", @"/Applications/SBSettings.app", @"/Applications/FakeCarrier.app",
        @"/Applications/WinterBoard.app", @"/Applications/IntelliScreen.app", @"/Applications/FlyJB.app",
        @"/Library/BawAppie/ABypass",
        @"/private/var/mobile/Library/SBSettings/Themes",
        @"/System/Library/LaunchDaemons/com.ikey.bbot.plist",
        @"/System/Library/LaunchDaemons/com.saurik.Cydia.Startup.plist",
        @"/var/mobile/Library/Preferences/me.jjolano.shadow.plist",
        // non-emulator extras
        @"/bin/bash", @"/usr/sbin/sshd", @"/usr/libexec/ssh-keysign", @"/bin/sh",
        @"/etc/ssh/sshd_config", @"/usr/libexec/sftp-server", @"/usr/bin/ssh",
        // ---- JailbreakChecker.checkSuspiciousFilesCanBeOpened (all already above) ----
        // ---- ReverseEngineeringToolsChecker.checkExistenceOfSuspiciousFiles ----
        // "/usr/sbin/frida-server" (above)
    ];
    suspicious = [NSSet setWithArray:list];
}

BOOL isJailbreak(const char *path) {
    if (!path || path[0] == '\0') return NO;
    if (!suspicious) init();
    size_t len = strlen(path);
    // ignore one trailing '/' ("/private/var/cache/apt/" in iSS)
    NSString *p = (len > 1 && path[len - 1] == '/')
        ? [[NSString alloc] initWithBytes:path length:len - 1 encoding:NSUTF8StringEncoding]
        : [NSString stringWithUTF8String:path];
    return p && [suspicious containsObject:p];
}

} // namespace Paths
