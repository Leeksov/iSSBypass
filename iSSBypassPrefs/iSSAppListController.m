#import "iSSAppListController.h"
#import <Preferences/PSSpecifier.h>
#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <spawn.h>

@interface LSApplicationWorkspace : NSObject
+ (id)defaultWorkspace;
- (NSArray *)allApplications;
@end

@interface LSApplicationProxy : NSObject
@property (readonly) NSString *bundleIdentifier;
@property (readonly) NSString *localizedName;
@property (readonly) NSString *applicationType;
@end

@interface UIImage (Private)
+ (id)_applicationIconImageForBundleIdentifier:(NSString *)bundleIdentifier format:(int)format scale:(double)scale;
@end

static NSString *const kPrefsPath = @"/var/mobile/Library/Preferences/com.glesquad.issbypass.plist";

@implementation iSSAppListController

- (void)viewDidLoad {
    [super viewDidLoad];

    if (self.appType != iSSAppTypeMain) {
        self.searchBar = [[UISearchBar alloc] initWithFrame:CGRectMake(0, 0, self.view.frame.size.width, 44)];
        self.searchBar.delegate = self;
        self.searchBar.placeholder = @"Search Apps";
        self.searchBar.searchBarStyle = UISearchBarStyleMinimal;
        self.table.tableHeaderView = self.searchBar;
    }
}

- (NSArray *)specifiers {
    if (!_specifiers) {
        NSMutableArray *specifiers = [NSMutableArray array];

        if (self.appType == iSSAppTypeMain) {
            // Global Settings
            [specifiers addObject:[PSSpecifier groupSpecifierWithName:@"Global Settings"]];

            PSSpecifier *enableSwitch = [PSSpecifier preferenceSpecifierNamed:@"Enable Bypass"
                target:self set:@selector(setEnableValue:specifier:) get:@selector(getEnableValue:)
                detail:nil cell:PSSwitchCell edit:nil];
            [specifiers addObject:enableSwitch];

            // App Categories
            [specifiers addObject:[PSSpecifier groupSpecifierWithName:@"Applications"]];

            PSSpecifier *allSpec = [PSSpecifier preferenceSpecifierNamed:@"All Apps"
                target:self set:nil get:nil
                detail:[iSSAppListController class] cell:PSLinkCell edit:nil];
            [allSpec setProperty:@(iSSAppTypeAll) forKey:@"appType"];
            [specifiers addObject:allSpec];

            PSSpecifier *userSpec = [PSSpecifier preferenceSpecifierNamed:@"User Apps"
                target:self set:nil get:nil
                detail:[iSSAppListController class] cell:PSLinkCell edit:nil];
            [userSpec setProperty:@(iSSAppTypeUser) forKey:@"appType"];
            [specifiers addObject:userSpec];

            PSSpecifier *systemSpec = [PSSpecifier preferenceSpecifierNamed:@"System Apps"
                target:self set:nil get:nil
                detail:[iSSAppListController class] cell:PSLinkCell edit:nil];
            [systemSpec setProperty:@(iSSAppTypeSystem) forKey:@"appType"];
            [specifiers addObject:systemSpec];

            // Respring
            [specifiers addObject:[PSSpecifier groupSpecifierWithName:@""]];

            PSSpecifier *respringSpec = [PSSpecifier preferenceSpecifierNamed:@"Respring"
                target:self set:nil get:nil detail:nil cell:PSButtonCell edit:nil];
            [respringSpec setProperty:NSStringFromSelector(@selector(respring)) forKey:@"action"];
            [specifiers addObject:respringSpec];

            // Credits — Leeksov
            [specifiers addObject:[PSSpecifier groupSpecifierWithName:@"Leeksov — Bypass & UI"]];

            PSSpecifier *leeksovTG = [PSSpecifier preferenceSpecifierNamed:@"Telegram"
                target:self set:nil get:nil detail:nil cell:PSButtonCell edit:nil];
            [leeksovTG setProperty:NSStringFromSelector(@selector(openLeeksovTelegram)) forKey:@"action"];
            [specifiers addObject:leeksovTG];

            PSSpecifier *leeksovGH = [PSSpecifier preferenceSpecifierNamed:@"GitHub"
                target:self set:nil get:nil detail:nil cell:PSButtonCell edit:nil];
            [leeksovGH setProperty:NSStringFromSelector(@selector(openLeeksovGitHub)) forKey:@"action"];
            [specifiers addObject:leeksovGH];

            // Credits — Markuz
            [specifiers addObject:[PSSpecifier groupSpecifierWithName:@"Markuz — Legacy Code"]];

            PSSpecifier *markuzTG = [PSSpecifier preferenceSpecifierNamed:@"Telegram"
                target:self set:nil get:nil detail:nil cell:PSButtonCell edit:nil];
            [markuzTG setProperty:NSStringFromSelector(@selector(openMarkuzTelegram)) forKey:@"action"];
            [specifiers addObject:markuzTG];

            PSSpecifier *markuzGH = [PSSpecifier preferenceSpecifierNamed:@"GitHub"
                target:self set:nil get:nil detail:nil cell:PSButtonCell edit:nil];
            [markuzGH setProperty:NSStringFromSelector(@selector(openMarkuzGitHub)) forKey:@"action"];
            [specifiers addObject:markuzGH];

            // Version
            NSString *version = [[NSBundle bundleForClass:[self class]] objectForInfoDictionaryKey:@"CFBundleShortVersionString"] ?: @"Unknown";
            [specifiers addObject:[PSSpecifier groupSpecifierWithName:[NSString stringWithFormat:@"iSSBypass v%@", version]]];
        } else {
            self.allApps = [self loadApplicationsForType:self.appType];
            self.filteredApps = self.allApps;

            for (NSDictionary *app in self.filteredApps) {
                PSSpecifier *spec = [PSSpecifier preferenceSpecifierNamed:app[@"name"]
                    target:self set:@selector(setSwitchValue:specifier:) get:@selector(switchValueForSpecifier:)
                    detail:nil cell:PSSwitchCell edit:nil];

                [spec setProperty:app[@"bundleID"] forKey:@"bundleID"];
                UIImage *icon = app[@"icon"];
                if (icon && ![icon isKindOfClass:[NSNull class]]) {
                    [spec setProperty:[self roundedIcon:icon size:CGSizeMake(29, 29)] forKey:@"iconImage"];
                }
                [specifiers addObject:spec];
            }
        }

        _specifiers = [specifiers copy];
    }
    return _specifiers;
}

- (void)setSpecifier:(PSSpecifier *)specifier {
    [super setSpecifier:specifier];
    self.appType = [[specifier propertyForKey:@"appType"] integerValue];
}

#pragma mark - Credits Actions

- (void)openMarkuzTelegram {
    [[UIApplication sharedApplication] openURL:[NSURL URLWithString:@"https://t.me/markuz_coding"] options:@{} completionHandler:nil];
}

- (void)openMarkuzGitHub {
    [[UIApplication sharedApplication] openURL:[NSURL URLWithString:@"https://github.com/markuz777"] options:@{} completionHandler:nil];
}

- (void)openLeeksovTelegram {
    [[UIApplication sharedApplication] openURL:[NSURL URLWithString:@"https://t.me/leeksov_coding"] options:@{} completionHandler:nil];
}

- (void)openLeeksovGitHub {
    [[UIApplication sharedApplication] openURL:[NSURL URLWithString:@"https://github.com/Leeksov"] options:@{} completionHandler:nil];
}

#pragma mark - Respring

- (void)respring {
    pid_t pid;
    const char *args[] = {"killall", "-9", "SpringBoard", NULL};
    posix_spawn(&pid, "/usr/bin/killall", NULL, NULL, (char *const *)args, NULL);
}

#pragma mark - Data Loading

- (NSArray *)loadApplicationsForType:(iSSAppType)type {
    NSMutableArray *result = [NSMutableArray array];

    Class LSWorkspace = objc_getClass("LSApplicationWorkspace");
    if (LSWorkspace) {
        id workspace = [LSWorkspace defaultWorkspace];
        NSArray *apps = [workspace allApplications];

        for (id appProxy in apps) {
            NSString *bundleID = [appProxy bundleIdentifier];
            if (!bundleID) continue;

            BOOL isSystemApp = [[appProxy applicationType] isEqualToString:@"System"];

            BOOL shouldInclude = NO;
            if (type == iSSAppTypeAll) shouldInclude = YES;
            else if (type == iSSAppTypeUser && !isSystemApp) shouldInclude = YES;
            else if (type == iSSAppTypeSystem && isSystemApp) shouldInclude = YES;

            if (shouldInclude) {
                NSString *name = [appProxy localizedName];
                UIImage *icon = [UIImage _applicationIconImageForBundleIdentifier:bundleID format:0 scale:3.0];
                [result addObject:@{
                    @"name": name ?: @"Unknown",
                    @"bundleID": bundleID,
                    @"icon": icon ?: [NSNull null]
                }];
            }
        }
    } else {
        NSMutableArray *paths = [NSMutableArray array];
        if (type == iSSAppTypeUser || type == iSSAppTypeAll) {
            [paths addObject:@"/var/mobile/Containers/Bundle/Application"];
        }
        if (type == iSSAppTypeSystem || type == iSSAppTypeAll) {
            [paths addObjectsFromArray:@[
                @"/Applications",
                @"/System/Applications",
                @"/System/Library/PreferenceBundles",
                @"/System/Library/CoreServices"
            ]];
        }

        for (NSString *path in paths) {
            BOOL isDir = NO;
            if (![[NSFileManager defaultManager] fileExistsAtPath:path isDirectory:&isDir] || !isDir) continue;
            NSArray *contents = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:path error:nil];
            for (NSString *item in contents) {
                NSString *fullPath = [path stringByAppendingPathComponent:item];
                [self processDirectory:fullPath result:result];
            }
        }
    }

    return [result sortedArrayUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        return [a[@"name"] caseInsensitiveCompare:b[@"name"]];
    }];
}

- (void)processDirectory:(NSString *)path result:(NSMutableArray *)result {
    BOOL isDir = NO;
    if (![[NSFileManager defaultManager] fileExistsAtPath:path isDirectory:&isDir] || !isDir) return;

    NSArray *subItems = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:path error:nil];
    for (NSString *subItem in subItems) {
        NSString *fullPath = [path stringByAppendingPathComponent:subItem];
        if ([subItem.pathExtension isEqualToString:@"app"]) {
            [self addApplicationWithPath:fullPath toResult:result];
        } else {
            [self processDirectory:fullPath result:result];
        }
    }
}

- (void)addApplicationWithPath:(NSString *)appPath toResult:(NSMutableArray *)result {
    NSBundle *bundle = [NSBundle bundleWithPath:appPath];
    if (!bundle) return;

    NSString *bundleID = [bundle bundleIdentifier];
    if (!bundleID) return;

    NSString *name = [bundle objectForInfoDictionaryKey:@"CFBundleDisplayName"]
                  ?: [bundle objectForInfoDictionaryKey:@"CFBundleName"]
                  ?: [appPath.lastPathComponent stringByDeletingPathExtension];

    UIImage *icon = [self iconForBundle:bundle];
    [result addObject:@{
        @"name": name,
        @"bundleID": bundleID,
        @"icon": icon ?: [NSNull null]
    }];
}

#pragma mark - Icon Processing

- (UIImage *)roundedIcon:(UIImage *)icon size:(CGSize)size {
    if (!icon) return nil;
    CGFloat cornerRadius = size.width * 0.2237;
    UIGraphicsBeginImageContextWithOptions(size, NO, 0.0);
    CGRect rect = CGRectMake(0, 0, size.width, size.height);
    [[UIBezierPath bezierPathWithRoundedRect:rect cornerRadius:cornerRadius] addClip];
    [icon drawInRect:rect];
    UIImage *rounded = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    return rounded;
}

- (UIImage *)iconForBundle:(NSBundle *)bundle {
    NSDictionary *info = [bundle infoDictionary];
    NSArray *iconFiles = info[@"CFBundleIcons"][@"CFBundlePrimaryIcon"][@"CFBundleIconFiles"]
                      ?: info[@"CFBundleIconFiles"];
    NSString *iconName = [iconFiles lastObject] ?: info[@"CFBundleIconFile"];
    if (!iconName) return nil;
    return [UIImage imageNamed:iconName inBundle:bundle compatibleWithTraitCollection:nil];
}

#pragma mark - Switch Handlers

- (id)switchValueForSpecifier:(PSSpecifier *)specifier {
    NSString *bundleID = [specifier propertyForKey:@"bundleID"];
    NSDictionary *prefs = [NSDictionary dictionaryWithContentsOfFile:kPrefsPath];
    return @([[prefs[@"enabledApps"] objectForKey:bundleID] boolValue]);
}

- (void)setSwitchValue:(id)value specifier:(PSSpecifier *)specifier {
    NSString *bundleID = [specifier propertyForKey:@"bundleID"];
    BOOL enabled = [value boolValue];

    NSMutableDictionary *prefs = [NSMutableDictionary dictionaryWithContentsOfFile:kPrefsPath] ?: [NSMutableDictionary dictionary];
    NSMutableDictionary *enabledApps = [NSMutableDictionary dictionaryWithDictionary:prefs[@"enabledApps"] ?: @{}];
    enabledApps[bundleID] = @(enabled);
    prefs[@"enabledApps"] = enabledApps;
    [prefs writeToFile:kPrefsPath atomically:YES];
}

#pragma mark - Enable Switch

- (id)getEnableValue:(PSSpecifier *)specifier {
    NSDictionary *prefs = [NSDictionary dictionaryWithContentsOfFile:kPrefsPath];
    return @([prefs[@"iSSBypassActive"] boolValue]);
}

- (void)setEnableValue:(id)value specifier:(PSSpecifier *)specifier {
    BOOL enabled = [value boolValue];
    NSMutableDictionary *prefs = [NSMutableDictionary dictionaryWithContentsOfFile:kPrefsPath] ?: [NSMutableDictionary dictionary];
    prefs[@"iSSBypassActive"] = @(enabled);
    [prefs writeToFile:kPrefsPath atomically:YES];
}

#pragma mark - UISearchBarDelegate

- (void)searchBar:(UISearchBar *)searchBar textDidChange:(NSString *)searchText {
    if (searchText.length == 0) {
        self.filteredApps = self.allApps;
    } else {
        NSPredicate *predicate = [NSPredicate predicateWithFormat:@"name CONTAINS[cd] %@ OR bundleID CONTAINS[cd] %@", searchText, searchText];
        self.filteredApps = [self.allApps filteredArrayUsingPredicate:predicate];
    }
    _specifiers = nil;
    [self.table reloadData];
}

- (void)searchBarSearchButtonClicked:(UISearchBar *)searchBar {
    [searchBar resignFirstResponder];
}

- (void)searchBarCancelButtonClicked:(UISearchBar *)searchBar {
    searchBar.text = @"";
    self.filteredApps = self.allApps;
    _specifiers = nil;
    [self.table reloadData];
    [searchBar resignFirstResponder];
}

@end
