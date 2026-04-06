#import <Foundation/Foundation.h>
#import <Preferences/PSListController.h>

@class UISearchBar;

typedef NS_ENUM(NSUInteger, iSSAppType) {
    iSSAppTypeMain,
    iSSAppTypeAll,
    iSSAppTypeUser,
    iSSAppTypeSystem
};

@interface iSSAppListController : PSListController <UISearchBarDelegate>
@property (nonatomic, assign) iSSAppType appType;
@property (nonatomic, strong) UISearchBar *searchBar;
@property (nonatomic, strong) NSArray *filteredApps;
@property (nonatomic, strong) NSArray *allApps;
@end
