// SPDX-License-Identifier: GPL-3.0-or-later
// Foreground availability checks and a public page in the system browser.
// No prompting, form inspection, web scripts or account input.
#import <UIKit/UIKit.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <SafariServices/SafariServices.h>
static void record(NSString *name, NSString *value) {
    NSString *dir = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    [value writeToFile:[dir stringByAppendingPathComponent:name] atomically:YES
               encoding:NSUTF8StringEncoding error:nil];
}
@interface PolicyApp : UIResponder <UIApplicationDelegate,SFSafariViewControllerDelegate>
@property(nonatomic,strong) UIWindow *window;
@property(nonatomic) BOOL started;
@end
@implementation PolicyApp
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)options {
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    UIViewController *vc = [UIViewController new];
    vc.view.backgroundColor = UIColor.systemTealColor;
    UILabel *label = [[UILabel alloc] initWithFrame:vc.view.bounds];
    label.textAlignment = NSTextAlignmentCenter;
    label.text = @"LOCAL POLICY";
    label.font = [UIFont boldSystemFontOfSize:32];
    [vc.view addSubview:label];
    self.window.rootViewController = vc;
    [self.window makeKeyAndVisible];
    return YES;
}
- (void)applicationDidBecomeActive:(UIApplication *)application {
    if (self.started) return;
    self.started = YES;
    record(@"lab-active", @"1");
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 8*NSEC_PER_SEC), dispatch_get_main_queue(), ^{
        if (application.applicationState != UIApplicationStateActive) return;
        for (int i=0; i<2; ++i) {
            LAContext *context = [LAContext new];
            NSError *error = nil;
            BOOL ok = [context canEvaluatePolicy:(i ? LAPolicyDeviceOwnerAuthenticationWithBiometrics :
                                  LAPolicyDeviceOwnerAuthentication) error:&error];
            BOOL local = [error.domain isEqualToString:LAErrorDomain];
            NSString *kind = ok ? @"available" : !local ? @"other" :
                error.code == LAErrorInvalidContext ? @"invalid" :
                error.code == LAErrorPasscodeNotSet ? @"no-passcode" :
                error.code == LAErrorBiometryNotAvailable ? @"no-biometry" :
                error.code == LAErrorBiometryNotEnrolled ? @"not-enrolled" : @"other";
            record(i ? @"lab-biometry":@"lab-owner",
                   [NSString stringWithFormat:@"%@ %ld", kind, (long)error.code]);
            [context invalidate];
        }
        SFSafariViewController *browser = [[SFSafariViewController alloc]
            initWithURL:[NSURL URLWithString:@"https://www.icloud.com/"]];
        browser.delegate = self;
        [self.window.rootViewController presentViewController:browser animated:YES completion:^{
            record(@"lab-presented", @"1");
        }];
    });
}
- (void)safariViewController:(SFSafariViewController *)controller didCompleteInitialLoad:(BOOL)didLoad {
    record(@"lab-load", didLoad ? @"1":@"0");
}
@end
int main(int argc, char **argv) {
    @autoreleasepool { return UIApplicationMain(argc, argv, nil, NSStringFromClass(PolicyApp.class)); }
}
