#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <dispatch/dispatch.h>
#include <stdbool.h>
#include <stdint.h>

// Checks whether Touch ID (or paired Apple Watch on macOS 10.15+) is available
// on this Mac. Works with ad-hoc signed .app bundles without Apple Developer entitlements.
bool mist_macos_biometrics_available(void) {
    @autoreleasepool {
        LAContext *context = [[LAContext alloc] init];
        NSError *error = nil;
        if ([context canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&error]) {
            return true;
        }
        // If biometry is temporarily locked out after too many failed attempts,
        // the hardware is still enrolled and DeviceOwnerAuthentication lets the user
        // re-enable it via macOS login password.
        if (error != nil && error.code == LAErrorBiometryLockout) {
            NSError *fallbackError = nil;
            return [context canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:&fallbackError];
        }
        if (@available(macOS 10.15, *)) {
            NSError *watchError = nil;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
            BOOL watchOk = [context canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometricsOrWatch error:&watchError];
#pragma clang diagnostic pop
            if (watchOk) {
                return true;
            }
        }
        return false;
    }
}

// Evaluates LAPolicyDeviceOwnerAuthentication (Touch ID / Apple Watch with automatic
// macOS password fallback when closed-lid or failed).
// Must be invoked from a background thread (never the main RunLoop thread).
// Return codes:
//   1 = authenticated
//   0 = cancelled by user/system/app or fallback cancelled
//  -1 = policy unavailable or system error
int32_t mist_macos_authenticate(const char *reason_utf8) {
    @autoreleasepool {
        LAContext *context = [[LAContext alloc] init];
        NSError *canError = nil;
        LAPolicy policy = LAPolicyDeviceOwnerAuthentication;
        if (![context canEvaluatePolicy:policy error:&canError]) {
            return -1;
        }

        NSString *reason = nil;
        if (reason_utf8 != NULL && reason_utf8[0] != '\0') {
            reason = [NSString stringWithUTF8String:reason_utf8];
        }
        if (reason == nil || [reason length] == 0) {
            reason = @"Unlock MistRDP";
        }

        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block int32_t result = -1;

        [context evaluatePolicy:policy
                localizedReason:reason
                          reply:^(BOOL success, NSError * _Nullable error) {
            if (success) {
                result = 1;
            } else if (error != nil &&
                       (error.code == LAErrorUserCancel ||
                        error.code == LAErrorSystemCancel ||
                        error.code == LAErrorAppCancel ||
                        error.code == LAErrorUserFallback)) {
                result = 0;
            } else {
                result = -1;
            }
            dispatch_semaphore_signal(sem);
        }];

        dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
        return result;
    }
}
