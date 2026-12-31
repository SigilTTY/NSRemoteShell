#import <Foundation/Foundation.h>

/// Changes negotiation order only. The caller must verify the fingerprint
/// of the live connection before authenticating in either mode.
typedef NS_ENUM(NSInteger, NSRemoteShellHostKeyPreference) {
    NSRemoteShellHostKeyPreferenceDefault = 0,
    NSRemoteShellHostKeyPreferencePreferECDSA,
};
