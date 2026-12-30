#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN
/// Return only the SSH signature payload (for ECDSA, two mpints).
/// libssh2 supplies the outer algorithm and string framing. nil cancels.
typedef NSData * _Nullable (^NSRemoteShellSigner)(NSData *message);

NS_ASSUME_NONNULL_END
