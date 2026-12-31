//
//  NSRemoteShell.h
//
//
//  Created by Lakr Aream on 2022/2/4.
//

#import <Foundation/Foundation.h>
#import "NSRemoteShellSigner.h"
#import "NSRemoteShellHostKeyPreference.h"
#import <CoreGraphics/CoreGraphics.h>

#import "NSRemoteFile.h"

NS_ASSUME_NONNULL_BEGIN

// The webauthn-sk auth API needs the patched CSSH slice (every slice carries
// it since the SigilTTY/Libssh2Prebuild 2026-07-31 build); the guard scopes
// it to the platforms with a security-key ASAuthorization UI — macOS and iOS
// proper. Keep the public surface in lockstep with the .m guards
// (docs/design/fido-keys.md).
#if TARGET_OS_OSX || (TARGET_OS_IOS && !TARGET_OS_MACCATALYST)

/// The output of a platform WebAuthn getAssertion, handed back to the SSH
/// layer so it can assemble the "webauthn-sk-ecdsa-sha2-nistp256@openssh.com"
/// signature. Each field is the raw bytes straight off
/// ASAuthorizationSecurityKeyPublicKeyCredentialAssertion.
@interface NSRemoteShellSKAssertion : NSObject
/// ECDSA signature, ASN.1 DER encoded (assertion.signature).
@property (nonatomic, strong) NSData *signatureDER;
/// Raw authenticator data (assertion.rawAuthenticatorData):
/// rpIdHash(32) ‖ flags(1) ‖ counter(4) ‖ extensions(rest).
@property (nonatomic, strong) NSData *authenticatorData;
/// Raw clientDataJSON (assertion.rawClientDataJSON) — must embed the SSH
/// challenge as its base64url-no-pad "challenge" field.
@property (nonatomic, strong) NSData *clientDataJSON;
@end

/// Drives a platform WebAuthn getAssertion for an SK (FIDO2) key. Invoked
/// synchronously on the SSH event-loop thread during authentication, with the
/// raw bytes libssh2 wants signed. The implementation MUST block until the
/// user completes the assertion (present the system security-key sheet on the
/// main thread) and return the result, or nil to abort. The `challenge` bytes
/// must be base64url-no-pad encoded into the WebAuthn request's challenge.
typedef NSRemoteShellSKAssertion * _Nullable (^NSRemoteShellSKAssertionProvider)(NSData *challenge);

#endif // patched-CSSH platforms — security-key assertion types

/// Why the last shell channel ended — lets the app distinguish a clean
/// remote close (`exit`, server logout) from a broken link (network cut)
/// and from its own decision to stop.
typedef NS_ENUM(NSInteger, NSRemoteShellSessionEnd) {
    NSRemoteShellSessionEndUnknown = 0,
    /// The remote sent EOF / closed the channel in an orderly way.
    NSRemoteShellSessionEndRemoteClosed,
    /// A socket or protocol error killed the transport (cut network,
    /// keep-alive dead-peer detection, RST).
    NSRemoteShellSessionEndTransportError,
    /// The continuation handler asked to stop (app/user initiated).
    NSRemoteShellSessionEndContinuationEnded,
};

/// One step of dialing the TCP connection under the SSH session, so the app
/// can show where a connect is (resolving, which address) and why it failed
/// (refused, timed out, no route) instead of a single late "rejected".
typedef NS_ENUM(NSInteger, NSRemoteShellConnectStep) {
    /// Looking the host name up (never sent for an IP literal). `host`.
    NSRemoteShellConnectStepResolving = 0,
    /// The lookup answered. `host`, `addresses` in the order they are tried.
    NSRemoteShellConnectStepResolved,
    /// The lookup failed. `host`, `detail` = gai_strerror, `errorCode` = the
    /// getaddrinfo code (EAI_*).
    NSRemoteShellConnectStepResolveFailed,
    /// Dialing one address. `address`, `port`, `timeout` = this address's
    /// share of the connect budget in seconds.
    NSRemoteShellConnectStepDialing,
    /// That address failed. `address`, `port`, `errorCode` = errno
    /// (ETIMEDOUT when its share of the budget ran out), `detail` = strerror.
    NSRemoteShellConnectStepDialFailed,
    /// The TCP connection is up; the SSH handshake starts next. `address`, `port`.
    NSRemoteShellConnectStepConnected,
};

@interface NSRemoteShellConnectEvent : NSObject
@property (nonatomic, readonly) NSRemoteShellConnectStep step;
@property (nonatomic, readonly, copy) NSString *host;
@property (nonatomic, readonly) NSInteger port;
@property (nonatomic, readonly, nullable, copy) NSString *address;
@property (nonatomic, readonly, copy) NSArray<NSString *> *addresses;
@property (nonatomic, readonly) int errorCode;
@property (nonatomic, readonly, nullable, copy) NSString *detail;
@property (nonatomic, readonly) double timeout;
- (instancetype)initWithStep:(NSRemoteShellConnectStep)step
                        host:(NSString *)host
                        port:(NSInteger)port
                     address:(nullable NSString *)address
                   addresses:(nullable NSArray<NSString *> *)addresses
                   errorCode:(int)errorCode
                      detail:(nullable NSString *)detail
                     timeout:(double)timeout;
@end

/// Called synchronously on the shell's event-loop thread, during
/// requestConnectAndWait; hop to your own queue before touching UI.
typedef void (^NSRemoteShellConnectEventHandler)(NSRemoteShellConnectEvent *event);

@interface NSRemoteShell : NSObject

@property (nonatomic, readonly, getter=isConnected) BOOL connected;
@property (nonatomic, readonly, getter=isConnectedFileTransfer) BOOL connectedFileTransfer;
@property (nonatomic, readonly, getter=isAuthenticated) BOOL authenticated;

@property (nonatomic, readonly, strong) NSString *remoteHost;
@property (nonatomic, readonly, strong) NSNumber *remotePort;
@property (nonatomic, readonly, strong) NSNumber *operationTimeout;

@property (nonatomic, readonly, nullable, strong) NSString *resolvedRemoteIpAddress;
@property (nonatomic, readonly, nullable, strong) NSString *remoteBanner;
@property (atomic, readonly, nullable, copy) NSString *negotiatedKeyExchange;
@property (atomic, readonly, nullable, copy) NSString *negotiatedHostKeyAlgorithm;
/// Set before requestConnectAndWait. Applies to subsequent handshakes until reset.
@property (atomic) NSRemoteShellHostKeyPreference hostKeyPreference;
@property (nonatomic, readonly, nullable, strong) NSString *remoteFingerPrint;
// OpenSSH-style "SHA256:" + unpadded base64 host-key fingerprint, matching
// `ssh-keygen -l` output; used for known-host (TOFU) verification.
@property (nonatomic, readonly, nullable, strong) NSString *remoteFingerprintSHA256;

@property (nonatomic, readonly, strong) NSNumber *keepAliveInterval;
@property (nonatomic, readonly) BOOL keepAliveWantReply;
@property (nonatomic, readonly) NSInteger lastUsedLocalPort;

/// Why the newest local forward last failed to open its direct-tcpip
/// channel — libssh2's message, e.g. "Channel open failure (administratively
/// prohibited)"; nil until one has failed. Cleared by each
/// createPortForwardWithLocalPort. A connection dialed through the forward
/// only sees its socket close, so a jump-host caller reads this for the reason.
@property (atomic, readonly, nullable, copy) NSString *lastForwardOpenFailure;

/// Why the last interactive shell (beginShellWithTerminalType…) ended.
/// Reset to Unknown on every connect attempt.
@property (nonatomic, readonly) NSRemoteShellSessionEnd lastShellSessionEnd;

#pragma mark initializer

- (instancetype)init;
- (instancetype)setupConnectionHost:(NSString *)targetHost;
- (instancetype)setupConnectionPort:(NSNumber *)targetPort;
- (instancetype)setupConnectionTimeout:(NSNumber *)timeout;
- (instancetype)setupKeepAliveInterval:(NSNumber *)interval;
- (instancetype)setupKeepAliveWantReply:(BOOL)wantReply;
/// Budget in seconds for opening the TCP connection, shared across every
/// address the host resolves to (each gets an even share of what is left).
/// 0 (the default) uses the connection timeout. Without one, a host that
/// drops packets waited out the system SYN timeout (75 s) per address.
- (instancetype)setupTCPConnectTimeout:(NSNumber *)timeout;
/// Step-by-step progress of the TCP dial (see NSRemoteShellConnectStep).
- (instancetype)setupConnectEventHandler:(nullable NSRemoteShellConnectEventHandler)handler;

#pragma mark event loop

- (void)handleRequestsIfNeeded;
- (void)explicitRequestStatusPickup;

#pragma mark connection

- (void)requestConnectAndWait;
- (void)requestDisconnectAndWait;

#pragma mark authenticate

- (void)authenticateWith:(NSString *)username
             andPassword:(NSString *)password;
- (void)authenticateWith:(NSString *)username
            andPublicKey:(nullable NSString *)publicKey
           andPrivateKey:(NSString *)privateKey
             andPassword:(nullable NSString *)password;

/// Pass a binary SSH public key. The signer runs synchronously on the
/// session loop after server acceptance. Call this method off main.
- (void)authenticateWith:(NSString *)username
           publicKeyBlob:(NSData *)blob
                  signer:(NSRemoteShellSigner)signer;

#pragma mark security key (FIDO / webauthn-sk) authentication

#if TARGET_OS_OSX || (TARGET_OS_IOS && !TARGET_OS_MACCATALYST)
/// Authenticate with a hardware security key (FIDO2 / webauthn-sk). `privateKey`
/// is the openssh-key-v1 sk-ecdsa container (PEM text); `origin` is the WebAuthn
/// origin string (e.g. https://sigiltty.com) emitted into the signature. Blocks
/// until the assertion completes — call this OFF the main thread so the provider
/// can drive the system sheet on main.
- (void)authenticateWith:(NSString *)username
            skPrivateKey:(NSData *)privateKey
                  origin:(NSString *)origin
       assertionProvider:(NSRemoteShellSKAssertionProvider)provider;
#endif // patched-CSSH platforms — security-key authentication

#pragma mark helper

- (nullable NSString *)getLastError;
- (nullable NSString*)getLastFileTransferError;

#pragma mark execution

- (int)beginExecuteWithCommand:(NSString*)withCommand
                   withTimeout:(NSNumber*)withTimeoutSecond
                  withOnCreate:(dispatch_block_t)withOnCreate
                    withOutput:(nullable void (^)(NSString*))withOutput
       withContinuationHandler:(nullable BOOL (^)(void))withContinuationBlock;

- (void)beginShellWithTerminalType:(nullable NSString*)withTerminalType
                      withOnCreate:(dispatch_block_t)withOnCreate
                  withTerminalSize:(nullable CGSize (^)(void))withRequestTerminalSize
               withWriteDataBuffer:(nullable NSString* (^)(void))withWriteDataBuffer
// Output is delivered as raw bytes: a pty stream carries arbitrary encodings
// and control sequences, so decoding it to a string here would drop every
// chunk that is not valid UTF-8. Callers own the decoding (the terminal feeds
// the bytes straight to the emulator).
              withOutputDataBuffer:(void (^)(NSData * _Nonnull))withOutputDataBuffer
           withContinuationHandler:(BOOL (^)(void))withContinuationBlock;

// Same as above plus a raw INPUT channel: length-delimited binary bytes
// pulled on demand ahead of the string buffer each tick. Binary protocols
// riding the terminal stream (ZMODEM upload) need this — a UTF-8 round
// trip mangles bytes >= 0x80. Return nil/empty when nothing is pending.
- (void)beginShellWithTerminalType:(nullable NSString*)withTerminalType
                      withOnCreate:(dispatch_block_t)withOnCreate
                  withTerminalSize:(nullable CGSize (^)(void))withRequestTerminalSize
               withWriteDataBuffer:(nullable NSString* (^)(void))withWriteDataBuffer
            withRawWriteDataBuffer:(nullable NSData* _Nullable (^)(void))withRawWriteDataBuffer
              withOutputDataBuffer:(void (^)(NSData * _Nonnull))withOutputDataBuffer
           withContinuationHandler:(BOOL (^)(void))withContinuationBlock;

// Runs a single remote command on a PTY-backed exec channel: the shell
// variant's full terminal plumbing (env requests, pty + size chain, string
// and raw input buffers, raw byte output) with `withCommand` in place of a
// login shell. Interactive TUI processes launched directly (e.g. `herdr
// terminal attach`) need the pty — the plain beginExecuteWithCommand:
// channel has none, so they refuse to start. Blocks the calling thread
// until the channel terminates and returns the command's exit status (0
// when the channel never started — read lastShellSessionEnd to tell the
// two apart). Ends publish to lastShellSessionEnd exactly like the shell
// variant: an exec-with-pty channel IS the interactive session of its
// connection.
- (int)beginExecuteWithCommand:(NSString*)withCommand
              withTerminalType:(nullable NSString*)withTerminalType
                  withOnCreate:(dispatch_block_t)withOnCreate
              withTerminalSize:(nullable CGSize (^)(void))withRequestTerminalSize
           withWriteDataBuffer:(nullable NSString* (^)(void))withWriteDataBuffer
        withRawWriteDataBuffer:(nullable NSData* _Nullable (^)(void))withRawWriteDataBuffer
          withOutputDataBuffer:(void (^)(NSData * _Nonnull))withOutputDataBuffer
       withContinuationHandler:(BOOL (^)(void))withContinuationBlock;

// The same PTY-backed exec channel, as a side channel next to the
// connection's interactive session (SigilTTY's Assistant shell): its end is
// returned to the caller only — lastShellSessionEnd, which reports why the
// interactive session ended, is never written — and agent forwarding is not
// requested on it. onCreate fires only once the command has started; a
// channel that never started returns 0 without calling it.
- (int)beginAuxiliaryExecuteWithCommand:(NSString*)withCommand
                       withTerminalType:(nullable NSString*)withTerminalType
                           withOnCreate:(dispatch_block_t)withOnCreate
                       withTerminalSize:(nullable CGSize (^)(void))withRequestTerminalSize
                    withWriteDataBuffer:(nullable NSString* (^)(void))withWriteDataBuffer
                 withRawWriteDataBuffer:(nullable NSData* _Nullable (^)(void))withRawWriteDataBuffer
                   withOutputDataBuffer:(void (^)(NSData * _Nonnull))withOutputDataBuffer
                withContinuationHandler:(BOOL (^)(void))withContinuationBlock;

#pragma mark agent forwarding

// Enables SSH agent forwarding on the next interactive shell. `handler` is
// invoked on the event-loop thread with the raw bytes read from the reverse
// auth-agent channel and returns the bytes to write back (nil/empty while a
// request is still incomplete). Set it BEFORE beginShellWithTerminalType;
// passing nil disables forwarding for subsequent shells.
- (void)installAgentForwardHandler:(nullable NSData * _Nullable (^)(NSData * _Nonnull incoming))handler;

#pragma mark shell environment

// Environment variables to request on the next interactive shell (e.g.
// COLORTERM=truecolor). Each pair is sent as an SSH `env` channel request
// right before the pty/shell request. Set it BEFORE beginShellWithTerminalType;
// passing nil/empty clears it for subsequent shells. A rejected request is
// non-fatal — the shell still opens — and sshd only honors variables listed in
// its `AcceptEnv` allowlist, so delivery is best-effort.
- (void)installShellEnvironment:(nullable NSDictionary<NSString*, NSString*>*)environment;

#pragma mark port map

- (void)createPortForwardWithLocalPort:(NSNumber*)localPort
                 withForwardTargetHost:(NSString*)targetHost
                 withForwardTargetPort:(NSNumber*)targetPort
                          withOnCreate:(dispatch_block_t)withOnCreate
               withContinuationHandler:(BOOL (^)(void))continuationBlock;

- (void)createPortForwardWithRemotePort:(NSNumber*)remotePort
                  withForwardTargetHost:(NSString*)targetHost
                  withForwardTargetPort:(NSNumber*)targetPort
                           withOnCreate:(dispatch_block_t)withOnCreate
                withContinuationHandler:(BOOL (^)(void))continuationBlock;

#pragma mark sftp

typedef void (^NSRemoteFileTransferProgressBlock)(NSString *filename, NSProgress *uploadProgress, long bytesPerSecond);
typedef void (^NSRemoteFileDeleteProgressBlock)(NSString *currentFile);

- (void)requestConnectFileTransferAndWait;
- (void)requestDisconnectFileTransferAndWait;
- (nullable NSArray<NSRemoteFile*>*)requestFileListAt:(NSString*)atDirPath;
- (nullable NSRemoteFile*)requestFileInfoAt:(NSString*)atPath;
- (nullable NSString*)requestRealpathAt:(NSString*)atPath;
- (BOOL)requestRenameFileAndWait:(NSString*)atPath
                     withNewPath:(NSString*)newPath;
- (BOOL)requestUploadForFileAndWait:(NSString*)atPath
                        toDirectory:(NSString*)toDirectory
                         onProgress:(NSRemoteFileTransferProgressBlock _Nonnull)onProgress
            withContinuationHandler:(BOOL (^)(void))continuationBlock;
- (BOOL)requestDeleteForFileAndWait:(NSString*)atPath
                  withProgressBlock:(NSRemoteFileDeleteProgressBlock _Nonnull)onProgress
            withContinuationHandler:(BOOL (^)(void))continuationBlock;
//- (void)requestDeleteUsingRMCommandForFileAndWait:(NSString*)atPath; // how to escape parameters safely?
- (BOOL)requestCreateDirAndWait:(NSString*)atPath;
- (BOOL)requestDownloadFromFileAndWait:(NSString*)atPath
                           toLocalPath:(NSString*)toPath
                            onProgress:(NSRemoteFileTransferProgressBlock _Nonnull)onProgress               withContinuationHandler:(BOOL (^)(void))continuationBlock;

#pragma mark destory

/// This function is used to force shutdown everything, including the run loop and it's associated thread
/// when ARC is not working, call this function
- (void)destroyPermanently;

@end

NS_ASSUME_NONNULL_END
