//
//  NSRemoteShell.m
//
//
//  Created by Lakr Aream on 2022/2/4.
//

#import "NSRemoteShell.h"

#import "TSEventLoop.h"

#import "NSRemoteChannel.h"
#import "NSRemoteChannelAgentForward.h"
#import "NSLocalForward.h"
#import "NSRemoteForward.h"

#import "GenericHeaders.h"
#import "GenericNetworking.h"

#import "Constructor.h"

typedef struct {
    __unsafe_unretained NSRemoteShellSigner signer;
    NSTimeInterval signingTime;
} SignContext;

static LIBSSH2_USERAUTH_PUBLICKEY_SIGN_FUNC(signWithProvider) {
    SignContext *ctx = *abstract;
    NSTimeInterval start = NSProcessInfo.processInfo.systemUptime;
    NSData *payload = ctx->signer([NSData dataWithBytes:data length:data_len]);
    ctx->signingTime += NSProcessInfo.processInfo.systemUptime - start;
    if (!payload.length || payload.length > UINT32_MAX) return LIBSSH2_ERROR_DECRYPT;
    // This session uses the default malloc/free allocator.
    *sig = malloc(payload.length);
    if (!*sig) return LIBSSH2_ERROR_ALLOC;
    *sig_len = payload.length;
    memcpy(*sig, payload.bytes, *sig_len);
    return 0;
}

// Move only the plain Ed25519 entry behind plain ECDSA. Keep the linked
// library's certificate order and supported algorithm set intact.
static void preferECDSAHostKey(LIBSSH2_SESSION *session) {
    const char **methods = NULL;
    int count = libssh2_session_supported_algs(session, LIBSSH2_METHOD_HOSTKEY, &methods);
    if (count < 0) return;
    NSMutableArray<NSString *> *names = [NSMutableArray arrayWithCapacity:count];
    for (int i = 0; i < count; i++) {
        [names addObject:[NSString stringWithUTF8String:methods[i]]];
    }
    libssh2_free(session, (void *)methods);
    NSUInteger ed = [names indexOfObject:@"ssh-ed25519"];
    NSUInteger lastECDSA = [names indexOfObjectWithOptions:NSEnumerationReverse
                                    passingTest:^BOOL(NSString *name, NSUInteger idx, BOOL *stop) {
        return [name hasPrefix:@"ecdsa-sha2-nistp"] && ![name containsString:@"-cert-"];
    }];
    if (lastECDSA == NSNotFound || ed >= lastECDSA) return;
    [names removeObjectAtIndex:ed];
    [names insertObject:@"ssh-ed25519" atIndex:lastECDSA];
    libssh2_session_method_pref(session, LIBSSH2_METHOD_HOSTKEY,
                               [names componentsJoinedByString:@","].UTF8String);
}

@interface NSRemoteShell ()
@property (atomic, readwrite, nullable, copy) NSString *negotiatedHostKeyAlgorithm;
@property (atomic, readwrite, nullable, copy) NSString *negotiatedKeyExchange;

@property (nonatomic, readwrite, assign) BOOL destroyed;

@property (nonatomic, readonly, nonnull, strong) TSEventLoop *associatedLoop;

@property (nonatomic, readwrite, nonnull, strong) NSString *remoteHost;
@property (nonatomic, readwrite, nonnull, strong) NSNumber *remotePort;
@property (nonatomic, readwrite, nonnull, strong) NSNumber *operationTimeout;
@property (nonatomic, readwrite, nonnull, strong) NSNumber *tcpConnectTimeout;
@property (atomic, readwrite, nullable, copy) NSRemoteShellConnectEventHandler connectEventHandler;

@property (nonatomic, readwrite, nullable, strong) NSString *resolvedRemoteIpAddress;
@property (nonatomic, readwrite, nullable, strong) NSString *remoteBanner;
@property (nonatomic, readwrite, nullable, strong) NSString *remoteFingerPrint;
@property (nonatomic, readwrite, nullable, strong) NSString *remoteFingerprintSHA256;
@property (nonatomic, readwrite, nullable, strong) NSString *lastError;
@property (atomic, readwrite, nullable, copy) NSString *lastForwardOpenFailure;
@property (nonatomic, readwrite, nullable, strong) NSString *lastFileTransferError;

@property (nonatomic, readwrite, getter=isConnected) BOOL connected;
@property (nonatomic, readwrite, getter=isConnectedFileTransfer) BOOL connectedFileTransfer;
@property (nonatomic, readwrite, getter=isAuthenticated) BOOL authenticated;

@property (nonatomic, readwrite, assign) int associatedSocket;
@property (nonatomic, readwrite, nullable, assign) LIBSSH2_SESSION *associatedSession;
@property (nonatomic, readwrite, nullable, assign) LIBSSH2_SFTP *associatedFileTransfer;
@property (nonatomic, readwrite, nullable, strong) dispatch_source_t associatedSocketSource;

@property (nonatomic, readwrite, nonnull, strong) NSMutableArray<id<NSRemoteOperableObject>> *operableObjects;
@property (nonatomic, readwrite, nonnull, strong) NSMutableArray *requestInvokations;
@property (nonatomic, readwrite, nonnull, strong) NSLock *requestLoopLock;

// SSH agent forwarding: the handler answers reverse-channel agent requests;
// pendingAgentChannels holds channels accepted inside the libssh2 callback
// (which fires mid-iteration over operableObjects) until the event loop can
// safely merge them in.
@property (nonatomic, readwrite, nullable, strong) NSRemoteAgentForwardHandler agentForwardHandler;
@property (nonatomic, readwrite, nonnull, strong) NSMutableArray<id<NSRemoteOperableObject>> *pendingAgentChannels;

@property (nonatomic, readwrite, nullable, strong) NSDictionary<NSString*, NSString*> *shellEnvironment;

@property (nonatomic, readwrite, assign) unsigned keepAliveAttampt;
@property (nonatomic, readwrite, nullable, strong) NSDate *keepAliveLastSuccessAttampt;

@property (nonatomic, readwrite, strong) NSNumber *keepAliveInterval;
@property (nonatomic, readwrite) BOOL keepAliveWantReply;

// Stamped by the transport recv hook on every byte from the server
// (atomic: written on the event-loop thread, read wherever). Drives the
// keep-alive dead-peer check: with want_reply on, a live server answers
// every keep-alive, so prolonged silence means the link is gone.
@property (readwrite, assign) CFAbsoluteTime lastServerDataTimestamp;

@property (nonatomic, readwrite, assign) NSRemoteShellSessionEnd lastShellSessionEnd;

// Methods the server offered on the first userauth "none" probe, cached for
// the connection: every later probe would count against sshd's MaxAuthTries.
@property (nonatomic, readwrite, nullable, strong) NSString *serverAuthMethods;
// The password the keyboard-interactive callback answers with — set only
// for the duration of one libssh2_userauth_keyboard_interactive call.
@property (nonatomic, readwrite, nullable, strong) NSString *keyboardInteractivePassword;

// Called from the libssh2 AUTHAGENT callback (event-loop thread) to take
// ownership of a reverse auth-agent channel.
- (void)unsafeAcceptAgentForwardChannel:(LIBSSH2_CHANNEL *)channel;

@end

// libssh2 AUTHAGENT callback: `*abstract` is the NSRemoteShell set as the
// session's user data in libssh2_session_init_ex. Fires on the event-loop
// thread while a shell-channel read is processing an incoming packet.
static void sigiltty_authagent_open(LIBSSH2_SESSION *session,
                                      LIBSSH2_CHANNEL *channel,
                                      void **abstract) {
    if (!abstract || !*abstract || !channel) { return; }
    NSRemoteShell *shell = (__bridge NSRemoteShell *)(*abstract);
    [shell unsafeAcceptAgentForwardChannel:channel];
}

// Transport recv hook (LIBSSH2_CALLBACK_RECV): same behavior as libssh2's
// default (-errno on failure), plus a timestamp on every successful read so
// the keep-alive check can tell a silent-dead link from a quiet-but-live one.
static ssize_t sigiltty_transport_recv(libssh2_socket_t sock,
                                       void *buffer,
                                       size_t length,
                                       int flags,
                                       void **abstract) {
    ssize_t n = recv(sock, buffer, length, flags);
    if (n > 0 && abstract && *abstract) {
        NSRemoteShell *shell = (__bridge NSRemoteShell *)(*abstract);
        shell.lastServerDataTimestamp = CFAbsoluteTimeGetCurrent();
    }
    return (n < 0) ? -errno : n;
}

// libssh2 keyboard-interactive callback: `*abstract` is the NSRemoteShell
// (session user data). Answers every echo-off prompt with the password —
// the single "Password:" prompt PAM-backed sshd sends (FreeBSD's default
// sshd offers only publickey,keyboard-interactive). Echoed prompts (a
// username, an OTP label) get an empty answer rather than the password.
// libssh2 frees each response.text with the session's free function, which
// is libc free() since the session is built with default allocators.
static void sigiltty_kbdint_response(const char *name, int name_len,
                                     const char *instruction, int instruction_len,
                                     int num_prompts,
                                     const LIBSSH2_USERAUTH_KBDINT_PROMPT *prompts,
                                     LIBSSH2_USERAUTH_KBDINT_RESPONSE *responses,
                                     void **abstract) {
    (void)name; (void)name_len; (void)instruction; (void)instruction_len;
    NSString *password = nil;
    if (abstract && *abstract) {
        NSRemoteShell *shell = (__bridge NSRemoteShell *)(*abstract);
        password = shell.keyboardInteractivePassword;
    }
    const char *pwd = password ? [password UTF8String] : "";
    for (int i = 0; i < num_prompts; i++) {
        const char *answer = prompts[i].echo ? "" : pwd;
        responses[i].text = strdup(answer);
        responses[i].length = responses[i].text ? (unsigned int)strlen(answer) : 0;
    }
}

// The webauthn-sk sign path needs the patched CSSH slice (SigilTTY/
// Libssh2Prebuild fork — every slice carries it since the 2026-07-31 build).
// The guard now only scopes the API to the platforms the app actually
// supports security keys on: macOS and iOS proper. Catalyst/tvOS/visionOS
// keep it off — no matching ASAuthorization security-key UI there
// (docs/design/fido-keys.md).
#if TARGET_OS_OSX || (TARGET_OS_IOS && !TARGET_OS_MACCATALYST)

// Context threaded through libssh2's SK abstract pointer down to the sign
// callback. `libssh2_userauth_publickey_sk(session, …, &skAbstract)` stores our
// pointer as sk_info.orig_abstract, and libssh2_sign_sk hands that same pointer
// back as the callback's `void **abstract` — so *abstract is &(this struct).
typedef struct {
    __unsafe_unretained NSRemoteShellSKAssertionProvider provider;
    const char *origin;   // borrowed C string, not owned
} SigilttySKSignContext;

// Extract raw 32-byte r and s from an ASN.1 DER ECDSA signature
// (SEQUENCE { INTEGER r, INTEGER s }); P-256 component lengths always fit in
// one length byte. Leading DER sign-pad zeros are trimmed then the value is
// left-padded into a fixed 32-byte field (libssh2's mpint store re-adds the
// OpenSSH leading zero when the MSB is set).
static BOOL sigiltty_der_to_rs(const unsigned char *der, size_t derlen,
                               unsigned char r[32], unsigned char s[32]) {
    if (!der || derlen < 8 || der[0] != 0x30) { return NO; }
    size_t i = 1;
    if (der[i++] & 0x80) { return NO; }               // long-form seq length: unexpected
    if (i >= derlen || der[i++] != 0x02) { return NO; }
    size_t rlen = der[i++];
    if (rlen == 0 || i + rlen > derlen) { return NO; }
    const unsigned char *rp = der + i; i += rlen;
    if (i >= derlen || der[i++] != 0x02) { return NO; }
    size_t slen = der[i++];
    if (slen == 0 || i + slen > derlen) { return NO; }
    const unsigned char *sp = der + i;
    while (rlen > 0 && *rp == 0x00) { rp++; rlen--; }
    while (slen > 0 && *sp == 0x00) { sp++; slen--; }
    if (rlen > 32 || slen > 32) { return NO; }
    memset(r, 0, 32); memcpy(r + (32 - rlen), rp, rlen);
    memset(s, 0, 32); memcpy(s + (32 - slen), sp, slen);
    return YES;
}

// libssh2 SK sign callback (webauthn-sk variant). Runs on the event-loop
// thread; blocks inside the provider until the platform WebAuthn assertion is
// available, then fills LIBSSH2_SK_SIG_INFO. All five out-buffers are malloc'd
// here and freed by libssh2's session allocator (default = malloc/free, since
// the session is built with libssh2_session_init_ex(0,0,0,…)).
static LIBSSH2_USERAUTH_SK_SIGN_FUNC(sigiltty_sk_sign) {
    (void)session; (void)algorithm; (void)flags;
    (void)application; (void)key_handle; (void)key_handle_len;
    if (!abstract || !*abstract) { return -1; }
    SigilttySKSignContext *ctx = (SigilttySKSignContext *)(*abstract);
    if (!ctx->provider) { return -1; }

    @autoreleasepool {
        NSData *challenge = [NSData dataWithBytes:data length:data_len];
        NSRemoteShellSKAssertion *assertion = ctx->provider(challenge);
        if (!assertion || !assertion.signatureDER ||
            !assertion.authenticatorData || !assertion.clientDataJSON) {
            return -1;
        }
        const unsigned char *ad = assertion.authenticatorData.bytes;
        size_t adlen = assertion.authenticatorData.length;
        if (adlen < 37) { return -1; }

        unsigned char r[32], s[32];
        if (!sigiltty_der_to_rs(assertion.signatureDER.bytes,
                                assertion.signatureDER.length, r, s)) {
            return -1;
        }

        sig_info->sig_r = malloc(32); memcpy(sig_info->sig_r, r, 32);
        sig_info->sig_r_len = 32;
        sig_info->sig_s = malloc(32); memcpy(sig_info->sig_s, s, 32);
        sig_info->sig_s_len = 32;
        sig_info->flags = ad[32];
        sig_info->counter = ((uint32_t)ad[33] << 24) | ((uint32_t)ad[34] << 16) |
                            ((uint32_t)ad[35] << 8)  |  (uint32_t)ad[36];

        sig_info->use_webauthn = 1;
        const char *origin = ctx->origin ? ctx->origin : "https://sigiltty.com";
        size_t olen = strlen(origin);
        sig_info->webauthn_origin = malloc(olen ? olen : 1);
        memcpy(sig_info->webauthn_origin, origin, olen);
        sig_info->webauthn_origin_len = olen;

        size_t cdlen = assertion.clientDataJSON.length;
        sig_info->webauthn_client_data = malloc(cdlen ? cdlen : 1);
        memcpy(sig_info->webauthn_client_data, assertion.clientDataJSON.bytes, cdlen);
        sig_info->webauthn_client_data_len = cdlen;

        size_t extlen = adlen - 37;   // authenticator extensions (empty for YubiKey)
        sig_info->webauthn_extensions = malloc(extlen ? extlen : 1);
        if (extlen) { memcpy(sig_info->webauthn_extensions, ad + 37, extlen); }
        sig_info->webauthn_extensions_len = extlen;
    }
    return 0;
}

@implementation NSRemoteShellSKAssertion
@end

#endif // patched-CSSH platforms — SK sign machinery

@implementation NSRemoteShellConnectEvent

- (instancetype)initWithStep:(NSRemoteShellConnectStep)step
                        host:(NSString *)host
                        port:(NSInteger)port
                     address:(NSString *)address
                   addresses:(NSArray<NSString *> *)addresses
                   errorCode:(int)errorCode
                      detail:(NSString *)detail
                     timeout:(double)timeout {
    self = [super init];
    if (self) {
        _step = step;
        _host = [host copy];
        _port = port;
        _address = [address copy];
        _addresses = [addresses copy] ?: @[];
        _errorCode = errorCode;
        _detail = [detail copy];
        _timeout = timeout;
    }
    return self;
}

@end

@implementation NSRemoteShell

#pragma mark init

- (instancetype)init {
    self = [super init];
    
    if (self) {
        _destroyed = NO;
        _associatedLoop = [[TSEventLoop alloc] initWithParent:self];
        _remoteHost = @"";
        _remotePort = @(22);
        _operationTimeout = @(8);
        _tcpConnectTimeout = @(0);
        _connected = NO;
        _authenticated = NO;
        _resolvedRemoteIpAddress = NULL;
        _lastError = NULL;
        _associatedSocket = 0;
        _associatedSession = NULL;
        _associatedFileTransfer = NULL;
        _lastUsedLocalPort = 0;
        _operableObjects = [[NSMutableArray alloc] init];
        _requestInvokations = [[NSMutableArray alloc] init];
        _pendingAgentChannels = [[NSMutableArray alloc] init];
        _requestLoopLock = [[NSLock alloc] init];
        _keepAliveInterval = @(0);  // Default: disabled
        _keepAliveWantReply = NO;
    }
    
    return self;
}

- (void)dealloc {
    self.destroyed = YES;
    NSLog(@"shell object at %p deallocating", self);
    [self.requestLoopLock lock];
    [self unsafeDisconnect];
    [self.associatedLoop destroyLoop];
    [self.requestLoopLock unlock];
}

- (void)destroyPermanently {
    if (self.destroyed) { return; }
    self.destroyed = YES;
    NSLog(@"shell object at %p destroy permanently", self);
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0), ^{
        [self.requestLoopLock lock];
        [self.associatedLoop destroyLoop];
        [self unsafeDisconnect];
        // so there won't be any connect request semaphore f***ing us
        for (dispatch_block_t invocation in self.requestInvokations) {
            if (invocation) { invocation(); }
        }
        // call again to make sure no connect invocation
        [self unsafeDisconnect];
        [self.requestInvokations removeAllObjects];
        // and no more semaphore sitting there in sub channels
        for (id<NSRemoteOperableObject> object in [self.operableObjects copy]) {
            [object unsafeDisconnectAndPrepareForRelease];
        }
        [self.operableObjects removeAllObjects];
        // should cancel any source
        [self unsafeDispatchSourceMakeDecision];
        [self.requestLoopLock unlock];
    });
}

- (instancetype)setupConnectionHost:(NSString*)targetHost {
    @synchronized(self) {
        [self setRemoteHost:targetHost];
    }
    return self;
}

- (instancetype)setupConnectionPort:(NSNumber*)targetPort {
    @synchronized(self) {
        [self setRemotePort:targetPort];
    }
    return self;
}

- (instancetype)setupConnectionTimeout:(NSNumber*)timeout {
    if (timeout.doubleValue < 1) {
        NSLog(@"setting timeout value %@ below 1 is not supported", [timeout stringValue]);
#if DEBUG
        NSLog(@"for debug purpose, call ivar setter on operationTimeout with a NSNumber");
#endif
        return self;
    }
    @synchronized(self) {
        [self setOperationTimeout:timeout];
    }
    return self;
}

- (instancetype)setupTCPConnectTimeout:(NSNumber *)timeout {
    @synchronized(self) {
        [self setTcpConnectTimeout:timeout ?: @(0)];
    }
    return self;
}

- (instancetype)setupConnectEventHandler:(NSRemoteShellConnectEventHandler)handler {
    self.connectEventHandler = handler;
    return self;
}

- (instancetype)setupKeepAliveInterval:(NSNumber *)interval {
    @synchronized(self) {
        [self setKeepAliveInterval:interval];
    }
    return self;
}

- (instancetype)setupKeepAliveWantReply:(BOOL)wantReply {
    @synchronized(self) {
        [self setKeepAliveWantReply:wantReply];
    }
    return self;
}

// MARK: - EVENT LOOP

- (void)handleRequestsIfNeeded {
    if (![self.requestLoopLock tryLock]) {
        return;
    }
    @synchronized (self.requestInvokations) {
        for (dispatch_block_t invocation in self.requestInvokations) {
            if (invocation) { invocation(); }
        }
        [self.requestInvokations removeAllObjects];
        [self unsafeKeepAliveCheck];
        [self unsafeDispatchSourceMakeDecision];
        NSMutableArray *newArray = [[NSMutableArray alloc] init];
        for (id<NSRemoteOperableObject> object in [self.operableObjects copy]) {
#define NSRemoteOperableObjectCheck(OBJECT) \
do { \
if (!(OBJECT)) { continue; } \
if (![(OBJECT) unsafeInsanityCheckAndReturnDidSuccess]) { \
[(OBJECT) unsafeDisconnectAndPrepareForRelease]; \
continue; \
} \
} while (0);
            NSRemoteOperableObjectCheck(object);
            [object unsafeCallNonblockingOperations];
            NSRemoteOperableObjectCheck(object);
            [newArray addObject:object];
        }
        // Merge any reverse auth-agent channels accepted during the loop
        // (the libssh2 callback appends them here to avoid mutating the
        // array being iterated); they start servicing on the next tick.
        @synchronized (self.pendingAgentChannels) {
            [newArray addObjectsFromArray:self.pendingAgentChannels];
            [self.pendingAgentChannels removeAllObjects];
        }
        self.operableObjects = newArray;
        [self unsafeDispatchSourceMakeDecision];
    }
    [self unsafeReadLastError];
    [self.requestLoopLock unlock];
}

- (void)explicitRequestStatusPickup {
    @synchronized (self.associatedLoop) {
        [self.associatedLoop explicitRequestHandle];
    }
}

// MARK: - API

#pragma control

- (void)requestConnectAndWait {
    if (self.destroyed) return;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __weak typeof(self) magic = self;
    @synchronized (self.requestInvokations) {
        id block = [^{
            [magic unsafeConnect];
            DISPATCH_SEMAPHORE_CHECK_SIGNLE(sem);
        } copy];
        [self.requestInvokations addObject:block];
    }
    [self explicitRequestStatusPickup];
    MakeDispatchSemaphoreWaitWithTimeout(sem)
}

- (void)requestDisconnectAndWait {
    if (self.destroyed) return;
    
    /*
     kill these values so we will clean the things up if in fly
     especially for file transfer
     the loop for read and loop for write will check the connectedFileTransfer
     each time before execution io rw
     so we won't wait too much time before f**k up
     */
    self.connected = NO;
    self.connectedFileTransfer = NO;
    self.authenticated = NO;
    
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __weak typeof(self) magic = self;
    @synchronized (self.requestInvokations) {
        id block = [^{
            [magic unsafeDisconnect];
            DISPATCH_SEMAPHORE_CHECK_SIGNLE(sem);
        } copy];
        [self.requestInvokations addObject:block];
    }
    [self.associatedLoop explicitRequestHandle];
    dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
}

- (void)authenticateWith:(NSString*)username andPassword:(NSString*)password {
    if (self.destroyed) return;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __weak typeof(self) magic = self;
    @synchronized (self.requestInvokations) {
        id block = [^{
            [magic unsafeAuthenticateWith:username
                              andPassword:password];
            DISPATCH_SEMAPHORE_CHECK_SIGNLE(sem);
        } copy];
        [self.requestInvokations addObject:block];
    }
    [self.associatedLoop explicitRequestHandle];
    MakeDispatchSemaphoreWaitWithTimeout(sem)
}

- (void)authenticateWith:(NSString *)username
           publicKeyBlob:(NSData *)blob
                  signer:(NSRemoteShellSigner)signer {
    if (!username.length || !blob.length || !signer) return;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __weak typeof(self) weakSelf = self;
    @synchronized (self.requestInvokations) {
        if (self.destroyed) return;
        [self.requestInvokations addObject:[^{
            [weakSelf unsafeAuthenticateWith:username publicKeyBlob:blob signer:signer];
            dispatch_semaphore_signal(sem);
        } copy]];
    }
    [self.associatedLoop explicitRequestHandle];
    dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
}

- (void)unsafeAuthenticateWith:(NSString *)username
                 publicKeyBlob:(NSData *)blob
                        signer:(NSRemoteShellSigner)signer {
    if (self.destroyed || self.authenticated || ![self unsafeValidateSession]) return;
    LIBSSH2_SESSION *session = self.associatedSession;
    SignContext ctx = { signer, 0 };
    void *context = &ctx;
    // Bound network waits separately from the system authorization sheet.
    NSTimeInterval timeout = self.operationTimeout.doubleValue;
    NSTimeInterval start = NSProcessInfo.processInfo.systemUptime;
    int rc;
    do {
        rc = libssh2_userauth_publickey(session, username.UTF8String,
                                        blob.bytes, blob.length, signWithProvider, &context);
        if (rc != LIBSSH2_ERROR_EAGAIN) break;
        if (timeout > 0 && NSProcessInfo.processInfo.systemUptime - start - ctx.signingTime >= timeout) {
            libssh2_session_set_last_error(session, LIBSSH2_ERROR_TIMEOUT, "Public key authentication timed out");
            break;
        }
        usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT);
    } while (!self.destroyed);
    [self unsafeReadLastError];
    self.authenticated = rc == 0;
}

- (void)authenticateWith:(NSString*)username andPublicKey:(NSString*)publicKey andPrivateKey:(NSString*)privateKey andPassword:(NSString*)password {
    if (self.destroyed) return;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __weak typeof(self) magic = self;
    @synchronized (self.requestInvokations) {
        id block = [^{
            [magic unsafeAuthenticateWith:username
                             andPublicKey:publicKey
                            andPrivateKey:privateKey
                              andPassword:password];
            DISPATCH_SEMAPHORE_CHECK_SIGNLE(sem);
        } copy];
        [self.requestInvokations addObject:block];
    }
    [self.associatedLoop explicitRequestHandle];
    MakeDispatchSemaphoreWaitWithTimeout(sem)
}

#if TARGET_OS_OSX || (TARGET_OS_IOS && !TARGET_OS_MACCATALYST)
- (void)authenticateWith:(NSString*)username
            skPrivateKey:(NSData*)privateKey
                  origin:(NSString*)origin
       assertionProvider:(NSRemoteShellSKAssertionProvider)provider {
    if (self.destroyed) return;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __weak typeof(self) magic = self;
    @synchronized (self.requestInvokations) {
        id block = [^{
            [magic unsafeAuthenticateWith:username
                             skPrivateKey:privateKey
                                   origin:origin
                        assertionProvider:provider];
            DISPATCH_SEMAPHORE_CHECK_SIGNLE(sem);
        } copy];
        [self.requestInvokations addObject:block];
    }
    [self.associatedLoop explicitRequestHandle];
    // Wait without the operation-timeout ceiling: a security-key assertion
    // gates on the human (touch + PIN) and can outrun any fixed timeout.
    dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
}
#endif // patched-CSSH platforms — SK public wrapper

#pragma exec

- (int)beginExecuteWithCommand:(NSString*)withCommand
                   withTimeout:(NSNumber*)withTimeoutSecond
                  withOnCreate:(dispatch_block_t)withOnCreate
                    withOutput:(nullable void (^)(NSString*))withOutput
       withContinuationHandler:(nullable BOOL (^)(void))withContinuationBlock {
    if (self.destroyed) return 0;
    __block int exitCode = 0;
    NSLog(@"requesting execute: %@", withCommand);
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __weak typeof(self) magic = self;
    @synchronized (self.requestInvokations) {
        id block = [^{
            [magic unsafeExecuteRemote:withCommand
                       withExecTimeout:withTimeoutSecond
                          withOnCreate:withOnCreate
                            withOutput:withOutput
               withContinuationHandler:withContinuationBlock
                       withSetExitCode:&exitCode
               withCompletionSemaphore:sem];
        } copy];
        [self.requestInvokations addObject:block];
    }
    [self.associatedLoop explicitRequestHandle];
    dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
    return exitCode;
}

- (void)beginShellWithTerminalType:(nullable NSString*)withTerminalType
                      withOnCreate:(dispatch_block_t)withOnCreate
                  withTerminalSize:(nullable CGSize (^)(void))withRequestTerminalSize
               withWriteDataBuffer:(nullable NSString* (^)(void))withWriteDataBuffer
              withOutputDataBuffer:(void (^)(NSData * _Nonnull))withOutputDataBuffer
           withContinuationHandler:(BOOL (^)(void))withContinuationBlock;
{
    [self beginShellWithTerminalType:withTerminalType
                        withOnCreate:withOnCreate
                    withTerminalSize:withRequestTerminalSize
                 withWriteDataBuffer:withWriteDataBuffer
              withRawWriteDataBuffer:NULL
                withOutputDataBuffer:withOutputDataBuffer
             withContinuationHandler:withContinuationBlock];
}

- (void)beginShellWithTerminalType:(nullable NSString*)withTerminalType
                      withOnCreate:(dispatch_block_t)withOnCreate
                  withTerminalSize:(nullable CGSize (^)(void))withRequestTerminalSize
               withWriteDataBuffer:(nullable NSString* (^)(void))withWriteDataBuffer
            withRawWriteDataBuffer:(nullable NSData* _Nullable (^)(void))withRawWriteDataBuffer
              withOutputDataBuffer:(void (^)(NSData * _Nonnull))withOutputDataBuffer
           withContinuationHandler:(BOOL (^)(void))withContinuationBlock;
{
    if (self.destroyed) return;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __weak typeof(self) magic = self;
    @synchronized (self.requestInvokations) {
        id block = [^{
            [magic unsafeOpenShellWithTerminal:withTerminalType
                              withTerminalSize:withRequestTerminalSize
                                 withWriteData:withWriteDataBuffer
                              withRawWriteData:withRawWriteDataBuffer
                                    withOutput:withOutputDataBuffer
                                  withOnCreate:withOnCreate
                       withContinuationHandler:withContinuationBlock
                       withCompletionSemaphore:sem];
        } copy];
        [self.requestInvokations addObject:block];
    }
    [self.associatedLoop explicitRequestHandle];
    dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
}

- (int)beginExecuteWithCommand:(NSString*)withCommand
              withTerminalType:(nullable NSString*)withTerminalType
                  withOnCreate:(dispatch_block_t)withOnCreate
              withTerminalSize:(nullable CGSize (^)(void))withRequestTerminalSize
           withWriteDataBuffer:(nullable NSString* (^)(void))withWriteDataBuffer
        withRawWriteDataBuffer:(nullable NSData* _Nullable (^)(void))withRawWriteDataBuffer
          withOutputDataBuffer:(void (^)(NSData * _Nonnull))withOutputDataBuffer
       withContinuationHandler:(BOOL (^)(void))withContinuationBlock
{
    return [self beginTerminalExecuteWithCommand:withCommand
                                withTerminalType:withTerminalType
                                    withOnCreate:withOnCreate
                                withTerminalSize:withRequestTerminalSize
                             withWriteDataBuffer:withWriteDataBuffer
                          withRawWriteDataBuffer:withRawWriteDataBuffer
                            withOutputDataBuffer:withOutputDataBuffer
                         withContinuationHandler:withContinuationBlock
                                       auxiliary:NO];
}

- (int)beginAuxiliaryExecuteWithCommand:(NSString*)withCommand
                       withTerminalType:(nullable NSString*)withTerminalType
                           withOnCreate:(dispatch_block_t)withOnCreate
                       withTerminalSize:(nullable CGSize (^)(void))withRequestTerminalSize
                    withWriteDataBuffer:(nullable NSString* (^)(void))withWriteDataBuffer
                 withRawWriteDataBuffer:(nullable NSData* _Nullable (^)(void))withRawWriteDataBuffer
                   withOutputDataBuffer:(void (^)(NSData * _Nonnull))withOutputDataBuffer
                withContinuationHandler:(BOOL (^)(void))withContinuationBlock
{
    return [self beginTerminalExecuteWithCommand:withCommand
                                withTerminalType:withTerminalType
                                    withOnCreate:withOnCreate
                                withTerminalSize:withRequestTerminalSize
                             withWriteDataBuffer:withWriteDataBuffer
                          withRawWriteDataBuffer:withRawWriteDataBuffer
                            withOutputDataBuffer:withOutputDataBuffer
                         withContinuationHandler:withContinuationBlock
                                       auxiliary:YES];
}

- (int)beginTerminalExecuteWithCommand:(NSString*)withCommand
                      withTerminalType:(nullable NSString*)withTerminalType
                          withOnCreate:(dispatch_block_t)withOnCreate
                      withTerminalSize:(nullable CGSize (^)(void))withRequestTerminalSize
                   withWriteDataBuffer:(nullable NSString* (^)(void))withWriteDataBuffer
                withRawWriteDataBuffer:(nullable NSData* _Nullable (^)(void))withRawWriteDataBuffer
                  withOutputDataBuffer:(void (^)(NSData * _Nonnull))withOutputDataBuffer
               withContinuationHandler:(BOOL (^)(void))withContinuationBlock
                             auxiliary:(BOOL)auxiliary
{
    if (self.destroyed) return 0;
    __block int exitCode = 0;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __weak typeof(self) magic = self;
    @synchronized (self.requestInvokations) {
        id block = [^{
            [magic unsafeExecuteCommandWithTerminal:withCommand
                                   withTerminalType:withTerminalType
                                   withTerminalSize:withRequestTerminalSize
                                      withWriteData:withWriteDataBuffer
                                   withRawWriteData:withRawWriteDataBuffer
                                         withOutput:withOutputDataBuffer
                                       withOnCreate:withOnCreate
                            withContinuationHandler:withContinuationBlock
                                          auxiliary:auxiliary
                                    withSetExitCode:&exitCode
                            withCompletionSemaphore:sem];
        } copy];
        [self.requestInvokations addObject:block];
    }
    [self.associatedLoop explicitRequestHandle];
    dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
    return exitCode;
}

#pragma port

- (void)createPortForwardWithLocalPort:(NSNumber*)localPort
                 withForwardTargetHost:(NSString*)targetHost
                 withForwardTargetPort:(NSNumber*)targetPort
                          withOnCreate:(dispatch_block_t)withOnCreate
               withContinuationHandler:(BOOL (^)(void))continuationBlock
{
    if (self.destroyed) return;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __weak typeof(self) magic = self;
    @synchronized (self.requestInvokations) {
        id block = [^{
            [magic unsafeCreatePortForwardWithLocalPort:localPort
                                  withForwardTargetHost:targetHost
                                  withForwardTargetPort:targetPort
                                           withOnCreate:withOnCreate
                                withContinuationHandler:continuationBlock
                                withCompletionSemaphore:sem];
        } copy];
        [self.requestInvokations addObject:block];
    }
    [self.associatedLoop explicitRequestHandle];
    dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
}

- (void)createPortForwardWithRemotePort:(NSNumber*)remotePort
                  withForwardTargetHost:(NSString*)targetHost
                  withForwardTargetPort:(NSNumber*)targetPort
                           withOnCreate:(dispatch_block_t)withOnCreate
                withContinuationHandler:(BOOL (^)(void))continuationBlock
{
    if (self.destroyed) return;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __weak typeof(self) magic = self;
    @synchronized (self.requestInvokations) {
        id block = [^{
            [magic unsafeCreatePortForwardWithRemotePort:remotePort
                                   withForwardTargetHost:targetHost
                                   withForwardTargetPort:targetPort
                                            withOnCreate:withOnCreate
                                 withContinuationHandler:continuationBlock
                                 withCompletionSemaphore:sem];
        } copy];
        [self.requestInvokations addObject:block];
    }
    [self.associatedLoop explicitRequestHandle];
    dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
}

#pragma sftp

- (void)requestConnectFileTransferAndWait {
    if (self.destroyed) return;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __weak typeof(self) magic = self;
    @synchronized (self.requestInvokations) {
        id block = [^{
            [magic unsafeConnectFileTransferWithCompleteBlock:^{
                DISPATCH_SEMAPHORE_CHECK_SIGNLE(sem);
            }];
        } copy];
        [self.requestInvokations addObject:block];
    }
    [self.associatedLoop explicitRequestHandle];
    MakeDispatchSemaphoreWaitWithTimeout(sem);
}
- (void)requestDisconnectFileTransferAndWait {
    if (self.destroyed) return;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    @synchronized (self.requestInvokations) {
        id block = [^{
            [self unsafeFileTransferCloseFor:self.associatedFileTransfer];
            self.associatedFileTransfer = NULL;
            self.connectedFileTransfer = NO;
            DISPATCH_SEMAPHORE_CHECK_SIGNLE(sem);
        } copy];
        [self.requestInvokations addObject:block];
    }
    [self.associatedLoop explicitRequestHandle];
    MakeDispatchSemaphoreWaitWithTimeout(sem);
}

- (nullable NSArray<NSRemoteFile *>*)requestFileListAt:(NSString*)atDirPath {
    if (self.destroyed) return NULL;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __weak typeof(self) magic = self;
    __block NSArray<NSRemoteFile*>* result = NULL;
    @synchronized (self.requestInvokations) {
        id block = [^{
            result = [magic unsafeGetDirFileListAt:atDirPath];
            DISPATCH_SEMAPHORE_CHECK_SIGNLE(sem);
        } copy];
        [self.requestInvokations addObject:block];
    }
    [self.associatedLoop explicitRequestHandle];
    MakeDispatchSemaphoreWaitWithTimeout(sem);
    return result;
}
- (nullable NSRemoteFile*)requestFileInfoAt:(NSString*)atPath {
    if (self.destroyed) return NULL;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __weak typeof(self) magic = self;
    __block NSRemoteFile *result = NULL;
    @synchronized (self.requestInvokations) {
        id block = [^{
            result = [magic unsafeGetFileInfo:atPath];
            DISPATCH_SEMAPHORE_CHECK_SIGNLE(sem);
        } copy];
        [self.requestInvokations addObject:block];
    }
    [self.associatedLoop explicitRequestHandle];
    MakeDispatchSemaphoreWaitWithTimeout(sem);
    return result;
}

- (nullable NSString*)requestRealpathAt:(NSString*)atPath {
    if (self.destroyed) return NULL;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __weak typeof(self) magic = self;
    __block NSString *result = NULL;
    @synchronized (self.requestInvokations) {
        id block = [^{
            result = [magic unsafeRealpathAt:atPath];
            DISPATCH_SEMAPHORE_CHECK_SIGNLE(sem);
        } copy];
        [self.requestInvokations addObject:block];
    }
    [self.associatedLoop explicitRequestHandle];
    MakeDispatchSemaphoreWaitWithTimeout(sem);
    return result;
}

- (BOOL) requestRenameFileAndWait:(NSString *)atPath
                      withNewPath:(NSString *)newPath
{
    if (self.destroyed) return NO;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __weak typeof(self) magic = self;
    __block BOOL success = NO;
    @synchronized (self.requestInvokations) {
        id block = [^{
            success = [magic unsafeRenameFileAndWait:atPath
                                         withNewPath:newPath];
            DISPATCH_SEMAPHORE_CHECK_SIGNLE(sem);
        } copy];
        [self.requestInvokations addObject:block];
    }
    [self.associatedLoop explicitRequestHandle];
    MakeDispatchSemaphoreWaitWithTimeout(sem);
    return success;
}

- (BOOL)requestUploadForFileAndWait:(NSString*)atPath
                        toDirectory:(NSString*)toDirectory
                         onProgress:(NSRemoteFileTransferProgressBlock _Nonnull)onProgress
            withContinuationHandler:(BOOL (^)(void))continuationBlock
{
    if (self.destroyed) return NO;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __weak typeof(self) magic = self;
    __block BOOL success = NO;
    @synchronized (self.requestInvokations) {
        id block = [^{
            success = [magic unsafeUploadRecursiveForFile:atPath
                                              toDirectory:toDirectory
                                               onProgress:onProgress
                                  withContinuationHandler:continuationBlock
                                                    depth:0];
            DISPATCH_SEMAPHORE_CHECK_SIGNLE(sem);
        } copy];
        [self.requestInvokations addObject:block];
    }
    [self.associatedLoop explicitRequestHandle];
    dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
    return success;
}

- (BOOL)requestDeleteForFileAndWait:(NSString*)atPath
                  withProgressBlock:(NSRemoteFileDeleteProgressBlock _Nonnull)onProgress
            withContinuationHandler:(BOOL (^)(void))continuationBlock
{
    if (self.destroyed) return NO;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __weak typeof(self) magic = self;
    __block BOOL success = NO;
    @synchronized (self.requestInvokations) {
        id block = [^{
            success = [magic unsafeDeleteForFile:atPath
                               withProgressBlock:onProgress
                         withContinuationHandler:continuationBlock];
            DISPATCH_SEMAPHORE_CHECK_SIGNLE(sem);
        } copy];
        [self.requestInvokations addObject:block];
    }
    [self.associatedLoop explicitRequestHandle];
    dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
    return success;
}

- (BOOL)requestCreateDirAndWait:(NSString*)atPath
{
    if (self.destroyed) return NO;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __weak typeof(self) magic = self;
    __block BOOL success = NO;
    @synchronized (self.requestInvokations) {
        id block = [^{
            success = [magic unsafeCreateDirAndWait:atPath];
            DISPATCH_SEMAPHORE_CHECK_SIGNLE(sem);
        } copy];
        [self.requestInvokations addObject:block];
    }
    [self.associatedLoop explicitRequestHandle];
    MakeDispatchSemaphoreWaitWithTimeout(sem);
    return success;
}

- (BOOL)requestDownloadFromFileAndWait:(NSString*)atPath
                           toLocalPath:(NSString*)toPath
                            onProgress:(NSRemoteFileTransferProgressBlock)onProgress
               withContinuationHandler:(BOOL (^)(void))continuationBlock
{
    if (self.destroyed) return NO;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __weak typeof(self) magic = self;
    __block BOOL success = NO;
    @synchronized (self.requestInvokations) {
        id block = [^{
            success = [magic unsafeDownloadRecursiveAtPath:atPath
                                               toLocalPath:toPath
                                                onProgress:onProgress
                                   withContinuationHandler:continuationBlock
                                                     depth:0];
            DISPATCH_SEMAPHORE_CHECK_SIGNLE(sem);
        } copy];
        [self.requestInvokations addObject:block];
    }
    [self.associatedLoop explicitRequestHandle];
    dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
    return success;
}

// MARK: - HELPER

- (nullable NSString*)getLastError {
    NSString *result;
    @synchronized (self.lastError) {
        result = self.lastError;
        self.lastError = NULL;
    }
    if ([result isEqualToString:@""]) {
        return NULL;
    }
    return result;
}

- (nullable NSString*)getLastFileTransferError {
    NSString *result;
    @synchronized (self.lastFileTransferError) {
        result = self.lastFileTransferError;
        self.lastFileTransferError = NULL;
    }
    if ([result isEqualToString:@""]) {
        return NULL;
    }
    return result;
}

// MARK: - UNCHECKED CONCURRENCY

#pragma control

- (void)unsafeConnect {
    [self unsafeDisconnect];
    
    double tcpTimeout = [self.tcpConnectTimeout doubleValue];
    if (tcpTimeout <= 0) { tcpTimeout = [self.operationTimeout doubleValue]; }
    NSString *dialFailure = nil;
    int sock = [GenericNetworking connectSocketToHost:self.remoteHost
                                                 port:self.remotePort
                                              timeout:tcpTimeout
                                 requireNonblockingIO:NO
                                               events:self.connectEventHandler
                                              failure:&dialFailure];
    if (!sock) {
        NSLog(@"failed to create socket to host: %@", dialFailure);
        // No libssh2 session exists yet, so this is the only place the
        // reason can come from; without it the UI said "Connection rejected".
        @synchronized (self.lastError) {
            self.lastError = dialFailure;
        }
        return;
    }
    self.associatedSocket = sock;

    // TCP keepalive detects a silently dead link (firewall drop, vanished
    // peer) even with SSH keep-alive disabled: after unanswered probes the
    // socket errors out and the channel layer ends the session.
    int tcpKeepAlive = 1;
    setsockopt(sock, SOL_SOCKET, SO_KEEPALIVE, &tcpKeepAlive, sizeof(tcpKeepAlive));
    int tcpKeepIdle = TCP_CONNECTION_KEEPALIVE_IDLE;
    setsockopt(sock, IPPROTO_TCP, TCP_KEEPALIVE, &tcpKeepIdle, sizeof(tcpKeepIdle));
    int tcpKeepIntvl = TCP_CONNECTION_KEEPALIVE_INTVL;
    setsockopt(sock, IPPROTO_TCP, TCP_KEEPINTVL, &tcpKeepIntvl, sizeof(tcpKeepIntvl));
    int tcpKeepCnt = TCP_CONNECTION_KEEPALIVE_CNT;
    setsockopt(sock, IPPROTO_TCP, TCP_KEEPCNT, &tcpKeepCnt, sizeof(tcpKeepCnt));

    self.resolvedRemoteIpAddress = [GenericNetworking getResolvedIpAddressWith:sock];

    LIBSSH2_SESSION *constructorSession = libssh2_session_init_ex(0, 0, 0, (__bridge void*)(self));
    if (!constructorSession) {
        [self unsafeDisconnect];
        return;
    }
    self.negotiatedKeyExchange = nil;
    self.associatedSession = constructorSession;
    if (self.hostKeyPreference == NSRemoteShellHostKeyPreferencePreferECDSA) {
        preferECDSAHostKey(constructorSession);
    }

    // Install the recv hook before the handshake so every inbound byte
    // (handshake included) stamps lastServerDataTimestamp.
    self.lastServerDataTimestamp = CFAbsoluteTimeGetCurrent();
    self.lastShellSessionEnd = NSRemoteShellSessionEndUnknown;
    libssh2_session_callback_set(constructorSession, LIBSSH2_CALLBACK_RECV,
                                 (void *)sigiltty_transport_recv);
    
    libssh2_session_set_timeout(constructorSession, [self.operationTimeout doubleValue] * 1000);
    
    libssh2_session_set_blocking(constructorSession, 0);
    BOOL sessionHandshakeComplete = NO;
    NSDate *date = [[NSDate alloc] initWithTimeIntervalSinceNow:[self.operationTimeout intValue]];
    while (true) {
        if ([date timeIntervalSinceNow] < 0) {
            libssh2_session_set_last_error(self.associatedSession, LIBSSH2_ERROR_TIMEOUT, NULL);
            break;
        }
        long rc = libssh2_session_handshake(constructorSession, sock);
        if (rc == LIBSSH2_ERROR_EAGAIN) {
            usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT);
            continue;
        }
        sessionHandshakeComplete = (rc == 0);
        break;
    }
    if (!sessionHandshakeComplete) {
        // Capture the libssh2 error before the session is freed, so the UI
        // can show the real handshake failure instead of a bare
        // "Connection rejected".
        long handshakeErrno = libssh2_session_last_errno(constructorSession);
        [self unsafeReadLastError];
        // libssh2's timeout carries no text, and an empty error reached the
        // app as none at all — an open port that never speaks SSH (wrong
        // service, a firewall that accepts then stalls) said "rejected".
        if (self.lastError.length == 0) {
            NSString *fallback = handshakeErrno == LIBSSH2_ERROR_TIMEOUT
                ? @"The port is open but no SSH handshake arrived (timed out)"
                : [NSString stringWithFormat:@"SSH handshake failed (libssh2 error %ld)", handshakeErrno];
            @synchronized (self.lastError) {
                self.lastError = fallback;
            }
        }
        NSLog(@"session handshake failed with %@: %@", self.remoteHost, self.lastError);
        [self unsafeDisconnect];
        return;
    }
    
    const char *hostKey = libssh2_session_methods(constructorSession, LIBSSH2_METHOD_HOSTKEY);
    if (hostKey) self.negotiatedHostKeyAlgorithm = [NSString stringWithUTF8String:hostKey];
    const char *kex = libssh2_session_methods(constructorSession, LIBSSH2_METHOD_KEX);
    if (kex) self.negotiatedKeyExchange = [NSString stringWithUTF8String:kex];

    do {
        const char *banner = libssh2_session_banner_get(constructorSession);
        if (banner) {
            NSString *generateBanner = [[NSString alloc] initWithUTF8String:banner];
            self.remoteBanner = generateBanner;
        }
    } while (0);
    
    do {
        const char *hash = libssh2_hostkey_hash(constructorSession, LIBSSH2_HOSTKEY_HASH_SHA1);
        if (hash) {
            NSMutableString *fingerprint = [[NSMutableString alloc]
                                            initWithFormat:@"%02X", (unsigned char)hash[0]];
            for (int i = 1; i < 20; i++) {
                [fingerprint appendFormat:@":%02X", (unsigned char)hash[i]];
            }
            self.remoteFingerPrint = [fingerprint copy];
        }
    } while (0);

    do {
        // OpenSSH-style fingerprint ("SHA256:" + unpadded base64), used for
        // known-host (TOFU) verification.
        const char *hash = libssh2_hostkey_hash(constructorSession, LIBSSH2_HOSTKEY_HASH_SHA256);
        if (hash) {
            NSData *digest = [[NSData alloc] initWithBytes:hash length:32];
            NSString *base64 = [digest base64EncodedStringWithOptions:0];
            NSString *trimmed = [base64 stringByTrimmingCharactersInSet:
                                 [NSCharacterSet characterSetWithCharactersInString:@"="]];
            self.remoteFingerprintSHA256 = [@"SHA256:" stringByAppendingString:trimmed];
        }
    } while (0);
    
    // because we are running non-blocking-mode
    // we are responsible for sending the keep alive packet
    // Configure keepalive based on user settings
    int intervalValue = [self.keepAliveInterval intValue];
    int wantReplyValue = self.keepAliveWantReply ? 1 : 0;
    libssh2_keepalive_config(constructorSession, wantReplyValue, intervalValue);
    NSLog(@"[KeepAlive] Configured with interval: %d seconds, want_reply: %d", intervalValue, wantReplyValue);
    
    self.connected = YES;
    NSLog(@"constructed libssh2 session to %@ with %@", self.remoteHost, self.resolvedRemoteIpAddress);
}

- (void)unsafeDisconnect {
    // Flip the flags BEFORE releasing the channels: their termination
    // blocks fire during the release, and the shell-session-end fallback
    // ("released with no recorded reason while the connection is down =
    // transport failure") reads isConnected there.
    self.connected = NO;
    self.authenticated = NO;
    self.connectedFileTransfer = NO;

    for (id<NSRemoteOperableObject> object in [self.operableObjects copy]) {
        if (object) { [object unsafeDisconnectAndPrepareForRelease]; }
    }
    self.operableObjects = [[NSMutableArray alloc] init];

    [self unsafeFileTransferCloseFor:self.associatedFileTransfer];
    self.associatedFileTransfer = NULL;

    [self unsafeSessionCloseFor:self.associatedSession];
    self.associatedSession = NULL;
    
    if (self.associatedSocket) {
        [GenericNetworking destroyNativeSocket:self.associatedSocket];
    }
    self.associatedSocket = 0;
    
    self.resolvedRemoteIpAddress = NULL;
    self.remoteBanner = NULL;
    self.remoteFingerPrint = NULL;
    self.remoteFingerprintSHA256 = NULL;
    self.negotiatedHostKeyAlgorithm = nil;
    self.serverAuthMethods = NULL;
    self.keyboardInteractivePassword = NULL;
    
    self.keepAliveAttampt = 0;
    self.keepAliveLastSuccessAttampt = NULL;
    
    // any error occurred during connect will result disconnect
    [self unsafeReadLastError];
}

- (void)unsafeDispatchSourceMakeDecision {
    if ([self.operableObjects count] > 0) {
        if (!self.associatedSocketSource) {
            dispatch_source_t socketDataSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ,
                                                                        self.associatedSocket,
                                                                        0,
                                                                        dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0));
            if (!socketDataSource) {
                NSLog(@"failed to create dispatch source for socket");
                [self unsafeDisconnect];
                return;
            }
            dispatch_source_set_event_handler(socketDataSource, ^{
                [self.associatedLoop explicitRequestHandle];
            });
            dispatch_resume(socketDataSource);
            self.associatedSocketSource = socketDataSource;
        }
    } else {
        if (self.associatedSocketSource) {
            dispatch_source_cancel(self.associatedSocketSource);
            self.associatedSocketSource = NULL;
        }
    }
}

- (void)unsafeKeepAliveCheck {
    // some ssh impl wont accept keep alive if not and may break connection
    if (!(self.isConnected && self.isAuthenticated)) {
        return;
    }
    
    // the session is valid, check if last success attempt is shorter than interval
    // Use configured interval, or skip if disabled (0)
    int configuredInterval = [self.keepAliveInterval intValue];
    if (configuredInterval <= 0) {
        return; // Keep-alive is disabled
    }

    // Dead-peer detection (ServerAlive semantics): with want_reply on, a
    // live server answers every keep-alive, so the transport receives at
    // least one packet per interval. No inbound bytes for ~3 intervals
    // means the link is dead (e.g. a firewall silently dropping packets)
    // even though our sends still "succeed" into the socket buffer.
    if (self.keepAliveWantReply) {
        CFAbsoluteTime last = self.lastServerDataTimestamp;
        double silence = CFAbsoluteTimeGetCurrent() - last;
        double window = MAX(configuredInterval * 3.0, 10.0);
        if (last > 0 && silence > window) {
            NSLog(@"shell object at %p: no data from server for %.0fs (keep-alive every %ds) — closing dead connection", self, silence, configuredInterval);
            // Recorded BEFORE the disconnect: the channel teardown below can
            // take seconds on a dead link, and readers must not see the flag
            // flip without the reason.
            self.lastShellSessionEnd = NSRemoteShellSessionEndTransportError;
            [self unsafeDisconnect];
            return;
        }
    }

    if (self.keepAliveLastSuccessAttampt) {
        NSDate *nextRun = [self.keepAliveLastSuccessAttampt dateByAddingTimeInterval:configuredInterval];
        if ([nextRun timeIntervalSinceNow] >= 0) {
            return;
        }
    }
    
    // now sending the keep alive packet
    self.keepAliveAttampt += 1;
    int nextInterval = 0;
    int retVal = libssh2_keepalive_send(self.associatedSession, &nextInterval);
    
    //Returns 0 on success, or LIBSSH2_ERROR_SOCKET_SEND on I/O errors.
    if (retVal == 0) {
        self.keepAliveLastSuccessAttampt = [[NSDate alloc] init];
        self.keepAliveAttampt = 0;
#if DEBUG
        NSLog(@"[KeepAlive] Successfully sent keep-alive packet (interval: %ds, next: %ds)", configuredInterval, nextInterval);
#endif
    } else {
        // treat anything else as error and close if retry too much times
        if (self.keepAliveAttampt > KEEPALIVE_ERROR_TOLERANCE_MAX_RETRY) {
            NSLog(@"shell object at %p closing session due to broken pipe", self);
            self.lastShellSessionEnd = NSRemoteShellSessionEndTransportError;
            [self unsafeDisconnect];
            return;
        }
        return;
    }
}

- (void)unsafeReadLastError {
    if (!self.associatedSession) { return; }
    long long rv = libssh2_session_last_errno(self.associatedSession);
    if (rv == 0 || rv == LIBSSH2_ERROR_EAGAIN) {
        return; // reset when get
    }
    char *msg;
    int len;
    int rrv = libssh2_session_last_error(self.associatedSession, &msg, &len, 0);
    // clear error since we have it
    libssh2_session_set_last_error(self.associatedSession, 0, NULL);
    NSString *message = [[NSString alloc] initWithUTF8String:msg];
    NSLog(@"shell object at %p setting last error %d %@", self, rrv, message);
    @synchronized (self.lastError) {
        self.lastError = message;
    }
}

- (void)unsafeFileTransferCloseFor:(LIBSSH2_SFTP*)sftp {
    if (!sftp) return;
    LIBSSH2_BOUNDED_SHUTDOWN_STEP(libssh2_sftp_shutdown(sftp));
}

- (void)unsafeSessionCloseFor:(LIBSSH2_SESSION*)session {
    if (!session) return;
    // Bounded: on a dead link the goodbye can never be delivered and an
    // unbounded EAGAIN retry would hang the event loop thread forever. If
    // the graceful disconnect stalls past the grace period, force the
    // socket dead so the remaining teardown fails fast instead of spinning.
    NSDate *disconnectDeadline = [[NSDate alloc] initWithTimeIntervalSinceNow:LIBSSH2_SHUTDOWN_GRACE_SECONDS];
    while (libssh2_session_disconnect(session, "closed by client") == LIBSSH2_ERROR_EAGAIN) {
        if ([disconnectDeadline timeIntervalSinceNow] < 0) {
            if (self.associatedSocket) { shutdown(self.associatedSocket, SHUT_RDWR); }
            break;
        }
        usleep(10000);
    }
    LIBSSH2_BOUNDED_SHUTDOWN_STEP(libssh2_session_free(session));
}

- (BOOL)unsafeValidateSession {
    do {
        if (!self.associatedSocket) { break; }
        if (!self.associatedSession) { break; }
        if (!self.connected) { break; }
        return YES;
    } while (0);
    [self unsafeDisconnect];
    return NO;
}

- (BOOL)unsafeValidateSessionSFTP {
    do {
        if (!self.associatedSocket) { break; }
        if (!self.associatedSession) { break; }
        if (!self.connected) { break; }
        if (!self.isAuthenticated) { break; }
        if (!self.associatedFileTransfer) { break; }
        return YES;
    } while (0);
    [self unsafeDisconnect];
    return NO;
}

#pragma auth

- (void)unsafeAuthenticateWith:(NSString*)username
                   andPassword:(NSString*)password {
    if (![self unsafeValidateSession]) {
        [self unsafeDisconnect];
        return;
    }
    if (self.authenticated) {
        return;
    }
    LIBSSH2_SESSION *session = self.associatedSession;
    const char *user = [username UTF8String];
    unsigned int userLength = (unsigned int)strlen(user);

    // Ask which methods the server takes (once per connection). A server
    // that accepts "none" authenticates right here.
    if (!self.serverAuthMethods) {
        char *list = NULL;
        while (true) {
            list = libssh2_userauth_list(session, user, userLength);
            if (!list && libssh2_session_last_errno(session) == LIBSSH2_ERROR_EAGAIN) {
                usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT);
                continue;
            }
            break;
        }
        if (!list && libssh2_userauth_authenticated(session)) {
            self.authenticated = YES;
            NSLog(@"authenticate success");
            return;
        }
        // A failed probe leaves the list unknown: fall through to "password",
        // the historical behaviour.
        self.serverAuthMethods = list ? [NSString stringWithUTF8String:list] : @"";
    }
    NSArray<NSString *> *methods = [self.serverAuthMethods componentsSeparatedByString:@","];
    // "password" when offered (or unknown); otherwise keyboard-interactive,
    // which is how PAM-backed servers (FreeBSD's default sshd:
    // PasswordAuthentication no, KbdInteractiveAuthentication yes) take one.
    BOOL useKeyboardInteractive = ![methods containsObject:@"password"]
        && [methods containsObject:@"keyboard-interactive"];

    BOOL authenticated = NO;
    if (useKeyboardInteractive) {
        self.keyboardInteractivePassword = password ?: @"";
        while (true) {
            long long rc = libssh2_userauth_keyboard_interactive_ex(session, user, userLength,
                                                                    &sigiltty_kbdint_response);
            if (rc == LIBSSH2_ERROR_EAGAIN) {
                usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT);
                continue;
            }
            authenticated = (rc == 0);
            break;
        }
        self.keyboardInteractivePassword = nil;
    } else {
        while (true) {
            long long rc = libssh2_userauth_password(session, user, [password UTF8String]);
            if (rc == LIBSSH2_ERROR_EAGAIN) {
                usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT);
                continue;
            }
            authenticated = (rc == 0);
            break;
        }
    }
    [self unsafeReadLastError];
    if (authenticated) {
        self.authenticated = YES;
        NSLog(@"authenticate success");
    }
}

- (void)unsafeAuthenticateWith:(NSString*)username
                  andPublicKey:(NSString*)publicKey
                 andPrivateKey:(NSString*)privateKey
                   andPassword:(NSString*)password {
    if (![self unsafeValidateSession]) {
        [self unsafeDisconnect];
        return;
    }
    if (self.authenticated) {
        return;
    }
    LIBSSH2_SESSION *session = self.associatedSession;
    BOOL authenticated = NO;
    while (true) {
        const char *name = username ? [username UTF8String] : NULL;
        unsigned int nl = username ? (unsigned int)strlen(name) : 0;
        const char *pub = publicKey ? [publicKey UTF8String] : NULL;
        unsigned int pul = publicKey ? (unsigned int)strlen(pub): 0;
        const char *pri = privateKey ? [privateKey UTF8String] : NULL;
        unsigned int prl = privateKey ? (unsigned int)strlen(pri) : 0;
        const char *pwd = password ? [password UTF8String] : NULL;
        long long rc = libssh2_userauth_publickey_frommemory(session,
                                                             name, (unsigned int)nl,
                                                             pub, (unsigned int)pul,
                                                             pri, (unsigned int)prl,
                                                             pwd);
        if (rc == LIBSSH2_ERROR_EAGAIN) {
            usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT);
            continue;
        }
        authenticated = (rc == 0);
        break;
    }
    [self unsafeReadLastError];
    if (authenticated) {
        self.authenticated = YES;
        NSLog(@"authenticate success");
    }
}

#if TARGET_OS_OSX || (TARGET_OS_IOS && !TARGET_OS_MACCATALYST)
- (void)unsafeAuthenticateWith:(NSString*)username
                  skPrivateKey:(NSData*)privateKey
                        origin:(NSString*)origin
             assertionProvider:(NSRemoteShellSKAssertionProvider)provider {
    if (![self unsafeValidateSession]) {
        [self unsafeDisconnect];
        return;
    }
    if (self.authenticated) {
        return;
    }
    if (!privateKey.length || !provider) {
        return;
    }
    LIBSSH2_SESSION *session = self.associatedSession;

    // The sign callback blocks on the human; drop libssh2's own timeout for the
    // duration so it can't abort the exchange mid-assertion. The effective cap
    // becomes sshd's LoginGraceTime.
    libssh2_session_set_timeout(session, 0);

    SigilttySKSignContext ctx = {0};
    ctx.provider = provider;
    const char *originC = origin ? [origin UTF8String] : "https://sigiltty.com";
    ctx.origin = originC;
    void *skAbstract = &ctx;

    const char *user = username ? [username UTF8String] : NULL;
    size_t userLen = username ? strlen(user) : 0;
    const char *priv = (const char *)privateKey.bytes;
    size_t privLen = privateKey.length;

    BOOL authenticated = NO;
    while (true) {
        long long rc = libssh2_userauth_publickey_sk(session,
                                                     user, userLen,
                                                     NULL, 0,
                                                     priv, privLen,
                                                     "",
                                                     sigiltty_sk_sign,
                                                     &skAbstract);
        if (rc == LIBSSH2_ERROR_EAGAIN) {
            usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT);
            continue;
        }
        authenticated = (rc == 0);
        break;
    }

    libssh2_session_set_timeout(session, [self.operationTimeout doubleValue] * 1000);
    [self unsafeReadLastError];
    if (authenticated) {
        self.authenticated = YES;
        NSLog(@"security-key authenticate success");
    }
}
#endif // patched-CSSH platforms — SK unsafe authenticate

#pragma exec

- (void)unsafeExecuteRemote:(NSString*)command
            withExecTimeout:(NSNumber*)timeoutSecond
               withOnCreate:(dispatch_block_t)withOnCreate
                 withOutput:(void (^)(NSString * _Nonnull))responseDataBlock
    withContinuationHandler:(BOOL (^)(void))continuationBlock
            withSetExitCode:(int*)exitCode
    withCompletionSemaphore:(dispatch_semaphore_t)completionSemaphore
{
    if (exitCode) { *exitCode = 0; }
    
    if (![self unsafeValidateSession]) {
        [self unsafeDisconnect];
        DISPATCH_SEMAPHORE_CHECK_SIGNLE(completionSemaphore);
        return;
    }
    if (!self.authenticated) {
        DISPATCH_SEMAPHORE_CHECK_SIGNLE(completionSemaphore);
        return;
    }
    LIBSSH2_SESSION *session = self.associatedSession;
    LIBSSH2_CHANNEL *channel = NULL;
    
    NSDate *date = [[NSDate alloc] initWithTimeIntervalSinceNow:[self.operationTimeout intValue]];
    while (true) {
        if ([date timeIntervalSinceNow] < 0) {
            libssh2_session_set_last_error(self.associatedSession, LIBSSH2_ERROR_TIMEOUT, NULL);
            break;
        }
        LIBSSH2_CHANNEL *channelBuilder = libssh2_channel_open_session(session);
        if (channelBuilder) {
            libssh2_session_set_last_error(session, 0, NULL);
            channel = channelBuilder;
            break;
        }
        long rc = libssh2_session_last_errno(session);
        if (rc == LIBSSH2_ERROR_EAGAIN) {
            usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT);
            continue;
        }
        break;
    }
    [self unsafeReadLastError];
    if (!channel) {
        NSLog(@"failed to allocate channel");
        DISPATCH_SEMAPHORE_CHECK_SIGNLE(completionSemaphore);
        return;
    }
    NSRemoteChannel *channelObject = [[NSRemoteChannel alloc] initWithRepresentedSession:session
                                                                   withRepresentedChanel:channel];
    
    BOOL channelStartupCompleted = NO;
    while (true) {
        long rc = libssh2_channel_exec(channel, [command UTF8String]);
        if (rc == LIBSSH2_ERROR_EAGAIN) { usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT); continue; }
        channelStartupCompleted = (rc == 0);
        break;
    }
    if (!channelStartupCompleted) {
        [channelObject unsafeDisconnectAndPrepareForRelease];
        DISPATCH_SEMAPHORE_CHECK_SIGNLE(completionSemaphore);
        return;
    }
    
    if ([timeoutSecond doubleValue] > 0) {
        [channelObject setChannelTimeoutWith:[timeoutSecond doubleValue]];
    }
    
    // exec's public API is text while the channel now hands up raw bytes.
    // Decode as UTF-8 and fall back to Latin-1 — which cannot fail and maps
    // byte-for-byte — so a non-UTF-8 chunk degrades instead of vanishing.
    if (responseDataBlock) {
        [channelObject setReceivedDataChain:^(NSData *data) {
            NSString *text = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
            if (!text) { text = [[NSString alloc] initWithData:data encoding:NSISOLatin1StringEncoding]; }
            if (text) { responseDataBlock(text); }
        }];
    }
    if (continuationBlock) { [channelObject setContinuationChain:continuationBlock]; }

    if (completionSemaphore) {
        [channelObject onTermination:^{
            *exitCode = channelObject.exitStatus;
            DISPATCH_SEMAPHORE_CHECK_SIGNLE(completionSemaphore);
        }];
    }
    
    [self.operableObjects addObject:channelObject];
    if (withOnCreate) { withOnCreate(); }
}

- (void)unsafeOpenShellWithTerminal:(nullable NSString*)terminalType
                   withTerminalSize:(nullable CGSize (^)(void))requestTerminalSize
                      withWriteData:(nullable NSString* (^)(void))requestWriteData
                   withRawWriteData:(nullable NSData* _Nullable (^)(void))requestRawWriteData
                         withOutput:(void (^)(NSData * _Nonnull))responseDataBlock
                       withOnCreate:(dispatch_block_t)withOnCreate
            withContinuationHandler:(BOOL (^)(void))continuationBlock
            withCompletionSemaphore:(dispatch_semaphore_t)completionSemaphore {
    if (![self unsafeValidateSession]) {
        [self unsafeDisconnect];
        DISPATCH_SEMAPHORE_CHECK_SIGNLE(completionSemaphore);
        return;
    }
    if (!self.authenticated) {
        DISPATCH_SEMAPHORE_CHECK_SIGNLE(completionSemaphore);
        return;
    }
    LIBSSH2_SESSION *session = self.associatedSession;
    LIBSSH2_CHANNEL *channel = NULL;
    NSDate *date = [[NSDate alloc] initWithTimeIntervalSinceNow:[self.operationTimeout intValue]];
    while (true) {
        if ([date timeIntervalSinceNow] < 0) {
            libssh2_session_set_last_error(self.associatedSession, LIBSSH2_ERROR_TIMEOUT, NULL);
            break;
        }
        LIBSSH2_CHANNEL *channelBuilder = libssh2_channel_open_session(session);
        if (channelBuilder) {
            libssh2_session_set_last_error(session, 0, NULL);
            channel = channelBuilder;
            break;
        }
        long rc = libssh2_session_last_errno(session);
        if (rc == LIBSSH2_ERROR_EAGAIN) {
            usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT);
            continue;
        }
        break;
    }
    [self unsafeReadLastError];
    if (!channel) {
        NSLog(@"failed to allocate channel");
        DISPATCH_SEMAPHORE_CHECK_SIGNLE(completionSemaphore);
        return;
    }
    NSRemoteChannel *channelObject = [[NSRemoteChannel alloc] initWithRepresentedSession:session
                                                                   withRepresentedChanel:channel];
    if (requestTerminalSize) { [channelObject setTerminalSizeChain:requestTerminalSize]; }
    if (requestWriteData) { [channelObject setRequestDataChain:requestWriteData]; }
    if (requestRawWriteData) { [channelObject setRequestRawDataChain:requestRawWriteData]; }
    if (responseDataBlock) { [channelObject setReceivedDataChain:responseDataBlock]; }
    if (continuationBlock) { [channelObject setContinuationChain:continuationBlock]; }

    // Environment variables (e.g. COLORTERM=truecolor) via SSH `env` requests,
    // sent before the pty request. Best-effort: sshd only honors AcceptEnv-
    // listed vars, so a rejection is logged and ignored — the shell still opens.
    NSDictionary<NSString*, NSString*> *shellEnvironment = self.shellEnvironment;
    for (NSString *envKey in shellEnvironment) {
        NSString *envValue = shellEnvironment[envKey];
        const char *envKeyC = [envKey UTF8String];
        const char *envValueC = [envValue UTF8String];
        while (true) {
            int rc = libssh2_channel_setenv_ex(channel,
                                               (char *)envKeyC, (unsigned int)strlen(envKeyC),
                                               (char *)envValueC, (unsigned int)strlen(envValueC));
            if (rc == LIBSSH2_ERROR_EAGAIN) { usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT); continue; }
            if (rc != 0) { NSLog(@"setenv %@ rejected: %d (non-fatal)", envKey, rc); }
            break;
        }
    }

    do {
        NSString *requestPseudoTermial = @"xterm";
        if (terminalType) { requestPseudoTermial = terminalType; }
        const char *termC = [requestPseudoTermial UTF8String];
        CGSize initialSize = [channelObject unsafeClaimInitialTerminalSize];
        BOOL requestedPty = NO;
        while (true) {
            long rc = libssh2_channel_request_pty_ex(channel,
                                                     termC, (unsigned int)strlen(termC),
                                                     NULL, 0,
                                                     (int)initialSize.width, (int)initialSize.height,
                                                     0, 0);
            if (rc == LIBSSH2_ERROR_EAGAIN) {
                usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT);
                continue;
            }
            requestedPty = (rc == 0);
            break;
        }
        if (!requestedPty) {
            NSLog(@"failed to request pty");
            [channelObject unsafeDisconnectAndPrepareForRelease];
            DISPATCH_SEMAPHORE_CHECK_SIGNLE(completionSemaphore);
            return;
        }
    } while (0);

    // No window-change before the shell/exec request: the size already rode
    // in the pty-req above. Some servers deadlock on an early one —
    // gliderlabs/ssh (JumpServer's koko) hands it to a one-slot channel the
    // pty-req already filled and only drains once the shell handler runs, so
    // the shell request never gets its reply. Later resizes go out per tick.

    // Agent forwarding (opt-in): register the reverse-channel callback and
    // ask the server to allow agent requests on this shell. Must happen
    // BEFORE the shell request — sshd only accepts auth-agent-req while the
    // session channel is larval, and SSH_AUTH_SOCK is injected into the
    // environment of processes spawned afterwards. A failure to request is
    // non-fatal — the shell still works, forwarding just won't be offered.
    if (self.agentForwardHandler) {
        libssh2_session_callback_set(session, LIBSSH2_CALLBACK_AUTHAGENT,
                                     (void *)sigiltty_authagent_open);
        while (true) {
            int rc = libssh2_channel_request_auth_agent(channel);
            if (rc == LIBSSH2_ERROR_EAGAIN) { usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT); continue; }
            if (rc != 0) { NSLog(@"agent forwarding request failed: %d", rc); }
            break;
        }
    }

    do {
        BOOL channelStartupCompleted = NO;
        while (true) {
            long rc = libssh2_channel_shell(channel);
            if (rc == LIBSSH2_ERROR_EAGAIN) { usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT); continue; }
            channelStartupCompleted = (rc == 0);
            break;
        }
        if (!channelStartupCompleted) {
            [channelObject unsafeDisconnectAndPrepareForRelease];
            DISPATCH_SEMAPHORE_CHECK_SIGNLE(completionSemaphore);
            return;
        }
    } while (0);

    if (completionSemaphore) {
        // Unretained: termination always runs on the channel object itself,
        // so the reference is valid even when it fires from dealloc (where a
        // __weak read is already nil) — and it avoids the channel → block →
        // channel retain cycle a strong capture would create.
        __unsafe_unretained NSRemoteChannel *rawChannel = channelObject;
        __weak typeof(self) weakSelf = self;
        [channelObject onTermination:^{
            __strong typeof(weakSelf) strongSelf = weakSelf;
            if (strongSelf) {
                NSRemoteShellSessionEnd reason = rawChannel.terminationReason;
                if (reason != NSRemoteShellSessionEndUnknown) {
                    // The channel saw the cause itself (EOF, socket error,
                    // continuation stop) — most specific, always wins.
                    strongSelf.lastShellSessionEnd = reason;
                } else if (strongSelf.lastShellSessionEnd == NSRemoteShellSessionEndUnknown
                           && !strongSelf.isConnected) {
                    // Shell-level teardown released the channel without its
                    // own cause and nothing pre-recorded one (keep-alive
                    // paths do) — a dead connection means the transport broke.
                    strongSelf.lastShellSessionEnd = NSRemoteShellSessionEndTransportError;
                }
            }
            DISPATCH_SEMAPHORE_CHECK_SIGNLE(completionSemaphore);
        }];
    }

    [self.operableObjects addObject:channelObject];
    if (withOnCreate) { withOnCreate(); }
}

// unsafeOpenShellWithTerminal with libssh2_channel_exec in place of
// libssh2_channel_shell: same env/pty/size/input plumbing, but the remote
// runs a single command and the channel dies with it. Termination publishes
// to lastShellSessionEnd exactly like the shell path — when the connection's
// interactive surface IS this command, the app's dead-session reasons must
// keep working — and additionally hands back the command's exit status.
- (void)unsafeExecuteCommandWithTerminal:(NSString*)command
                        withTerminalType:(nullable NSString*)terminalType
                        withTerminalSize:(nullable CGSize (^)(void))requestTerminalSize
                           withWriteData:(nullable NSString* (^)(void))requestWriteData
                        withRawWriteData:(nullable NSData* _Nullable (^)(void))requestRawWriteData
                              withOutput:(void (^)(NSData * _Nonnull))responseDataBlock
                            withOnCreate:(dispatch_block_t)withOnCreate
                 withContinuationHandler:(BOOL (^)(void))continuationBlock
                               auxiliary:(BOOL)auxiliary
                         withSetExitCode:(int*)exitCode
                 withCompletionSemaphore:(dispatch_semaphore_t)completionSemaphore {
    if (exitCode) { *exitCode = 0; }
    if (![self unsafeValidateSession]) {
        [self unsafeDisconnect];
        DISPATCH_SEMAPHORE_CHECK_SIGNLE(completionSemaphore);
        return;
    }
    if (!self.authenticated) {
        DISPATCH_SEMAPHORE_CHECK_SIGNLE(completionSemaphore);
        return;
    }
    LIBSSH2_SESSION *session = self.associatedSession;
    LIBSSH2_CHANNEL *channel = NULL;
    NSDate *date = [[NSDate alloc] initWithTimeIntervalSinceNow:[self.operationTimeout intValue]];
    while (true) {
        if ([date timeIntervalSinceNow] < 0) {
            libssh2_session_set_last_error(self.associatedSession, LIBSSH2_ERROR_TIMEOUT, NULL);
            break;
        }
        LIBSSH2_CHANNEL *channelBuilder = libssh2_channel_open_session(session);
        if (channelBuilder) {
            libssh2_session_set_last_error(session, 0, NULL);
            channel = channelBuilder;
            break;
        }
        long rc = libssh2_session_last_errno(session);
        if (rc == LIBSSH2_ERROR_EAGAIN) {
            usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT);
            continue;
        }
        break;
    }
    [self unsafeReadLastError];
    if (!channel) {
        NSLog(@"failed to allocate channel");
        DISPATCH_SEMAPHORE_CHECK_SIGNLE(completionSemaphore);
        return;
    }
    NSRemoteChannel *channelObject = [[NSRemoteChannel alloc] initWithRepresentedSession:session
                                                                   withRepresentedChanel:channel];
    if (requestTerminalSize) { [channelObject setTerminalSizeChain:requestTerminalSize]; }
    if (requestWriteData) { [channelObject setRequestDataChain:requestWriteData]; }
    if (requestRawWriteData) { [channelObject setRequestRawDataChain:requestRawWriteData]; }
    if (responseDataBlock) { [channelObject setReceivedDataChain:responseDataBlock]; }
    if (continuationBlock) { [channelObject setContinuationChain:continuationBlock]; }

    // Environment variables via SSH `env` requests, before the pty request —
    // same best-effort semantics as the shell path (AcceptEnv gating).
    NSDictionary<NSString*, NSString*> *shellEnvironment = self.shellEnvironment;
    for (NSString *envKey in shellEnvironment) {
        NSString *envValue = shellEnvironment[envKey];
        const char *envKeyC = [envKey UTF8String];
        const char *envValueC = [envValue UTF8String];
        while (true) {
            int rc = libssh2_channel_setenv_ex(channel,
                                               (char *)envKeyC, (unsigned int)strlen(envKeyC),
                                               (char *)envValueC, (unsigned int)strlen(envValueC));
            if (rc == LIBSSH2_ERROR_EAGAIN) { usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT); continue; }
            if (rc != 0) { NSLog(@"setenv %@ rejected: %d (non-fatal)", envKey, rc); }
            break;
        }
    }

    do {
        NSString *requestPseudoTermial = @"xterm";
        if (terminalType) { requestPseudoTermial = terminalType; }
        const char *termC = [requestPseudoTermial UTF8String];
        CGSize initialSize = [channelObject unsafeClaimInitialTerminalSize];
        BOOL requestedPty = NO;
        while (true) {
            long rc = libssh2_channel_request_pty_ex(channel,
                                                     termC, (unsigned int)strlen(termC),
                                                     NULL, 0,
                                                     (int)initialSize.width, (int)initialSize.height,
                                                     0, 0);
            if (rc == LIBSSH2_ERROR_EAGAIN) {
                usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT);
                continue;
            }
            requestedPty = (rc == 0);
            break;
        }
        if (!requestedPty) {
            NSLog(@"failed to request pty");
            [channelObject unsafeDisconnectAndPrepareForRelease];
            DISPATCH_SEMAPHORE_CHECK_SIGNLE(completionSemaphore);
            return;
        }
    } while (0);

    // No window-change before the shell/exec request: the size already rode
    // in the pty-req above. Some servers deadlock on an early one —
    // gliderlabs/ssh (JumpServer's koko) hands it to a one-slot channel the
    // pty-req already filled and only drains once the shell handler runs, so
    // the shell request never gets its reply. Later resizes go out per tick.

    // Agent forwarding rides an exec channel the same way it rides a shell
    // channel (auth-agent-req while larval); only offered when a handler is
    // installed, and a refusal is non-fatal — mirrors the shell path.
    if (self.agentForwardHandler && !auxiliary) {
        libssh2_session_callback_set(session, LIBSSH2_CALLBACK_AUTHAGENT,
                                     (void *)sigiltty_authagent_open);
        while (true) {
            int rc = libssh2_channel_request_auth_agent(channel);
            if (rc == LIBSSH2_ERROR_EAGAIN) { usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT); continue; }
            if (rc != 0) { NSLog(@"agent forwarding request failed: %d", rc); }
            break;
        }
    }

    do {
        BOOL channelStartupCompleted = NO;
        while (true) {
            long rc = libssh2_channel_exec(channel, [command UTF8String]);
            if (rc == LIBSSH2_ERROR_EAGAIN) { usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT); continue; }
            channelStartupCompleted = (rc == 0);
            break;
        }
        if (!channelStartupCompleted) {
            [channelObject unsafeDisconnectAndPrepareForRelease];
            DISPATCH_SEMAPHORE_CHECK_SIGNLE(completionSemaphore);
            return;
        }
    } while (0);

    if (completionSemaphore) {
        // Unretained for the same reason as the shell path: termination runs
        // on the channel object itself, and a strong capture would cycle.
        __unsafe_unretained NSRemoteChannel *rawChannel = channelObject;
        __weak typeof(self) weakSelf = self;
        [channelObject onTermination:^{
            if (exitCode) { *exitCode = rawChannel.exitStatus; }
            __strong typeof(weakSelf) strongSelf = weakSelf;
            // A side channel's end is its caller's business; the connection's
            // session-end reason belongs to its interactive session.
            if (strongSelf && !auxiliary) {
                NSRemoteShellSessionEnd reason = rawChannel.terminationReason;
                if (reason != NSRemoteShellSessionEndUnknown) {
                    strongSelf.lastShellSessionEnd = reason;
                } else if (strongSelf.lastShellSessionEnd == NSRemoteShellSessionEndUnknown
                           && !strongSelf.isConnected) {
                    strongSelf.lastShellSessionEnd = NSRemoteShellSessionEndTransportError;
                }
            }
            DISPATCH_SEMAPHORE_CHECK_SIGNLE(completionSemaphore);
        }];
    }

    [self.operableObjects addObject:channelObject];
    if (withOnCreate) { withOnCreate(); }
}

#pragma mark agent forwarding

- (void)installAgentForwardHandler:(nullable NSData * _Nullable (^)(NSData * _Nonnull))handler {
    @synchronized (self) {
        self.agentForwardHandler = handler;
    }
}

#pragma mark shell environment

- (void)installShellEnvironment:(nullable NSDictionary<NSString*, NSString*>*)environment {
    @synchronized (self) {
        self.shellEnvironment = environment.count ? [environment copy] : nil;
    }
}

- (void)unsafeAcceptAgentForwardChannel:(LIBSSH2_CHANNEL *)channel {
    NSRemoteAgentForwardHandler handler = self.agentForwardHandler;
    if (!handler) {
        // Forwarding was disabled after the request — refuse by closing.
        LIBSSH2_BOUNDED_SHUTDOWN_STEP(libssh2_channel_close(channel));
        LIBSSH2_BOUNDED_SHUTDOWN_STEP(libssh2_channel_free(channel));
        return;
    }
    NSRemoteChannelAgentForward *agentChannel =
        [[NSRemoteChannelAgentForward alloc] initWithRepresentedSession:self.associatedSession
                                                 withRepresentedChannel:channel
                                                            withHandler:handler];
    @synchronized (self.pendingAgentChannels) {
        [self.pendingAgentChannels addObject:agentChannel];
    }
}

#pragma forward

- (void)unsafeCreatePortForwardWithLocalPort:(NSNumber*)localPort
                       withForwardTargetHost:(NSString*)targetHost
                       withForwardTargetPort:(NSNumber*)targetPort
                                withOnCreate:(dispatch_block_t)withOnCreate
                     withContinuationHandler:(BOOL (^)(void))continuationBlock
                     withCompletionSemaphore:(dispatch_semaphore_t)completionSemaphore
{
    NSLog(@"requested port forward from localhost:%@ --tunnel--> %@:%@", [localPort stringValue], targetHost, [targetPort stringValue]);
    BOOL invalid = NO ||
    ![GenericNetworking isValidateWithPort:localPort] ||
    ![GenericNetworking isValidateWithPort:targetPort] ||
    [targetHost isEqualToString:@""];
    if (invalid) {
        DISPATCH_SEMAPHORE_CHECK_SIGNLE(completionSemaphore);
        NSLog(@"invalid parameter was found");
        return;
    }
    
    if (![self unsafeValidateSession]) {
        [self unsafeDisconnect];
        DISPATCH_SEMAPHORE_CHECK_SIGNLE(completionSemaphore);
        return;
    }
    if (!self.authenticated) {
        DISPATCH_SEMAPHORE_CHECK_SIGNLE(completionSemaphore);
        return;
    }
    
    int actualPortUsed = 0;
    int sock4 = [GenericNetworking createSocketNonblockingListenerWithLocalPort:localPort actualPort:&actualPortUsed];
    if (sock4 <= 0) {
        DISPATCH_SEMAPHORE_CHECK_SIGNLE(completionSemaphore);
        return;
    }
    
    NSLog(@"processing channel startup for direct tcpip");
    
    // Store the actual port that was used
    _lastUsedLocalPort = actualPortUsed;
    self.lastForwardOpenFailure = nil;
    
    LIBSSH2_SESSION *session = self.associatedSession;
    NSLocalForward *operator = [[NSLocalForward alloc] initWithRepresentedSession:session
                                                            withRepresentedSocket:sock4
                                                                   withTargetHost:targetHost
                                                                   withTargetPort:targetPort
                                                                    withLocalPort:[NSNumber numberWithInt:actualPortUsed]
                                                                      withTimeout:self.operationTimeout
    ];
    
    [operator setContinuationChain:continuationBlock];
    __weak typeof(self) weakSelf = self;
    [operator onChannelOpenFailure:^(NSString *reason) {
        weakSelf.lastForwardOpenFailure = reason;
    }];
    
    if (completionSemaphore) {
        [operator onTermination:^{
            DISPATCH_SEMAPHORE_CHECK_SIGNLE(completionSemaphore);
        }];
    }
    
    [self.operableObjects addObject:operator];
    if (withOnCreate) { withOnCreate(); }
}

- (void)unsafeCreatePortForwardWithRemotePort:(NSNumber*)remotePort
                        withForwardTargetHost:(NSString*)targetHost
                        withForwardTargetPort:(NSNumber*)targetPort
                                 withOnCreate:(dispatch_block_t)withOnCreate
                      withContinuationHandler:(BOOL (^)(void))continuationBlock
                      withCompletionSemaphore:(dispatch_semaphore_t)completionSemaphore
{
    NSLog(@"requested port forward from remote:%@ --tunnel--> %@:%@", [remotePort stringValue], targetHost, [targetPort stringValue]);
    BOOL invalid = NO ||
    ![GenericNetworking isValidateWithPort:remotePort] ||
    ![GenericNetworking isValidateWithPort:targetPort] ||
    [targetHost isEqualToString:@""];
    if (invalid) {
        DISPATCH_SEMAPHORE_CHECK_SIGNLE(completionSemaphore);
        NSLog(@"invalid parameter was found");
        return;
    }
    
    if (![self unsafeValidateSession]) {
        [self unsafeDisconnect];
        DISPATCH_SEMAPHORE_CHECK_SIGNLE(completionSemaphore);
        return;
    }
    if (!self.authenticated) {
        DISPATCH_SEMAPHORE_CHECK_SIGNLE(completionSemaphore);
        return;
    }
    
    LIBSSH2_SESSION *session = self.associatedSession;
    LIBSSH2_LISTENER *listener = NULL;
    NSDate *date = [[NSDate alloc] initWithTimeIntervalSinceNow:[self.operationTimeout intValue]];
    while (true) {
        if ([date timeIntervalSinceNow] < 0) {
            libssh2_session_set_last_error(self.associatedSession, LIBSSH2_ERROR_TIMEOUT, NULL);
            break;
        }
        LIBSSH2_LISTENER *builder = libssh2_channel_forward_listen_ex(session,
                                                                      "127.0.0.1", // for security reason
                                                                      [remotePort intValue],
                                                                      NULL,
                                                                      SOCKET_QUEUE_MAXSIZE);
        if (builder) {
            listener = builder;
            break;
        }
        long rc = libssh2_session_last_errno(session);
        // it's a bug
        // looks like libssh2 reading with dirty memory data
        if (rc == LIBSSH2_ERROR_EAGAIN) {
            usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT);
            continue;
        }
        break;
    }
    [self unsafeReadLastError];
    if (!listener) {
        DISPATCH_SEMAPHORE_CHECK_SIGNLE(completionSemaphore);
        NSLog(@"libssh2_channel_forward_listen_ex was not able to receive listener");
        return;
    }
    
    NSRemoteForward *operator = [[NSRemoteForward alloc] initWithRepresentedSession:session
                                                            withRepresentedListener:listener
                                                                     withTargetHost:targetHost
                                                                     withTargetPort:targetPort
                                                                        withTimeout:self.operationTimeout];
    [operator setContinuationChain:continuationBlock];
    
    if (completionSemaphore) {
        [operator onTermination:^{
            DISPATCH_SEMAPHORE_CHECK_SIGNLE(completionSemaphore);
        }];
    }
    
    [self.operableObjects addObject:operator];
    if (withOnCreate) { withOnCreate(); }
}

#pragma sftp

- (void)unsafeConnectFileTransferWithCompleteBlock:(dispatch_block_t)withComplete {
    if (![self unsafeValidateSession]) {
        [self unsafeDisconnect];
        if (withComplete) withComplete();
        return;
    }
    if (!self.authenticated) {
        if (withComplete) withComplete();
        return;
    }
    LIBSSH2_SESSION *session = self.associatedSession;
    LIBSSH2_SFTP *sftp = NULL;
    
    NSDate *date = [[NSDate alloc] initWithTimeIntervalSinceNow:[self.operationTimeout intValue]];
    while (true) {
        if ([date timeIntervalSinceNow] < 0) {
            libssh2_session_set_last_error(self.associatedSession, LIBSSH2_ERROR_TIMEOUT, NULL);
            break;
        }
        LIBSSH2_SFTP *sftpBuilder = libssh2_sftp_init(session);
        if (sftpBuilder) {
            libssh2_session_set_last_error(session, 0, NULL);
            sftp = sftpBuilder;
            break;
        }
        long rc = libssh2_session_last_errno(session);
        if (rc == LIBSSH2_ERROR_EAGAIN) {
            usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT);
            continue;
        }
        break;
    }
    [self unsafeReadLastError];
    if (!sftp) {
        if (withComplete) withComplete();
        [self unsafeFileTransferSetErrorForFile:@"null" pathIsRemote:YES failureReason:@"libssh2_sftp_init was not able to receive session"];
        return;
    }
    
    self.associatedFileTransfer = sftp;
    self.connectedFileTransfer = YES;
    NSLog(@"libssh2_sftp_init success");
    if (withComplete) withComplete();
}

- (nullable LIBSSH2_SFTP_HANDLE*)unsafeFileTransferOpenDirHandlerWithSession:(LIBSSH2_SESSION*)session
                                                                    withSFTP:(LIBSSH2_SFTP*)sftp
                                                                    withPath:(NSString*)path
{
    LIBSSH2_SFTP_HANDLE *handler = NULL;
    NSDate *date = [[NSDate alloc] initWithTimeIntervalSinceNow:[self.operationTimeout intValue]];
    while (true) {
        if ([date timeIntervalSinceNow] < 0) {
            libssh2_session_set_last_error(session, LIBSSH2_ERROR_TIMEOUT, NULL);
            break;
        }
        const char *cpath = [path UTF8String];
        LIBSSH2_SFTP_HANDLE *handlerBuilder = libssh2_sftp_open_ex(sftp,
                                                                   cpath,
                                                                   (unsigned int)strlen(cpath),
                                                                   0,
                                                                   0,
                                                                   LIBSSH2_SFTP_OPENDIR);
        if (handlerBuilder) {
            libssh2_session_set_last_error(session, 0, NULL);
            handler = handlerBuilder;
            break;
        }
        long rc = libssh2_session_last_errno(session);
        if (rc == LIBSSH2_ERROR_EAGAIN) {
            usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT);
            continue;
        }
        break;
    }
    [self unsafeReadLastError];
    if (!handler) {
        [self unsafeFileTransferSetErrorForFile:path pathIsRemote:YES failureReason:@"remote permission denied"];
    }
    return handler;
}

- (nullable LIBSSH2_SFTP_HANDLE*)unsafeFileTransferOpenFileHandlerWithSession:(LIBSSH2_SESSION*)session
                                                                     withSFTP:(LIBSSH2_SFTP*)sftp
                                                                     withPath:(NSString*)path
                                                                     withFlag:(unsigned long)flags
                                                                     withMode:(long)mode
{
    LIBSSH2_SFTP_HANDLE *handler = NULL;
    NSDate *date = [[NSDate alloc] initWithTimeIntervalSinceNow:[self.operationTimeout intValue]];
    while (true) {
        if ([date timeIntervalSinceNow] < 0) {
            libssh2_session_set_last_error(session, LIBSSH2_ERROR_TIMEOUT, NULL);
            break;
        }
        const char *cpath = [path UTF8String];
        /*
         by using c path and strlen, utf8 char set with multi length will have the right space
         
         (lldb) po [path length];
         25

         (lldb) po strlen(cpath)
         29
         */
        LIBSSH2_SFTP_HANDLE *handlerBuilder = libssh2_sftp_open_ex(sftp,
                                                                   cpath,
                                                                   (unsigned int)strlen(cpath),
                                                                   flags,
                                                                   mode,
                                                                   LIBSSH2_SFTP_OPENFILE);
        if (handlerBuilder) {
            libssh2_session_set_last_error(session, 0, NULL);
            handler = handlerBuilder;
            break;
        }
        long rc = libssh2_session_last_errno(session);
        if (rc == LIBSSH2_ERROR_EAGAIN) {
            usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT);
            continue;
        }
        break;
    }
    NSString *openFailure = handler ? nil
        : [self unsafeFileTransferStatusReasonWithSFTP:sftp session:session fallback:@"remote permission denied"];
    [self unsafeReadLastError];
    if (!handler) {
        [self unsafeFileTransferSetErrorForFile:path pathIsRemote:YES failureReason:openFailure];
    }
    return handler;
}

- (nullable NSArray<NSRemoteFile*>*)unsafeGetDirFileListAt:(NSString*)withDirPath {
    if (![self unsafeValidateSessionSFTP]) {
        [self unsafeFileTransferSetErrorForFile:withDirPath pathIsRemote:YES failureReason:@"connection broken"];
        return NULL;
    }
    LIBSSH2_SESSION *session = self.associatedSession;
    LIBSSH2_SFTP *sftp = self.associatedFileTransfer;
    LIBSSH2_SFTP_HANDLE *handle = [self unsafeFileTransferOpenDirHandlerWithSession:session
                                                                           withSFTP:sftp
                                                                           withPath:withDirPath];
    if (!handle) {
        [self unsafeFileTransferSetErrorForFile:withDirPath pathIsRemote:YES failureReason:@"remote permission denied"];
        return NULL;
    }
    
    NSArray *ignoredFiles = @[@".", @".."];
    NSMutableArray *contents = [NSMutableArray array];
    
    long long rc = 0;
    do {
        char buffer[512];
        memset(buffer, 0, sizeof(buffer));
        LIBSSH2_SFTP_ATTRIBUTES fileAttributes = { 0 };
        NSDate *date = [[NSDate alloc] initWithTimeIntervalSinceNow:[self.operationTimeout intValue]];
        while (true) {
            if ([date timeIntervalSinceNow] < 0) {
                libssh2_session_set_last_error(session, LIBSSH2_ERROR_TIMEOUT, NULL);
                break;
            }
            rc = libssh2_sftp_readdir(handle, buffer, sizeof(buffer), &fileAttributes);
            if (rc >= 0) { break; } // read success
            if (rc == LIBSSH2_ERROR_EAGAIN) { usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT); continue; } // go around
            break;
        }
        if (rc > 0) {
            NSString *fileName = [[NSString alloc] initWithBytes:buffer length:rc encoding:NSUTF8StringEncoding];
            if (![ignoredFiles containsObject:fileName]) {
                // Append a "/" at the end of all directories
                NSRemoteFile *file = [[NSRemoteFile alloc] initWithFilename:fileName];
                [file populateAttributes:fileAttributes];
                [contents addObject:file];
            }
        }
    } while (rc > 0);
    
    LIBSSH2_BOUNDED_SHUTDOWN_STEP(libssh2_sftp_closedir(handle));
    if (rc < 0) {
        [self unsafeFileTransferSetErrorForFile:withDirPath pathIsRemote:YES failureReason:@"remote permission denied"];
        return NULL;
    }
    [contents sortUsingDescriptors: @[
        [NSSortDescriptor sortDescriptorWithKey:@"name" ascending:YES]
    ]];
    return contents;
}

- (nullable NSRemoteFile*)unsafeGetFileInfo:(NSString*)atPath
{
    if (![self unsafeValidateSessionSFTP]) {
        [self unsafeFileTransferSetErrorForFile:atPath pathIsRemote:YES failureReason:@"connection broken"];
        return NULL;
    }
    LIBSSH2_SESSION *session = self.associatedSession;
    LIBSSH2_SFTP *sftp = self.associatedFileTransfer;
    LIBSSH2_SFTP_HANDLE *handle = [self unsafeFileTransferOpenFileHandlerWithSession:session
                                                                            withSFTP:sftp
                                                                            withPath:atPath
                                                                            withFlag:LIBSSH2_FXF_READ
                                                                            withMode:0];
    if (!handle) {
        [self unsafeFileTransferSetErrorForFile:atPath pathIsRemote:YES failureReason:@"remote permission denied"];
        return NULL;
    }
    
    LIBSSH2_SFTP_ATTRIBUTES fileAttributes = { 0 };
    BOOL statSuccess = NO;
    NSDate *date = [[NSDate alloc] initWithTimeIntervalSinceNow:[self.operationTimeout intValue]];
    while (true) {
        if ([date timeIntervalSinceNow] < 0) {
            libssh2_session_set_last_error(session, LIBSSH2_ERROR_TIMEOUT, NULL);
            break;
        }
        ssize_t rc = libssh2_sftp_fstat(handle, &fileAttributes);
        if (rc == LIBSSH2_ERROR_EAGAIN) {
            usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT);
            continue;
        }
        if (rc == 0) {
            statSuccess = YES;
            break;
        }
        break;
    }
    
    LIBSSH2_BOUNDED_SHUTDOWN_STEP(libssh2_sftp_closedir(handle));
    
    if (!statSuccess) {
        [self unsafeFileTransferSetErrorForFile:atPath pathIsRemote:YES failureReason:@"remote permission denied"];
        return NULL;
    }
    NSRemoteFile *file = [[NSRemoteFile alloc] initWithFilename:atPath.lastPathComponent];
    [file populateAttributes:fileAttributes];

    return file;
}

- (nullable NSString*)unsafeRealpathAt:(NSString*)atPath
{
    if (![self unsafeValidateSessionSFTP]) {
        [self unsafeFileTransferSetErrorForFile:atPath pathIsRemote:YES failureReason:@"connection broken"];
        return NULL;
    }
    LIBSSH2_SESSION *session = self.associatedSession;
    LIBSSH2_SFTP *sftp = self.associatedFileTransfer;

    char buffer[4096];
    int rc = 0;
    NSDate *date = [[NSDate alloc] initWithTimeIntervalSinceNow:[self.operationTimeout intValue]];
    while (true) {
        if ([date timeIntervalSinceNow] < 0) {
            libssh2_session_set_last_error(session, LIBSSH2_ERROR_TIMEOUT, NULL);
            rc = LIBSSH2_ERROR_TIMEOUT;
            break;
        }
        const char *cpath = [atPath UTF8String];
        rc = libssh2_sftp_realpath(sftp, cpath, buffer, sizeof(buffer));
        if (rc == LIBSSH2_ERROR_EAGAIN) {
            usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT);
            continue;
        }
        break;
    }
    [self unsafeReadLastError];
    // on success rc is the byte count of the resolved path inside buffer
    if (rc <= 0) {
        [self unsafeFileTransferSetErrorForFile:atPath pathIsRemote:YES failureReason:@"realpath failed"];
        return NULL;
    }
    return [[NSString alloc] initWithBytes:buffer length:rc encoding:NSUTF8StringEncoding];
}

- (BOOL)unsafeUploadForFile:(NSString*)atPath
                toDirectory:(NSString*)toDirectory
                 onProgress:(NSRemoteFileTransferProgressBlock _Nonnull)onProgress
    withContinuationHandler:(BOOL (^)(void))continuationBlock
{
    NSString *localPath = [atPath stringByExpandingTildeInPath];
    NSURL *localFile = [[NSURL alloc] initFileURLWithPath:localPath];
    NSURL *remoteFile = [[NSURL alloc] initFileURLWithPath:toDirectory];
    remoteFile = [remoteFile URLByAppendingPathComponent:localFile.lastPathComponent];

    BOOL isDir = NO;
    BOOL exists = [[NSFileManager defaultManager] fileExistsAtPath:localFile.path isDirectory:&isDir];
    if (!exists) {
        [self unsafeFileTransferSetErrorForFile:localFile.path pathIsRemote:NO failureReason:@"file not found"];
        return NO;
    }

    if (![self unsafeValidateSession]) { return NO; }
    LIBSSH2_SESSION *session = self.associatedSession;

    if (isDir) {
        [self unsafeFileTransferSetErrorForFile:localFile.path
                                   pathIsRemote:NO
                                  failureReason:@"this function does not support upload directory"];
        return NO;
    }
    // The bytes go over the SFTP subsystem, never an `scp -t` exec: servers
    // that only offer SFTP (bastion hosts proxying the subsystem, sftp-only
    // accounts) never answer an scp request, and the upload hung until the
    // channel open timed out. The caller opened SFTP for this; a missing
    // channel fails the upload, never the connection.
    LIBSSH2_SFTP *sftp = self.associatedFileTransfer;
    if (!sftp) {
        [self unsafeFileTransferSetErrorForFile:remoteFile.path pathIsRemote:YES failureReason:@"sftp channel is not open"];
        return NO;
    }
    FILE *f = fopen([localFile.path UTF8String], "rb");
    if (!f) {
        [self unsafeFileTransferSetErrorForFile:localFile.path pathIsRemote:NO failureReason:@"failed to read"];
        return NO;
    }
    struct stat fi;
    memset(&fi, 0, sizeof(fi));
    fstat(fileno(f), &fi);
    // Same mode the scp path asked for (the local mode masked to 0644);
    // the server applies it only when it creates the file.
    LIBSSH2_SFTP_HANDLE *handle = [self unsafeFileTransferOpenFileHandlerWithSession:session
                                                                            withSFTP:sftp
                                                                            withPath:remoteFile.path
                                                                            withFlag:LIBSSH2_FXF_WRITE | LIBSSH2_FXF_CREAT | LIBSSH2_FXF_TRUNC
                                                                            withMode:(long)(fi.st_mode & 0644)];
    if (!handle) {
        fclose(f);
        return NO; // the open already recorded why
    }

    NSDate *begin = [[NSDate alloc] init];
    NSDate *previousProgressSent = [[NSDate alloc] initWithTimeIntervalSince1970:0];
    NSDate *lastByteMoved = [[NSDate alloc] init];
    NSTimeInterval stallLimit = MAX([self.operationTimeout doubleValue], SFTP_TRANSFER_STALL_LIMIT);

    char buff[SFTP_BUFFER_SIZE];
    size_t read_size;
    char *ptr;
    NSUInteger sent_size = 0;
    NSUInteger total_size = fi.st_size;
    BOOL failed = NO;
    NSString *failureReason = nil;
    while (sent_size < total_size && !failed) {
        if (continuationBlock && !continuationBlock()) { failureReason = @"user cancel"; break; }
        if (!self.isConnectedFileTransfer) { failureReason = @"broken connection"; break; }
        read_size = fread(buff, 1, sizeof(buff), f);
        if (read_size <= 0) {
            failureReason = @"failed to read";
            break; // the file shrank, or a read error
        }
        ptr = buff;
        while (read_size > 0) {
            ssize_t rc = libssh2_sftp_write(handle, ptr, read_size);
            if (rc == LIBSSH2_ERROR_EAGAIN) {
                if (continuationBlock && !continuationBlock()) {
                    failed = YES;
                    failureReason = @"user cancel";
                    break;
                }
                if ([lastByteMoved timeIntervalSinceNow] < -stallLimit) {
                    failed = YES;
                    failureReason = @"transfer stalled";
                    break;
                }
                [self unsafeWaitForSocketWithSession:session];
                continue; // same buffer and length, as libssh2 requires
            }
            if (rc < 0) {
                failed = YES;
                failureReason = [self unsafeFileTransferStatusReasonWithSFTP:sftp session:session fallback:@"write failed"];
                break;
            }
            // rc: bytes accepted this time
            sent_size += rc;
            ptr += rc;
            read_size -= rc;
            lastByteMoved = [[NSDate alloc] init];
        }
        if (onProgress && [previousProgressSent timeIntervalSinceNow] < -0.2) {
            previousProgressSent = [[NSDate alloc] init];
            NSTimeInterval interval = [[[NSDate alloc] init] timeIntervalSinceDate:begin];
            double speed = 0;
            if (interval != 0) {
                speed = sent_size / interval;
            }
            NSProgress *progress = [[NSProgress alloc] init];
            [progress setTotalUnitCount:total_size];
            [progress setCompletedUnitCount:sent_size];
            dispatch_async(dispatch_get_main_queue(), ^{
                onProgress(atPath, progress, speed);
            });
        }
    }
    [self unsafeReadLastError];
    fclose(f);
    // Closing waits for the pipelined writes' acknowledgements: a write the
    // server refused late shows up here.
    int closeRC = [self unsafeFileTransferCloseHandle:handle withSession:session];
    BOOL success = sent_size == total_size && closeRC == 0;

    if (!success) {
        [self unsafeFileTransferSetErrorForFile:localFile.path
                                   pathIsRemote:NO
                                  failureReason:failureReason ?: @"transport sent did not write enough data"];
    }
    if (onProgress) {
        NSProgress *progress = [[NSProgress alloc] init];
        [progress setTotalUnitCount:total_size];
        [progress setCompletedUnitCount:sent_size];
        NSTimeInterval interval = [[[NSDate alloc] init] timeIntervalSinceDate:begin];
        double speed = 0;
        if (interval != 0) {
            speed = sent_size / interval;
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            onProgress(atPath, progress, speed);
        });
    }
    return success;
}

- (BOOL)unsafeUploadRecursiveForFile:(NSString*)atPath
                         toDirectory:(NSString*)toDirectory
                          onProgress:(NSRemoteFileTransferProgressBlock _Nonnull)onProgress
             withContinuationHandler:(BOOL (^)(void))continuationBlock
                               depth:(int)depth
{
    @autoreleasepool {
        if (depth > SFTP_RECURSIVE_DEPTH) {
            [self unsafeFileTransferSetErrorForFile:atPath pathIsRemote:NO failureReason:@"too many items inside dir"];
            return NO;
        }
        if (continuationBlock && !continuationBlock()) {
            [self unsafeFileTransferSetErrorForFile:atPath pathIsRemote:NO failureReason:@"user cancel"];
            return NO;
        }
        BOOL isDir = NO;
        BOOL exists = [NSFileManager.defaultManager fileExistsAtPath:atPath isDirectory:&isDir];
        if (!exists) {
            [self unsafeFileTransferSetErrorForFile:atPath pathIsRemote:NO failureReason:@"file not found"];
            return NO;
        }
        
        if (isDir) {
            NSError *error = NULL;
            NSArray *content = [NSFileManager.defaultManager contentsOfDirectoryAtPath:atPath
                                                                                 error:&error];
            if (error) {
                [self unsafeFileTransferSetErrorForFile:atPath pathIsRemote:NO failureReason:@"permission denied"];
                return NO;
            }
            NSURL *localBase = [[NSURL alloc] initFileURLWithPath:atPath];
            NSURL *remoteBase = [[[NSURL alloc] initFileURLWithPath:toDirectory]
                                 URLByAppendingPathComponent:localBase.lastPathComponent];
            // now create dir on remote
            if (![self unsafeCreateDirAndWait:remoteBase.path]) {
                [self unsafeFileTransferSetErrorForFile:remoteBase.path pathIsRemote:YES failureReason:@"remote permission denied"];
                return NO;
            }
            for (NSString *file in content) {
                NSURL *atPath = [localBase URLByAppendingPathComponent:file];
                NSURL *toDir = remoteBase;
                BOOL ret = [self unsafeUploadRecursiveForFile:atPath.path
                                                  toDirectory:toDir.path
                                                   onProgress:onProgress
                                      withContinuationHandler:continuationBlock
                                                        depth:depth + 1];
                if (!ret) { return NO; }
            }
            return YES;
        } else {
            return [self unsafeUploadForFile:atPath
                                 toDirectory:toDirectory
                                  onProgress:onProgress
                     withContinuationHandler:continuationBlock];
        }
    }
}

- (BOOL)unsafeDeleteForFile:(NSString*)atPath
          withProgressBlock:(NSRemoteFileDeleteProgressBlock _Nonnull)onProgress
    withContinuationHandler:(BOOL (^)(void))continuationBlock
{
    if (![atPath hasPrefix:@"/"] || atPath.length < 1) {
        [self unsafeFileTransferSetErrorForFile:atPath pathIsRemote:YES failureReason:@"invalid parameters"];
        return NO;
    }
    
#if DEBUG
    assert(atPath.length > 1);
#endif
    
    if (![self unsafeValidateSessionSFTP]) { return NO; }
    LIBSSH2_SESSION *session = self.associatedSession;
    LIBSSH2_SFTP *sftp = self.associatedFileTransfer;
//    NSLog(@"removing file %@", atPath);
    
    return [self unsafeDeleteRecursivelyForPathAndReturnContinue:atPath
                                                     withSession:session
                                         withFileTransferHandler:sftp
                                                           depth:0
                                               withProgressBlock:onProgress
                                         withContinuationHandler:continuationBlock];
}

- (BOOL)unsafeCreateDirAndWait:(NSString*)atPath
{
    if (![atPath hasPrefix:@"/"] || atPath.length < 1) {
        [self unsafeFileTransferSetErrorForFile:atPath pathIsRemote:YES failureReason:@"invalid parameter"];
        return NO;
    }
    
#if DEBUG
    assert(atPath.length > 1);
#endif
    
    if (![self unsafeValidateSessionSFTP]) {
        [self unsafeFileTransferSetErrorForFile:atPath pathIsRemote:YES failureReason:@"connection broken"];
        return NO;
    }
    LIBSSH2_SESSION *session = self.associatedSession;
    LIBSSH2_SFTP *sftp = self.associatedFileTransfer;
//    NSLog(@"creating dir %@", atPath);
    
    // before we create, ask to check if already exists
    NSRemoteFile *file = [self unsafeGetFileInfo:atPath];
    if (file) {
        if (file.isDirectory) { return YES; } // already exists
        // otherwise error later on
    }
    
    NSDate *date = [[NSDate alloc] initWithTimeIntervalSinceNow:[self.operationTimeout intValue]];
    long long rc = 0;
    while (true) {
        if ([date timeIntervalSinceNow] < 0) {
            libssh2_session_set_last_error(session, LIBSSH2_ERROR_TIMEOUT, NULL);
            break;
        }
        int mode = 0
        | LIBSSH2_SFTP_S_IRWXU
        | LIBSSH2_SFTP_S_IRGRP
        | LIBSSH2_SFTP_S_IXGRP
        | LIBSSH2_SFTP_S_IROTH
        | LIBSSH2_SFTP_S_IXOTH;
        const char *cpath = [atPath UTF8String];
        rc = libssh2_sftp_mkdir_ex(sftp, cpath, (unsigned int)strlen(cpath), mode);
        if (rc == LIBSSH2_ERROR_EAGAIN) {
            usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT);
            continue;
        }
        break;
    }
    [self unsafeReadLastError];
    if (rc != 0) {
        [self unsafeFileTransferSetErrorForFile:atPath pathIsRemote:YES failureReason:@"remote permission denied"];
        return NO;
    }
    return YES;
}

- (BOOL)unsafeDeleteRecursivelyForPathAndReturnContinue:(NSString*)atPath
                                            withSession:(LIBSSH2_SESSION*)session
                                withFileTransferHandler:(LIBSSH2_SFTP*)sftp
                                                  depth:(int)depth
                                      withProgressBlock:(NSRemoteFileDeleteProgressBlock _Nonnull)onProgress
                                withContinuationHandler:(BOOL (^)(void))continuationBlock
{
    if (depth > SFTP_RECURSIVE_DEPTH) {
        [self unsafeFileTransferSetErrorForFile:atPath pathIsRemote:YES failureReason:@"too many items inside dir"];
        return NO;
    }
    if (continuationBlock && !continuationBlock()) {
        [self unsafeFileTransferSetErrorForFile:atPath pathIsRemote:YES failureReason:@"user cancel"];
        return NO;
    }
    
    // get file info at path
    NSRemoteFile *file = [self unsafeGetFileInfo:atPath];
    // note that we are unable to get handler for fstat with a dead link
    // call unlink is still possible, but we are unable to check for isDir
    if (file && file.isDirectory) {
        NSURL *curr = [[NSURL alloc] initFileURLWithPath:atPath];
        NSArray<NSRemoteFile*> *array = [self unsafeGetDirFileListAt:curr.path];
        for (NSRemoteFile *file in array) {
            NSURL *res = [curr URLByAppendingPathComponent:file.name];
            BOOL ret = [self unsafeDeleteRecursivelyForPathAndReturnContinue:res.path
                                                                 withSession:session
                                                     withFileTransferHandler:sftp
                                                                       depth:depth + 1
                                                           withProgressBlock:onProgress
                                                     withContinuationHandler:continuationBlock];
            if (!ret) { return NO; }
        }
//        NSLog(@"calling rmdir at %@", atPath);
        if (onProgress) {
            dispatch_async(dispatch_get_main_queue(), ^{
                onProgress(atPath);
            });
        }
        NSDate *date = [[NSDate alloc] initWithTimeIntervalSinceNow:[self.operationTimeout intValue]];
        long long rc = 0;
        while (true) {
            if ([date timeIntervalSinceNow] < 0) {
                libssh2_session_set_last_error(session, LIBSSH2_ERROR_TIMEOUT, NULL);
                break;
            }
            const char *cpath = [atPath UTF8String];
            rc = libssh2_sftp_rmdir_ex(sftp, cpath, (unsigned int)strlen(cpath));
            if (rc == LIBSSH2_ERROR_EAGAIN) {
                usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT);
                continue;
            }
            break;
        }
        [self unsafeReadLastError];
        if (rc != 0) {
            [self unsafeFileTransferSetErrorForFile:atPath pathIsRemote:YES failureReason:@"remote permission denied"];
            return NO;
        }
        return YES;
    } else {
//        NSLog(@"calling unlink at %@", atPath);
        if (onProgress) {
            dispatch_async(dispatch_get_main_queue(), ^{
                onProgress(atPath);
            });
        }
        NSDate *date = [[NSDate alloc] initWithTimeIntervalSinceNow:[self.operationTimeout intValue]];
        long long rc = 0;
        while (true) {
            if ([date timeIntervalSinceNow] < 0) {
                libssh2_session_set_last_error(session, LIBSSH2_ERROR_TIMEOUT, NULL);
                break;
            }
            const char *cpath = [atPath UTF8String];
            rc = libssh2_sftp_unlink_ex(sftp, cpath, (unsigned int)strlen(cpath));
            if (rc == LIBSSH2_ERROR_EAGAIN) {
                usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT);
                continue;
            }
            break;
        }
        [self unsafeReadLastError];
        if (rc != 0) {
            [self unsafeFileTransferSetErrorForFile:atPath pathIsRemote:YES failureReason:@"remote permission denied"];
            return NO;
        }
        return YES;
    }
}

- (BOOL)unsafeDownloadFromFileAndWait:(NSString*)atFullPath // full path
                          toLocalPath:(NSString*)toFullPath // full path
                           onProgress:(NSRemoteFileTransferProgressBlock)onProgress
              withContinuationHandler:(BOOL (^)(void))continuationBlock
{
    // we are not in charge to fix any stuff related to path
    // we are called from ourselves
    NSString *atPath = atFullPath;
    NSURL *localFile = [[NSURL alloc] initFileURLWithPath:toFullPath];
    NSURL *remoteFile = [[NSURL alloc] initFileURLWithPath:atFullPath];

    if (![self unsafeValidateSessionSFTP]) {
        [self unsafeFileTransferSetErrorForFile:atFullPath pathIsRemote:YES failureReason:@"broken connection"];
        return NO;
    }
    LIBSSH2_SESSION *session = self.associatedSession;
    LIBSSH2_SFTP *sftp = self.associatedFileTransfer;
    // Read over the SFTP subsystem, never `scp -f` (see the upload): servers
    // that only offer SFTP never answer an scp request.
    LIBSSH2_SFTP_HANDLE *handle = [self unsafeFileTransferOpenFileHandlerWithSession:session
                                                                            withSFTP:sftp
                                                                            withPath:atPath
                                                                            withFlag:LIBSSH2_FXF_READ
                                                                            withMode:0];
    if (!handle) {
        return NO; // the open already recorded why
    }

    // Size for progress only; the loop reads to EOF. A server that leaves
    // the size out gets progress against the bytes so far.
    long long total_size = -1;
    {
        LIBSSH2_SFTP_ATTRIBUTES attrs;
        memset(&attrs, 0, sizeof(attrs));
        NSDate *date = [[NSDate alloc] initWithTimeIntervalSinceNow:[self.operationTimeout intValue]];
        while (true) {
            int rc = libssh2_sftp_fstat_ex(handle, &attrs, 0);
            if (rc == LIBSSH2_ERROR_EAGAIN) {
                if ([date timeIntervalSinceNow] < 0) { break; }
                [self unsafeWaitForSocketWithSession:session];
                continue;
            }
            if (rc == 0 && (attrs.flags & LIBSSH2_SFTP_ATTR_SIZE)) {
                total_size = (long long)attrs.filesize;
            }
            break;
        }
    }

    int f = open([localFile.path UTF8String], O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (f < 0) {
        [self unsafeFileTransferCloseHandle:handle withSession:session];
        [self unsafeFileTransferSetErrorForFile:localFile.path pathIsRemote:NO failureReason:@"failed to create file"];
        return NO;
    }

    NSDate *begin = [[NSDate alloc] init];
    NSDate *lastProgress = [[NSDate alloc] initWithTimeIntervalSince1970:0];
    NSDate *lastByteMoved = [[NSDate alloc] init];
    NSTimeInterval stallLimit = MAX([self.operationTimeout doubleValue], SFTP_TRANSFER_STALL_LIMIT);

    long long recv_size = 0;
    BOOL reachedEOF = NO;
    NSString *failureReason = nil;
    char buff[SFTP_BUFFER_SIZE];
    while (true) {
        if (continuationBlock && !continuationBlock()) { failureReason = @"user cancel"; break; }
        if (!self.isConnectedFileTransfer) { failureReason = @"broken connection"; break; }
        ssize_t rc = libssh2_sftp_read(handle, buff, sizeof(buff));
        if (rc == LIBSSH2_ERROR_EAGAIN) {
            if ([lastByteMoved timeIntervalSinceNow] < -stallLimit) {
                failureReason = @"transfer stalled";
                break;
            }
            [self unsafeWaitForSocketWithSession:session];
            continue;
        }
        if (rc < 0) {
            failureReason = [self unsafeFileTransferStatusReasonWithSFTP:sftp session:session fallback:@"read failed"];
            break;
        }
        if (rc == 0) {
            reachedEOF = YES;
            break;
        }
        lastByteMoved = [[NSDate alloc] init];
        ssize_t written = 0;
        while (written < rc) {
            ssize_t w = write(f, buff + written, rc - written);
            if (w < 0) {
                if (errno == EINTR) { continue; }
                break;
            }
            written += w;
        }
        if (written < rc) {
            failureReason = @"failed to write local file";
            break;
        }
        recv_size += rc;
        if (onProgress) {
            NSDate *now = [[NSDate alloc] init];
            if ([now timeIntervalSinceDate:lastProgress] > 0.1) {
                lastProgress = now;
                NSTimeInterval interval = [now timeIntervalSinceDate:begin];
                long long speed = 0;
                if (interval) {
                    speed = recv_size / interval;
                }
                NSProgress *progress = [[NSProgress alloc] init];
                [progress setTotalUnitCount:total_size >= 0 ? MAX(total_size, recv_size) : recv_size];
                [progress setCompletedUnitCount:recv_size];
                dispatch_async(dispatch_get_main_queue(), ^{
                    onProgress(remoteFile.path, progress, speed);
                });
            }
        }
    }
    [self unsafeReadLastError];
    close(f);
    [self unsafeFileTransferCloseHandle:handle withSession:session];
    if (onProgress) {
        NSProgress *progress = [[NSProgress alloc] init];
        [progress setTotalUnitCount:total_size >= 0 ? MAX(total_size, recv_size) : recv_size];
        [progress setCompletedUnitCount:recv_size];
        NSTimeInterval interval = [[[NSDate alloc] init] timeIntervalSinceDate:begin];
        long long speed = 0;
        if (interval) {
            speed = recv_size / interval;
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            onProgress(remoteFile.path, progress, speed);
        });
    }
    if (!reachedEOF) {
        [self unsafeFileTransferSetErrorForFile:atFullPath
                                   pathIsRemote:YES
                                  failureReason:failureReason ?: @"transport receive did not write full data"];
    }
    return reachedEOF;
}

// MARK: SFTP helpers

/// Waits (at most 100 ms) for the socket direction libssh2 is blocked on,
/// so an EAGAIN loop neither spins nor sleeps a fixed time; callers
/// re-check cancellation and stall deadlines between waits.
- (void)unsafeWaitForSocketWithSession:(LIBSSH2_SESSION*)session {
    int sock = self.associatedSocket;
    if (!sock || !session) { usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT); return; }
    int directions = libssh2_session_block_directions(session);
    struct pollfd pfd;
    memset(&pfd, 0, sizeof(pfd));
    pfd.fd = sock;
    if (directions & LIBSSH2_SESSION_BLOCK_INBOUND) { pfd.events |= POLLIN; }
    if (directions & LIBSSH2_SESSION_BLOCK_OUTBOUND) { pfd.events |= POLLOUT; }
    if (!pfd.events) { usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT); return; }
    poll(&pfd, 1, 100);
}

/// Closes an SFTP handle, driving EAGAIN to completion (bounded by the
/// operation timeout). For a write handle, non-zero means the server did
/// not acknowledge every pipelined write.
- (int)unsafeFileTransferCloseHandle:(LIBSSH2_SFTP_HANDLE*)handle withSession:(LIBSSH2_SESSION*)session {
    if (!handle) { return 0; }
    NSDate *date = [[NSDate alloc] initWithTimeIntervalSinceNow:[self.operationTimeout intValue]];
    while (true) {
        int rc = libssh2_sftp_close_handle(handle);
        if (rc != LIBSSH2_ERROR_EAGAIN) { return rc; }
        if ([date timeIntervalSinceNow] < 0) { return LIBSSH2_ERROR_TIMEOUT; }
        [self unsafeWaitForSocketWithSession:session];
    }
}

/// The server's SFTP status in words, for a call that failed with
/// LIBSSH2_ERROR_SFTP_PROTOCOL; `fallback` for anything else.
- (NSString*)unsafeFileTransferStatusReasonWithSFTP:(LIBSSH2_SFTP*)sftp
                                            session:(LIBSSH2_SESSION*)session
                                           fallback:(NSString*)fallback
{
    if (!sftp || !session) { return fallback; }
    if (libssh2_session_last_errno(session) != LIBSSH2_ERROR_SFTP_PROTOCOL) { return fallback; }
    switch (libssh2_sftp_last_error(sftp)) {
        case LIBSSH2_FX_NO_SUCH_FILE:
        case LIBSSH2_FX_NO_SUCH_PATH:
            return @"no such file or directory";
        case LIBSSH2_FX_PERMISSION_DENIED:
            return @"remote permission denied";
        case LIBSSH2_FX_NO_SPACE_ON_FILESYSTEM:
            return @"no space left on the server";
        case LIBSSH2_FX_QUOTA_EXCEEDED:
            return @"disk quota exceeded";
        case LIBSSH2_FX_WRITE_PROTECT:
        case LIBSSH2_FX_LOCK_CONFLICT:
            return @"file is write-protected or locked";
        case LIBSSH2_FX_FILE_ALREADY_EXISTS:
            return @"file already exists";
        case LIBSSH2_FX_NOT_A_DIRECTORY:
            return @"not a directory";
        case LIBSSH2_FX_OP_UNSUPPORTED:
            return @"operation not supported by the server";
        default:
            return fallback;
    }
}

- (BOOL)unsafeDownloadRecursiveAtPath:(NSString*)atPath
                          toLocalPath:(NSString*)toPath // target path, full path or inherit name from target
                           onProgress:(NSRemoteFileTransferProgressBlock)onProgress
              withContinuationHandler:(BOOL (^)(void))continuationBlock
                                depth:(int)depth
{
    @autoreleasepool {
        if (depth > SFTP_RECURSIVE_DEPTH) {
            [self unsafeFileTransferSetErrorForFile:atPath pathIsRemote:YES failureReason:@"too many items inside dir"];
            return NO;
        }
        if (continuationBlock && !continuationBlock()) {
            [self unsafeFileTransferSetErrorForFile:atPath pathIsRemote:YES failureReason:@"user canceled"];
            return NO;
        }
        
        atPath = [atPath stringByExpandingTildeInPath];
        
        NSURL *remoteFile = [[NSURL alloc] initFileURLWithPath:atPath];
        NSURL *localFile = [[NSURL alloc] initFileURLWithPath:toPath];
        
        // inherit filename from remote file path
        if ([toPath hasSuffix:@"/"]) {
            localFile = [localFile URLByAppendingPathComponent:atPath.lastPathComponent];
        }
        
        // now make sure the dir exists
        do {
            NSURL *dir = [localFile URLByDeletingLastPathComponent];
            [NSFileManager.defaultManager createDirectoryAtURL:dir
                                   withIntermediateDirectories:YES
                                                    attributes:NULL
                                                         error:NULL];
            BOOL isDir;
            BOOL exists = [NSFileManager.defaultManager fileExistsAtPath:dir.path
                                                             isDirectory:&isDir];
            if (!exists || !isDir) {
                [self unsafeFileTransferSetErrorForFile:dir.path pathIsRemote:NO failureReason:@"permission denied"];
                return NO;
            }
        } while (false);
        
        // get list from remote
        NSRemoteFile *file = [self unsafeGetFileInfo:atPath];
        if (file && file.isDirectory) {
            NSArray<NSRemoteFile*> *array = [self unsafeGetDirFileListAt:atPath];
            if (!array) {
                [self unsafeFileTransferSetErrorForFile:atPath pathIsRemote:YES failureReason:@"failed to retrieve information"];
                return NO;
            }
            // now because it is a directory, we create one on our local path
            NSURL *localBase = localFile; // don't remove this, it will make code cleaner
            // TODO: Copy All File Attribute
//            NSLog(@"creating dir %@ to %@", remoteFile.path, localBase.path);
            [NSFileManager.defaultManager createDirectoryAtURL:localBase
                                   withIntermediateDirectories:YES
                                                    attributes:NULL
                                                         error:NULL];
            BOOL isDir = NO;
            BOOL exists = [NSFileManager.defaultManager fileExistsAtPath:localBase.path isDirectory:&isDir];
            if (!exists || !isDir) {
                [self unsafeFileTransferSetErrorForFile:localBase.path pathIsRemote:NO failureReason:@"permission denied"];
                return NO;
            }
            NSURL *base = [[NSURL alloc] initFileURLWithPath:atPath];
            for (NSRemoteFile *file in array) {
                NSURL *targetPath = [base URLByAppendingPathComponent:file.name];
                NSURL *localTargetPath = [localBase URLByAppendingPathComponent:file.name];
                int ret = [self unsafeDownloadRecursiveAtPath:targetPath.path
                                                  toLocalPath:localTargetPath.path
                                                   onProgress:onProgress
                                      withContinuationHandler:continuationBlock
                                                        depth:depth + 1];
                if (!ret) { return NO; }
            }
            return YES;
        } else {
            // treat anything else as regular file or we will handle error later on
            // now because it is a "regular" file, overwrite requires to remove it
            BOOL exists = [[NSFileManager defaultManager] fileExistsAtPath:localFile.path];
            if (exists) {
                NSError *error = NULL;
                [NSFileManager.defaultManager removeItemAtURL:localFile error:&error];
                if (error) {
                    [self unsafeFileTransferSetErrorForFile:localFile.path pathIsRemote:NO failureReason:@"permission denied"];
                    return NO;
                }
            }
            return [self unsafeDownloadFromFileAndWait:remoteFile.path
                                           toLocalPath:localFile.path
                                            onProgress:onProgress
                               withContinuationHandler:continuationBlock];
        }
    }
}

- (BOOL)unsafeRenameFileAndWait:(NSString *)atPath
                    withNewPath:(NSString *)newPath
{
    if (![atPath hasPrefix:@"/"] || atPath.length < 1 || ![newPath hasPrefix:@"/"] || newPath.length < 1) {
        [self unsafeFileTransferSetErrorForFile:atPath pathIsRemote:YES failureReason:@"invalid parameter"];
        return NO;
    }
    
#if DEBUG
    assert(atPath.length > 1);
    assert(newPath.length > 1);
#endif
    
    if (![self unsafeValidateSessionSFTP]) {
        [self unsafeFileTransferSetErrorForFile:atPath pathIsRemote:YES failureReason:@"connection broken"];
        return NO;
    }
    LIBSSH2_SESSION *session = self.associatedSession;
    LIBSSH2_SFTP *sftp = self.associatedFileTransfer;
//    NSLog(@"rename %@ to %@", atPath, newPath);
    
    NSDate *date = [[NSDate alloc] initWithTimeIntervalSinceNow:[self.operationTimeout intValue]];
    long long rc = 0;
    while (true) {
        if ([date timeIntervalSinceNow] < 0) {
            libssh2_session_set_last_error(session, LIBSSH2_ERROR_TIMEOUT, NULL);
            break;
        }
        int mode = 0
        | LIBSSH2_SFTP_RENAME_OVERWRITE
        | LIBSSH2_SFTP_RENAME_ATOMIC
        | LIBSSH2_SFTP_RENAME_NATIVE;
        const char *acp = [atPath UTF8String];
        const char *ncp = [newPath UTF8String];
        rc = libssh2_sftp_rename_ex(sftp,
                                    acp,
                                    (unsigned int)strlen(acp),
                                    newPath.UTF8String,
                                    (unsigned int)strlen(ncp),
                                    mode);
        if (rc == LIBSSH2_ERROR_EAGAIN) {
            usleep(LIBSSH2_CONTINUE_EAGAIN_WAIT);
            continue;
        }
        break;
    }
    [self unsafeReadLastError];
    if (rc != 0) {
        [self unsafeFileTransferSetErrorForFile:atPath pathIsRemote:YES failureReason:@"remote permission denied"];
        return NO;
    }
    return YES;
}

- (void)unsafeFileTransferSetErrorForFile:(NSString*)filePath
                             pathIsRemote:(BOOL)pathIsRemote
                            failureReason:(NSString*)failureReason
{
    NSString *description = [[NSString alloc] initWithFormat:@"%@ raising error %@ with file at path %@",
                             pathIsRemote ? @"remote" : @"local",
                             failureReason,
                             filePath];
    NSLog(@"%@", description);
    @synchronized (self.lastFileTransferError) {
        self.lastFileTransferError = description;
    }
}

@end
