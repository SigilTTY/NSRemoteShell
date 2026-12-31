# NSRemoteShell

> **SigilTTY lineage (`sigiltty` branch).** This branch carries the
> Objective-C NSRemoteShell as vendored into [SigilTTY](https://sigiltty.com)
> (imported from Rayon, full modification history preserved), while upstream's
> `main` has since been rewritten in Swift. SigilTTY additions include: raw
> `Data` channel output (no lossy UTF-8 decode), TOFU host-key surface,
> SFTP realpath, dead-link detection via keep-alive want-reply, session end
> reasons, in-app SSH agent forwarding (`NSRemoteChannelAgentForward`), file
> uploads and downloads over the SFTP subsystem instead of `scp` (works on
> SFTP-only servers and bastion hosts), and
> FIDO security-key authentication (webauthn-sk) backed by the patched
> libssh2 from [SigilTTY/Libssh2Prebuild](https://github.com/SigilTTY/Libssh2Prebuild),
> consumed as a URL binary target — no submodules or vendored binaries needed.


Remote shell using libssh2 with Objective-C. Thread safe implementation. Available as Swift Package.


## External signing and hybrid key exchange

The SigilTTY target supports macOS 14 and iOS 17. The initial handshake records `negotiatedKeyExchange`. The patched CSSH release prefers hybrid ML-KEM with classical fallback. For local development place the nested artifact at `LocalCSSH/CSSH.xcframework`. A clean checkout downloads the checksum-pinned release.

Call `authenticate(with:publicKeyBlob:signer:)` off main after verifying the host key. Supply the binary SSH public key and sign the supplied message once. Return the inner signature payload only, or nil to cancel. The callback is synchronous on the session queue. Run `swift test --filter ExternalSignerTests` with a local OpenSSH 9.9+ sshd to exercise ML-KEM, traditional negotiation, cancellation and WebAuthn.

## Host key preference

Read `negotiatedHostKeyAlgorithm` after the handshake. For an existing ECDSA pin, set `hostKeyPreference = .preferECDSA` before connecting to move plain Ed25519 behind plain ECDSA. Set it back to `.default` to restore the library order. Always verify `remoteFingerprintSHA256` on the connection you authenticate. Run `swift test --filter HostKeyPreferenceTests` against a disposable local sshd.

## Usage

In our design, all operation is blocked, and is recommended to call in background thread.

```
NSRemoteShell()
    .setupConnectionHost(host)
    .setupConnectionPort(NSNumber(value: port))
    .requestConnectAndWait()
    .authenticate(with: username, andPassword: password)
    .executeRemote(
        command,
        withExecTimeout: .init(value: 0)
    ) {
        createOutput($0) 
    } withContinuationHandler: {
        commandStatus != .terminating
    }
```

To connect, call setup function to set host and port. Class is designed with Swift function-like syntax chain.

```
- (instancetype)setupConnectionHost:(nonnull NSString *)targetHost;
- (instancetype)setupConnectionPort:(nonnull NSNumber *)targetPort;
- (instancetype)setupConnectionTimeout:(nonnull NSNumber *)timeout;

- (instancetype)requestConnectAndWait;
- (instancetype)requestDisconnectAndWait;
```

There is two authenticate method provided. Authenticate is required after connect.

**Do not change username when authenticateing the same session.**

```
- (instancetype)authenticateWith:(nonnull NSString *)username
                     andPassword:(nonnull NSString *)password;
- (instancetype)authenticateWith:(NSString *)username
                            andPublicKey:(nullable NSString *)publicKey
                            andPrivateKey:(NSString *)privateKey
                             andPassword:(nullable NSString *)password;
```

For various session property, see property list.

```
@property (nonatomic, readwrite, nullable, strong) NSString *resolvedRemoteIpAddress;
@property (nonatomic, readwrite, nullable, strong) NSString *remoteBanner;
@property (nonatomic, readwrite, nullable, strong) NSString *remoteFingerPrint;

@property (nonatomic, readwrite, getter=isConnected) BOOL connected;
@property (nonatomic, readwrite, getter=isAuthenticated) BOOL authenticated;
```

Request either command channel or shell channel with designated API, and do not access unexposed values. It may break the ARC or crash the app.

```
- (instancetype)executeRemote:(NSString*)command
             withExecTimeout:(NSNumber*)timeoutSecond
                  withOutput:(nullable void (^)(NSString*))responseDataBlock
     withContinuationHandler:(nullable BOOL (^)(void))continuationBlock;

- (instancetype)openShellWithTerminal:(nullable NSString*)terminalType
                    withterminalSize:(nullable CGSize (^)(void))requestterminalSize
                       withWriteData:(nullable NSString* (^)(void))requestWriteData
                          withOutput:(void (^)(NSString * _Nonnull))responseDataBlock
             withContinuationHandler:(BOOL (^)(void))continuationBlock;
```

On execution, once your status is changed, to apply your status quickly, call explicitRequestStatusPickup(). Take an example, when shouldTerminate changes, call this function to terminate this channel immediately or wait for the event loop to pick up on a guaranteed schedule.

```
- (void)explicitRequestStatusPickup;
```

## Thread Safe

We implemented thread safe by using NSEventLoop to serialize single NSRemoteShell instance. Multiple NSRemoteShell object will be executed in parallel. Channel operations will be executed in serial for each NSRemoteShell.

```
@interface TSEventLoop : NSObject

+(id)sharedLoop;

- (void)explicitRequestHandle;
- (void)delegatingRemoteWith:(NSRemoteShell*)object;

@end
```

The event loop will guarantee status pickup is thread safe, called several times per second. To improve the performance and user experience, we use a dispatch source of your session's socket to trigger the event loop handler when you have at least one channel opened when data arrived. Check following code to see how it works.

```
- (void)unsafeDispatchSourceMakeDecision
```

All event loop will call a NSRemoteShell objects' handleRequestsIfNeeded method, we deal with control blocks first, and then iterate over all channel to see if data available.

```
for (dispatch_block_t invocation in self.requestInvokations) {
    if (invocation) { invocation(); }
}
[self.requestInvokations removeAllObjects];
for (NSRemoteChannel *channelObject in [self.associatedChannel copy]) {
    [channelObject insanityUncheckedEventLoop];
}
```

ARC will take place to disconnect if a shell object is no longer holds. You can close the session manually or let ARC handle it.

```
- (void)dealloc {
    NSLog(@"shell object at %p deallocating", self);
    [self unsafeDisconnect];
}
```

## LICENSE

NSRemoteShell is licensed under [MIT License - Lakr's Edition].

```
Permissions
- Commercial use
- Modification
- Distribution
- Private use

Limitations
- NO Liability
- NO Warranty

Conditions
- NO Conditions
```

---

Copyright © 2022 Lakr Aream. All Rights Reserved.
