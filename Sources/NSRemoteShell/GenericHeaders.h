//
//  GenericHeaders.h
//  
//
//  Created by Lakr Aream on 2022/2/4.
//

// Headers are nested under CSSH/ inside the xcframework so the copied
// products include/ dir doesn't collide with other binary targets
// (GhosttyKit also ships a root-level module.modulemap).
#import <CSSH/libssh2.h>
#import <CSSH/libssh2_sftp.h>
#import <CSSH/libssh2_publickey.h>

#import <arpa/inet.h>
#import <netinet/in.h>
#import <netinet/tcp.h>
#import <sys/socket.h>
#import <netdb.h>
#import <poll.h>

#import <Foundation/Foundation.h>

/*
 the buffer size define the size that should read from a socket at a time
 is required to be larger then socket opt size
 
 the default size of it is set by system and can be find by
 > sysctl -a | grep net.inet.tcp
 net.inet.tcp.sendspace: 131072
 net.inet.tcp.recvspace: 131072
 
 TODO: FIXME:
 this is a workaround for data being cut in half
 */
#define BUFFER_SIZE 131072

/*
 the interval for sending keep alive packet, count in second
 [NSRemoteShell unsafeKeepAliveCheck] will skip
 if last success attempt was within the interval
 */
#define KEEPALIVE_INTERVAL 1

/*
 represent how many failure sending keep alive packet shall we ignore
 before cutting down the connection on client (our) side
 */
#define KEEPALIVE_ERROR_TOLERANCE_MAX_RETRY 8

/*
 represent max wait time of an operation with dispatch semaphore can wait
 counted in second, most used in requestXxxAndWait
 DONT USE IN RUNNING SESSION/CHANNEL
 */
#define DISPATCH_SEMAPHORE_MAX_WAIT 30
#define MakeDispatchSemaphoreWaitWithTimeout(SEM) do { \
dispatch_time_t timeout = dispatch_time(DISPATCH_TIME_NOW, DISPATCH_SEMAPHORE_MAX_WAIT * NSEC_PER_SEC); \
if (dispatch_semaphore_wait((SEM), timeout)) { \
NSLog(@"dispatch semaphore wait timeout for %d second, exiting blocked operation", DISPATCH_SEMAPHORE_MAX_WAIT); \
} \
} while (0);

#define DISPATCH_SEMAPHORE_CHECK_SIGNLE(SEM) do { \
if ((SEM)) { dispatch_semaphore_signal((SEM)); } \
} while (0);

/*
 how long a graceful shutdown step may keep retrying on EAGAIN before we
 give up on it — on a dead link (blackholed socket, peer gone) close/
 wait-closed replies never arrive and an unbounded retry loop would wedge
 the event loop thread forever
 */
#define LIBSSH2_SHUTDOWN_GRACE_SECONDS 2

/*
 retry EXPR while it returns EAGAIN, but never past the grace deadline;
 sleeps between attempts so a stalled step doesn't spin a core
 */
#define LIBSSH2_BOUNDED_SHUTDOWN_STEP(EXPR) do { \
NSDate *stepDeadline = [[NSDate alloc] initWithTimeIntervalSinceNow:LIBSSH2_SHUTDOWN_GRACE_SECONDS]; \
while ((EXPR) == LIBSSH2_ERROR_EAGAIN) { \
if ([stepDeadline timeIntervalSinceNow] < 0) { break; } \
usleep(10000); \
} \
} while (0);

/*
 common used libssh2 channel gracefully shutdown all in one
 */
#define LIBSSH2_CHANNEL_SHUTDOWN(CHANNEL) do { \
LIBSSH2_BOUNDED_SHUTDOWN_STEP(libssh2_channel_send_eof(CHANNEL)); \
LIBSSH2_BOUNDED_SHUTDOWN_STEP(libssh2_channel_close(CHANNEL)); \
LIBSSH2_BOUNDED_SHUTDOWN_STEP(libssh2_channel_wait_closed(CHANNEL)); \
LIBSSH2_BOUNDED_SHUTDOWN_STEP(libssh2_channel_free(CHANNEL)); \
} while (0);

/*
 TCP-level keepalive on the SSH transport socket: detects a silently dead
 link (firewall drop, vanished peer) even when SSH-level keep-alive is
 disabled — probes start after IDLE seconds of silence, and the socket
 errors out after CNT unanswered probes INTVL seconds apart; the channel
 layer treats that error as session end
 */
#define TCP_CONNECTION_KEEPALIVE_IDLE  15
#define TCP_CONNECTION_KEEPALIVE_INTVL 5
#define TCP_CONNECTION_KEEPALIVE_CNT   3

/*
 represent socket option at queue_maxsize, can be any size
 
 but libssh2 has this defined so might just use 16 to balance
 #define libssh2_channel_forward_listen(session, port) \
 libssh2_channel_forward_listen_ex((session), NULL, (port), NULL, 16)
 */
#define SOCKET_QUEUE_MAXSIZE 16

/*
 represent how much data shall we send per scp request
 */
#define SFTP_BUFFER_SIZE (BUFFER_SIZE)

/*
 represent how deep we can go while using sftp delete
 used to prevent app from crash
 */
#define SFTP_RECURSIVE_DEPTH 32 // don't use our app to do heavy task!

/*
 represent how much time we should sleep before continue next loop
 
 libssh2 with nonblocking mode shall go again immediately
 when returning LIBSSH2_ERROR_EAGAIN but this may cause extra high cpu usage
 if network condition is not looking good
 
 a better solution would be use select/poll/epoll to have kernel do it
 but that is a story for another day :p
 */
#define LIBSSH2_CONTINUE_EAGAIN_WAIT 800

/*
 an SFTP upload or download fails once no byte has moved for this long
 (or the operation timeout, if longer) - a server that stops answering
 mid-transfer must not hold the event loop forever
 */
#define SFTP_TRANSFER_STALL_LIMIT 60.0

/*
 defines the event loop handler class for NSRemoteShell
 */
@protocol NSRemoteOperableObject

// used in event loop call, it's time to handle operations inside this object
// eg: NSRemoteChannel should read/write to socket, set changes and do anything else
// is designed to be thread safe when calling
- (void)unsafeCallNonblockingOperations;

// used to evaluate if this object should be close and release
// if a check failed, disconnect is immediately called
- (BOOL)unsafeInsanityCheckAndReturnDidSuccess;

// shutdown any associated resources and will soon be release
- (void)unsafeDisconnectAndPrepareForRelease;

@end
