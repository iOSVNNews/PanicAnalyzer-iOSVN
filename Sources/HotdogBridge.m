//
//  HotdogBridge.m
//  PanicAnalyzer
//
//  Read-only hotd0g sandbox-escape bridge adapted from kolbicz/WQFiles
//  (WQHotdog.m, GPL-3.0-or-later) and lostfnm/hotd0g.
//  Grants read access to /private/var/mobile/Library/Logs/... via
//  com.apple.siri.VoiceShortcuts.xpc when allowed on the device.
//

#import "HotdogBridge.h"
#import <TargetConditionals.h>
#import <dirent.h>
#import <dlfcn.h>
#import <errno.h>
#import <fcntl.h>
#import <libkern/OSByteOrder.h>
#import <objc/message.h>
#import <string.h>
#import <sys/stat.h>
#import <unistd.h>

@class FPSandboxingURLWrapper;

@protocol PAHDVoiceShortcuts <NSObject>
- (void)getVoiceShortcutsWithCompletion:(void (^)(NSArray *shortcuts, NSError *error))completion;
- (void)resolveBookmarkData:(NSData *)data
                 completion:(void (^)(FPSandboxingURLWrapper *wrapper, NSData *bookmark, NSError *error))completion;
@end

@protocol PAHDXPCConnection <NSObject>
- (instancetype)initWithMachServiceName:(NSString *)name options:(NSUInteger)options;
@property (readwrite, retain) NSXPCInterface *remoteObjectInterface;
- (void)setInterruptionHandler:(void (^)(void))handler;
- (void)setInvalidationHandler:(void (^)(void))handler;
- (id)remoteObjectProxyWithErrorHandler:(void (^)(NSError *error))handler;
- (void)resume;
- (void)invalidate;
@end

@protocol PAHDXPCInterface <NSObject>
+ (id)interfaceWithProtocol:(Protocol *)protocol;
- (void)setClasses:(NSSet<Class> *)classes forSelector:(SEL)sel argumentIndex:(NSUInteger)arg ofReply:(BOOL)ofReply;
- (NSSet<Class> *)classesForSelector:(SEL)sel argumentIndex:(NSUInteger)arg ofReply:(BOOL)ofReply;
@end

static NSRecursiveLock *pa_hd_lock(void)
{
    static NSRecursiveLock *lock;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ lock = [NSRecursiveLock new]; });
    return lock;
}

static NSString *gPAHDStatus = @"not probed yet";

static NSString *const kPAContainersRoot = @"/private/var/mobile/Containers";
static NSString *const kPAMediaRoot = @"/private/var/mobile/Media";
static NSString *const kPALibraryRoot = @"/private/var/mobile/Library";
static NSString *const kPAMobileRoot = @"/private/var/mobile";

static NSString *pa_hd_norm(NSString *path)
{
    NSString *p = (path ?: @"").stringByStandardizingPath;
    if ([p isEqualToString:@"/var"] || [p hasPrefix:@"/var/"]) {
        p = [@"/private" stringByAppendingString:p];
    }
    return p;
}

static BOOL pa_hd_under(NSString *path, NSString *root)
{
    return [path isEqualToString:root] || [path hasPrefix:[root stringByAppendingString:@"/"]];
}

BOOL pa_hotdog_supports(NSString *path)
{
    NSString *canonical = pa_hd_norm(path);
    return [canonical isEqualToString:kPAMobileRoot]
        || pa_hd_under(canonical, kPAContainersRoot)
        || pa_hd_under(canonical, kPAMediaRoot)
        || pa_hd_under(canonical, kPALibraryRoot);
}

NSString *pa_hotdog_status(void)
{
    NSRecursiveLock *lock = pa_hd_lock();
    [lock lock];
    NSString *status = [gPAHDStatus copy] ?: @"unknown";
    [lock unlock];
    return status;
}

#if TARGET_OS_IPHONE && !TARGET_OS_SIMULATOR

static CFAbsoluteTime gPAHDLastConnectFailure;
static CFAbsoluteTime gPAHDLastCarrierAttempt;
static BOOL gPAHDConnected;
static BOOL gPAHDCarrierSearched;
static NSData *gPACarrierBM;
static NSString *gPACarrierBlob;
static NSMutableDictionary<NSString *, NSNumber *> *gPAHDFailedPaths;
static NSMutableDictionary<NSString *, NSNumber *> *gPAHDGrantedHandles;
static NSMutableArray<NSString *> *gPAHDGrantOrder;

static const NSTimeInterval kPAHDFailureRetry = 6.0;
static const NSTimeInterval kPAHDConnectRetry = 5.0;
static const NSTimeInterval kPAHDCarrierSearchRetry = 120.0;
static const NSUInteger kPAMaxHotdogHandles = 64;
static NSString *const kPAPhotosProvider = @"com.apple.mobileslideshow.PhotosFileProvider";
static NSString *const kPALocalStorageProvider = @"com.apple.FileProvider.LocalStorage";

static void pa_hd_set_status(NSString *status)
{
    NSRecursiveLock *lock = pa_hd_lock();
    [lock lock];
    gPAHDStatus = [status copy] ?: @"unknown";
    [lock unlock];
}

static BOOL pa_hd_path_recently_failed(NSString *path)
{
    NSRecursiveLock *lock = pa_hd_lock();
    [lock lock];
    NSNumber *at = gPAHDFailedPaths[path];
    BOOL recent = at && CFAbsoluteTimeGetCurrent() - at.doubleValue < kPAHDFailureRetry;
    [lock unlock];
    return recent;
}

static void pa_hd_note_failure(NSString *path)
{
    NSRecursiveLock *lock = pa_hd_lock();
    [lock lock];
    if (!gPAHDFailedPaths) gPAHDFailedPaths = [NSMutableDictionary new];
    if (gPAHDFailedPaths.count > 512) [gPAHDFailedPaths removeAllObjects];
    gPAHDFailedPaths[path] = @(CFAbsoluteTimeGetCurrent());
    [lock unlock];
}

static int64_t pa_hd_consume(const char *token)
{
    typedef int64_t (*consume_fn)(const char *);
    static consume_fn consume;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ consume = (consume_fn)dlsym(RTLD_DEFAULT, "sandbox_extension_consume"); });
    return consume ? consume(token) : -1;
}

static void pa_hd_release(int64_t handle)
{
    typedef int (*release_fn)(int64_t);
    static release_fn release;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ release = (release_fn)dlsym(RTLD_DEFAULT, "sandbox_extension_release"); });
    if (release && handle >= 0) release(handle);
}

static void pa_hd_hold_extra(int64_t handle)
{
    if (handle < 0) return;
    static NSMutableArray<NSNumber *> *held;
    static NSLock *lock;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ held = [NSMutableArray new]; lock = [NSLock new]; });
    [lock lock];
    [held addObject:@(handle)];
    NSMutableArray<NSNumber *> *old = [NSMutableArray new];
    while (held.count > 16) {
        [old addObject:held.firstObject];
        [held removeObjectAtIndex:0];
    }
    [lock unlock];
    for (NSNumber *h in old) pa_hd_release(h.longLongValue);
}

static int64_t pa_hd_consume_scope(NSData *scope)
{
    if (!scope.length) return -1;
    NSMutableData *z = [scope mutableCopy];
    char nul = 0;
    [z appendBytes:&nul length:1];
    return pa_hd_consume((const char *)z.bytes);
}

static BOOL pa_hd_openable(NSString *path)
{
    const char *p = path.fileSystemRepresentation;
    if (!p) return NO;
    DIR *d = opendir(p);
    if (d) { closedir(d); return YES; }
    int fd = open(p, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd >= 0) { close(fd); return YES; }
    return NO;
}

static NSString *pa_hd_photos_item(NSString *canonical)
{
    if ([canonical isEqualToString:kPAMobileRoot]) return @"../../../../..";
    if ([canonical isEqualToString:kPAMediaRoot]) return @"../../../../../Media";
    if ([canonical hasPrefix:[kPAMediaRoot stringByAppendingString:@"/"]])
        return [@"../../../../../Media" stringByAppendingString:[canonical substringFromIndex:kPAMediaRoot.length]];
    if ([canonical isEqualToString:kPALibraryRoot]) return @"../../../../../Library";
    if ([canonical hasPrefix:[kPALibraryRoot stringByAppendingString:@"/"]])
        return [@"../../../../../Library" stringByAppendingString:[canonical substringFromIndex:kPALibraryRoot.length]];
    if ([canonical isEqualToString:kPAContainersRoot]) return @"../../../..";
    if ([canonical hasPrefix:[kPAContainersRoot stringByAppendingString:@"/"]])
        return [@"../../../../" stringByAppendingString:[canonical substringFromIndex:kPAContainersRoot.length + 1]];
    return nil;
}

#pragma mark - Bookmark surgery

static uint32_t pa_bm_read32(NSData *d, NSUInteger off, BOOL *ok)
{
    if (off + 4 > d.length) { *ok = NO; return 0; }
    uint32_t v = 0;
    [d getBytes:&v range:NSMakeRange(off, 4)];
    return OSSwapLittleToHostInt32(v);
}

static uint32_t pa_bm_key_offset(NSData *bm, NSUInteger hdr, uint32_t key)
{
    BOOL ok = YES;
    uint32_t tocOff = pa_bm_read32(bm, hdr, &ok);
    int guard = 0;
    while (tocOff && ok && guard++ < 8) {
        NSUInteger t = hdr + tocOff;
        uint32_t next = pa_bm_read32(bm, t + 12, &ok);
        uint32_t count = pa_bm_read32(bm, t + 16, &ok);
        if (!ok || count > 256) break;
        for (uint32_t i = 0; i < count; i++) {
            NSUInteger e = t + 20 + i * 12;
            uint32_t k = pa_bm_read32(bm, e, &ok);
            uint32_t o = pa_bm_read32(bm, e + 4, &ok);
            if (!ok) break;
            if (k == key) return o;
        }
        tocOff = next;
    }
    return UINT32_MAX;
}

static uint32_t pa_bm_append(NSMutableData *body, uint32_t type, const void *data, uint32_t len)
{
    while (body.length % 4) { uint8_t z = 0; [body appendBytes:&z length:1]; }
    uint32_t off = (uint32_t)body.length;
    uint32_t l = OSSwapHostToLittleInt32(len);
    uint32_t t = OSSwapHostToLittleInt32(type);
    [body appendBytes:&l length:4];
    [body appendBytes:&t length:4];
    if (len) [body appendBytes:data length:len];
    while (body.length % 4) { uint8_t z = 0; [body appendBytes:&z length:1]; }
    return off;
}

static uint32_t pa_bm_emit(NSData *src, NSUInteger hdr, uint32_t oldOff,
                           NSMutableData *body, NSMutableDictionary *memo,
                           uint32_t leafOldOff, NSData *leafReplacement,
                           uint32_t leafType, BOOL *bad)
{
    if (*bad) return 0;
    if (oldOff == leafOldOff && leafReplacement)
        return pa_bm_append(body, leafType, leafReplacement.bytes, (uint32_t)leafReplacement.length);
    NSNumber *seen = memo[@(oldOff)];
    if (seen) return seen.unsignedIntValue;
    BOOL ok = YES;
    NSUInteger base = hdr + oldOff;
    uint32_t len = pa_bm_read32(src, base, &ok);
    uint32_t type = pa_bm_read32(src, base + 4, &ok);
    if (!ok || base + 8 + len > src.length) { *bad = YES; return 0; }
    uint32_t newOff;
    if (type == 0x0601) {
        NSMutableArray *children = [NSMutableArray array];
        for (uint32_t i = 0; i + 4 <= len; i += 4) {
            uint32_t c = pa_bm_read32(src, base + 8 + i, &ok);
            if (!ok) { *bad = YES; return 0; }
            [children addObject:@(pa_bm_emit(src, hdr, c, body, memo, leafOldOff, leafReplacement, leafType, bad))];
            if (*bad) return 0;
        }
        NSMutableData *offs = [NSMutableData data];
        for (NSNumber *n in children) {
            uint32_t v = OSSwapHostToLittleInt32(n.unsignedIntValue);
            [offs appendBytes:&v length:4];
        }
        newOff = pa_bm_append(body, 0x0601, offs.bytes, (uint32_t)offs.length);
    } else {
        newOff = pa_bm_append(body, type, (const uint8_t *)src.bytes + base + 8, len);
    }
    memo[@(oldOff)] = @(newOff);
    return newOff;
}

static NSData *pa_bm_record(NSData *bm, uint32_t key)
{
    BOOL ok = YES;
    uint32_t hdr = pa_bm_read32(bm, 12, &ok);
    if (!ok) return nil;
    uint32_t off = pa_bm_key_offset(bm, hdr, key);
    if (off == UINT32_MAX) return nil;
    NSUInteger base = hdr + off;
    uint32_t len = pa_bm_read32(bm, base, &ok);
    if (!ok || base + 8 + len > bm.length) return nil;
    return [bm subdataWithRange:NSMakeRange(base + 8, len)];
}

static NSData *pa_bm_rebuild(NSData *src, uint32_t key, NSData *newRec, uint32_t newType)
{
    BOOL ok = YES;
    uint32_t hdr = pa_bm_read32(src, 12, &ok);
    if (!ok || hdr < 16 || hdr > src.length) return nil;
    uint32_t targetOff = pa_bm_key_offset(src, hdr, key);
    if (targetOff == UINT32_MAX) return nil;

    NSMutableArray *tocIDs = [NSMutableArray array], *tocEntries = [NSMutableArray array];
    uint32_t tocOff = pa_bm_read32(src, hdr, &ok);
    int guard = 0;
    while (tocOff && ok && guard++ < 8) {
        NSUInteger t = hdr + tocOff;
        uint32_t tid = pa_bm_read32(src, t + 8, &ok), next = pa_bm_read32(src, t + 12, &ok);
        uint32_t count = pa_bm_read32(src, t + 16, &ok);
        if (!ok || count > 256) return nil;
        NSMutableArray *ents = [NSMutableArray array];
        for (uint32_t i = 0; i < count; i++) {
            NSUInteger e = t + 20 + i * 12;
            uint32_t k = pa_bm_read32(src, e, &ok), o = pa_bm_read32(src, e + 4, &ok);
            if (!ok) return nil;
            [ents addObject:@[@(k), @(o)]];
        }
        [tocIDs addObject:@(tid)];
        [tocEntries addObject:ents];
        tocOff = next;
    }
    if (!tocIDs.count) return nil;

    NSMutableData *body = [NSMutableData data];
    uint32_t zero = 0;
    [body appendBytes:&zero length:4];
    NSMutableDictionary *memo = [NSMutableDictionary dictionary];
    BOOL bad = NO;
    NSMutableArray *newEntries = [NSMutableArray array];
    for (NSArray *ents in tocEntries) {
        NSMutableArray *ne = [NSMutableArray array];
        for (NSArray *kv in ents) {
            uint32_t o = [kv[1] unsignedIntValue];
            uint32_t n = pa_bm_emit(src, hdr, o, body, memo, targetOff, newRec, newType, &bad);
            if (bad) return nil;
            [ne addObject:@[kv[0], @(n)]];
        }
        [newEntries addObject:ne];
    }

    NSMutableArray *tocOffsets = [NSMutableArray array];
    for (NSUInteger i = 0; i < newEntries.count; i++) {
        while (body.length % 4) { uint8_t z = 0; [body appendBytes:&z length:1]; }
        [tocOffsets addObject:@(body.length)];
        NSArray *ne = newEntries[i];
        uint32_t count = (uint32_t)ne.count, size = 20 + count * 12 - 8;
        uint32_t magic = 0xfffffffe, tid = [tocIDs[i] unsignedIntValue], next = 0, v;
        v = OSSwapHostToLittleInt32(size);  [body appendBytes:&v length:4];
        v = OSSwapHostToLittleInt32(magic); [body appendBytes:&v length:4];
        v = OSSwapHostToLittleInt32(tid);   [body appendBytes:&v length:4];
        v = OSSwapHostToLittleInt32(next);  [body appendBytes:&v length:4];
        v = OSSwapHostToLittleInt32(count); [body appendBytes:&v length:4];
        for (NSArray *kv in ne) {
            v = OSSwapHostToLittleInt32([kv[0] unsignedIntValue]); [body appendBytes:&v length:4];
            v = OSSwapHostToLittleInt32([kv[1] unsignedIntValue]); [body appendBytes:&v length:4];
            v = 0; [body appendBytes:&v length:4];
        }
    }
    for (NSUInteger i = 0; i + 1 < tocOffsets.count; i++) {
        uint32_t nextOff = OSSwapHostToLittleInt32([tocOffsets[i + 1] unsignedIntValue]);
        [body replaceBytesInRange:NSMakeRange([tocOffsets[i] unsignedIntValue] + 12, 4) withBytes:&nextOff length:4];
    }
    uint32_t firstTOC = OSSwapHostToLittleInt32([tocOffsets[0] unsignedIntValue]);
    [body replaceBytesInRange:NSMakeRange(0, 4) withBytes:&firstTOC length:4];

    NSMutableData *out = [NSMutableData dataWithBytes:src.bytes length:hdr];
    [out appendData:body];
    uint32_t total = OSSwapHostToLittleInt32((uint32_t)out.length);
    [out replaceBytesInRange:NSMakeRange(4, 4) withBytes:&total length:4];
    return out;
}

static NSData *pa_bm_without_extensions(NSData *src)
{
    BOOL ok = YES;
    uint32_t hdr = pa_bm_read32(src, 12, &ok);
    if (!ok || hdr < 16 || hdr > src.length) return src;
    if (pa_bm_key_offset(src, hdr, 0xf080) == UINT32_MAX && pa_bm_key_offset(src, hdr, 0xf081) == UINT32_MAX) return src;
    NSMutableArray *tocIDs = [NSMutableArray array], *tocEntries = [NSMutableArray array];
    uint32_t tocOff = pa_bm_read32(src, hdr, &ok);
    int guard = 0;
    while (tocOff && ok && guard++ < 8) {
        NSUInteger t = hdr + tocOff;
        uint32_t tid = pa_bm_read32(src, t + 8, &ok), next = pa_bm_read32(src, t + 12, &ok);
        uint32_t count = pa_bm_read32(src, t + 16, &ok);
        if (!ok || count > 256) return src;
        NSMutableArray *ents = [NSMutableArray array];
        for (uint32_t i = 0; i < count; i++) {
            NSUInteger e = t + 20 + i * 12;
            uint32_t k = pa_bm_read32(src, e, &ok), o = pa_bm_read32(src, e + 4, &ok);
            if (!ok) return src;
            if (k == 0xf080 || k == 0xf081) continue;
            [ents addObject:@[@(k), @(o)]];
        }
        [tocIDs addObject:@(tid)];
        [tocEntries addObject:ents];
        tocOff = next;
    }
    if (!tocIDs.count) return src;
    NSMutableData *body = [NSMutableData data];
    uint32_t zero = 0;
    [body appendBytes:&zero length:4];
    NSMutableDictionary *memo = [NSMutableDictionary dictionary];
    BOOL bad = NO;
    NSMutableArray *newEntries = [NSMutableArray array];
    for (NSArray *ents in tocEntries) {
        NSMutableArray *ne = [NSMutableArray array];
        for (NSArray *kv in ents) {
            uint32_t n = pa_bm_emit(src, hdr, [kv[1] unsignedIntValue], body, memo, UINT32_MAX, nil, 0, &bad);
            if (bad) return src;
            [ne addObject:@[kv[0], @(n)]];
        }
        [newEntries addObject:ne];
    }
    NSMutableArray *tocOffsets = [NSMutableArray array];
    for (NSUInteger i = 0; i < newEntries.count; i++) {
        while (body.length % 4) { uint8_t z = 0; [body appendBytes:&z length:1]; }
        [tocOffsets addObject:@(body.length)];
        NSArray *ne = newEntries[i];
        uint32_t count = (uint32_t)ne.count, size = 20 + count * 12 - 8;
        uint32_t magic = 0xfffffffe, tid = [tocIDs[i] unsignedIntValue], next = 0, v;
        v = OSSwapHostToLittleInt32(size);  [body appendBytes:&v length:4];
        v = OSSwapHostToLittleInt32(magic); [body appendBytes:&v length:4];
        v = OSSwapHostToLittleInt32(tid);   [body appendBytes:&v length:4];
        v = OSSwapHostToLittleInt32(next);  [body appendBytes:&v length:4];
        v = OSSwapHostToLittleInt32(count); [body appendBytes:&v length:4];
        for (NSArray *kv in ne) {
            v = OSSwapHostToLittleInt32([kv[0] unsignedIntValue]); [body appendBytes:&v length:4];
            v = OSSwapHostToLittleInt32([kv[1] unsignedIntValue]); [body appendBytes:&v length:4];
            v = 0; [body appendBytes:&v length:4];
        }
    }
    for (NSUInteger i = 0; i + 1 < tocOffsets.count; i++) {
        uint32_t nextOff = OSSwapHostToLittleInt32([tocOffsets[i + 1] unsignedIntValue]);
        [body replaceBytesInRange:NSMakeRange([tocOffsets[i] unsignedIntValue] + 12, 4) withBytes:&nextOff length:4];
    }
    uint32_t firstTOC = OSSwapHostToLittleInt32([tocOffsets[0] unsignedIntValue]);
    [body replaceBytesInRange:NSMakeRange(0, 4) withBytes:&firstTOC length:4];
    NSMutableData *out = [NSMutableData dataWithBytes:src.bytes length:hdr];
    [out appendData:body];
    uint32_t total = OSSwapHostToLittleInt32((uint32_t)out.length);
    [out replaceBytesInRange:NSMakeRange(4, 4) withBytes:&total length:4];
    return out;
}

static NSData *pa_hd_outgoing_bookmark(NSData *bm, BOOL probe)
{
    return probe ? bm : pa_bm_without_extensions(bm);
}

#pragma mark - Connection and carrier

static id<PAHDVoiceShortcuts> gPAProxy;
static id gPAConnection;

static void pa_hd_load_frameworks(void)
{
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        const char *const frameworks[] = {
            "/System/Library/PrivateFrameworks/VoiceShortcuts.framework/VoiceShortcuts",
            "/System/Library/PrivateFrameworks/LinkServices.framework/LinkServices",
            "/System/Library/PrivateFrameworks/LinkMetadata.framework/LinkMetadata",
            "/System/Library/PrivateFrameworks/WorkflowKit.framework/WorkflowKit",
            "/System/Library/Frameworks/FileProvider.framework/FileProvider",
        };
        for (size_t i = 0; i < sizeof(frameworks) / sizeof(frameworks[0]); i++)
            (void)dlopen(frameworks[i], RTLD_NOW | RTLD_LOCAL);
    });
}

static BOOL pa_hd_bookmark_for(NSString *path, NSData **outBM, NSError **outError)
{
    NSError *e = nil;
    NSData *bm = [[NSURL fileURLWithPath:path] bookmarkDataWithOptions:0
                                        includingResourceValuesForKeys:nil
                                                         relativeToURL:nil
                                                                 error:&e];
    if (outBM) *outBM = bm;
    if (outError) *outError = e;
    return bm.length > 0;
}

static BOOL pa_hd_probe_connection(BOOL useLocalProtocol, NSData *selfBM,
                                   id *outConn, id<PAHDVoiceShortcuts> *outProxy,
                                   NSString **outError, NSInteger *outCode)
{
    Class connClass = NSClassFromString(@"NSXPCConnection");
    Class ifaceClass = NSClassFromString(@"NSXPCInterface");
    if (!connClass || !ifaceClass) {
        if (outError) *outError = @"NSXPCConnection unavailable";
        return NO;
    }
    id<PAHDXPCConnection> conn = [(id<PAHDXPCConnection>)[connClass alloc]
        initWithMachServiceName:@"com.apple.siri.VoiceShortcuts.xpc" options:0];
    if (!conn) {
        if (outError) *outError = @"could not open com.apple.siri.VoiceShortcuts.xpc";
        return NO;
    }
    Protocol *real = useLocalProtocol ? nil : NSProtocolFromString(@"VCVoiceShortcutManagerXPCInterface");
    id<PAHDXPCInterface> iface = [(id<PAHDXPCInterface>)ifaceClass
        interfaceWithProtocol:real ?: @protocol(PAHDVoiceShortcuts)];
    if (!real) {
        Class wrapper = NSClassFromString(@"FPSandboxingURLWrapper");
        SEL resolve = @selector(resolveBookmarkData:completion:);
        if (wrapper) {
            NSSet *existing = [iface classesForSelector:resolve argumentIndex:0 ofReply:YES];
            NSMutableSet *allowed = existing ? [existing mutableCopy] : [NSMutableSet set];
            [allowed addObject:wrapper];
            [iface setClasses:allowed forSelector:resolve argumentIndex:0 ofReply:YES];
        }
    }
    conn.remoteObjectInterface = (NSXPCInterface *)iface;
    const void *identity = (__bridge const void *)(id)conn;
    [conn setInterruptionHandler:^{
        NSLog(@"[hotd0g] VoiceShortcuts XPC interrupted");
    }];
    [conn setInvalidationHandler:^{
        NSRecursiveLock *lock = pa_hd_lock();
        [lock lock];
        if ((__bridge const void *)gPAConnection == identity) {
            gPAProxy = nil;
            gPAConnection = nil;
            gPAHDConnected = NO;
        }
        [lock unlock];
    }];
    [conn resume];

    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block BOOL replied = NO;
    __block NSError *xpcError = nil;
    id<PAHDVoiceShortcuts> proxy = [conn remoteObjectProxyWithErrorHandler:^(NSError *error) {
        if (!xpcError) xpcError = error;
        dispatch_semaphore_signal(sem);
    }];
    @try {
        [proxy resolveBookmarkData:pa_hd_outgoing_bookmark(selfBM, YES)
                        completion:^(FPSandboxingURLWrapper *__unused wrapper, NSData *__unused reply, NSError *error) {
            replied = YES;
            if (error && !xpcError) xpcError = error;
            dispatch_semaphore_signal(sem);
        }];
    } @catch (NSException *ex) {
        if (outError) *outError = [NSString stringWithFormat:@"resolveBookmarkData raised: %@", ex.reason ?: ex.name];
        [conn invalidate];
        return NO;
    }
    BOOL timedOut = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC))) != 0;
    if (timedOut || !replied || xpcError) {
        if (outCode) *outCode = xpcError ? xpcError.code : (timedOut ? -1001 : -1);
        if (outError) {
            *outError = timedOut ? @"VoiceShortcuts XPC timed out (3s)"
                : xpcError ? [NSString stringWithFormat:@"%@ (%ld)", xpcError.domain, (long)xpcError.code]
                           : @"VoiceShortcuts XPC did not reply";
        }
        [conn invalidate];
        return NO;
    }
    if (outConn) *outConn = (id)conn;
    if (outProxy) *outProxy = proxy;
    return YES;
}

static BOOL pa_hd_connect(NSString **outError)
{
    NSRecursiveLock *lock = pa_hd_lock();
    [lock lock];
    if (gPAHDConnected && gPAConnection && gPAProxy) {
        [lock unlock];
        return YES;
    }
    CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
    if (gPAHDLastConnectFailure && now - gPAHDLastConnectFailure < kPAHDConnectRetry) {
        [lock unlock];
        return NO;
    }
    [lock unlock];

    pa_hd_load_frameworks();
    NSString *tmp = NSTemporaryDirectory() ?: NSHomeDirectory();
    NSData *selfBM = nil;
    if (!pa_hd_bookmark_for(tmp, &selfBM, NULL) || !selfBM.length) {
        pa_hd_set_status(@"self bookmark failed");
        if (outError) *outError = @"self bookmark failed";
        return NO;
    }

    id conn = nil;
    id<PAHDVoiceShortcuts> proxy = nil;
    NSString *error = nil;
    NSInteger code = 0;
    BOOL ok = pa_hd_probe_connection(NO, selfBM, &conn, &proxy, &error, &code);
    if (!ok) {
        usleep(code == 4097 ? 150000 : 300000);
        ok = pa_hd_probe_connection(NO, selfBM, &conn, &proxy, &error, &code);
        if (!ok) ok = pa_hd_probe_connection(YES, selfBM, &conn, &proxy, &error, &code);
    }

    if (!ok) {
        NSString *detail = error ?: @"VoiceShortcuts XPC failed";
        pa_hd_set_status([@"connection failed: " stringByAppendingString:detail]);
        if (outError) *outError = detail;
        [lock lock];
        gPAHDLastConnectFailure = CFAbsoluteTimeGetCurrent();
        gPAHDConnected = NO;
        [lock unlock];
        return NO;
    }

    [lock lock];
    gPAConnection = conn;
    gPAProxy = proxy;
    gPAHDConnected = YES;
    gPAHDLastConnectFailure = 0;
    [lock unlock];
    return YES;
}

static BOOL pa_hd_resolve_bookmark(NSData *bm, NSString **outPath, NSData **outScope,
                                   NSTimeInterval timeout, NSString **outError)
{
    if (outPath) *outPath = nil;
    if (outScope) *outScope = nil;
    if (!bm.length) {
        if (outError) *outError = @"empty bookmark";
        return NO;
    }
    if (!pa_hd_connect(outError)) return NO;
    NSRecursiveLock *lock = pa_hd_lock();
    [lock lock];
    id<PAHDXPCConnection> connection = gPAConnection;
    [lock unlock];
    if (!connection) {
        if (outError) *outError = @"no VoiceShortcuts proxy";
        return NO;
    }
    __block NSData *scope = nil;
    __block NSString *path = nil;
    __block NSData *promiseScope = nil;
    __block NSData *originalScope = nil;
    __block NSError *resolveError = nil;
    __block NSError *connectionError = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    id<PAHDVoiceShortcuts> proxy = [connection remoteObjectProxyWithErrorHandler:^(NSError *error) {
        connectionError = error;
        dispatch_semaphore_signal(sem);
    }];
    @try {
        [proxy resolveBookmarkData:pa_hd_outgoing_bookmark(bm, NO)
                        completion:^(FPSandboxingURLWrapper *wrapper, NSData *__unused reply, NSError *error) {
            id w = (id)wrapper;
            if (w) {
                @try {
                    id t = [w valueForKey:@"scope"];
                    if ([t isKindOfClass:NSData.class]) scope = t;
                    id u = [w valueForKey:@"url"];
                    if ([u isKindOfClass:NSURL.class]) path = [u path];
                } @catch (NSException *__unused ex) {}
                @try {
                    id p = [w valueForKey:@"promiseScope"];
                    if ([p isKindOfClass:NSData.class]) promiseScope = p;
                } @catch (NSException *__unused ex) {}
                @try {
                    id o = [[w valueForKey:@"originalDocumentURLWrapper"] valueForKey:@"scope"];
                    if ([o isKindOfClass:NSData.class]) originalScope = o;
                } @catch (NSException *__unused ex) {}
            }
            if (error) resolveError = error;
            dispatch_semaphore_signal(sem);
        }];
    } @catch (NSException *ex) {
        if (outError) *outError = ex.reason ?: ex.name;
        return NO;
    }
    BOOL timedOut = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(timeout * NSEC_PER_SEC))) != 0;
    if (timedOut || connectionError) {
        [lock lock];
        if ((id)gPAConnection == (id)connection) {
            gPAProxy = nil;
            gPAConnection = nil;
        }
        gPAHDConnected = NO;
        gPAHDLastConnectFailure = CFAbsoluteTimeGetCurrent();
        [lock unlock];
        [connection invalidate];
        if (outError) *outError = timedOut ? @"timeout" : connectionError.localizedDescription;
        return NO;
    }
    if (promiseScope.length) pa_hd_hold_extra(pa_hd_consume_scope(promiseScope));
    if (originalScope.length) pa_hd_hold_extra(pa_hd_consume_scope(originalScope));
    if (!scope.length) {
        if (outError) *outError = resolveError ? resolveError.localizedDescription : @"no scope token";
        return NO;
    }
    if (outPath) *outPath = path;
    if (outScope) *outScope = scope;
    return YES;
}

static BOOL pa_hd_parse_fp_blob(NSString *fpid, NSString **outBlob)
{
    if (![fpid isKindOfClass:NSString.class] || ![fpid hasPrefix:@"fp:/"]) return NO;
    NSRange provider = [fpid rangeOfString:@"/com." options:0 range:NSMakeRange(4, fpid.length - 4)];
    if (provider.location != NSNotFound && provider.location > 4) {
        NSString *blob = [fpid substringWithRange:NSMakeRange(4, provider.location - 4)];
        if (blob.length) { if (outBlob) *outBlob = blob; return YES; }
    }
    NSArray<NSString *> *parts = [fpid componentsSeparatedByString:@"/"];
    if (parts.count >= 4 && [parts[1] length]) {
        if (outBlob) *outBlob = parts[1];
        return YES;
    }
    return NO;
}

static BOOL pa_hd_carrier_from_bookmark(NSData *b, NSData **outBM, NSString **outBlob)
{
    if (!b.length) return NO;
    NSData *rec = pa_bm_record(b, 0x2070);
    NSString *fpid = rec ? [[NSString alloc] initWithData:rec encoding:NSUTF8StringEncoding] : nil;
    NSString *blob = nil;
    if (!pa_hd_parse_fp_blob(fpid, &blob)) return NO;
    if (outBM) *outBM = b;
    if (outBlob) *outBlob = blob;
    return YES;
}

static BOOL pa_hd_carrier_from(NSString *path, NSData **outBM, NSString **outBlob)
{
    struct stat st;
    if (lstat(path.fileSystemRepresentation, &st) != 0) return NO;
    NSData *b = nil;
    return pa_hd_bookmark_for(path, &b, NULL) && pa_hd_carrier_from_bookmark(b, outBM, outBlob);
}

static BOOL pa_hd_scan_carrier_dir(NSString *dir, NSUInteger depth, NSData **outBM, NSString **outBlob)
{
    NSData *b = nil;
    if (pa_hd_bookmark_for(dir, &b, NULL) && pa_hd_carrier_from_bookmark(b, outBM, outBlob)) return YES;
    if (depth == 0) return NO;
    NSArray<NSString *> *entries = [NSFileManager.defaultManager contentsOfDirectoryAtPath:dir error:NULL];
    if (!entries) return NO;
    NSUInteger checked = 0;
    for (NSString *entry in [entries sortedArrayUsingSelector:@selector(compare:)]) {
        if ([entry hasPrefix:@"."]) continue;
        NSString *child = [dir stringByAppendingPathComponent:entry];
        if (pa_hd_bookmark_for(child, &b, NULL) && pa_hd_carrier_from_bookmark(b, outBM, outBlob)) return YES;
        if (depth > 1 && pa_hd_scan_carrier_dir(child, depth - 1, outBM, outBlob)) return YES;
        if (++checked >= 16) break;
    }
    return NO;
}

static BOOL pa_hd_find_automatic_carrier(NSData **outBM, NSString **outBlob)
{
    NSString *ownDocs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    if (ownDocs.length && pa_hd_carrier_from(ownDocs, outBM, outBlob)) return YES;

    NSString *docs = [kPALibraryRoot stringByAppendingPathComponent:@"Mobile Documents"];
    NSData *docsBM = nil;
    if (pa_hd_bookmark_for(docs, &docsBM, NULL) && docsBM.length) {
        if (pa_hd_carrier_from_bookmark(docsBM, outBM, outBlob)) return YES;
        NSData *scope = nil;
        if (pa_hd_resolve_bookmark(docsBM, NULL, &scope, 4.0, NULL) && scope.length) {
            pa_hd_hold_extra(pa_hd_consume_scope(scope));
        }
    }

    if (pa_hd_carrier_from([docs stringByAppendingPathComponent:@"com~apple~CloudDocs"], outBM, outBlob)) return YES;
    if (pa_hd_scan_carrier_dir(docs, 2, outBM, outBlob)) return YES;

    NSString *agRoot = @"/private/var/mobile/Containers/Shared/AppGroup";
    NSArray<NSString *> *groups = [NSFileManager.defaultManager contentsOfDirectoryAtPath:agRoot error:NULL];
    for (NSString *child in groups) {
        NSString *storage = [[agRoot stringByAppendingPathComponent:child]
                             stringByAppendingPathComponent:@"File Provider Storage"];
        struct stat st;
        if (lstat(storage.fileSystemRepresentation, &st) == 0 && S_ISDIR(st.st_mode)) {
            if (pa_hd_scan_carrier_dir(storage, 2, outBM, outBlob)) return YES;
        }
    }
    return NO;
}

static BOOL pa_hd_carrier(NSData **outBM, NSString **outBlob)
{
    NSRecursiveLock *lock = pa_hd_lock();
    [lock lock];
    if (gPACarrierBM.length && gPACarrierBlob.length) {
        if (outBM) *outBM = gPACarrierBM;
        if (outBlob) *outBlob = gPACarrierBlob;
        [lock unlock];
        return YES;
    }
    CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
    if (gPAHDCarrierSearched && now - gPAHDLastCarrierAttempt < kPAHDCarrierSearchRetry) {
        [lock unlock];
        return NO;
    }
    gPAHDCarrierSearched = YES;
    gPAHDLastCarrierAttempt = now;
    [lock unlock];

    NSData *bm = nil;
    NSString *blob = nil;
    if (pa_hd_find_automatic_carrier(&bm, &blob) && bm.length && blob.length) {
        [lock lock];
        gPACarrierBM = bm;
        gPACarrierBlob = blob;
        [lock unlock];
        if (outBM) *outBM = bm;
        if (outBlob) *outBlob = blob;
        return YES;
    }
    pa_hd_set_status(@"no FileProvider carrier");
    return NO;
}

static int64_t pa_hd_resolve_item(NSString *provider, NSString *domain, NSString *item, NSString **outPath)
{
    if (outPath) *outPath = nil;
    NSData *carrier = nil;
    NSString *blob = nil;
    if (!pa_hd_carrier(&carrier, &blob)) return -4;
    NSString *fpid = [NSString stringWithFormat:@"fp:/%@/%@/%@/%@", blob, provider, domain ?: @"", item];
    NSData *forged = pa_bm_rebuild(carrier, 0x2070, [fpid dataUsingEncoding:NSUTF8StringEncoding], 0x0101);
    if (!forged) return -4;
    NSString *resolved = nil;
    NSData *scope = nil;
    if (!pa_hd_resolve_bookmark(forged, &resolved, &scope, 8.0, NULL)) return -4;
    int64_t handle = pa_hd_consume_scope(scope);
    if (handle < 0) return -5;
    if (outPath) *outPath = resolved;
    return handle;
}

static int64_t pa_hd_try_photos(NSString *canonical)
{
    NSString *item = pa_hd_photos_item(canonical);
    if (!item) return -1;
    int64_t handle = pa_hd_resolve_item(kPAPhotosProvider, @"", item, NULL);
    if (handle < 0) return handle;
    if (!pa_hd_openable(canonical)) {
        pa_hd_release(handle);
        return -5;
    }
    return handle;
}

static int64_t pa_hd_try_fid(NSString *canonical)
{
    struct stat st;
    if (lstat(canonical.fileSystemRepresentation, &st) != 0 || !st.st_ino) return -3;
    int64_t handle = pa_hd_resolve_item(kPALocalStorageProvider, @"",
                                        [NSString stringWithFormat:@"fid=%llu", (unsigned long long)st.st_ino], NULL);
    if (handle < 0) return handle;
    if (!pa_hd_openable(canonical)) {
        pa_hd_release(handle);
        return -5;
    }
    return handle;
}

static int64_t pa_hd_try_plain(NSString *canonical)
{
    NSData *bm = nil;
    if (!pa_hd_bookmark_for(canonical, &bm, NULL) || !bm.length) return -4;
    NSData *scope = nil;
    if (!pa_hd_resolve_bookmark(bm, NULL, &scope, 8.0, NULL)) return -4;
    int64_t handle = pa_hd_consume_scope(scope);
    if (handle < 0) return -5;
    if (!pa_hd_openable(canonical)) {
        pa_hd_release(handle);
        return -5;
    }
    return handle;
}

#endif

BOOL pa_hotdog_available(void)
{
#if TARGET_OS_IPHONE && !TARGET_OS_SIMULATOR
    if ([NSThread isMainThread]) return NO;
    return pa_hd_connect(NULL);
#else
    return NO;
#endif
}

BOOL pa_hotdog_grant_path(NSString *path)
{
#if TARGET_OS_IPHONE && !TARGET_OS_SIMULATOR
    if ([NSThread isMainThread]) return NO;
    NSString *canonical = pa_hd_norm(path);
    if (!pa_hotdog_supports(canonical)) return NO;
    if (pa_hd_openable(canonical)) return YES;
    if (pa_hd_path_recently_failed(canonical)) return NO;

    NSRecursiveLock *lock = pa_hd_lock();
    [lock lock];
    if (!gPAHDGrantedHandles) gPAHDGrantedHandles = [NSMutableDictionary new];
    if (!gPAHDGrantOrder) gPAHDGrantOrder = [NSMutableArray new];
    if (gPAHDGrantedHandles[canonical] && pa_hd_openable(canonical)) {
        [lock unlock];
        return YES;
    }
    [lock unlock];

    if (!pa_hd_connect(NULL)) {
        pa_hd_note_failure(canonical);
        return NO;
    }

    int64_t handle = -1;
    if (pa_hd_carrier(NULL, NULL)) {
        handle = pa_hd_try_photos(canonical);
        if (handle < 0) handle = pa_hd_try_fid(canonical);
    }
    if (handle < 0) handle = pa_hd_try_plain(canonical);

    if (handle >= 0) {
        [lock lock];
        while (gPAHDGrantOrder.count >= kPAMaxHotdogHandles) {
            NSString *oldest = gPAHDGrantOrder.firstObject;
            pa_hd_release(gPAHDGrantedHandles[oldest].longLongValue);
            [gPAHDGrantedHandles removeObjectForKey:oldest];
            [gPAHDGrantOrder removeObjectAtIndex:0];
        }
        gPAHDGrantedHandles[canonical] = @(handle);
        [gPAHDGrantOrder addObject:canonical];
        [lock unlock];
        pa_hd_set_status([NSString stringWithFormat:@"active (%@)", canonical.lastPathComponent ?: canonical]);
        return YES;
    }
    pa_hd_note_failure(canonical);
    return NO;
#else
    (void)path;
    return NO;
#endif
}

void pa_hotdog_release_all(void)
{
#if TARGET_OS_IPHONE && !TARGET_OS_SIMULATOR
    NSRecursiveLock *lock = pa_hd_lock();
    [lock lock];
    NSArray<NSNumber *> *handles = [gPAHDGrantedHandles.allValues copy];
    [gPAHDGrantedHandles removeAllObjects];
    [gPAHDGrantOrder removeAllObjects];
    [lock unlock];
    for (NSNumber *h in handles) pa_hd_release(h.longLongValue);
#endif
}
