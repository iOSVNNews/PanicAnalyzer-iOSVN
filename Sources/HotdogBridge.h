//
//  HotdogBridge.h
//  PanicAnalyzer
//
//  Read-only hotd0g sandbox-escape bridge adapted from kolbicz/WQFiles
//  (lostfnm/hotd0g, GPL-3.0-or-later) for /private/var/mobile/Library/Logs/.
//

#ifndef HotdogBridge_h
#define HotdogBridge_h

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

BOOL pa_hotdog_supports(NSString *path);
BOOL pa_hotdog_available(void);
NSString *pa_hotdog_status(void);
BOOL pa_hotdog_grant_path(NSString *path);
void pa_hotdog_release_all(void);

NS_ASSUME_NONNULL_END

#endif /* HotdogBridge_h */
