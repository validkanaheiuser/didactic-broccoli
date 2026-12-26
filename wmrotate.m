#import <Foundation/Foundation.h>
#import <sys/sysctl.h>
#import <notify.h>
#import <stdio.h>
#import <string.h>
#import "RotateProfile.h"

static BOOL host_is_ios15(void) {
    char rel[64] = {0};
    size_t len = sizeof(rel) - 1;
    if (sysctlbyname("kern.osrelease", rel, &len, NULL, 0) == 0) {
        if (strncmp(rel, "21.", 3) == 0) return YES;
    }
    return NO;
}

static NSDictionary *read_current_profile(void) {
    NSArray *paths = @[
        @"/rootfs/private/var/tmp/wm_device_profile.json",
        @"/var/tmp/wm_device_profile.json"
    ];
    for (NSString *p in paths) {
        NSData *d = [NSData dataWithContentsOfFile:p];
        if (d.length) {
            NSDictionary *j = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
            if ([j isKindOfClass:[NSDictionary class]]) return j;
        }
    }
    return nil;
}

int main(int argc, char *argv[]) {
    @autoreleasepool {
        if (argc >= 2 && strcmp(argv[1], "--status") == 0) {
            NSDictionary *cur = read_current_profile() ?: @{ @"enabled": @NO };
            NSData *d = [NSJSONSerialization dataWithJSONObject:cur options:NSJSONWritingPrettyPrinted error:nil];
            if (d) { fwrite(d.bytes, 1, d.length, stdout); fputc('\n', stdout); }
            return 0;
        }
        if (argc >= 2 && strcmp(argv[1], "--off") == 0) {
            long long nowMs = (long long)([[NSDate date] timeIntervalSince1970] * 1000.0);
            NSDictionary *off = @{ @"enabled": @NO, @"updated_at_ms": @(nowMs) };
            wm_save_profile_everywhere(off);
            notify_post("com.wallmark.wmintegrity.reload");
            printf("Device rotation disabled (reverted to native hardware on next launch).\n");
            return 0;
        }

        NSDictionary *prof = wm_generate_rotated_profile(host_is_ios15());
        wm_save_profile_everywhere(prof);
        notify_post("com.wallmark.wmintegrity.reload");
        NSData *d = [NSJSONSerialization dataWithJSONObject:prof options:NSJSONWritingPrettyPrinted error:nil];
        if (d) { fwrite(d.bytes, 1, d.length, stdout); fputc('\n', stdout); }
        return 0;
    }
}
