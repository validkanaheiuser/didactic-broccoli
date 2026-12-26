#pragma once
#import <Foundation/Foundation.h>
#import <sys/stat.h>
#import <dirent.h>
#import <fcntl.h>
#import <unistd.h>
#import <stdlib.h>
#import <string.h>

typedef struct {
    const char *machine;
    const char *board;
    const char *name;
    const char *reg;
    const char *bdid;
    int w;
    int h;
    int scale;
    int mem_gb;
    int cores;
    int fps;
    int chip;          // 32816=A13, 33025=A14, 33040=A15, 33056=A16
    uint32_t cpufam;
    const char *soc;
} wm_rot_model_t;

static const wm_rot_model_t kRotModels[] = {
    { "iPhone12,1", "N104AP", "iPhone 11",          "A2111", "0x04", 414, 896, 2, 4, 6,  60, 32816, 0x462504d2u, "T8030" },
    { "iPhone12,3", "D421AP", "iPhone 11 Pro",      "A2160", "0x06", 375, 812, 3, 4, 6,  60, 32816, 0x462504d2u, "T8030" },
    { "iPhone12,5", "D431AP", "iPhone 11 Pro Max",  "A2161", "0x02", 414, 896, 3, 4, 6,  60, 32816, 0x462504d2u, "T8030" },
    { "iPhone13,1", "D52gAP", "iPhone 12 mini",     "A2176", "0x0A", 360, 780, 3, 4, 6,  60, 33025, 0x1b588bb3u, "T8101" },
    { "iPhone13,2", "D53gAP", "iPhone 12",          "A2172", "0x0C", 390, 844, 3, 4, 6,  60, 33025, 0x1b588bb3u, "T8101" },
    { "iPhone13,3", "D53pAP", "iPhone 12 Pro",      "A2341", "0x0E", 390, 844, 3, 6, 6,  60, 33025, 0x1b588bb3u, "T8101" },
    { "iPhone13,4", "D54pAP", "iPhone 12 Pro Max",  "A2342", "0x08", 428, 926, 3, 6, 6,  60, 33025, 0x1b588bb3u, "T8101" },
    { "iPhone14,2", "D63AP",  "iPhone 13 Pro",      "A2483", "0x0C", 390, 844, 3, 6, 6, 120, 33040, 0xda33d83du, "T8110" },
    { "iPhone14,3", "D64AP",  "iPhone 13 Pro Max",  "A2484", "0x0E", 428, 926, 3, 6, 6, 120, 33040, 0xda33d83du, "T8110" },
    { "iPhone14,4", "D16AP",  "iPhone 13 mini",     "A2481", "0x08", 360, 780, 3, 4, 6,  60, 33040, 0xda33d83du, "T8110" },
    { "iPhone14,5", "D17AP",  "iPhone 13",          "A2482", "0x0A", 390, 844, 3, 4, 6,  60, 33040, 0xda33d83du, "T8110" },
    { "iPhone14,7", "D27AP",  "iPhone 14",          "A2649", "0x08", 390, 844, 3, 6, 6,  60, 33040, 0xda33d83du, "T8110" },
    { "iPhone14,8", "D28AP",  "iPhone 14 Plus",     "A2632", "0x0A", 428, 926, 3, 6, 6,  60, 33040, 0xda33d83du, "T8110" },
    { "iPhone15,2", "D73AP",  "iPhone 14 Pro",      "A2650", "0x0C", 393, 852, 3, 6, 6, 120, 33056, 0x8765edeau, "T8120" },
    { "iPhone15,3", "D74AP",  "iPhone 14 Pro Max",  "A2651", "0x0E", 430, 932, 3, 6, 6, 120, 33056, 0x8765edeau, "T8120" },
};

typedef struct {
    const char *ver;
    const char *build;
    const char *darwin;
} wm_rot_os_t;

static const wm_rot_os_t kRotOS16[] = {
    { "16.1.2", "20B110", "22.1.0" },
    { "16.2",   "20C65",  "22.2.0" },
    { "16.3.1", "20D67",  "22.3.0" },
    { "16.4.1", "20E252", "22.4.0" },
    { "16.5",   "20F66",  "22.5.0" },
    { "16.5.1", "20F75",  "22.5.0" },
    { "16.6",   "20G75",  "22.6.0" },
    { "16.6.1", "20G81",  "22.6.0" },
};

static const wm_rot_os_t kRotOS15[] = {
    { "15.2.1", "19C63",  "21.2.0" },
    { "15.3",   "19D50",  "21.3.0" },
    { "15.3.1", "19D52",  "21.3.0" },
    { "15.4.1", "19E258", "21.4.0" },
    { "15.5",   "19F77",  "21.5.0" },
    { "15.6.1", "19G82",  "21.6.0" },
};

static inline NSDictionary *wm_generate_rotated_profile(BOOL isIOS15Host) {
    size_t maxModels = isIOS15Host ? 11 : (sizeof(kRotModels) / sizeof(kRotModels[0]));
    const wm_rot_model_t *m = &kRotModels[arc4random_uniform((uint32_t)maxModels)];

    const wm_rot_os_t *os = NULL;
    if (isIOS15Host) {
        os = &kRotOS15[arc4random_uniform((uint32_t)(sizeof(kRotOS15) / sizeof(kRotOS15[0])))];
    } else {
        os = &kRotOS16[arc4random_uniform((uint32_t)(sizeof(kRotOS16) / sizeof(kRotOS16[0])))];
    }

    NSString *idfv = [[NSUUID UUID] UUIDString];
    uint64_t ramBytes = (uint64_t)m->mem_gb * 1024ULL * 1024ULL * 1024ULL;

    // Realistic APFS total disk sizes (128 GB or 256 GB) and free space (22 GB .. 95 GB, 4KB aligned)
    static const uint64_t kDiskTotals[] = { 127865454592ULL, 255786283008ULL };
    uint64_t diskTotal = kDiskTotals[arc4random_uniform(2)];
    uint64_t minFreeGB = 22, maxFreeGB = (diskTotal > 200000000000ULL) ? 140 : 78;
    uint64_t freeBytes = ((uint64_t)(minFreeGB + arc4random_uniform((uint32_t)(maxFreeGB - minFreeGB))) * 1024ULL * 1024ULL * 1024ULL)
                         + ((uint64_t)arc4random_uniform(262144) * 4096ULL);

    // Uptime 4 hours .. 6 days
    uint32_t uptimeSec = 14400 + arc4random_uniform(504000);

    // Install timestamp 2 .. 45 days ago
    long long nowMs = (long long)([[NSDate date] timeIntervalSince1970] * 1000.0);
    long long ageMs = (long long)(2 + arc4random_uniform(43)) * 86400000LL + (long long)arc4random_uniform(86400000);
    long long installMs = nowMs - ageMs;

    NSString *mac = [NSString stringWithFormat:@"02:%02x:%02x:%02x:%02x:%02x",
                     arc4random_uniform(256), arc4random_uniform(256),
                     arc4random_uniform(256), arc4random_uniform(256), arc4random_uniform(256)];

    const char *xnuStamp = isIOS15Host
        ? "Tue Feb 22 02:51:41 PST 2022; root:xnu-8020.102.3~1"
        : "Thu Jun  8 17:19:30 PDT 2023; root:xnu-8796.121.3~5";
    NSString *kernVer = [NSString stringWithFormat:@"Darwin Kernel Version %s: %s/RELEASE_ARM64_%s",
                         os->darwin, xnuStamp, m->soc];

    return @{
        @"enabled": @YES,
        @"updated_at_ms": @(nowMs),
        @"rotated_at_ms": @(nowMs),
        @"idfv": idfv,
        @"hw_machine": @(m->machine),
        @"hw_model": @(m->board),
        @"device_model_name": @(m->name),
        @"device_name": @"iPhone",
        @"regulatory_model": @(m->reg),
        @"board_id": @(m->bdid),
        @"chip_id": @(m->chip),
        @"cpufamily": @(m->cpufam),
        @"soc": @(m->soc),
        @"ram_bytes": @(ramBytes),
        @"cpu_cores": @(m->cores),
        @"screen_w": @(m->w),
        @"screen_h": @(m->h),
        @"screen_scale": @(m->scale),
        @"screen_fps": @(m->fps),
        @"os_version": @(os->ver),
        @"os_build": @(os->build),
        @"darwin_release": @(os->darwin),
        @"kern_version": kernVer,
        @"disk_total": @(diskTotal),
        @"disk_free": @(freeBytes),
        @"uptime_sec": @(uptimeSec),
        @"install_ms": @(installMs),
        @"wifi_mac": mac
    };
}

static inline void wm_write_profile_0666(const char *path, NSData *json, bool chown_mobile) {
    if (!path || !json.length) return;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0666);
    if (fd >= 0) {
        (void)write(fd, json.bytes, json.length);
        close(fd);
        chmod(path, 0666);
        if (chown_mobile) chown(path, 501, 501);
    }
}

static inline void wm_save_profile_everywhere(NSDictionary *prof) {
    NSData *json = [NSJSONSerialization dataWithJSONObject:prof options:NSJSONWritingPrettyPrinted error:nil];
    if (!json.length) return;
    wm_write_profile_0666("/rootfs/private/var/tmp/wm_device_profile.json", json, false);
    wm_write_profile_0666("/var/tmp/wm_device_profile.json", json, false);

    const char *roots[] = {
        "/rootfs/private/var/mobile/Containers/Data/Application",
        "/private/var/mobile/Containers/Data/Application"
    };
    for (size_t r = 0; r < 2; r++) {
        DIR *d = opendir(roots[r]);
        if (!d) continue;
        struct dirent *ent;
        while ((ent = readdir(d)) != NULL) {
            if (ent->d_name[0] == '.') continue;
            NSString *meta = [NSString stringWithFormat:@"%s/%s/.com.apple.mobile_container_manager.metadata.plist", roots[r], ent->d_name];
            NSDictionary *md = [NSDictionary dictionaryWithContentsOfFile:meta];
            if ([md[@"MCMMetadataIdentifier"] isEqualToString:@"com.walmart.electronics"]) {
                NSString *outP = [NSString stringWithFormat:@"%s/%s/tmp/wm_device_profile.json", roots[r], ent->d_name];
                wm_write_profile_0666(outP.UTF8String, json, true);
            }
        }
        closedir(d);
    }
}
