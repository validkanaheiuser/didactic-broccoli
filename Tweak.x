#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <substrate.h>
#import <CommonCrypto/CommonDigest.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/fat.h>
#import <mach/mach.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <sys/stat.h>
#import <sys/mount.h>
#import <sys/sysctl.h>
#import <sys/utsname.h>
#import <sys/time.h>
#import <dirent.h>
#import <unistd.h>
#import <fcntl.h>
#import <sys/mman.h>
#import <notify.h>
#import <string.h>
#import <stdio.h>
#import <stdlib.h>
#import <stdarg.h>
#import <errno.h>
#import <pthread.h>
#import <libkern/OSByteOrder.h>
#import "RotateProfile.h"

// ============================================================================
// 1. Clean __TEXT.__text Hash Preservation (CommonCrypto translation)
// ============================================================================

typedef struct {
    uintptr_t ram_start;
    uintptr_t ram_end;
    const uint8_t *clean_bytes;
    size_t size;
} clean_region_t;

#define MAX_CLEAN_REGIONS 16
static clean_region_t g_regions[MAX_CLEAN_REGIONS];
static int g_region_count = 0;
static pthread_mutex_t g_region_lock = PTHREAD_MUTEX_INITIALIZER;

static __thread int g_internal_bypass = 0;

static bool is_tracked_image(const char *nm) {
    if (!nm) return false;
    return (strstr(nm, "/Walmart.app/Walmart") != NULL ||
            strstr(nm, "TMXProfiling.framework/TMXProfiling") != NULL ||
            strstr(nm, "TMXBehavioSec") != NULL ||
            strstr(nm, "FraudForce.framework/FraudForce") != NULL ||
            strstr(nm, "PerimeterX") != NULL);
}

static int (*orig_open)(const char *, int, ...) = NULL;

static int raw_open_ro(const char *path) {
    return orig_open ? orig_open(path, O_RDONLY) : open(path, O_RDONLY);
}

static bool extract_clean_text_from_disk(const char *path, const struct mach_header_64 *ram_mh,
                                         uintptr_t *out_ram_start, size_t *out_size, const uint8_t **out_clean) {
    int fd = raw_open_ro(path);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < (off_t)sizeof(struct mach_header_64)) {
        close(fd);
        return false;
    }
    void *mapped = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (mapped == MAP_FAILED) return false;

    const uint8_t *base = (const uint8_t *)mapped;
    uint32_t magic = *(const uint32_t *)base;
    uint64_t slice_off = 0;
    size_t slice_sz = (size_t)st.st_size;

    if (magic == FAT_CIGAM || magic == FAT_MAGIC) {
        const struct fat_header *fh = (const struct fat_header *)base;
        uint32_t nfat = (magic == FAT_CIGAM) ? OSSwapInt32(fh->nfat_arch) : fh->nfat_arch;
        const struct fat_arch *archs = (const struct fat_arch *)(fh + 1);
        bool found = false;
        for (uint32_t i = 0; i < nfat; i++) {
            cpu_type_t ct = (magic == FAT_CIGAM) ? (cpu_type_t)OSSwapInt32(archs[i].cputype) : archs[i].cputype;
            cpu_subtype_t cst = (magic == FAT_CIGAM) ? (cpu_subtype_t)OSSwapInt32(archs[i].cpusubtype) : archs[i].cpusubtype;
            if (ct == ram_mh->cputype && (cst & ~CPU_SUBTYPE_MASK) == (ram_mh->cpusubtype & ~CPU_SUBTYPE_MASK)) {
                slice_off = (magic == FAT_CIGAM) ? OSSwapInt32(archs[i].offset) : archs[i].offset;
                slice_sz = (magic == FAT_CIGAM) ? OSSwapInt32(archs[i].size) : archs[i].size;
                found = true;
                break;
            }
        }
        if (!found) {
            for (uint32_t i = 0; i < nfat; i++) {
                cpu_type_t ct = (magic == FAT_CIGAM) ? (cpu_type_t)OSSwapInt32(archs[i].cputype) : archs[i].cputype;
                if (ct == CPU_TYPE_ARM64) {
                    slice_off = (magic == FAT_CIGAM) ? OSSwapInt32(archs[i].offset) : archs[i].offset;
                    slice_sz = (magic == FAT_CIGAM) ? OSSwapInt32(archs[i].size) : archs[i].size;
                    found = true;
                    break;
                }
            }
        }
        if (!found) {
            munmap(mapped, (size_t)st.st_size);
            return false;
        }
    }

    if (slice_off + sizeof(struct mach_header_64) > (uint64_t)st.st_size) {
        munmap(mapped, (size_t)st.st_size);
        return false;
    }

    const struct mach_header_64 *disk_mh = (const struct mach_header_64 *)(base + slice_off);
    if (disk_mh->magic != MH_MAGIC_64) {
        munmap(mapped, (size_t)st.st_size);
        return false;
    }

    uintptr_t ram_text_vmaddr = 0, ram_slide = 0, ram_sect_addr = 0;
    uint64_t ram_sect_size = 0;
    const uint8_t *rp = (const uint8_t *)(ram_mh + 1);
    for (uint32_t i = 0; i < ram_mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)rp;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strcmp(seg->segname, "__TEXT") == 0) {
                ram_text_vmaddr = (uintptr_t)seg->vmaddr;
                ram_slide = (uintptr_t)ram_mh - ram_text_vmaddr;
                const struct section_64 *sects = (const struct section_64 *)(seg + 1);
                for (uint32_t j = 0; j < seg->nsects; j++) {
                    if (strcmp(sects[j].sectname, "__text") == 0) {
                        ram_sect_addr = (uintptr_t)sects[j].addr + ram_slide;
                        ram_sect_size = sects[j].size;
                        break;
                    }
                }
                break;
            }
        }
        rp += lc->cmdsize;
    }

    uint64_t disk_fileoff = 0, disk_size = 0;
    const uint8_t *dp = (const uint8_t *)(disk_mh + 1);
    for (uint32_t i = 0; i < disk_mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)dp;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strcmp(seg->segname, "__TEXT") == 0) {
                const struct section_64 *sects = (const struct section_64 *)(seg + 1);
                for (uint32_t j = 0; j < seg->nsects; j++) {
                    if (strcmp(sects[j].sectname, "__text") == 0) {
                        disk_fileoff = sects[j].offset;
                        disk_size = sects[j].size;
                        break;
                    }
                }
                break;
            }
        }
        dp += lc->cmdsize;
    }

    if (!ram_sect_addr || !ram_sect_size || !disk_size || ram_sect_size != disk_size ||
        slice_off + disk_fileoff + disk_size > (uint64_t)st.st_size || disk_size > slice_sz) {
        munmap(mapped, (size_t)st.st_size);
        return false;
    }

    uint8_t *copy = (uint8_t *)malloc((size_t)disk_size);
    if (!copy) {
        munmap(mapped, (size_t)st.st_size);
        return false;
    }
    memcpy(copy, base + slice_off + disk_fileoff, (size_t)disk_size);
    munmap(mapped, (size_t)st.st_size);

    *out_ram_start = ram_sect_addr;
    *out_size = (size_t)disk_size;
    *out_clean = copy;
    return true;
}

static void refresh_clean_regions(void) {
    pthread_mutex_lock(&g_region_lock);
    uint32_t cnt = _dyld_image_count();
    for (uint32_t i = 0; i < cnt && g_region_count < MAX_CLEAN_REGIONS; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (!is_tracked_image(nm)) continue;
        const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(i);
        if (!mh || mh->magic != MH_MAGIC_64) continue;

        bool exists = false;
        for (int k = 0; k < g_region_count; k++) {
            if (g_regions[k].ram_start >= (uintptr_t)mh &&
                g_regions[k].ram_start < (uintptr_t)mh + 0x10000000ULL) {
                exists = true;
                break;
            }
        }
        if (exists) continue;

        uintptr_t rs = 0;
        size_t sz = 0;
        const uint8_t *cb = NULL;
        if (extract_clean_text_from_disk(nm, mh, &rs, &sz, &cb)) {
            g_regions[g_region_count].ram_start = rs;
            g_regions[g_region_count].ram_end = rs + sz;
            g_regions[g_region_count].clean_bytes = cb;
            g_regions[g_region_count].size = sz;
            g_region_count++;
        }
    }
    pthread_mutex_unlock(&g_region_lock);
}

static const void *translate_to_clean_bytes(const void *data, CC_LONG len) {
    if (!data || len == 0) return data;
    uintptr_t p = (uintptr_t)data;
    for (int i = 0; i < g_region_count; i++) {
        if (p >= g_regions[i].ram_start && p + len <= g_regions[i].ram_end) {
            return g_regions[i].clean_bytes + (p - g_regions[i].ram_start);
        }
    }
    return data;
}

static unsigned char *(*orig_CC_SHA1)(const void *, CC_LONG, unsigned char *) = NULL;
static unsigned char *hook_CC_SHA1(const void *data, CC_LONG len, unsigned char *md) {
    return orig_CC_SHA1(translate_to_clean_bytes(data, len), len, md);
}

static unsigned char *(*orig_CC_SHA256)(const void *, CC_LONG, unsigned char *) = NULL;
static unsigned char *hook_CC_SHA256(const void *data, CC_LONG len, unsigned char *md) {
    return orig_CC_SHA256(translate_to_clean_bytes(data, len), len, md);
}

static int (*orig_CC_SHA1_Update)(CC_SHA1_CTX *, const void *, CC_LONG) = NULL;
static int hook_CC_SHA1_Update(CC_SHA1_CTX *c, const void *data, CC_LONG len) {
    return orig_CC_SHA1_Update(c, translate_to_clean_bytes(data, len), len);
}

static int (*orig_CC_SHA256_Update)(CC_SHA256_CTX *, const void *, CC_LONG) = NULL;
static int hook_CC_SHA256_Update(CC_SHA256_CTX *c, const void *data, CC_LONG len) {
    return orig_CC_SHA256_Update(c, translate_to_clean_bytes(data, len), len);
}

// ============================================================================
// 2. Coherent Device Info Rotation State & Loader
// ============================================================================

static pthread_mutex_t g_prof_lock = PTHREAD_MUTEX_INITIALIZER;
static NSDictionary *g_prof = nil;
static BOOL g_prof_active = NO;
static time_t g_boot_epoch = 0;

static int (*orig_sysctlbyname)(const char *, void *, size_t *, void *, size_t) = NULL;

static BOOL detect_ios15_host(void) {
    char rel[64] = {0};
    size_t len = sizeof(rel) - 1;
    int r = orig_sysctlbyname
        ? orig_sysctlbyname("kern.osrelease", rel, &len, NULL, 0)
        : sysctlbyname("kern.osrelease", rel, &len, NULL, 0);
    if (r == 0 && strncmp(rel, "21.", 3) == 0) return YES;
    return NO;
}

static void load_or_rotate_device_profile(BOOL forceRotate) {
    g_internal_bypass++;
    BOOL shouldRotate = forceRotate;

    NSString *localFlag = [NSTemporaryDirectory() stringByAppendingPathComponent:@"rotate_device_flag"];
    NSArray<NSString *> *flags = @[
        localFlag ?: @"",
        @"/rootfs/private/var/tmp/wm_rotate_flag",
        @"/var/tmp/wm_rotate_flag"
    ];
    for (NSString *fl in flags) {
        if (fl.length && access(fl.UTF8String, F_OK) == 0) {
            shouldRotate = YES;
            unlink(fl.UTF8String);
        }
    }

    NSDictionary *loaded = nil;
    if (!shouldRotate) {
        NSString *localProf = [NSTemporaryDirectory() stringByAppendingPathComponent:@"wm_device_profile.json"];
        NSArray<NSString *> *cands = @[
            @"/rootfs/private/var/tmp/wm_device_profile.json",
            @"/var/tmp/wm_device_profile.json",
            localProf ?: @""
        ];
        long long bestTs = -1;
        for (NSString *p in cands) {
            if (!p.length) continue;
            NSData *d = [NSData dataWithContentsOfFile:p];
            if (!d.length) continue;
            NSDictionary *j = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
            if ([j isKindOfClass:[NSDictionary class]]) {
                long long ts = [j[@"updated_at_ms"] longLongValue];
                if (ts <= 0) ts = [j[@"rotated_at_ms"] longLongValue];
                if (!loaded || ts >= bestTs) {
                    loaded = j;
                    bestTs = ts;
                }
            }
        }
    }

    if (shouldRotate) {
        loaded = wm_generate_rotated_profile(detect_ios15_host());
        NSData *jd = [NSJSONSerialization dataWithJSONObject:loaded options:NSJSONWritingPrettyPrinted error:nil];
        if (jd.length) {
            NSString *localProf = [NSTemporaryDirectory() stringByAppendingPathComponent:@"wm_device_profile.json"];
            [jd writeToFile:localProf atomically:YES];
            wm_write_profile_0666("/rootfs/private/var/tmp/wm_device_profile.json", jd, false);
            wm_write_profile_0666("/var/tmp/wm_device_profile.json", jd, false);
        }
    }

    pthread_mutex_lock(&g_prof_lock);
    g_prof = [loaded copy];
    g_prof_active = (g_prof != nil && [g_prof[@"enabled"] boolValue] && [g_prof[@"hw_machine"] length] > 0);
    if (g_prof_active) {
        uint32_t up = [g_prof[@"uptime_sec"] unsignedIntValue];
        if (up < 3600) up = 86400;
        g_boot_epoch = time(NULL) - (time_t)up;
    } else {
        g_boot_epoch = 0;
    }
    pthread_mutex_unlock(&g_prof_lock);
    g_internal_bypass--;
}

static inline NSDictionary *active_profile(void) {
    if (!g_prof_active) return nil;
    pthread_mutex_lock(&g_prof_lock);
    NSDictionary *p = g_prof;
    pthread_mutex_unlock(&g_prof_lock);
    return p;
}

// ============================================================================
// 3. Filesystem & Dyld Path Hiding
// ============================================================================

static bool is_roothide_container_root(const char *path) {
    if (!path || !*path) return false;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    if (strcmp(base, ".jbroot") == 0) return true;
    if (strncmp(base, ".jbroot-", 8) != 0) return false;
    const char *hex = base + 8;
    size_t n = 0;
    while (hex[n]) {
        char c = hex[n];
        if (!((c >= '0' && c <= '9') ||
              (c >= 'A' && c <= 'F') ||
              (c >= 'a' && c <= 'f'))) return false;
        n++;
    }
    return n == 16;
}

static bool is_hidden_jb_path(const char *p) {
    if (!p || !*p) return false;
    if (g_internal_bypass > 0) return false;
    if (is_roothide_container_root(p)) return false;
    const char *tokens[] = {
        "cydia", "Cydia", "sileo", "Sileo", "zebra", "Zebra", "filza", "Filza",
        "jbroot", "/var/jb", "dopamine", "Dopamine", "ellekit", "Substrate",
        "substrate", "TweakInject", "/bin/bash", "/usr/sbin/sshd", "/etc/apt",
        "/var/lib/apt", "dpkg", "jailbreak", "procursus", "roothide",
        "wmprobe", "wmhook", "wmnetlog", "wmproxyhide", "wmintegrity", "wmnettype",
        "wmdevinfo", "WMDeviceInfo", "wmrotate", "SuperNet", "frida", "SSLKillSwitch"
    };
    for (size_t i = 0; i < sizeof(tokens)/sizeof(tokens[0]); i++) {
        if (strstr(p, tokens[i])) return true;
    }
    return false;
}

static int (*orig_dladdr)(const void *, Dl_info *) = NULL;

static bool is_trusted_tweak_or_loader_caller(const void *ra) {
    if (!ra) return false;
    Dl_info info;
    memset(&info, 0, sizeof(info));
    int ok = orig_dladdr ? orig_dladdr(ra, &info) : dladdr(ra, &info);
    if (!ok || !info.dli_fname) return false;
    const char *f = info.dli_fname;
    return (strstr(f, "systemhook") != NULL ||
            strstr(f, "TweakLoader") != NULL ||
            strstr(f, "libinjector") != NULL ||
            strstr(f, "ellekit") != NULL ||
            strstr(f, "roothide") != NULL ||
            strstr(f, "/dyld") != NULL ||
            strstr(f, "wmproxyhide") != NULL ||
            strstr(f, "wmprobe") != NULL ||
            strstr(f, "wmnettype") != NULL ||
            strstr(f, "wmdevinfo") != NULL ||
            strstr(f, "wmintegrity") != NULL);
}

static bool is_uikit_layout_caller(const void *ra) {
    if (!ra) return false;
    Dl_info info;
    memset(&info, 0, sizeof(info));
    int ok = orig_dladdr ? orig_dladdr(ra, &info) : dladdr(ra, &info);
    if (!ok || !info.dli_fname) return false;
    const char *f = info.dli_fname;
    return (strstr(f, "UIKitCore") != NULL ||
            strstr(f, "QuartzCore") != NULL ||
            strstr(f, "SwiftUI") != NULL ||
            strstr(f, "FrontBoard") != NULL ||
            strstr(f, "BackBoard") != NULL);
}

static bool is_sysver_plist(const char *path) {
    return path && (strcmp(path, "/System/Library/CoreServices/SystemVersion.plist") == 0 ||
                    strcmp(path, "/System/Library/CoreServices/SystemVersion.bundle/SystemVersion.plist") == 0);
}

static NSDictionary *spoofed_sysver_dict(NSDictionary *orig) {
    NSDictionary *p = active_profile();
    if (!p) return orig;
    NSString *ver = p[@"os_version"];
    NSString *bld = p[@"os_build"];
    if (!ver.length || !bld.length) return orig;
    NSMutableDictionary *m = orig ? [orig mutableCopy] : [NSMutableDictionary dictionary];
    m[@"ProductName"] = @"iPhone OS";
    m[@"ProductVersion"] = ver;
    m[@"ProductBuildVersion"] = bld;
    if (m[@"iOSSupportVersion"]) m[@"iOSSupportVersion"] = ver;
    return [m copy];
}

static NSData *spoofed_sysver_xml(void) {
    NSDictionary *p = active_profile();
    if (!p) return nil;
    g_internal_bypass++;
    NSDictionary *orig = [NSDictionary dictionaryWithContentsOfFile:@"/System/Library/CoreServices/SystemVersion.plist"];
    g_internal_bypass--;
    NSDictionary *sp = spoofed_sysver_dict(orig);
    if (!sp) return nil;
    return [NSPropertyListSerialization dataWithPropertyList:sp format:NSPropertyListXMLFormat_v1_0 options:0 error:nil];
}

static int (*orig_stat)(const char *, struct stat *) = NULL;
static int hook_stat(const char *path, struct stat *st) {
    if (is_hidden_jb_path(path) && !is_trusted_tweak_or_loader_caller(__builtin_return_address(0))) { errno = ENOENT; return -1; }
    return orig_stat(path, st);
}

static int (*orig_lstat)(const char *, struct stat *) = NULL;
static int hook_lstat(const char *path, struct stat *st) {
    if (is_hidden_jb_path(path) && !is_trusted_tweak_or_loader_caller(__builtin_return_address(0))) { errno = ENOENT; return -1; }
    return orig_lstat(path, st);
}

static int (*orig_access)(const char *, int) = NULL;
static int hook_access(const char *path, int mode) {
    if (is_hidden_jb_path(path) && !is_trusted_tweak_or_loader_caller(__builtin_return_address(0))) { errno = ENOENT; return -1; }
    return orig_access(path, mode);
}

static FILE *(*orig_fopen)(const char *, const char *) = NULL;
static FILE *hook_fopen(const char *path, const char *mode) {
    if (is_hidden_jb_path(path) && !is_trusted_tweak_or_loader_caller(__builtin_return_address(0))) { errno = ENOENT; return NULL; }
    if (g_internal_bypass == 0 && g_prof_active && is_sysver_plist(path)) {
        NSData *xml = spoofed_sysver_xml();
        if (xml.length > 0 && xml.length < 8192) {
            int fds[2] = {-1, -1};
            if (pipe(fds) == 0) {
                ssize_t w = write(fds[1], xml.bytes, xml.length);
                close(fds[1]);
                if (w == (ssize_t)xml.length) {
                    FILE *fp = fdopen(fds[0], "rb");
                    if (fp) return fp;
                }
                close(fds[0]);
            }
        }
    }
    return orig_fopen(path, mode);
}

static BOOL (*orig_fileExists)(id, SEL, NSString *) = NULL;
static BOOL hook_fileExists(id self, SEL _cmd, NSString *path) {
    if (path && is_hidden_jb_path(path.UTF8String)) return NO;
    return orig_fileExists(self, _cmd, path);
}

static ssize_t (*orig_readlink)(const char *, char *, size_t) = NULL;
static ssize_t hook_readlink(const char *path, char *buf, size_t bufsiz) {
    if (is_hidden_jb_path(path)) { errno = ENOENT; return -1; }
    return orig_readlink(path, buf, bufsiz);
}

static int (*orig_statfs)(const char *, struct statfs *) = NULL;
static int hook_statfs(const char *path, struct statfs *buf) {
    if (is_hidden_jb_path(path)) { errno = ENOENT; return -1; }
    int r = orig_statfs(path, buf);
    if (r == 0 && buf) {
        if (path && (strcmp(path, "/") == 0 || strcmp(path, "/private") == 0)) {
            buf->f_flags |= MNT_RDONLY;
        }
        NSDictionary *p = active_profile();
        if (p && buf->f_bsize > 0) {
            uint64_t dt = [p[@"disk_total"] unsignedLongLongValue];
            uint64_t df = [p[@"disk_free"] unsignedLongLongValue];
            if (dt > 0 && df > 0 && df < dt) {
                buf->f_blocks = dt / buf->f_bsize;
                buf->f_bfree  = df / buf->f_bsize;
                buf->f_bavail = df / buf->f_bsize;
            }
        }
    }
    return r;
}

static char *(*orig_getenv)(const char *) = NULL;
static char *hook_getenv(const char *name) {
    if (name && (strcmp(name, "DYLD_INSERT_LIBRARIES") == 0 ||
                 strcmp(name, "SIMULATOR_DEVICE_NAME") == 0 ||
                 strcmp(name, "SIMULATOR_UDID") == 0)) {
        return NULL;
    }
    char *v = orig_getenv(name);
    if (v && is_hidden_jb_path(v)) return NULL;
    return v;
}

static int (*orig_fstatat)(int, const char *, struct stat *, int) = NULL;
static int hook_fstatat(int fd, const char *path, struct stat *st, int flag) {
    if (is_hidden_jb_path(path)) { errno = ENOENT; return -1; }
    return orig_fstatat(fd, path, st, flag);
}

static int (*orig_faccessat)(int, const char *, int, int) = NULL;
static int hook_faccessat(int fd, const char *path, int mode, int flag) {
    if (is_hidden_jb_path(path)) { errno = ENOENT; return -1; }
    return orig_faccessat(fd, path, mode, flag);
}

static int hook_open(const char *path, int oflag, ...) {
    if (is_hidden_jb_path(path) && !is_trusted_tweak_or_loader_caller(__builtin_return_address(0))) { errno = ENOENT; return -1; }
    if (oflag & O_CREAT) {
        va_list ap;
        va_start(ap, oflag);
        mode_t mode = (mode_t)va_arg(ap, int);
        va_end(ap);
        return orig_open(path, oflag, mode);
    }
    return orig_open(path, oflag);
}

static DIR *(*orig_opendir)(const char *) = NULL;
static DIR *hook_opendir(const char *name) {
    if (is_hidden_jb_path(name)) { errno = ENOENT; return NULL; }
    return orig_opendir(name);
}

static struct dirent *(*orig_readdir)(DIR *) = NULL;
static struct dirent *hook_readdir(DIR *dirp) {
    struct dirent *ent = NULL;
    while ((ent = orig_readdir(dirp)) != NULL) {
        if (is_hidden_jb_path(ent->d_name)) continue;
        break;
    }
    return ent;
}

static void *(*orig_dlopen)(const char *, int) = NULL;
static void *hook_dlopen(const char *path, int mode) {
    if (path && (is_hidden_jb_path(path) || strstr(path, "wbCL1FOD") != NULL) &&
        !is_trusted_tweak_or_loader_caller(__builtin_return_address(0))) {
        return NULL;
    }
    return orig_dlopen(path, mode);
}

static int hook_dladdr(const void *addr, Dl_info *info) {
    int r = orig_dladdr(addr, info);
    if (r != 0 && info && info->dli_fname && is_hidden_jb_path(info->dli_fname)) {
        memset(info, 0, sizeof(*info));
        return 0;
    }
    return r;
}

// ============================================================================
// 4. Hardware, OS, IDFV, Screen, Disk, MobileGestalt & ProcessInfo Hooks
// ============================================================================

static int fill_sysctl_str(NSString *s, void *oldp, size_t *oldlenp) {
    if (!s || !oldlenp) return -1;
    const char *cs = s.UTF8String;
    if (!cs) return -1;
    size_t need = strlen(cs) + 1;
    if (!oldp) { *oldlenp = need; return 0; }
    if (*oldlenp < need) { *oldlenp = need; errno = ENOMEM; return -1; }
    memcpy(oldp, cs, need);
    *oldlenp = need;
    return 0;
}

static int fill_sysctl_u32(uint32_t val, void *oldp, size_t *oldlenp) {
    if (!oldlenp) return -1;
    if (!oldp) { *oldlenp = sizeof(uint32_t); return 0; }
    if (*oldlenp < sizeof(uint32_t)) { *oldlenp = sizeof(uint32_t); errno = ENOMEM; return -1; }
    memcpy(oldp, &val, sizeof(uint32_t));
    *oldlenp = sizeof(uint32_t);
    return 0;
}

static int fill_sysctl_u64(uint64_t val, void *oldp, size_t *oldlenp) {
    if (!oldlenp) return -1;
    if (!oldp) { *oldlenp = sizeof(uint64_t); return 0; }
    if (*oldlenp < sizeof(uint64_t)) { *oldlenp = sizeof(uint64_t); errno = ENOMEM; return -1; }
    memcpy(oldp, &val, sizeof(uint64_t));
    *oldlenp = sizeof(uint64_t);
    return 0;
}

static int handle_spoofed_sysctl_key(const char *name, void *oldp, size_t *oldlenp) {
    NSDictionary *p = active_profile();
    if (!p || !name) return 1; // 1 = not handled

    if (strcmp(name, "hw.machine") == 0) return fill_sysctl_str(p[@"hw_machine"], oldp, oldlenp);
    if (strcmp(name, "hw.model") == 0)   return fill_sysctl_str(p[@"hw_model"], oldp, oldlenp);
    if (strcmp(name, "kern.osversion") == 0) return fill_sysctl_str(p[@"os_build"], oldp, oldlenp);
    if (strcmp(name, "kern.osrelease") == 0) return fill_sysctl_str(p[@"darwin_release"], oldp, oldlenp);
    if (strcmp(name, "kern.version") == 0)   return fill_sysctl_str(p[@"kern_version"], oldp, oldlenp);
    if (strcmp(name, "kern.hostname") == 0)  return fill_sysctl_str(p[@"device_name"] ?: @"iPhone", oldp, oldlenp);

    if (strcmp(name, "hw.memsize") == 0) {
        return fill_sysctl_u64([p[@"ram_bytes"] unsignedLongLongValue], oldp, oldlenp);
    }
    if (strcmp(name, "hw.cpufamily") == 0) {
        return fill_sysctl_u32([p[@"cpufamily"] unsignedIntValue], oldp, oldlenp);
    }
    if (strcmp(name, "hw.ncpu") == 0 || strcmp(name, "hw.logicalcpu") == 0 ||
        strcmp(name, "hw.physicalcpu") == 0 || strcmp(name, "hw.activecpu") == 0 ||
        strcmp(name, "hw.logicalcpu_max") == 0 || strcmp(name, "hw.physicalcpu_max") == 0) {
        return fill_sysctl_u32([p[@"cpu_cores"] unsignedIntValue] ?: 6, oldp, oldlenp);
    }
    if (strcmp(name, "kern.boottime") == 0 && g_boot_epoch > 0) {
        if (!oldlenp) return -1;
        if (!oldp) { *oldlenp = sizeof(struct timeval); return 0; }
        if (*oldlenp < sizeof(struct timeval)) { *oldlenp = sizeof(struct timeval); errno = ENOMEM; return -1; }
        struct timeval tv = { .tv_sec = g_boot_epoch, .tv_usec = 0 };
        memcpy(oldp, &tv, sizeof(tv));
        *oldlenp = sizeof(tv);
        return 0;
    }
    return 1;
}

static int hook_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    if (g_prof_active && name) {
        int hr = handle_spoofed_sysctl_key(name, oldp, oldlenp);
        if (hr != 1) return hr;
    }
    return orig_sysctlbyname(name, oldp, oldlenp, newp, newlen);
}

static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t) = NULL;
static int hook_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    if (g_prof_active && name && namelen == 2) {
        const char *mapped = NULL;
        if (name[0] == CTL_HW) {
            switch (name[1]) {
                case HW_MACHINE: mapped = "hw.machine"; break;
                case HW_MODEL:   mapped = "hw.model"; break;
#ifdef HW_MEMSIZE
                case HW_MEMSIZE: mapped = "hw.memsize"; break;
#endif
                case HW_NCPU:    mapped = "hw.ncpu"; break;
                default: break;
            }
        } else if (name[0] == CTL_KERN) {
            switch (name[1]) {
                case KERN_OSVERSION: mapped = "kern.osversion"; break;
                case KERN_OSRELEASE: mapped = "kern.osrelease"; break;
                case KERN_VERSION:   mapped = "kern.version"; break;
                case KERN_BOOTTIME:  mapped = "kern.boottime"; break;
                case KERN_HOSTNAME:  mapped = "kern.hostname"; break;
                default: break;
            }
        }
        if (mapped) {
            int hr = handle_spoofed_sysctl_key(mapped, oldp, oldlenp);
            if (hr != 1) return hr;
        }
    }
    int r = orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
    // Clear P_TRACED flag on KERN_PROC queries if present
    if (r == 0 && name && namelen >= 3 && name[0] == CTL_KERN && name[1] == KERN_PROC && oldp && oldlenp && *oldlenp >= 64) {
        uint32_t *flagsPtr = (uint32_t *)((uint8_t *)oldp + 32);
        *flagsPtr &= ~0x00000800u;
    }
    return r;
}

static int (*orig_uname)(struct utsname *) = NULL;
static int hook_uname(struct utsname *u) {
    int r = orig_uname(u);
    if (r == 0 && u && g_prof_active) {
        NSDictionary *p = active_profile();
        if (p) {
            NSString *m = p[@"hw_machine"];
            NSString *n = p[@"device_name"];
            NSString *rel = p[@"darwin_release"];
            NSString *kv = p[@"kern_version"];
            if (m.length)   strlcpy(u->machine, m.UTF8String, sizeof(u->machine));
            if (n.length)   strlcpy(u->nodename, n.UTF8String, sizeof(u->nodename));
            if (rel.length) strlcpy(u->release, rel.UTF8String, sizeof(u->release));
            if (kv.length)  strlcpy(u->version, kv.UTF8String, sizeof(u->version));
        }
    }
    return r;
}

static kern_return_t (*orig_host_info)(host_t, host_flavor_t, host_info_t, mach_msg_type_number_t *) = NULL;
static kern_return_t hook_host_info(host_t host, host_flavor_t flavor, host_info_t out, mach_msg_type_number_t *outCnt) {
    kern_return_t r = orig_host_info(host, flavor, out, outCnt);
    if (r == KERN_SUCCESS && g_prof_active && flavor == HOST_BASIC_INFO && out && outCnt && *outCnt >= HOST_BASIC_INFO_COUNT) {
        NSDictionary *p = active_profile();
        if (p) {
            host_basic_info_t bi = (host_basic_info_t)out;
            uint64_t m = [p[@"ram_bytes"] unsignedLongLongValue];
            int c = [p[@"cpu_cores"] intValue];
            if (m > 0) {
                bi->max_mem = m;
                bi->memory_size = (natural_t)(m > 0x80000000ULL ? 0x80000000ULL : m);
            }
            if (c > 0) {
                bi->avail_cpus = c;
                bi->max_cpus = c;
                bi->logical_cpu = c;
                bi->logical_cpu_max = c;
                bi->physical_cpu = c;
                bi->physical_cpu_max = c;
            }
        }
    }
    return r;
}

static CFTypeRef (*orig_MGCopyAnswer)(CFStringRef) = NULL;
static CFTypeRef hook_MGCopyAnswer(CFStringRef key) {
    if (g_prof_active && key && CFGetTypeID(key) == CFStringGetTypeID()) {
        NSDictionary *p = active_profile();
        if (p) {
            NSString *ks = (__bridge NSString *)key;
            NSString *strVal = nil;
            if ([ks isEqualToString:@"ProductType"]) strVal = p[@"hw_machine"];
            else if ([ks isEqualToString:@"HWModelStr"]) strVal = p[@"hw_model"];
            else if ([ks isEqualToString:@"ProductVersion"]) strVal = p[@"os_version"];
            else if ([ks isEqualToString:@"BuildVersion"]) strVal = p[@"os_build"];
            else if ([ks isEqualToString:@"RegulatoryModelNumber"] || [ks isEqualToString:@"ModelNumber"]) strVal = p[@"regulatory_model"];
            else if ([ks isEqualToString:@"UserAssignedDeviceName"] || [ks isEqualToString:@"ComputerName"]) strVal = p[@"device_name"];
            else if ([ks isEqualToString:@"ChipID"]) {
                long long chip = [p[@"chip_id"] longLongValue];
                if (chip > 0) return CFNumberCreate(kCFAllocatorDefault, kCFNumberLongLongType, &chip);
            }
            if (strVal.length) {
                return (CFTypeRef)CFBridgingRetain([strVal copy]);
            }
        }
    }
    return orig_MGCopyAnswer(key);
}

// --- UIDevice hooks ---
static NSUUID *(*orig_dev_idfv)(id, SEL) = NULL;
static NSUUID *hook_dev_idfv(id self, SEL _cmd) {
    NSDictionary *p = active_profile();
    NSString *s = p[@"idfv"];
    if (s.length) {
        NSUUID *u = [[NSUUID alloc] initWithUUIDString:s];
        if (u) return u;
    }
    return orig_dev_idfv(self, _cmd);
}

static NSString *(*orig_dev_sysver)(id, SEL) = NULL;
static NSString *hook_dev_sysver(id self, SEL _cmd) {
    NSDictionary *p = active_profile();
    NSString *s = p[@"os_version"];
    return s.length ? s : orig_dev_sysver(self, _cmd);
}

static NSString *(*orig_dev_name)(id, SEL) = NULL;
static NSString *hook_dev_name(id self, SEL _cmd) {
    NSDictionary *p = active_profile();
    NSString *s = p[@"device_name"];
    return s.length ? s : orig_dev_name(self, _cmd);
}

// --- NSProcessInfo hooks ---
static unsigned long long (*orig_pi_physmem)(id, SEL) = NULL;
static unsigned long long hook_pi_physmem(id self, SEL _cmd) {
    NSDictionary *p = active_profile();
    uint64_t m = [p[@"ram_bytes"] unsignedLongLongValue];
    return m > 0 ? m : orig_pi_physmem(self, _cmd);
}

static NSTimeInterval (*orig_pi_uptime)(id, SEL) = NULL;
static NSTimeInterval hook_pi_uptime(id self, SEL _cmd) {
    if (g_prof_active && g_boot_epoch > 0) {
        struct timeval now;
        if (gettimeofday(&now, NULL) == 0) {
            return (double)(now.tv_sec - g_boot_epoch) + (double)now.tv_usec / 1000000.0;
        }
    }
    return orig_pi_uptime(self, _cmd);
}

static NSOperatingSystemVersion (*orig_pi_osver)(id, SEL) = NULL;
static NSOperatingSystemVersion hook_pi_osver(id self, SEL _cmd) {
    NSDictionary *p = active_profile();
    NSString *ver = p[@"os_version"];
    if (ver.length) {
        NSArray *pts = [ver componentsSeparatedByString:@"."];
        NSOperatingSystemVersion v = {0, 0, 0};
        if (pts.count >= 1) v.majorVersion = [pts[0] integerValue];
        if (pts.count >= 2) v.minorVersion = [pts[1] integerValue];
        if (pts.count >= 3) v.patchVersion = [pts[2] integerValue];
        if (v.majorVersion > 0) return v;
    }
    return orig_pi_osver(self, _cmd);
}

static NSString *(*orig_pi_osver_str)(id, SEL) = NULL;
static NSString *hook_pi_osver_str(id self, SEL _cmd) {
    NSDictionary *p = active_profile();
    NSString *ver = p[@"os_version"];
    NSString *bld = p[@"os_build"];
    if (ver.length && bld.length) {
        return [NSString stringWithFormat:@"Version %@ (Build %@)", ver, bld];
    }
    return orig_pi_osver_str(self, _cmd);
}

// --- UIScreen hooks (let UIKitCore render native full-screen, spoof app/SDK telemetry) ---
static CGRect (*orig_scr_bounds)(id, SEL) = NULL;
static CGRect hook_scr_bounds(id self, SEL _cmd) {
    if (g_prof_active && !is_uikit_layout_caller(__builtin_return_address(0))) {
        NSDictionary *p = active_profile();
        double w = [p[@"screen_w"] doubleValue];
        double h = [p[@"screen_h"] doubleValue];
        if (w > 0 && h > 0) return CGRectMake(0, 0, w, h);
    }
    return orig_scr_bounds(self, _cmd);
}

static CGRect (*orig_scr_native_bounds)(id, SEL) = NULL;
static CGRect hook_scr_native_bounds(id self, SEL _cmd) {
    if (g_prof_active && !is_uikit_layout_caller(__builtin_return_address(0))) {
        NSDictionary *p = active_profile();
        double w = [p[@"screen_w"] doubleValue];
        double h = [p[@"screen_h"] doubleValue];
        double sc = [p[@"screen_scale"] doubleValue];
        if (w > 0 && h > 0 && sc > 0) return CGRectMake(0, 0, w * sc, h * sc);
    }
    return orig_scr_native_bounds(self, _cmd);
}

static CGFloat (*orig_scr_scale)(id, SEL) = NULL;
static CGFloat hook_scr_scale(id self, SEL _cmd) {
    if (g_prof_active && !is_uikit_layout_caller(__builtin_return_address(0))) {
        NSDictionary *p = active_profile();
        double sc = [p[@"screen_scale"] doubleValue];
        if (sc > 0) return (CGFloat)sc;
    }
    return orig_scr_scale(self, _cmd);
}

static CGFloat (*orig_scr_native_scale)(id, SEL) = NULL;
static CGFloat hook_scr_native_scale(id self, SEL _cmd) {
    if (g_prof_active && !is_uikit_layout_caller(__builtin_return_address(0))) {
        NSDictionary *p = active_profile();
        double sc = [p[@"screen_scale"] doubleValue];
        if (sc > 0) return (CGFloat)sc;
    }
    return orig_scr_native_scale(self, _cmd);
}

static NSInteger (*orig_scr_fps)(id, SEL) = NULL;
static NSInteger hook_scr_fps(id self, SEL _cmd) {
    if (g_prof_active) {
        NSDictionary *p = active_profile();
        NSInteger fps = [p[@"screen_fps"] integerValue];
        if (fps > 0) return fps;
    }
    return orig_scr_fps(self, _cmd);
}

// --- NSFileManager disk attributes & Documents install timestamp ---
static NSDictionary *(*orig_fm_fs_attr)(id, SEL, NSString *, NSError **) = NULL;
static NSDictionary *hook_fm_fs_attr(id self, SEL _cmd, NSString *path, NSError **err) {
    NSDictionary *orig = orig_fm_fs_attr(self, _cmd, path, err);
    if (g_prof_active && orig) {
        NSDictionary *p = active_profile();
        uint64_t dt = [p[@"disk_total"] unsignedLongLongValue];
        uint64_t df = [p[@"disk_free"] unsignedLongLongValue];
        if (dt > 0 && df > 0) {
            NSMutableDictionary *m = [orig mutableCopy];
            m[NSFileSystemSize] = @(dt);
            m[NSFileSystemFreeSize] = @(df);
            return [m copy];
        }
    }
    return orig;
}

static NSDictionary *(*orig_fm_item_attr)(id, SEL, NSString *, NSError **) = NULL;
static NSDictionary *hook_fm_item_attr(id self, SEL _cmd, NSString *path, NSError **err) {
    NSDictionary *orig = orig_fm_item_attr(self, _cmd, path, err);
    if (g_prof_active && orig && path) {
        if ([path hasSuffix:@"/Documents"] || [path hasSuffix:@"/Library"]) {
            NSDictionary *p = active_profile();
            long long instMs = [p[@"install_ms"] longLongValue];
            if (instMs > 0) {
                NSDate *d = [NSDate dateWithTimeIntervalSince1970:(double)instMs / 1000.0];
                NSMutableDictionary *m = [orig mutableCopy];
                m[NSFileCreationDate] = d;
                return [m copy];
            }
        }
    }
    return orig;
}

// --- NSDictionary / NSData SystemVersion.plist coherence ---
static id (*orig_dict_file)(id, SEL, NSString *) = NULL;
static id hook_dict_file(id self, SEL _cmd, NSString *path) {
    id r = orig_dict_file(self, _cmd, path);
    if (g_internal_bypass == 0 && g_prof_active && [path isKindOfClass:[NSString class]] &&
        is_sysver_plist(path.UTF8String) && [r isKindOfClass:[NSDictionary class]]) {
        return spoofed_sysver_dict(r);
    }
    return r;
}

static id (*orig_data_file)(id, SEL, NSString *) = NULL;
static id hook_data_file(id self, SEL _cmd, NSString *path) {
    if (g_internal_bypass == 0 && g_prof_active && [path isKindOfClass:[NSString class]] &&
        is_sysver_plist(path.UTF8String)) {
        NSData *xml = spoofed_sysver_xml();
        if (xml) return xml;
    }
    return orig_data_file(self, _cmd, path);
}

static id (*orig_data_file_opt)(id, SEL, NSString *, NSDataReadingOptions, NSError **) = NULL;
static id hook_data_file_opt(id self, SEL _cmd, NSString *path, NSDataReadingOptions opt, NSError **err) {
    if (g_internal_bypass == 0 && g_prof_active && [path isKindOfClass:[NSString class]] &&
        is_sysver_plist(path.UTF8String)) {
        NSData *xml = spoofed_sysver_xml();
        if (xml) return xml;
    }
    return orig_data_file_opt(self, _cmd, path, opt, err);
}

// --- UIApplication canOpenURL: filter for JB URL schemes ---
static BOOL (*orig_canOpenURL)(id, SEL, NSURL *) = NULL;
static BOOL hook_canOpenURL(id self, SEL _cmd, NSURL *url) {
    if (url && url.scheme) {
        NSString *sch = [url.scheme lowercaseString];
        if ([sch isEqualToString:@"cydia"] || [sch isEqualToString:@"sileo"] ||
            [sch isEqualToString:@"zbra"]  || [sch isEqualToString:@"filza"] ||
            [sch isEqualToString:@"undecimus"] || [sch isEqualToString:@"activator"]) {
            return NO;
        }
    }
    return orig_canOpenURL(self, _cmd, url);
}

static void on_dyld_add(const struct mach_header *mh, intptr_t vmaddr_slide) {
    (void)mh;
    (void)vmaddr_slide;
    refresh_clean_regions();
}

%ctor {
    refresh_clean_regions();
    _dyld_register_func_for_add_image(on_dyld_add);

    // Load or generate rotated device profile BEFORE any SDK initializes
    load_or_rotate_device_profile(NO);

    int rotTok = 0, relTok = 0;
    notify_register_dispatch("com.wallmark.wmintegrity.rotate", &rotTok, dispatch_get_main_queue(), ^(int t) {
        (void)t;
        load_or_rotate_device_profile(YES);
    });
    notify_register_dispatch("com.wallmark.wmintegrity.reload", &relTok, dispatch_get_main_queue(), ^(int t) {
        (void)t;
        load_or_rotate_device_profile(NO);
    });

    // CommonCrypto clean __TEXT hash hooks
    void *cc = dlopen("/usr/lib/system/libcommonCrypto.dylib", RTLD_NOW);
    void *p1 = cc ? dlsym(cc, "CC_SHA1") : dlsym(RTLD_DEFAULT, "CC_SHA1");
    if (p1) MSHookFunction(p1, (void *)hook_CC_SHA1, (void **)&orig_CC_SHA1);
    void *p2 = cc ? dlsym(cc, "CC_SHA256") : dlsym(RTLD_DEFAULT, "CC_SHA256");
    if (p2) MSHookFunction(p2, (void *)hook_CC_SHA256, (void **)&orig_CC_SHA256);
    void *p3 = cc ? dlsym(cc, "CC_SHA1_Update") : dlsym(RTLD_DEFAULT, "CC_SHA1_Update");
    if (p3) MSHookFunction(p3, (void *)hook_CC_SHA1_Update, (void **)&orig_CC_SHA1_Update);
    void *p4 = cc ? dlsym(cc, "CC_SHA256_Update") : dlsym(RTLD_DEFAULT, "CC_SHA256_Update");
    if (p4) MSHookFunction(p4, (void *)hook_CC_SHA256_Update, (void **)&orig_CC_SHA256_Update);

    // Hardware & OS C-level hooks
    MSHookFunction((void *)sysctlbyname, (void *)hook_sysctlbyname, (void **)&orig_sysctlbyname);
    MSHookFunction((void *)sysctl, (void *)hook_sysctl, (void **)&orig_sysctl);
    MSHookFunction((void *)uname, (void *)hook_uname, (void **)&orig_uname);
    MSHookFunction((void *)host_info, (void *)hook_host_info, (void **)&orig_host_info);

    void *mgh = dlopen("/usr/lib/libMobileGestalt.dylib", RTLD_NOW);
    void *mgc = mgh ? dlsym(mgh, "MGCopyAnswer") : NULL;
    if (mgc) MSHookFunction(mgc, (void *)hook_MGCopyAnswer, (void **)&orig_MGCopyAnswer);

    // Filesystem & env hooks
    MSHookFunction((void *)stat, (void *)hook_stat, (void **)&orig_stat);
    MSHookFunction((void *)lstat, (void *)hook_lstat, (void **)&orig_lstat);
    MSHookFunction((void *)access, (void *)hook_access, (void **)&orig_access);
    MSHookFunction((void *)fopen, (void *)hook_fopen, (void **)&orig_fopen);
    MSHookFunction((void *)readlink, (void *)hook_readlink, (void **)&orig_readlink);
    MSHookFunction((void *)statfs, (void *)hook_statfs, (void **)&orig_statfs);
    MSHookFunction((void *)getenv, (void *)hook_getenv, (void **)&orig_getenv);

    dispatch_async(dispatch_get_main_queue(), ^{
        MSHookFunction((void *)fstatat, (void *)hook_fstatat, (void **)&orig_fstatat);
        MSHookFunction((void *)faccessat, (void *)hook_faccessat, (void **)&orig_faccessat);
        MSHookFunction((void *)open, (void *)hook_open, (void **)&orig_open);
        MSHookFunction((void *)opendir, (void *)hook_opendir, (void **)&orig_opendir);
        MSHookFunction((void *)readdir, (void *)hook_readdir, (void **)&orig_readdir);
        MSHookFunction((void *)dlopen, (void *)hook_dlopen, (void **)&orig_dlopen);
        MSHookFunction((void *)dladdr, (void *)hook_dladdr, (void **)&orig_dladdr);
    });

    // Objective-C method_setImplementation hooks (no __TEXT modification)
    Method m;
    Class devCls = objc_getClass("UIDevice");
    if (devCls) {
        if ((m = class_getInstanceMethod(devCls, @selector(identifierForVendor))))
            orig_dev_idfv = (NSUUID *(*)(id, SEL))method_setImplementation(m, (IMP)hook_dev_idfv);
        if ((m = class_getInstanceMethod(devCls, @selector(systemVersion))))
            orig_dev_sysver = (NSString *(*)(id, SEL))method_setImplementation(m, (IMP)hook_dev_sysver);
        if ((m = class_getInstanceMethod(devCls, @selector(name))))
            orig_dev_name = (NSString *(*)(id, SEL))method_setImplementation(m, (IMP)hook_dev_name);
    }

    Class piCls = objc_getClass("NSProcessInfo");
    if (piCls) {
        if ((m = class_getInstanceMethod(piCls, @selector(physicalMemory))))
            orig_pi_physmem = (unsigned long long (*)(id, SEL))method_setImplementation(m, (IMP)hook_pi_physmem);
        if ((m = class_getInstanceMethod(piCls, @selector(systemUptime))))
            orig_pi_uptime = (NSTimeInterval (*)(id, SEL))method_setImplementation(m, (IMP)hook_pi_uptime);
        if ((m = class_getInstanceMethod(piCls, @selector(operatingSystemVersion))))
            orig_pi_osver = (NSOperatingSystemVersion (*)(id, SEL))method_setImplementation(m, (IMP)hook_pi_osver);
        if ((m = class_getInstanceMethod(piCls, @selector(operatingSystemVersionString))))
            orig_pi_osver_str = (NSString *(*)(id, SEL))method_setImplementation(m, (IMP)hook_pi_osver_str);
    }

    Class scrCls = objc_getClass("UIScreen");
    if (scrCls) {
        if ((m = class_getInstanceMethod(scrCls, @selector(bounds))))
            orig_scr_bounds = (CGRect (*)(id, SEL))method_setImplementation(m, (IMP)hook_scr_bounds);
        if ((m = class_getInstanceMethod(scrCls, @selector(nativeBounds))))
            orig_scr_native_bounds = (CGRect (*)(id, SEL))method_setImplementation(m, (IMP)hook_scr_native_bounds);
        if ((m = class_getInstanceMethod(scrCls, @selector(scale))))
            orig_scr_scale = (CGFloat (*)(id, SEL))method_setImplementation(m, (IMP)hook_scr_scale);
        if ((m = class_getInstanceMethod(scrCls, @selector(nativeScale))))
            orig_scr_native_scale = (CGFloat (*)(id, SEL))method_setImplementation(m, (IMP)hook_scr_native_scale);
        if ((m = class_getInstanceMethod(scrCls, @selector(maximumFramesPerSecond))))
            orig_scr_fps = (NSInteger (*)(id, SEL))method_setImplementation(m, (IMP)hook_scr_fps);
    }

    Class fmCls = objc_getClass("NSFileManager");
    if (fmCls) {
        if ((m = class_getInstanceMethod(fmCls, @selector(fileExistsAtPath:))))
            orig_fileExists = (BOOL (*)(id, SEL, NSString *))method_setImplementation(m, (IMP)hook_fileExists);
        if ((m = class_getInstanceMethod(fmCls, @selector(attributesOfFileSystemForPath:error:))))
            orig_fm_fs_attr = (NSDictionary *(*)(id, SEL, NSString *, NSError **))method_setImplementation(m, (IMP)hook_fm_fs_attr);
        if ((m = class_getInstanceMethod(fmCls, @selector(attributesOfItemAtPath:error:))))
            orig_fm_item_attr = (NSDictionary *(*)(id, SEL, NSString *, NSError **))method_setImplementation(m, (IMP)hook_fm_item_attr);
    }

    Class dictCls = objc_getClass("NSDictionary");
    if (dictCls) {
        if ((m = class_getClassMethod(dictCls, @selector(dictionaryWithContentsOfFile:))))
            orig_dict_file = (id (*)(id, SEL, NSString *))method_setImplementation(m, (IMP)hook_dict_file);
    }
    Class dataCls = objc_getClass("NSData");
    if (dataCls) {
        if ((m = class_getClassMethod(dataCls, @selector(dataWithContentsOfFile:))))
            orig_data_file = (id (*)(id, SEL, NSString *))method_setImplementation(m, (IMP)hook_data_file);
        if ((m = class_getClassMethod(dataCls, @selector(dataWithContentsOfFile:options:error:))))
            orig_data_file_opt = (id (*)(id, SEL, NSString *, NSDataReadingOptions, NSError **))method_setImplementation(m, (IMP)hook_data_file_opt);
    }
    Class appCls = objc_getClass("UIApplication");
    if (appCls) {
        if ((m = class_getInstanceMethod(appCls, @selector(canOpenURL:))))
            orig_canOpenURL = (BOOL (*)(id, SEL, NSURL *))method_setImplementation(m, (IMP)hook_canOpenURL);
    }
}
