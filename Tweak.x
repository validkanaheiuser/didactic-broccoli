#import <Foundation/Foundation.h>
#import <substrate.h>
#import <CommonCrypto/CommonDigest.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/fat.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <sys/stat.h>
#import <sys/mount.h>
#import <dirent.h>
#import <unistd.h>
#import <fcntl.h>
#import <sys/mman.h>
#import <string.h>
#import <stdio.h>
#import <stdlib.h>
#import <stdarg.h>
#import <errno.h>
#import <pthread.h>
#import <libkern/OSByteOrder.h>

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

static bool is_tracked_image(const char *nm) {
    if (!nm) return false;
    return (strstr(nm, "/Walmart.app/Walmart") != NULL ||
            strstr(nm, "TMXProfiling.framework/TMXProfiling") != NULL ||
            strstr(nm, "TMXBehavioSec") != NULL ||
            strstr(nm, "FraudForce.framework/FraudForce") != NULL ||
            strstr(nm, "PerimeterX") != NULL);
}

static bool extract_clean_text_from_disk(const char *path, const struct mach_header_64 *ram_mh,
                                         uintptr_t *out_ram_start, size_t *out_size, const uint8_t **out_clean) {
    int fd = open(path, O_RDONLY);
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

    // Find __TEXT.__text vmaddr/size on RAM header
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

    // Find __TEXT.__text fileoff/size on disk header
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
    const void *clean = translate_to_clean_bytes(data, len);
    return orig_CC_SHA1(clean, len, md);
}

static unsigned char *(*orig_CC_SHA256)(const void *, CC_LONG, unsigned char *) = NULL;
static unsigned char *hook_CC_SHA256(const void *data, CC_LONG len, unsigned char *md) {
    const void *clean = translate_to_clean_bytes(data, len);
    return orig_CC_SHA256(clean, len, md);
}

static int (*orig_CC_SHA1_Update)(CC_SHA1_CTX *, const void *, CC_LONG) = NULL;
static int hook_CC_SHA1_Update(CC_SHA1_CTX *c, const void *data, CC_LONG len) {
    const void *clean = translate_to_clean_bytes(data, len);
    return orig_CC_SHA1_Update(c, clean, len);
}

static int (*orig_CC_SHA256_Update)(CC_SHA256_CTX *, const void *, CC_LONG) = NULL;
static int hook_CC_SHA256_Update(CC_SHA256_CTX *c, const void *data, CC_LONG len) {
    const void *clean = translate_to_clean_bytes(data, len);
    return orig_CC_SHA256_Update(c, clean, len);
}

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

static int (*orig_dladdr)(const void *, Dl_info *) = NULL;

static bool is_target_caller_addr(const void *ra) {
    if (!ra) return false;
    Dl_info info;
    memset(&info, 0, sizeof(info));
    int (*fn)(const void *, Dl_info *) = orig_dladdr ? orig_dladdr : dladdr;
    if (!fn(ra, &info) || !info.dli_fname) return false;
    const char *slash = strrchr(info.dli_fname, '/');
    const char *bn = slash ? slash + 1 : info.dli_fname;
    return (strstr(bn, "Walmart") != NULL ||
            strstr(bn, "TMX") != NULL ||
            strstr(bn, "BehavioSec") != NULL ||
            strstr(bn, "FraudForce") != NULL ||
            strstr(bn, "PerimeterX") != NULL ||
            strstr(bn, "wmprobe") != NULL);
}

static bool is_hidden_jb_path(const char *p) {
    if (!p || !*p) return false;
    if (is_roothide_container_root(p)) return false;
    const char *tokens[] = {
        "cydia", "Cydia", "sileo", "Sileo", "zebra", "Zebra", "filza", "Filza",
        "jbroot", "/var/jb", "dopamine", "Dopamine", "ellekit", "Substrate",
        "substrate", "TweakInject", "/bin/bash", "/usr/sbin/sshd", "/etc/apt",
        "/var/lib/apt", "dpkg", "jailbreak", "procursus", "roothide",
        "wmprobe", "wmhook", "wmnetlog", "wmproxyhide", "wmintegrity", "wmnettype",
        "SuperNet", "frida", "SSLKillSwitch"
    };
    for (size_t i = 0; i < sizeof(tokens)/sizeof(tokens[0]); i++) {
        if (strstr(p, tokens[i])) return true;
    }
    return false;
}

static int (*orig_stat)(const char *, struct stat *) = NULL;
static int hook_stat(const char *path, struct stat *st) {
    if (is_target_caller_addr(__builtin_return_address(0)) && is_hidden_jb_path(path)) { errno = ENOENT; return -1; }
    return orig_stat(path, st);
}

static int (*orig_lstat)(const char *, struct stat *) = NULL;
static int hook_lstat(const char *path, struct stat *st) {
    if (is_target_caller_addr(__builtin_return_address(0)) && is_hidden_jb_path(path)) { errno = ENOENT; return -1; }
    return orig_lstat(path, st);
}

static int (*orig_access)(const char *, int) = NULL;
static int hook_access(const char *path, int mode) {
    if (is_target_caller_addr(__builtin_return_address(0)) && is_hidden_jb_path(path)) { errno = ENOENT; return -1; }
    return orig_access(path, mode);
}

static FILE *(*orig_fopen)(const char *, const char *) = NULL;
static FILE *hook_fopen(const char *path, const char *mode) {
    if (is_target_caller_addr(__builtin_return_address(0)) && is_hidden_jb_path(path)) { errno = ENOENT; return NULL; }
    return orig_fopen(path, mode);
}

static BOOL (*orig_fileExists)(id, SEL, NSString *) = NULL;
static BOOL hook_fileExists(id self, SEL _cmd, NSString *path) {
    if (path && is_target_caller_addr(__builtin_return_address(0)) && is_hidden_jb_path(path.UTF8String)) return NO;
    return orig_fileExists(self, _cmd, path);
}

static int (*orig_fstatat)(int, const char *, struct stat *, int) = NULL;
static int hook_fstatat(int fd, const char *path, struct stat *st, int flag) {
    if (is_target_caller_addr(__builtin_return_address(0)) && is_hidden_jb_path(path)) { errno = ENOENT; return -1; }
    return orig_fstatat(fd, path, st, flag);
}

static int (*orig_faccessat)(int, const char *, int, int) = NULL;
static int hook_faccessat(int fd, const char *path, int mode, int flag) {
    if (is_target_caller_addr(__builtin_return_address(0)) && is_hidden_jb_path(path)) { errno = ENOENT; return -1; }
    return orig_faccessat(fd, path, mode, flag);
}

static int (*orig_open)(const char *, int, ...) = NULL;
static int hook_open(const char *path, int oflag, ...) {
    if (is_target_caller_addr(__builtin_return_address(0)) && is_hidden_jb_path(path)) { errno = ENOENT; return -1; }
    if (oflag & O_CREAT) {
        va_list ap;
        va_start(ap, oflag);
        mode_t mode = (mode_t)va_arg(ap, int);
        va_end(ap);
        return orig_open(path, oflag, mode);
    }
    return orig_open(path, oflag);
}

static ssize_t (*orig_readlink)(const char *, char *, size_t) = NULL;
static ssize_t hook_readlink(const char *path, char *buf, size_t bufsiz) {
    if (is_target_caller_addr(__builtin_return_address(0)) && is_hidden_jb_path(path)) { errno = ENOENT; return -1; }
    return orig_readlink(path, buf, bufsiz);
}

static int (*orig_statfs)(const char *, struct statfs *) = NULL;
static int hook_statfs(const char *path, struct statfs *buf) {
    if (is_target_caller_addr(__builtin_return_address(0)) && is_hidden_jb_path(path)) { errno = ENOENT; return -1; }
    return orig_statfs(path, buf);
}

static DIR *(*orig_opendir)(const char *) = NULL;
static DIR *hook_opendir(const char *name) {
    if (is_target_caller_addr(__builtin_return_address(0)) && is_hidden_jb_path(name)) { errno = ENOENT; return NULL; }
    return orig_opendir(name);
}

static struct dirent *(*orig_readdir)(DIR *) = NULL;
static struct dirent *hook_readdir(DIR *dirp) {
    bool chk = is_target_caller_addr(__builtin_return_address(0));
    struct dirent *ent = NULL;
    while ((ent = orig_readdir(dirp)) != NULL) {
        if (chk && is_hidden_jb_path(ent->d_name)) continue;
        break;
    }
    return ent;
}

static int (*orig_readdir_r)(DIR *, struct dirent *, struct dirent **) = NULL;
static int hook_readdir_r(DIR *dirp, struct dirent *entry, struct dirent **result) {
    if (!orig_readdir_r) return EINVAL;
    bool chk = is_target_caller_addr(__builtin_return_address(0));
    int r = 0;
    while ((r = orig_readdir_r(dirp, entry, result)) == 0 && result && *result != NULL) {
        if (chk && is_hidden_jb_path((*result)->d_name)) continue;
        break;
    }
    return r;
}

static void *(*orig_dlopen)(const char *, int) = NULL;
static void *hook_dlopen(const char *path, int mode) {
    if (path && is_target_caller_addr(__builtin_return_address(0)) &&
        (is_hidden_jb_path(path) || strstr(path, "wbCL1FOD") != NULL)) {
        return NULL;
    }
    return orig_dlopen(path, mode);
}

static int hook_dladdr(const void *addr, Dl_info *info) {
    int r = orig_dladdr(addr, info);
    if (r != 0 && info && info->dli_fname &&
        is_target_caller_addr(__builtin_return_address(0)) &&
        is_hidden_jb_path(info->dli_fname)) {
        memset(info, 0, sizeof(*info));
        return 0;
    }
    return r;
}

static char *(*orig_getenv)(const char *) = NULL;
static char *hook_getenv(const char *name) {
    if (!is_target_caller_addr(__builtin_return_address(0))) {
        return orig_getenv(name);
    }
    if (name && (strcmp(name, "DYLD_INSERT_LIBRARIES") == 0 ||
                 strcmp(name, "SIMULATOR_DEVICE_NAME") == 0 ||
                 strcmp(name, "SIMULATOR_UDID") == 0)) {
        return NULL;
    }
    char *v = orig_getenv(name);
    if (v && is_hidden_jb_path(v)) return NULL;
    return v;
}

static void on_dyld_add(const struct mach_header *mh, intptr_t vmaddr_slide) {
    (void)mh;
    (void)vmaddr_slide;
    refresh_clean_regions();
}

%ctor {
    refresh_clean_regions();
    _dyld_register_func_for_add_image(on_dyld_add);

    void *cc = dlopen("/usr/lib/system/libcommonCrypto.dylib", RTLD_NOW);
    void *p1 = cc ? dlsym(cc, "CC_SHA1") : dlsym(RTLD_DEFAULT, "CC_SHA1");
    if (p1) MSHookFunction(p1, (void *)hook_CC_SHA1, (void **)&orig_CC_SHA1);
    void *p2 = cc ? dlsym(cc, "CC_SHA256") : dlsym(RTLD_DEFAULT, "CC_SHA256");
    if (p2) MSHookFunction(p2, (void *)hook_CC_SHA256, (void **)&orig_CC_SHA256);
    void *p3 = cc ? dlsym(cc, "CC_SHA1_Update") : dlsym(RTLD_DEFAULT, "CC_SHA1_Update");
    if (p3) MSHookFunction(p3, (void *)hook_CC_SHA1_Update, (void **)&orig_CC_SHA1_Update);
    void *p4 = cc ? dlsym(cc, "CC_SHA256_Update") : dlsym(RTLD_DEFAULT, "CC_SHA256_Update");
    if (p4) MSHookFunction(p4, (void *)hook_CC_SHA256_Update, (void **)&orig_CC_SHA256_Update);

    MSHookFunction((void *)stat, (void *)hook_stat, (void **)&orig_stat);
    MSHookFunction((void *)lstat, (void *)hook_lstat, (void **)&orig_lstat);
    MSHookFunction((void *)fstatat, (void *)hook_fstatat, (void **)&orig_fstatat);
    MSHookFunction((void *)access, (void *)hook_access, (void **)&orig_access);
    MSHookFunction((void *)faccessat, (void *)hook_faccessat, (void **)&orig_faccessat);
    MSHookFunction((void *)fopen, (void *)hook_fopen, (void **)&orig_fopen);
    MSHookFunction((void *)open, (void *)hook_open, (void **)&orig_open);
    MSHookFunction((void *)readlink, (void *)hook_readlink, (void **)&orig_readlink);
    MSHookFunction((void *)statfs, (void *)hook_statfs, (void **)&orig_statfs);
    MSHookFunction((void *)opendir, (void *)hook_opendir, (void **)&orig_opendir);
    MSHookFunction((void *)readdir, (void *)hook_readdir, (void **)&orig_readdir);
    MSHookFunction((void *)readdir_r, (void *)hook_readdir_r, (void **)&orig_readdir_r);
    MSHookFunction((void *)dlopen, (void *)hook_dlopen, (void **)&orig_dlopen);
    MSHookFunction((void *)dladdr, (void *)hook_dladdr, (void **)&orig_dladdr);
    MSHookFunction((void *)getenv, (void *)hook_getenv, (void **)&orig_getenv);

    Class fmCls = objc_getClass("NSFileManager");
    if (fmCls) {
        Method mf = class_getInstanceMethod(fmCls, @selector(fileExistsAtPath:));
        if (mf) orig_fileExists = (BOOL (*)(id, SEL, NSString *))method_setImplementation(mf, (IMP)hook_fileExists);
    }
}
