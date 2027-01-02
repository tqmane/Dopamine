//
//  Bootstrapper.m
//  Dopamine
//
//  Created by Lars Fröder on 09.01.24.
//

#import "DOBootstrapper.h"
#import "DOBootstrapper+zstd.h"
#import "DOEnvironmentManager.h"
#import "DOUIManager.h"
#import <libjailbreak/info.h>
#import <libjailbreak/util.h>
#import <libjailbreak/jbclient_xpc.h>
#import <libjailbreak/signatures.h>
#import <libjailbreak/trustcache.h>
#import <libjailbreak/codesign.h>
#import <sys/mount.h>
#import <dlfcn.h>
#import <fcntl.h>
#import <unistd.h>
#import <errno.h>
#import <sys/stat.h>
#import <sys/sysctl.h>
#import <signal.h>
#import <pwd.h>
#import <grp.h>
#import <stddef.h>
#import "NSString+Version.h"

#define LIBKRW_DOPAMINE_BUNDLED_VERSION @"2.0.3"
#define LIBROOT_DOPAMINE_BUNDLED_VERSION @"1.0.1"
#define BASEBIN_LINK_BUNDLED_VERSION @"1.0.0"
#define LAUNCHCTL_BUNDLED_VERSION @"1:1.2.0"

static NSDictionary *gBundledPackages = @{
    @"libkrw0-dopamine" : LIBKRW_DOPAMINE_BUNDLED_VERSION,
    @"libroot-dopamine" : LIBROOT_DOPAMINE_BUNDLED_VERSION,
    @"dopamine-basebin-link" : BASEBIN_LINK_BUNDLED_VERSION,
    @"launchctl" : LAUNCHCTL_BUNDLED_VERSION,
};

struct hfs_mount_args {
    char    *fspec;
    uid_t    hfs_uid;        /* uid that owns hfs files (standard HFS only) */
    gid_t    hfs_gid;        /* gid that owns hfs files (standard HFS only) */
    mode_t    hfs_mask;        /* mask to be applied for hfs perms  (standard HFS only) */
    uint32_t hfs_encoding;        /* encoding for this volume (standard HFS only) */
    struct    timezone hfs_timezone;    /* user time zone info (standard HFS only) */
    int        flags;            /* mounting flags, see below */
    int     journal_tbuffer_size;   /* size in bytes of the journal transaction buffer */
    int        journal_flags;          /* flags to pass to journal_open/create */
    int        journal_disable;        /* don't use journaling (potentially dangerous) */
};

NSString *const bootstrapErrorDomain = @"BootstrapErrorDomain";

static NSError *bootstrapErrorWithDescription(NSString *description)
{
    return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising userInfo:@{NSLocalizedDescriptionKey : description}];
}

static int set_sileo_file_permissions(const char *path, mode_t mode)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;

    struct stat st;
    int r = fstat(fd, &st);
    if (r == 0 && (st.st_mode & S_IFMT) != S_IFREG) {
        errno = EINVAL;
        r = -1;
    }
    if (r == 0) r = fchown(fd, 0, 0);
    if (r == 0) r = fchmod(fd, mode);
    if (r == 0) r = fstat(fd, &st);
    if (r == 0 && (st.st_uid != 0 || st.st_gid != 0 || (st.st_mode & 07777) != mode)) {
        errno = EPERM;
        r = -1;
    }
    int savedErrno = errno;
    close(fd);
    errno = savedErrno;
    return r;
}

static int sileo_binary_state(const char *path)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return 0;

    static const off_t offsets[2] = {0x9ea4, 0x170110};
    static const uint32_t stockInstructions[2] = {0x940b7b66, 0x9405e2cb};
    static const uint32_t patchedInstructions[2] = {0x52800000, 0x52800000};

    uint32_t magic = 0;
    struct stat st;
    BOOL valid = fstat(fd, &st) == 0 &&
        (st.st_mode & S_IFMT) == S_IFREG &&
        st.st_size >= 1507608 &&
        pread(fd, &magic, sizeof(magic), 0) == sizeof(magic) &&
        magic == 0xfeedfacf;
    BOOL isStock = valid;
    BOOL isPatched = valid;
    for (int i = 0; valid && i < 2; i++) {
        uint32_t instruction = 0;
        if (pread(fd, &instruction, sizeof(instruction), offsets[i]) != sizeof(instruction)) {
            isStock = NO;
            isPatched = NO;
            break;
        }
        if (instruction != stockInstructions[i]) isStock = NO;
        if (instruction != patchedInstructions[i]) isPatched = NO;
    }
    close(fd);
    if (isPatched) return 2;
    if (isStock) return 1;
    return 0;
}

static void trust_sileo_log(NSString *line)
{
    NSArray<NSString *> *paths = @[
        [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/trust_sileo.txt"],
        JBROOT_PATH(@"/basebin/trust_sileo.txt"),
    ];
    for (NSString *logPath in paths) {
        NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:logPath];
        if (!fh) {
            [[NSFileManager defaultManager] createFileAtPath:logPath contents:nil attributes:nil];
            fh = [NSFileHandle fileHandleForWritingAtPath:logPath];
        }
        if (!fh) continue;
        [fh seekToEndOfFile];
        [fh writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
        [fh closeFile];
    }
}

static NSDictionary *sileo_entitlements_for_path(NSString *path)
{
    NSString *resourceName = nil;
    if ([path hasSuffix:@"/Applications/Sileo.app/Sileo"]) {
        resourceName = @"sileo-entitlements.plist";
    }
    else if ([path hasSuffix:@"/Applications/Sileo.app/giveMeRoot"]) {
        resourceName = @"giveMeRoot-entitlements.plist";
    }
    if (!resourceName) return nil;

    NSString *entitlementsPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:resourceName];
    NSDictionary *entitlements = [NSDictionary dictionaryWithContentsOfFile:entitlementsPath];
    if (![entitlements isKindOfClass:[NSDictionary class]]) {
        trust_sileo_log([NSString stringWithFormat:@"missing entitlements %@ for %@\n", resourceName, path]);
        return nil;
    }
    return entitlements;
}

static NSError *trust_sileo_file(NSString *path, NSString *failureDescription, NSString *invalidDescription)
{
    // zsign re-signs bundled Mach-Os with a CMS blob but leaves both the TeamID
    // and CS_ADHOC unset; TXM kills such binaries with a codesigning failure
    // unless they are in a trustcache that TXM consults. Re-sign the file
    // ad-hoc with SecCodeSigner (the same way the fake dyld is signed), then
    // add the resulting cdhash to the trustcache as well.
    // Sileo.app validates that the main executable's code signing identifier
    // matches CFBundleIdentifier (org.coolstar.SileoStore); without this TXM
    // kills the app with SIGKILL - CODESIGNING when launchd spawns it.
    // zsign also re-signs bundled Mach-Os with the app's entitlements, so pass
    // Sileo's own entitlements explicitly instead of preserving what is on disk.
    NSString *resignIdentifier = nil;
    NSDictionary *entitlements = nil;
    if ([path hasSuffix:@"/Applications/Sileo.app/Sileo"]) {
        resignIdentifier = @"org.coolstar.SileoStore";
        entitlements = sileo_entitlements_for_path(path);
        if (!entitlements) {
            return bootstrapErrorWithDescription(@"Missing bundled Sileo entitlements");
        }
    }
    else if ([path hasSuffix:@"/Applications/Sileo.app/giveMeRoot"]) {
        entitlements = sileo_entitlements_for_path(path);
        if (!entitlements) {
            return bootstrapErrorWithDescription(@"Missing bundled Sileo root helper entitlements");
        }
    }
    int resignResult = resign_file_with_entitlements(path, resignIdentifier, entitlements, YES);
    int csadhocResult = csadhoc_fix_executable(path.fileSystemRepresentation);

    cdhash_t *cdhashes = NULL;
    uint32_t cdhashCount = 0;
    file_collect_untrusted_cdhashes_by_path(path.fileSystemRepresentation, &cdhashes, &cdhashCount);
    if (cdhashCount > 1 || (cdhashCount == 1 && cdhashes == NULL)) {
        trust_sileo_log([NSString stringWithFormat:@"path=%@ resign=%d csadhoc=%d count=%u invalid\n", path, resignResult, csadhocResult, cdhashCount]);
        free(cdhashes);
        return bootstrapErrorWithDescription(invalidDescription);
    }
    int r = 0;
    if (cdhashCount == 1) {
        r = jb_trustcache_add_cdhashes(cdhashes, 1);
    }
    trust_sileo_log([NSString stringWithFormat:@"path=%@ resign=%d csadhoc=%d count=%u r=%d\n", path, resignResult, csadhocResult, cdhashCount, r]);
    free(cdhashes);
    if (r != 0) {
        return bootstrapErrorWithDescription([NSString stringWithFormat:@"%@: %d", failureDescription, r]);
    }
    return nil;
}

typedef struct {
    int (*open_v2)(const char *filename, void **db, int flags, const char *vfs);
    int (*exec)(void *db, const char *sql, int (*callback)(void *, int, char **, char **), void *arg, char **errmsg);
    const char *(*errmsg)(void *db);
    int (*close)(void *db);
    void (*free)(void *ptr);
    int (*total_changes)(void *db);
} wlan_sqlite_funcs;

static BOOL update_wlan_db(NSString *dbPath, NSSet<NSString *> *bundleIDs, wlan_sqlite_funcs *funcs, int busyTimeoutMs, int maxRetries, BOOL *changedOut, NSString **errorOut)
{
    void *db = NULL;
    if (funcs->open_v2(dbPath.fileSystemRepresentation, &db, 6, NULL) == 0 && db != NULL) {
        NSString *pragma = [NSString stringWithFormat:@"PRAGMA busy_timeout=%d;", busyTimeoutMs];
        funcs->exec(db, pragma.UTF8String, NULL, NULL, NULL);
        BOOL ok = YES;
        NSString *lastError = @"CellularUsage.db WLAN permission update failed";
        for (int i = 0; i < maxRetries && ok; i++) {
            ok = YES;
            for (NSString *bundleID in bundleIDs) {
                NSString *escaped = [bundleID stringByReplacingOccurrencesOfString:@"'" withString:@"''"];
                NSString *sql = [NSString stringWithFormat:@"UPDATE bundle_info SET flags=1 WHERE bundle_id='%@' AND flags=48;INSERT INTO bundle_info(bundle_id, flags) SELECT '%@', 1 WHERE NOT EXISTS (SELECT 1 FROM bundle_info WHERE bundle_id='%@');", escaped, escaped, escaped];
                char *sqlError = NULL;
                if (funcs->exec(db, sql.UTF8String, NULL, NULL, &sqlError) != 0) {
                    ok = NO;
                    if (sqlError != NULL) {
                        lastError = [NSString stringWithFormat:@"CellularUsage.db WLAN update failed: %s", sqlError];
                    }
                    if (sqlError != NULL && funcs->free != NULL) funcs->free(sqlError);
                    break;
                }
            }
            if (!ok) usleep(200000);
        }
        funcs->exec(db, "PRAGMA wal_checkpoint(TRUNCATE);", NULL, NULL, NULL);
        if (changedOut != NULL) {
            *changedOut = funcs->total_changes != NULL && funcs->total_changes(db) > 0;
        }
        funcs->close(db);
        if (!ok && errorOut != NULL) *errorOut = lastError;
        return ok;
    } else {
        if (errorOut != NULL) {
            if (db != NULL && funcs->errmsg != NULL) {
                *errorOut = [NSString stringWithFormat:@"Could not open %@: %s", dbPath, funcs->errmsg(db)];
            } else {
                *errorOut = [NSString stringWithFormat:@"Could not open %@: open failed", dbPath];
            }
        }
        if (db != NULL && funcs->close != NULL) funcs->close(db);
        return NO;
    }
}

static void fix_wlan_db_ownership(NSString *path)
{
    struct passwd *pw = getpwnam("_wireless");
    struct group *gr = getgrnam("_wireless");
    if (pw != NULL && gr != NULL) {
        chown(path.fileSystemRepresentation, pw->pw_uid, gr->gr_gid);
    }
    chmod(path.fileSystemRepresentation, 0644);
}

static void restart_network_policy_daemons(void)
{
    static const char *names[3] = {"CommCenter", "CommCenterMobileHelper", "nehelper"};
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0};
    size_t size = 0;
    if (sysctl(mib, 4, NULL, &size, NULL, 0) != 0 || size == 0) return;
    uint8_t *buffer = malloc(size);
    if (buffer == NULL) return;
    if (sysctl(mib, 4, buffer, &size, NULL, 0) == 0) {
        size_t count = size / sizeof(struct kinfo_proc);
        struct kinfo_proc *procs = (struct kinfo_proc *)buffer;
        for (size_t i = 0; i < count; i++) {
            const char *comm = procs[i].kp_proc.p_comm;
            for (int j = 0; j < 3; j++) {
                if (strncmp(comm, names[j], 17) == 0) {
                    kill(procs[i].kp_proc.p_pid, SIGTERM);
                    break;
                }
            }
        }
    }
    free(buffer);
    usleep(500000);
}

@implementation DOBootstrapper

- (instancetype)init
{
    self = [super init];
    if (self) {
        /*NSURLSessionConfiguration *config = [NSURLSessionConfiguration backgroundSessionConfigurationWithIdentifier:@"com.opa334.bootstrapper.background-session"];
        _urlSession = [NSURLSession sessionWithConfiguration:config delegate:self delegateQueue:nil];*/
    }
    return self;
}

- (NSError *)extractTar:(NSString *)tarPath toPath:(NSString *)destinationPath
{
    int r = libarchive_unarchive(tarPath.fileSystemRepresentation, destinationPath.fileSystemRepresentation);
    if (r != 0) {
        return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedExtracting userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"libarchive returned %d", r]}];
    }
    return nil;
}

- (BOOL)deleteSymlinkAtPath:(NSString *)path error:(NSError **)error
{
    NSDictionary<NSFileAttributeKey, id> *attributes = [[NSFileManager defaultManager] attributesOfItemAtPath:path error:error];
    if (!attributes) return YES;
    if (attributes[NSFileType] == NSFileTypeSymbolicLink) {
        return [[NSFileManager defaultManager] removeItemAtPath:path error:error];
    }
    return NO;
}

- (BOOL)fileOrSymlinkExistsAtPath:(NSString *)path
{
    if ([[NSFileManager defaultManager] fileExistsAtPath:path]) return YES;
    
    NSDictionary<NSFileAttributeKey, id> *attributes = [[NSFileManager defaultManager] attributesOfItemAtPath:path error:nil];
    if (attributes) {
        if (attributes[NSFileType] == NSFileTypeSymbolicLink) {
            return YES;
        }
    }
    
    return NO;
}

- (NSError *)createSymlinkAtPath:(NSString *)path toPath:(NSString *)destinationPath createIntermediateDirectories:(BOOL)createIntermediate
{
    NSError *error;
    NSString *parentPath = [path stringByDeletingLastPathComponent];
    if (![[NSFileManager defaultManager] fileExistsAtPath:parentPath]) {
        if (!createIntermediate) return [NSError errorWithDomain:bootstrapErrorDomain code:-1 userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed create %@->%@ symlink: Parent dir does not exists", path, destinationPath]}];
        if (![[NSFileManager defaultManager] createDirectoryAtPath:parentPath withIntermediateDirectories:YES attributes:nil error:&error]) return error;
    }
    
    [[NSFileManager defaultManager] createSymbolicLinkAtPath:path withDestinationPath:destinationPath error:&error];
    return error;
}

- (BOOL)isPrivatePrebootMountedWritable
{
    struct statfs ppStfs;
    statfs([[DOEnvironmentManager sharedManager] privatePrebootPath].fileSystemRepresentation, &ppStfs);
    return !(ppStfs.f_flags & MNT_RDONLY);
}

- (int)remountPrivatePrebootWritable:(BOOL)writable
{
    const char *ppPath = [[DOEnvironmentManager sharedManager] privatePrebootPath].fileSystemRepresentation;

    struct statfs ppStfs;
    int r = statfs(ppPath, &ppStfs);
    if (r != 0) return r;
    
    uint32_t flags = MNT_UPDATE;
    if (!writable) {
        flags |= MNT_RDONLY;
    }
    struct hfs_mount_args mntargs =
    {
        .fspec = ppStfs.f_mntfromname,
        .hfs_mask = 0,
    };
    return mount("apfs", ppPath, flags, &mntargs);
}

- (NSError *)ensurePrivatePrebootIsWritable
{
    if (![self isPrivatePrebootMountedWritable]) {
        int r = [self remountPrivatePrebootWritable:YES];
        if (r != 0) {
            return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedRemount userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Remounting /private/preboot as writable failed with error: %s", strerror(errno)]}];
        }
    }
    return nil;
}

- (void)fixupPathPermissions
{
    // Ensure the following paths are owned by root:wheel and have permissions of 755:
    // /private
    // /private/preboot
    // /private/preboot/UUID
    // /private/preboot/UUID/dopamine-<UUID>
    // /private/preboot/UUID/dopamine-<UUID>/procursus

    NSString *tmpPath = JBROOT_PATH(@"/");
    while (![tmpPath isEqualToString:@"/"]) {
        struct stat s;
        stat(tmpPath.fileSystemRepresentation, &s);
        if (s.st_uid != 0 || s.st_gid != 0) {
            chown(tmpPath.fileSystemRepresentation, 0, 0);
        }
        if ((s.st_mode & S_IRWXU) != 0755) {
            chmod(tmpPath.fileSystemRepresentation, 0755);
        }
        tmpPath = [tmpPath stringByDeletingLastPathComponent];
    }
}

- (void)patchBasebinDaemonPlist:(NSString *)plistPath
{
    NSMutableDictionary *plistDict = [NSMutableDictionary dictionaryWithContentsOfFile:plistPath];
    if (plistDict) {
        bool madeChanges = NO;
        NSMutableArray *programArguments = ((NSArray *)plistDict[@"ProgramArguments"]).mutableCopy;
        for (NSString *argument in [programArguments reverseObjectEnumerator]) {
            if ([argument containsString:@"@JBROOT@"]) {
                programArguments[[programArguments indexOfObject:argument]] = [argument stringByReplacingOccurrencesOfString:@"@JBROOT@" withString:JBROOT_PATH(@"/")];
                madeChanges = YES;
            }
        }
        if (madeChanges) {
            plistDict[@"ProgramArguments"] = programArguments.copy;
            [plistDict writeToFile:plistPath atomically:NO];
        }
    }
}

- (void)patchBasebinDaemonPlists
{
    NSURL *basebinDaemonsURL = [NSURL fileURLWithPath:JBROOT_PATH(@"/basebin/LaunchDaemons")];
    for (NSURL *basebinDaemonURL in [[NSFileManager defaultManager] contentsOfDirectoryAtURL:basebinDaemonsURL includingPropertiesForKeys:nil options:0 error:nil]) {
        [self patchBasebinDaemonPlist:basebinDaemonURL.path];
    }
}

- (NSString *)bootstrapVersion
{
    uint64_t cfver = (((uint64_t)kCFCoreFoundationVersionNumber / 100) * 100);
    if (cfver >= 2000) {
        return @"1900";
    }
    return [NSString stringWithFormat:@"%llu", cfver];
}

- (NSURL *)bootstrapURL
{
    return [NSURL URLWithString:[NSString stringWithFormat:@"https://apt.procurs.us/bootstraps/%@/bootstrap-ssh-iphoneos-arm64.tar.zst", [self bootstrapVersion]]];
}

/*- (void)downloadBootstrapWithCompletion:(void (^)(NSString *path, NSError *error))completion
{
    NSURL *bootstrapURL = [self bootstrapURL];
    if (!bootstrapURL) {
        completion(nil, [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedToGetURL userInfo:@{NSLocalizedDescriptionKey : @"Failed to obtain bootstrap URL"}]);
        return;
    }
    
    _downloadCompletionBlock = ^(NSURL * _Nullable location, NSError * _Nullable error) {
        NSError *ourError;
        if (error) {
            ourError = [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedToDownload userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed to download bootstrap: %@", error.localizedDescription]}];
        }
        completion(location.path, ourError);
    };
    
    _bootstrapDownloadTask = [_urlSession downloadTaskWithURL:bootstrapURL];
    [_bootstrapDownloadTask resume];
}*/

- (void)extractBootstrap:(NSString *)path withCompletion:(void (^)(NSError *))completion
{
    NSString *bootstrapTar = [@"/var/tmp" stringByAppendingPathComponent:@"bootstrap.tar"];
    NSError *decompressionError = [self decompressZstd:path toTar:bootstrapTar];
    if (decompressionError) {
        completion(decompressionError);
        return;
    }
    
    decompressionError = [self extractTar:bootstrapTar toPath:@"/"];
    if (decompressionError) {
        completion(decompressionError);
        return;
    }
    
    [[NSData data] writeToFile:JBROOT_PATH(@"/.installed_dopamine") atomically:YES];
    completion(nil);
}

- (NSError *)updateVarJbSymlink
{
    // Remove /var/jb as it might be wrong
    NSError *error;
    if (![self deleteSymlinkAtPath:@"/var/jb" error:&error]) {
        if ([[NSFileManager defaultManager] fileExistsAtPath:@"/var/jb"]) {
            if (![[NSFileManager defaultManager] removeItemAtPath:@"/var/jb" error:&error]) {
                return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedReplacing userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Removing /var/jb directory failed with error: %@", error]}];
            }
        }
        else {
            return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedReplacing userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Removing /var/jb symlink failed with error: %@", error]}];
        }
    }

    return [self createSymlinkAtPath:@"/var/jb" toPath:JBROOT_PATH(@"/") createIntermediateDirectories:YES];;
}

- (void)prepareBootstrapWithCompletion:(void (^)(NSError *))completion
{
    [[DOUIManager sharedInstance] sendLog:@"Updating BaseBin" debug:NO];

    // Ensure /private/preboot is mounted writable (Not writable by default on iOS <=15)
    NSError *error = [self ensurePrivatePrebootIsWritable];
    if (error) {
        completion(error);
        return;
    }
    
    [self fixupPathPermissions];
    
    // Clean up xinaA15 v1 leftovers if desired
    if (![[NSFileManager defaultManager] fileExistsAtPath:@"/var/.keep_symlinks"]) {
        NSArray *xinaLeftoverSymlinks = @[
            @"/var/alternatives",
            @"/var/ap",
            @"/var/apt",
            @"/var/bin",
            @"/var/bzip2",
            @"/var/cache",
            @"/var/dpkg",
            @"/var/etc",
            @"/var/gzip",
            @"/var/lib",
            @"/var/Lib",
            @"/var/libexec",
            @"/var/Library",
            @"/var/LIY",
            @"/var/Liy",
            @"/var/local",
            @"/var/newuser",
            @"/var/profile",
            @"/var/sbin",
            @"/var/suid_profile",
            @"/var/sh",
            @"/var/sy",
            @"/var/share",
            @"/var/ssh",
            @"/var/sudo_logsrvd.conf",
            @"/var/suid_profile",
            @"/var/sy",
            @"/var/usr",
            @"/var/zlogin",
            @"/var/zlogout",
            @"/var/zprofile",
            @"/var/zshenv",
            @"/var/zshrc",
            @"/var/log/dpkg",
            @"/var/log/apt",
        ];
        NSArray *xinaLeftoverFiles = @[
            @"/var/lib",
            @"/var/master.passwd"
        ];
        
        for (NSString *xinaLeftoverSymlink in xinaLeftoverSymlinks) {
            [self deleteSymlinkAtPath:xinaLeftoverSymlink error:nil];
        }
        
        for (NSString *xinaLeftoverFile in xinaLeftoverFiles) {
            if ([[NSFileManager defaultManager] fileExistsAtPath:xinaLeftoverFile]) {
                [[NSFileManager defaultManager] removeItemAtPath:xinaLeftoverFile error:nil];
            }
        }
    }
    
    NSString *basebinPath = JBROOT_PATH(@"/basebin");
    NSString *installedPath = JBROOT_PATH(@"/.installed_dopamine");
    error = [self updateVarJbSymlink];
    if (error) {
        completion(error);
        return;
    }
    
    if ([[NSFileManager defaultManager] fileExistsAtPath:basebinPath]) {
        if (![[NSFileManager defaultManager] removeItemAtPath:basebinPath error:&error]) {
            BOOL recovered = NO;

            NSString *corruptedFilePath = JBROOT_PATH(@"/basebin/gen/dyld.old");
            if ([[NSFileManager defaultManager] fileExistsAtPath:corruptedFilePath]) {
                if (![[NSFileManager defaultManager] removeItemAtPath:corruptedFilePath error:nil]) {
                    // Try to recover from file system corruption
                    // In Dopamine 3.0 - 3.0.6 there was an OOB kwritebuf in jbupdate that could cause a panic
                    // This would sometimes leave /var/jb/basebin/gen/dyld.old behind in a corrupted state
                    // We cannot delete this file unfortunately, but we can move it

                    NSString *activePrebootPath = [[DOEnvironmentManager sharedManager] activePrebootPath];

                    NSString *characterSet = @"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
                    NSUInteger stringLen = 6;
                    NSMutableString *randomString = [NSMutableString stringWithCapacity:stringLen];
                    for (NSUInteger i = 0; i < stringLen; i++) {
                        NSUInteger randomIndex = arc4random_uniform((uint32_t)[characterSet length]);
                        unichar randomCharacter = [characterSet characterAtIndex:randomIndex];
                        [randomString appendFormat:@"%C", randomCharacter];
                    }

                    NSString *orphanedName = [NSString stringWithFormat:@"orphaned-%@", randomString];
                    NSString *orphanedPath = [activePrebootPath stringByAppendingPathComponent:orphanedName];
                    [[NSFileManager defaultManager] moveItemAtPath:corruptedFilePath toPath:orphanedPath error:nil];

                    if ([[NSFileManager defaultManager] removeItemAtPath:basebinPath error:&error]) {
                        // If now that the file is moved, we can remove the basebin dir, consider the issue solved
                        recovered = YES;
                        error = nil;
                    }
                }
            }

            if (!recovered) {
                completion([NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedExtracting userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed deleting existing basebin file with error: %@", error.localizedDescription]}]);
                return;
            }
        }
    }
    error = [self extractTar:[[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"basebin.tar"] toPath:JBROOT_PATH(@"/")];
    if (error) {
        completion(error);
        return;
    }
    [self patchBasebinDaemonPlists];
    
    void (^bootstrapFinishedCompletion)(NSError *) = ^(NSError *error){
        if (error) {
            completion(error);
            return;
        }
        
        NSString *defaultSources = @"Types: deb\n"
            @"URIs: https://repo.chariz.com/\n"
            @"Suites: ./\n"
            @"Components:\n"
            @"\n"
            @"Types: deb\n"
            @"URIs: https://havoc.app/\n"
            @"Suites: ./\n"
            @"Components:\n"
            @"\n"
            @"Types: deb\n"
            @"URIs: http://apt.thebigboss.org/repofiles/cydia/\n"
            @"Suites: stable\n"
            @"Components: main\n"
            @"\n"
            @"Types: deb\n"
            @"URIs: https://ellekit.space/\n"
            @"Suites: ./\n"
            @"Components:\n";
        [defaultSources writeToFile:JBROOT_PATH(@"/etc/apt/sources.list.d/default.sources") atomically:NO encoding:NSUTF8StringEncoding error:nil];
        
        NSString *mobilePreferencesPath = JBROOT_PATH(@"/var/mobile/Library/Preferences");
        if (![[NSFileManager defaultManager] fileExistsAtPath:mobilePreferencesPath]) {
            NSDictionary<NSFileAttributeKey, id> *attributes = @{
                NSFilePosixPermissions : @0755,
                NSFileOwnerAccountID : @501,
                NSFileGroupOwnerAccountID : @501,
            };
            [[NSFileManager defaultManager] createDirectoryAtPath:mobilePreferencesPath withIntermediateDirectories:YES attributes:attributes error:nil];
        }
        
        JBFixMobilePermissions();

        completion(nil);
    };
    
    
    BOOL bootstrapLayoutValid = [[NSFileManager defaultManager] fileExistsAtPath:JBROOT_PATH(@"/usr/bin/dpkg")] &&
        ![[NSFileManager defaultManager] fileExistsAtPath:JBROOT_PATH(@"/.jbroot")] &&
        ![[NSFileManager defaultManager] fileExistsAtPath:JBROOT_PATH(@"/var/jb")];
    BOOL needsBootstrap = ![[NSFileManager defaultManager] fileExistsAtPath:installedPath] || !bootstrapLayoutValid;
    if (needsBootstrap) {
        // First, wipe any existing content that's not basebin
        for (NSURL *subItemURL in [[NSFileManager defaultManager] contentsOfDirectoryAtURL:[NSURL fileURLWithPath:JBROOT_PATH(@"/")] includingPropertiesForKeys:nil options:0 error:nil]) {
            if (![subItemURL.lastPathComponent isEqualToString:@"basebin"]) {
                [[NSFileManager defaultManager] removeItemAtURL:subItemURL error:nil];
            }
        }
        
        /*void (^bootstrapDownloadCompletion)(NSString *, NSError *) = ^(NSString *path, NSError *error) {
            if (error) {
                completion(error);
                return;
            }
            [self extractBootstrap:path withCompletion:bootstrapFinishedCompletion];
        };*/
        
        [[DOUIManager sharedInstance] sendLog:@"Extracting Bootstrap" debug:NO];

        NSString *bootstrapZstdPath = [NSString stringWithFormat:@"%@/bootstrap_%@.tar.zst", [NSBundle mainBundle].bundlePath, [self bootstrapVersion]];
        [self extractBootstrap:bootstrapZstdPath withCompletion:bootstrapFinishedCompletion];

        /*NSString *documentsCandidate = @"/var/mobile/Documents/bootstrap.tar.zstd";
        NSString *bundleCandidate = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"bootstrap.tar.zstd"];
        // Check if the user provided a bootstrap
        if ([[NSFileManager defaultManager] fileExistsAtPath:documentsCandidate]) {
            bootstrapDownloadCompletion(documentsCandidate, nil);
        }
        else if ([[NSFileManager defaultManager] fileExistsAtPath:bundleCandidate]) {
            bootstrapDownloadCompletion(bundleCandidate, nil);
        }
        else {
            [[DOUIManager sharedInstance] sendLog:@"Downloading Bootstrap" debug:NO];
            [self downloadBootstrapWithCompletion:bootstrapDownloadCompletion];
        }*/
    }
    else {
        bootstrapFinishedCompletion(nil);
    }
}

- (int)installPackage:(NSString *)packagePath
{
    if (getuid() == 0) {
        return exec_cmd_trusted(JBROOT_PATH("/usr/bin/dpkg"), "-i", packagePath.fileSystemRepresentation, NULL);
    }
    else {
        // idk why but waitpid sometimes fails and this returns -1, so we just ignore the return value
        exec_cmd(JBROOT_PATH("/basebin/jbctl"), "internal", "install_pkg", packagePath.fileSystemRepresentation, NULL);
        return 0;
    }
}

- (int)uninstallPackageWithIdentifier:(NSString *)identifier
{
    return exec_cmd_trusted(JBROOT_PATH("/usr/bin/dpkg"), "-r", identifier.UTF8String, NULL);
}

- (NSString *)installedVersionForPackageWithIdentifier:(NSString *)identifier
{
    NSString *dpkgStatus = [NSString stringWithContentsOfFile:JBROOT_PATH(@"/var/lib/dpkg/status") encoding:NSUTF8StringEncoding error:nil];
    NSString *packageStartLine = [NSString stringWithFormat:@"Package: %@", identifier];
    
    NSArray *packageInfos = [dpkgStatus componentsSeparatedByString:@"\n\n"];
    for (NSString *packageInfo in packageInfos) {
        if ([packageInfo hasPrefix:packageStartLine]) {
            __block NSString *version = nil;
            [packageInfo enumerateLinesUsingBlock:^(NSString * _Nonnull line, BOOL * _Nonnull stop) {
                if ([line hasPrefix:@"Version: "]) {
                    version = [line substringFromIndex:9];
                }
            }];
            return version;
        }
    }
    return nil;
}

- (NSError *)grantNetworkPermissionToJailbreakApps
{
    NSString *dbPath = @"/var/wireless/Library/Databases/CellularUsage.db";
    NSFileManager *fileManager = [NSFileManager defaultManager];
    if (![fileManager fileExistsAtPath:dbPath]) return nil;

    NSMutableSet<NSString *> *bundleIDs = [NSMutableSet setWithObject:@"org.coolstar.SileoStore"];
    NSString *applicationsPath = JBROOT_PATH(@"/Applications");
    NSArray *applications = [fileManager contentsOfDirectoryAtPath:applicationsPath error:nil];
    for (NSString *applicationName in applications) {
        if (![applicationName hasSuffix:@".app"]) continue;
        NSString *infoPath = [applicationsPath stringByAppendingPathComponent:applicationName];
        infoPath = [infoPath stringByAppendingPathComponent:@"Info.plist"];
        NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:infoPath];
        id bundleID = info[@"CFBundleIdentifier"];
        if ([bundleID isKindOfClass:[NSString class]] && [bundleID length] != 0) {
            [bundleIDs addObject:bundleID];
        }
    }

    void *sqliteHandle = dlopen("/usr/lib/libsqlite3.dylib", RTLD_LAZY);
    if (sqliteHandle == NULL) {
        return bootstrapErrorWithDescription(@"libsqlite3 unavailable for WLAN permission grant");
    }
    wlan_sqlite_funcs funcs = {0};
    funcs.open_v2 = dlsym(sqliteHandle, "sqlite3_open_v2");
    funcs.exec = dlsym(sqliteHandle, "sqlite3_exec");
    funcs.errmsg = dlsym(sqliteHandle, "sqlite3_errmsg");
    funcs.close = dlsym(sqliteHandle, "sqlite3_close");
    funcs.free = dlsym(sqliteHandle, "sqlite3_free");
    funcs.total_changes = dlsym(sqliteHandle, "sqlite3_total_changes");
    if (!funcs.open_v2 || !funcs.exec || !funcs.close) {
        dlclose(sqliteHandle);
        return bootstrapErrorWithDescription(@"libsqlite3 unavailable for WLAN permission grant");
    }

    BOOL updated = NO;
    BOOL changed = NO;
    BOOL replaced = NO;
    NSString *errorDescription = nil;
    updated = update_wlan_db(dbPath, bundleIDs, &funcs, 3000, 2, &changed, &errorDescription);
    if (!updated) {
        NSString *tempPath = [dbPath stringByAppendingString:@".dopamine-tmp"];
        [fileManager removeItemAtPath:tempPath error:nil];
        NSError *copyError = nil;
        if ([fileManager copyItemAtPath:dbPath toPath:tempPath error:&copyError]) {
            BOOL tempChanged = NO;
            BOOL tempUpdated = update_wlan_db(tempPath, bundleIDs, &funcs, 5000, 2, &tempChanged, &errorDescription);
            if (tempUpdated) {
                fix_wlan_db_ownership(tempPath);
                if (rename(tempPath.fileSystemRepresentation, dbPath.fileSystemRepresentation) == 0) {
                    updated = YES;
                    changed = YES;
                    replaced = YES;
                } else {
                    errorDescription = [NSString stringWithFormat:@"Could not replace CellularUsage.db: %s", strerror(errno)];
                }
            }
        } else {
            errorDescription = [NSString stringWithFormat:@"Could not copy CellularUsage.db: %@", copyError.localizedDescription];
        }
        [fileManager removeItemAtPath:tempPath error:nil];
    }
    dlclose(sqliteHandle);

    if (!updated) {
        return bootstrapErrorWithDescription(errorDescription ?: @"CellularUsage.db WLAN permission update failed");
    }

    fix_wlan_db_ownership(dbPath);
    struct passwd *pw = getpwnam("_wireless");
    struct group *gr = getgrnam("_wireless");
    static const char *suffixes[3] = {"-wal", "-shm", "-journal"};
    for (int i = 0; i < 3; i++) {
        NSString *sidecarPath = [dbPath stringByAppendingString:[NSString stringWithUTF8String:suffixes[i]]];
        if (changed) {
            unlink(sidecarPath.fileSystemRepresentation);
        } else if (pw != NULL && gr != NULL) {
            chown(sidecarPath.fileSystemRepresentation, pw->pw_uid, gr->gr_gid);
        }
    }
    (void)replaced;
    if (changed) restart_network_policy_daemons();
    return nil;
}

- (NSError *)repairSileoRootHelper
{
    NSString *installedVersion = [self installedVersionForPackageWithIdentifier:@"org.coolstar.sileo"];
    trust_sileo_log([NSString stringWithFormat:@"roothelper version=%@\n", installedVersion]);
    if (![installedVersion isEqualToString:@"2.5.1"]) return nil;

    NSString *helperPath = JBROOT_PATH(@"/Applications/Sileo.app/giveMeRoot");
    NSFileManager *fileManager = [NSFileManager defaultManager];
    if (![fileManager fileExistsAtPath:helperPath]) return nil;

    NSString *fixedPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"giveMeRoot-sileo-fixed.bin"];
    if (![fileManager contentsEqualAtPath:helperPath andPath:fixedPath]) {
        NSString *tempPath = [helperPath stringByAppendingFormat:@".dopamine-%d", getpid()];
        [fileManager removeItemAtPath:tempPath error:nil];
        NSError *copyError = nil;
        if (![fileManager copyItemAtPath:fixedPath toPath:tempPath error:&copyError]) {
            [fileManager removeItemAtPath:tempPath error:nil];
            return copyError;
        }
        if (set_sileo_file_permissions(tempPath.fileSystemRepresentation, 04755) != 0) {
            int savedErrno = errno;
            [fileManager removeItemAtPath:tempPath error:nil];
            return [NSError errorWithDomain:NSPOSIXErrorDomain code:savedErrno userInfo:@{NSLocalizedDescriptionKey : @"Failed preparing Sileo root helper permissions"}];
        }
        if (rename(tempPath.fileSystemRepresentation, helperPath.fileSystemRepresentation) != 0) {
            int savedErrno = errno;
            [fileManager removeItemAtPath:tempPath error:nil];
            return bootstrapErrorWithDescription([NSString stringWithFormat:@"Failed replacing Sileo root helper: %s", strerror(savedErrno)]);
        }
    }

    if (set_sileo_file_permissions(helperPath.fileSystemRepresentation, 04755) != 0) {
        int savedErrno = errno;
        return [NSError errorWithDomain:NSPOSIXErrorDomain code:savedErrno userInfo:@{NSLocalizedDescriptionKey : @"Failed setting Sileo root helper permissions"}];
    }

    NSError *trustError = trust_sileo_file(helperPath, @"Failed trusting Sileo root helper", @"Invalid Sileo root helper signature");
    // Re-signing can replace the file and drop the setuid bit; restore it.
    if (set_sileo_file_permissions(helperPath.fileSystemRepresentation, 04755) != 0) {
        int savedErrno = errno;
        return [NSError errorWithDomain:NSPOSIXErrorDomain code:savedErrno userInfo:@{NSLocalizedDescriptionKey : @"Failed restoring Sileo root helper permissions"}];
    }
    return trustError;
}

- (NSError *)repairSileoExecutable
{
    NSString *installedVersion = [self installedVersionForPackageWithIdentifier:@"org.coolstar.sileo"];
    trust_sileo_log([NSString stringWithFormat:@"exec version=%@\n", installedVersion]);
    if (![installedVersion isEqualToString:@"2.5.1"]) return nil;

    NSString *executablePath = JBROOT_PATH(@"/Applications/Sileo.app/Sileo");
    NSFileManager *fileManager = [NSFileManager defaultManager];
    if (![fileManager fileExistsAtPath:executablePath]) {
        trust_sileo_log(@"exec missing\n");
        return nil;
    }

    NSString *fixedPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"sileo-persona-fixed.bin"];
    int binaryState = sileo_binary_state(executablePath.fileSystemRepresentation);
    trust_sileo_log([NSString stringWithFormat:@"exec state=%d\n", binaryState]);
    if (binaryState == 0) {
        [[DOUIManager sharedInstance] sendLog:@"Skipping unsupported Sileo executable (not Sileo 2.5.1 arm64?)" debug:NO];
        return nil;
    }

    if (![fileManager contentsEqualAtPath:executablePath andPath:fixedPath]) {
        if (sileo_binary_state(fixedPath.fileSystemRepresentation) != 2) {
            return bootstrapErrorWithDescription(@"Invalid bundled Sileo executable");
        }
        NSString *tempPath = [executablePath stringByAppendingFormat:@".dopamine-%d", getpid()];
        [fileManager removeItemAtPath:tempPath error:nil];
        NSError *copyError = nil;
        if (![fileManager copyItemAtPath:fixedPath toPath:tempPath error:&copyError]) {
            [fileManager removeItemAtPath:tempPath error:nil];
            return copyError;
        }
        if (set_sileo_file_permissions(tempPath.fileSystemRepresentation, 0755) != 0) {
            int savedErrno = errno;
            [fileManager removeItemAtPath:tempPath error:nil];
            return [NSError errorWithDomain:NSPOSIXErrorDomain code:savedErrno userInfo:@{NSLocalizedDescriptionKey : @"Failed preparing Sileo executable permissions"}];
        }
        if (rename(tempPath.fileSystemRepresentation, executablePath.fileSystemRepresentation) != 0) {
            int savedErrno = errno;
            [fileManager removeItemAtPath:tempPath error:nil];
            return bootstrapErrorWithDescription([NSString stringWithFormat:@"Failed replacing Sileo executable: %s", strerror(savedErrno)]);
        }
        [[DOUIManager sharedInstance] sendLog:@"Sileo network permission repaired" debug:YES];
    }

    if (set_sileo_file_permissions(executablePath.fileSystemRepresentation, 0755) != 0) {
        int savedErrno = errno;
        return [NSError errorWithDomain:NSPOSIXErrorDomain code:savedErrno userInfo:@{NSLocalizedDescriptionKey : @"Failed setting Sileo executable permissions"}];
    }

    NSError *trustError = trust_sileo_file(executablePath, @"Failed trusting Sileo executable", @"Invalid Sileo executable signature");
    // Re-signing can replace the file and drop its permissions; restore them.
    if (set_sileo_file_permissions(executablePath.fileSystemRepresentation, 0755) != 0) {
        int savedErrno = errno;
        return [NSError errorWithDomain:NSPOSIXErrorDomain code:savedErrno userInfo:@{NSLocalizedDescriptionKey : @"Failed restoring Sileo executable permissions"}];
    }
    return trustError;
}

- (NSError *)prepareSileoPackageLists
{
    NSFileManager *fileManager = [NSFileManager defaultManager];
    NSString *directoryPath = JBROOT_PATH(@"/var/lib/apt/sileolists");
    NSDictionary *ownershipAttributes = @{
        NSFileOwnerAccountID : @501,
        NSFileGroupOwnerAccountID : @501,
    };
    NSDictionary *directoryAttributes = @{
        NSFileOwnerAccountID : @501,
        NSFileGroupOwnerAccountID : @501,
        NSFilePosixPermissions : @0755,
    };
    NSError *error = nil;
    if (![fileManager createDirectoryAtPath:directoryPath withIntermediateDirectories:YES attributes:ownershipAttributes error:&error] ||
        ![fileManager setAttributes:directoryAttributes ofItemAtPath:directoryPath error:&error]) {
        return bootstrapErrorWithDescription([NSString stringWithFormat:@"Failed preparing Sileo package lists: %@", error.localizedDescription]);
    }
    NSArray *contents = [fileManager contentsOfDirectoryAtPath:directoryPath error:&error];
    if (!contents) {
        return bootstrapErrorWithDescription([NSString stringWithFormat:@"Failed preparing Sileo package lists: %@", error.localizedDescription]);
    }
    for (NSString *name in contents) {
        NSString *itemPath = [directoryPath stringByAppendingPathComponent:name];
        NSDictionary *attributes = [fileManager attributesOfItemAtPath:itemPath error:&error];
        if (!attributes) {
            return bootstrapErrorWithDescription([NSString stringWithFormat:@"Failed preparing Sileo package lists: %@", error.localizedDescription]);
        }
        if ([attributes[NSFileType] isEqualToString:NSFileTypeRegular]) {
            if (![fileManager setAttributes:ownershipAttributes ofItemAtPath:itemPath error:&error]) {
                return bootstrapErrorWithDescription([NSString stringWithFormat:@"Failed preparing Sileo package lists: %@", error.localizedDescription]);
            }
        }
    }
    return nil;
}

- (NSError *)installPackageManagers
{
    NSArray *enabledPackageManagers = [[DOUIManager sharedInstance] enabledPackageManagers];
    for (NSDictionary *packageManagerDict in enabledPackageManagers) {
        NSString *path = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:packageManagerDict[@"Package"]];
        NSString *name = packageManagerDict[@"Display Name"];
        int r = [self installPackage:path];
        if (r != 0) {
            return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed to install %@: %d\n", name, r]}];
        }
    }
    NSError *repairError = [self repairSileoRootHelper];
    if (repairError) return repairError;
    repairError = [self repairSileoExecutable];
    if (repairError) return repairError;
    NSError *wlanError = [self grantNetworkPermissionToJailbreakApps];
    if (wlanError) {
        NSLog(@"WLAN permission grant failed: %@", wlanError);
    }
    return [self prepareSileoPackageLists];
}

- (BOOL)shouldInstallPackage:(NSString *)identifier
{
    NSString *bundledVersion = gBundledPackages[identifier];
    if (!bundledVersion) return NO;
    
    NSString *installedVersion = [self installedVersionForPackageWithIdentifier:identifier];
    if (!installedVersion) return YES;
    
    return [installedVersion numericalVersionRepresentation] < [bundledVersion numericalVersionRepresentation];
}

- (NSError *)finalizeBootstrap
{
    // Initial setup on first jailbreak
    if ([[NSFileManager defaultManager] fileExistsAtPath:JBROOT_PATH(@"/prep_bootstrap.sh")]) {
        [[DOUIManager sharedInstance] sendLog:@"Finalizing Bootstrap" debug:NO];
        int r = exec_cmd_trusted(JBROOT_PATH("/bin/sh"), JBROOT_PATH("/prep_bootstrap.sh"), NULL);
        if (r != 0) {
            return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"prep_bootstrap.sh returned %d\n", r]}];
        }
        
        NSError *error = [self installPackageManagers];
        if (error) return error;
    }

    NSError *repairError = [self repairSileoRootHelper];
    if (repairError) return repairError;
    repairError = [self repairSileoExecutable];
    if (repairError) return repairError;

    if (![self installedVersionForPackageWithIdentifier:@"dhinakg-keyring"]) {
        NSString *keyringPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"dhinakg-keyring.deb"];
        int r = [self installPackage:keyringPath];
        if (r != 0) {
            return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed to install ElleKit keyring: %d", r]}];
        }
    }

    repairError = [self prepareSileoPackageLists];
    if (repairError) return repairError;

    BOOL shouldInstallLibroot = [self shouldInstallPackage:@"libroot-dopamine"];
    BOOL shouldInstallLibkrw = [self shouldInstallPackage:@"libkrw0-dopamine"];
    BOOL shouldInstallBasebinLink = [self shouldInstallPackage:@"dopamine-basebin-link"];
    BOOL shouldInstallLaunchctl = NO;
    if (__builtin_available(iOS 19.0, *)) {
        shouldInstallLaunchctl = [self shouldInstallPackage:@"launchctl"];
    }
    
    if (shouldInstallLibroot || shouldInstallLibkrw || shouldInstallBasebinLink || shouldInstallLaunchctl) {
        [[DOUIManager sharedInstance] sendLog:@"Updating Bundled Packages" debug:NO];

        if (shouldInstallLaunchctl) {
            NSString *launchctlPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"launchctl_1_1.2.0_iphoneos-arm64.deb"];
            int r = [self installPackage:launchctlPath];
            if (r != 0) return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed to install launchctl: %d\n", r]}];
        }

        if (shouldInstallLibroot) {
            NSString *librootPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"libroot.deb"];
            int r = [self installPackage:librootPath];
            if (r != 0) return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed to install libroot: %d\n", r]}];
        }
        
        if (shouldInstallLibkrw) {
            NSString *libkrwPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"libkrw-dopamine.deb"];
            int r = [self installPackage:libkrwPath];
            if (r != 0) return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed to install the libkrw plugin: %d\n", r]}];
        }
        
        if (shouldInstallBasebinLink) {
            // Clean symlinks from earlier Dopamine versions
            if ([self fileOrSymlinkExistsAtPath:JBROOT_PATH(@"/usr/bin/opainject")]) {
                [[NSFileManager defaultManager] removeItemAtPath:JBROOT_PATH(@"/usr/bin/opainject") error:nil];
            }
            if ([self fileOrSymlinkExistsAtPath:JBROOT_PATH(@"/usr/bin/jbctl")]) {
                [[NSFileManager defaultManager] removeItemAtPath:JBROOT_PATH(@"/usr/bin/jbctl") error:nil];
            }
            if ([self fileOrSymlinkExistsAtPath:JBROOT_PATH(@"/usr/lib/libjailbreak.dylib")]) {
                [[NSFileManager defaultManager] removeItemAtPath:JBROOT_PATH(@"/usr/lib/libjailbreak.dylib") error:nil];
            }
            if ([self fileOrSymlinkExistsAtPath:JBROOT_PATH(@"/usr/bin/libjailbreak.dylib")]) {
                // Yes this exists >.< was a typo
                [[NSFileManager defaultManager] removeItemAtPath:JBROOT_PATH(@"/usr/bin/libjailbreak.dylib") error:nil];
            }
            
            NSString *basebinLinkPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"basebin-link.deb"];
            int r = [self installPackage:basebinLinkPath];
            if (r != 0) return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed to install basebin link: %d\n", r]}];
        }
    }

    NSError *wlanError = [self grantNetworkPermissionToJailbreakApps];
    if (wlanError) {
        NSLog(@"WLAN permission grant failed: %@", wlanError);
        [[DOUIManager sharedInstance] sendLog:@"WLAN permission grant failed" debug:YES];
    }

    return nil;
}

- (NSError *)deleteBootstrap
{
    NSError *error = [self ensurePrivatePrebootIsWritable];
    if (error) return error;
    NSString *path = [[NSString stringWithUTF8String:gSystemInfo.jailbreakInfo.rootPath] stringByDeletingLastPathComponent];
    [[NSFileManager defaultManager] removeItemAtPath:path error:&error];
    if (error) return error;
    [[NSFileManager defaultManager] removeItemAtPath:@"/var/jb" error:nil];
    return error;
}

- (void)URLSession:(NSURLSession *)session downloadTask:(NSURLSessionDownloadTask *)downloadTask didWriteData:(int64_t)bytesWritten totalBytesWritten:(int64_t)totalBytesWritten totalBytesExpectedToWrite:(int64_t)totalBytesExpectedToWrite
{
    if (downloadTask == _bootstrapDownloadTask) {
        NSString *sizeString = [NSByteCountFormatter stringFromByteCount:totalBytesWritten countStyle:NSByteCountFormatterCountStyleFile];
        NSString *writtenBytesString = [NSByteCountFormatter stringFromByteCount:totalBytesExpectedToWrite countStyle:NSByteCountFormatterCountStyleFile];
        
        [[DOUIManager sharedInstance] sendLog:[NSString stringWithFormat:@"Downloading Bootstrap (%@/%@)", sizeString, writtenBytesString] debug:NO update:YES];
    }
}

- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didCompleteWithError:(NSError *)error
{
    _downloadCompletionBlock(nil, error);
}

- (void)URLSession:(nonnull NSURLSession *)session downloadTask:(nonnull NSURLSessionDownloadTask *)downloadTask didFinishDownloadingToURL:(nonnull NSURL *)location
{
    _downloadCompletionBlock(location, nil);
}

@end
