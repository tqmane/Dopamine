#import <Foundation/Foundation.h>
#import <libjailbreak/util.h>
#import <libroot.h>
#import <libproc.h>
#import <xpc/xpc.h>
#include <string.h>

static BOOL path_has_prefix(const char *path, const char *prefix)
{
	return path && prefix && strncmp(path, prefix, strlen(prefix)) == 0;
}

static BOOL registrationHelperPath(const char *path)
{
	return path_has_prefix(path, "/private/preboot/") ||
		path_has_prefix(path, "/private/var/containers/Bundle/Application/") ||
		path_has_prefix(path, "/var/containers/Bundle/Application/");
}

static BOOL uicacheProcessForAuditToken(audit_token_t *token)
{
	if (!token) return NO;
	char path[PATH_MAX];
	if (proc_pidpath_audittoken(token, path, sizeof(path)) < 1) return NO;
	return registrationHelperPath(path);
}

static id (*orig_LSCopyEntitlementValueForAuditToken)(audit_token_t *token, CFStringRef entitlement);
static id (*orig_LSCopyEntitlementValueForXPCConnection)(xpc_connection_t connection, CFStringRef entitlement);

extern void xpc_connection_get_audit_token(xpc_connection_t connection, audit_token_t *token);

static id hook_LSCopyEntitlementValueForAuditToken(audit_token_t *token, CFStringRef entitlement)
{
	id origValue = orig_LSCopyEntitlementValueForAuditToken(token, entitlement);
	if (!entitlement || origValue ||
		CFStringCompare(entitlement, CFSTR("com.apple.private.coreservices.can-register-install-results"), 0) != kCFCompareEqualTo ||
		!uicacheProcessForAuditToken(token)) {
		return origValue;
	}
	return (id)xpc_bool_create(true);
}

static id hook_LSCopyEntitlementValueForXPCConnection(xpc_connection_t connection, CFStringRef entitlement)
{
	id origValue = orig_LSCopyEntitlementValueForXPCConnection(connection, entitlement);
	if (!entitlement || !connection || origValue ||
		CFStringCompare(entitlement, CFSTR("com.apple.private.coreservices.can-register-install-results"), 0) != kCFCompareEqualTo) {
		return origValue;
	}
	audit_token_t token;
	xpc_connection_get_audit_token(connection, &token);
	if (!uicacheProcessForAuditToken(&token)) return origValue;
	return (id)xpc_bool_create(true);
}

%hookf(NSURL *, _LSGetInboxURLForBundleIdentifier, NSString *bundleIdentifier)
{
	NSURL *origURL = %orig;
	if (![bundleIdentifier hasPrefix:@"com.apple"] && [origURL.path hasPrefix:@"/var/mobile/Library/Application Support/Containers/"]) {
		return [NSURL fileURLWithPath:JBROOT_PATH_NSSTRING(origURL.path)];
	}
	return origURL;
}

%hookf(int, _LSServer_RebuildApplicationDatabases)
{
	int r = %orig;

	dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
		// Ensure jailbreak apps are readded to icon cache after the system reloads it
		// A bit hacky, but works
		const char *uicachePath = JBROOT_PATH_CSTRING("/usr/bin/uicache");
		if (!access(uicachePath, F_OK)) {
			exec_cmd(uicachePath, "-a", NULL);
		}
	});

	return r;
}

void lsdInit(void)
{
	MSImageRef coreServicesImage = MSGetImageByName("/System/Library/Frameworks/CoreServices.framework/CoreServices");
	if (coreServicesImage) {
		%init(_LSGetInboxURLForBundleIdentifier = MSFindSymbol(coreServicesImage, "__LSGetInboxURLForBundleIdentifier"),
		  _LSServer_RebuildApplicationDatabases = MSFindSymbol(coreServicesImage, "__LSServer_RebuildApplicationDatabases"));
		void *tokenSymbol = MSFindSymbol(coreServicesImage, "__LSCopyEntitlementValueForAuditToken");
		void *xpcSymbol = MSFindSymbol(coreServicesImage, "__LSCopyEntitlementValueForXPCConnection");
		NSLog(@"[rootlesshooks] lsd entitlement symbols token=%p xpc=%p", tokenSymbol, xpcSymbol);
		if (tokenSymbol && xpcSymbol) {
			MSHookFunction(tokenSymbol, (void *)&hook_LSCopyEntitlementValueForAuditToken, (void **)&orig_LSCopyEntitlementValueForAuditToken);
			MSHookFunction(xpcSymbol, (void *)&hook_LSCopyEntitlementValueForXPCConnection, (void **)&orig_LSCopyEntitlementValueForXPCConnection);
		}
	}
}