#include "jbserver_global.h"
#include <libjailbreak/jbserver_boomerang.h>
#include <libjailbreak/trustcache.h>
#include <libjailbreak/info.h>
#include <libjailbreak/kernel.h>
#include <libjailbreak/primitives.h>
#include <libjailbreak/util.h>

static bool root_domain_allowed(audit_token_t clientToken)
{
	if (audit_token_to_euid(clientToken) == 0) return true;

	// A process running on a borrowed credential has uid 0 in the kernel
	// while its audit token still carries the credential from launch time.
	uint64_t proc = proc_find(audit_token_to_pid(clientToken));
	if (!proc) return false;
	uint64_t ucred = proc_ucred(proc);
	bool allowed = ucred && kread32(ucred + koffsetof(ucred, uid)) == 0;
	proc_rele(proc);
	return allowed;
}

static int root_get_physrw(audit_token_t *clientToken, bool singlePTE, uint64_t *singlePTEAsidPtr)
{
	return boomerang_get_physrw(clientToken, singlePTE, singlePTEAsidPtr);
}

static int root_sign_thread(audit_token_t *clientToken, mach_port_t threadPort)
{
	return boomerang_sign_thread(clientToken, threadPort);
}

static int root_get_sysinfo(xpc_object_t *sysInfoOut)
{
	return boomerang_get_sysinfo(sysInfoOut);
}

#define UCRED_BORROW_RESTORE_SENTINEL 0x4C454E544C41424CULL
#define UCRED_BORROW_NOOP_SENTINEL    0x4E4F4F504C41424CULL

static int root_steal_ucred(audit_token_t *clientToken, uint64_t ucred, uint64_t *orgUcred)
{
	uint64_t kernproc = proc_find(0);
	uint64_t kern_ucred = proc_ucred(kernproc);
	if (!ucred) {
		// Passing 0 to this means kernel ucred
		ucred = kern_ucred;
	}

	pid_t pid = audit_token_to_pid(*clientToken);
	uint64_t proc = proc_find(pid);
	if (!proc) return -1;

	uint64_t oldUcred = proc_ucred(proc);
	if (ucred_content_is_hashed()) {
		if (orgUcred) *orgUcred = oldUcred;
		if (proc_ucred_is_borrowed(pid, proc) && ucred != kern_ucred) {
			return proc_ucred_return(pid, proc);
		}
		if (ucred == kern_ucred) {
			return proc_ucred_borrow(pid, proc, kern_ucred, orgUcred);
		}
		return -1;
	}

	if (orgUcred) *orgUcred = oldUcred;
	proc_ucred_update(proc, ucred);

	if (!host_is_arm64e()) {
		if (ucred == kern_ucred) {
			// For some reason we need to borrow this from our process just for bind mount entitlement.
			uint64_t our_label = kread_ptr(oldUcred + koffsetof(ucred, label));
			uint64_t our_slot = mac_label_get(our_label, 0);
			mac_label_set(kread_ptr(kern_ucred + koffsetof(ucred, label)), 0, our_slot);
		}
		else {
			// Revert it to what it should be
			mac_label_set(kread_ptr(kern_ucred + koffsetof(ucred, label)), 0, -1);
		}
	}

	return 0;
}

static int root_set_mac_label(audit_token_t *clientToken, uint64_t slot, uint64_t newLabel, uint64_t *orgLabel)
{
	if (slot >= 3) return -1;

	pid_t pid = audit_token_to_pid(*clientToken);
	uint64_t proc = proc_find(pid);
	if (!proc) return -1;
	uint64_t ucred = proc_ucred(proc);
	if (!ucred) return -1;

	uint64_t label = kread_ptr(ucred + koffsetof(ucred, label));

	if (!ucred_content_is_hashed()) {
		if (orgLabel) *orgLabel = mac_label_get(label, slot);
		mac_label_set(label, slot, newLabel);
		return 0;
	}

	if (newLabel == UCRED_BORROW_NOOP_SENTINEL) {
		return 0;
	}
	if (newLabel == UCRED_BORROW_RESTORE_SENTINEL) {
		return proc_ucred_return(pid, proc);
	}
	if (slot == 1 && newLabel == (uint64_t)-1) {
		if (proc_ucred_is_borrowed(pid, proc)) {
			if (orgLabel) *orgLabel = UCRED_BORROW_NOOP_SENTINEL;
			return 0;
		}
		int r = proc_ucred_borrow(pid, proc, proc_ucred(proc_self()), NULL);
		if (r == 0) {
			if (orgLabel) *orgLabel = UCRED_BORROW_RESTORE_SENTINEL;
			return 0;
		}
		return -1;
	}
	return -1;
}

static int root_trustcache_info(xpc_object_t *infoOut)
{
	*infoOut = jb_trustcache_info();
	return 0;
}

static int root_trustcache_add_cdhash(uint8_t *cdhashData, size_t cdhashLen)
{
	if (cdhashLen != CS_CDHASH_LEN) return -1;
	return jb_trustcache_add_cdhashes((cdhash_t *)cdhashData, 1);
}

static int root_trustcache_clear(void)
{
	jb_trustcache_clear();
	return 0;
}

struct jbserver_domain gRootDomain = {
	.permissionHandler = root_domain_allowed,
	.actions = {
		// JBS_ROOT_GET_PHYSRW
		{
			.handler = root_get_physrw,
			.args = (jbserver_arg[]){
				{ .name = "caller-token", .type = JBS_TYPE_CALLER_TOKEN, .out = false },
				{ .name = "single-pte", .type = JBS_TYPE_BOOL, .out = false },
				{ .name = "single-pte-asid-ptr", .type = JBS_TYPE_UINT64, .out = true },
				{ 0 },
			},
		},
		// JBS_ROOT_SIGN_THREAD
		{
			.handler = root_sign_thread,
			.args = (jbserver_arg[]){
				{ .name = "caller-token", .type = JBS_TYPE_CALLER_TOKEN, .out = false },
				{ .name = "thread-port", .type = JBS_TYPE_UINT64, .out = false },
				{ 0 },
			},
		},
		// JBS_ROOT_GET_SYSINFO
		{
			.handler = root_get_sysinfo,
			.args = (jbserver_arg[]){
				{ .name = "sysinfo", .type = JBS_TYPE_DICTIONARY, .out = true },
				{ 0 },
			},
		},
		// JBS_ROOT_STEAL_UCRED
		{
			.handler = root_steal_ucred,
			.args = (jbserver_arg[]){
				{ .name = "caller-token", .type = JBS_TYPE_CALLER_TOKEN, .out = false },
				{ .name = "ucred", .type = JBS_TYPE_UINT64, .out = false },
				{ .name = "org-ucred", .type = JBS_TYPE_UINT64, .out = true },
				{ 0 },
			},
		},
		// JBS_ROOT_SET_MAC_LABEL
		{
			.handler = root_set_mac_label,
			.args = (jbserver_arg[]){
				{ .name = "caller-token", .type = JBS_TYPE_CALLER_TOKEN, .out = false },
				{ .name = "slot", .type = JBS_TYPE_UINT64, .out = false },
				{ .name = "label", .type = JBS_TYPE_UINT64, .out = false },
				{ .name = "org-label", .type = JBS_TYPE_UINT64, .out = true },
				{ 0 },
			},
		},
		// JBS_ROOT_TRUSTCACHE_INFO
		{
			.handler = root_trustcache_info,
			.args = (jbserver_arg[]){
				{ .name = "tc-info", .type = JBS_TYPE_ARRAY, .out = true },
				{ 0 },
			},
		},
		// JBS_ROOT_ADD_CDHASH
		{
			.handler = root_trustcache_add_cdhash,
			.args = (jbserver_arg[]){
				{ .name = "cdhash", .type = JBS_TYPE_DATA, .out = false },
				{ 0 },
			},
		},
		// JBS_ROOT_TRUSTCACHE_CLEAR
		{
			.handler = root_trustcache_clear,
			.args = (jbserver_arg[]){
				{ 0 },
			},
		},
		{ 0 },
	},
};
