#import "info.h"
#import "primitives.h"
#import "translation.h"
#import "kernel.h"
#import "util.h"
#import <Foundation/Foundation.h>
#import <IOSurface/IOSurfaceRef.h>
#include <stdio.h>
#include <stdarg.h>
#include <unistd.h>
#include <mach/mach.h>
#import <CoreGraphics/CoreGraphics.h>
#import <mach-o/dyld.h>

uint64_t IOSurfaceRootUserClient_get_surfaceClientById(uint64_t rootUserClient, uint32_t surfaceId)
{
	uint64_t surfaceClientsArray = kread_ptr(rootUserClient + 0x118);
	return kread_ptr(surfaceClientsArray + (sizeof(uint64_t)*surfaceId));
}

uint64_t IOSurfaceClient_get_surface(uint64_t surfaceClient)
{
	return kread_ptr(surfaceClient + 0x40);
}

uint64_t IOSurfaceSendRight_get_surface(uint64_t surfaceSendRight)
{
	if (gPrimitives.krwMinSafeReadSize > 0x8) {
		uint32_t zoneSize = 0x30;
		uint64_t readOffset = zoneSize - gPrimitives.krwMinSafeReadSize;

		uint8_t buf[gPrimitives.krwMinSafeReadSize];
		kreadbuf(surfaceSendRight + readOffset, &buf[0], gPrimitives.krwMinSafeReadSize);
		return UNSIGN_PTR(*(uint64_t *)(&buf[0x18 - readOffset]));
	} else {
		return kread_ptr(surfaceSendRight + 0x18);
	}
}

uint64_t IOSurface_get_ranges(uint64_t surface)
{
	return kread_ptr(surface + koffsetof(IOSurface, ranges));
}

void IOSurface_set_ranges(uint64_t surface, uint64_t ranges)
{
	kwrite64(surface + koffsetof(IOSurface, ranges), ranges);
}

uint64_t IOSurface_get_memoryDescriptor(uint64_t surface)
{
	return kread_ptr(surface + koffsetof(IOSurface, memoryDescriptor));
}

uint64_t IOMemoryDescriptor_get_ranges(uint64_t memoryDescriptor)
{
	return kread_ptr(memoryDescriptor + 0x60);
}

uint64_t IOMemoryDescriptor_set_ranges(uint64_t memoryDescriptor, uint64_t ranges)
{
	return kwrite64(memoryDescriptor + 0x60, ranges);
}

uint64_t IOMemorydescriptor_get_size(uint64_t memoryDescriptor)
{
	return kread64(memoryDescriptor + 0x50);
}

void IOMemoryDescriptor_set_size(uint64_t memoryDescriptor, uint64_t size)
{
	kwrite64(memoryDescriptor + 0x50, size);
}

void IOMemoryDescriptor_set_wired(uint64_t memoryDescriptor, bool wired)
{
	kwrite8(memoryDescriptor + 0x88, wired);
}

uint32_t IOMemoryDescriptor_get_flags(uint64_t memoryDescriptor)
{
	return kread32(memoryDescriptor + 0x20);
}

void IOMemoryDescriptor_set_flags(uint64_t memoryDescriptor, uint32_t flags)
{
	kwrite8(memoryDescriptor + 0x20, flags);
}

void IOMemoryDescriptor_set_memRef(uint64_t memoryDescriptor, uint64_t memRef)
{
	kwrite64(memoryDescriptor + 0x28, memRef);
}

uint64_t IOSurface_get_rangeCount(uint64_t surface)
{
	return kread_ptr(surface + koffsetof(IOSurface, rangeCount));
}

void IOSurface_set_rangeCount(uint64_t surface, uint32_t rangeCount)
{
	kwrite32(surface + koffsetof(IOSurface, rangeCount), rangeCount);
}

uint64_t IOSurface_port_getSendRight(mach_port_t surfaceMachPort)
{
	uint64_t surfaceSendRight = task_get_ipc_port_kobject(task_self(), surfaceMachPort);
	if (koffsetof(IOMachPort, object)) {
		if (gPrimitives.krwMinSafeReadSize > 0x8) {
			uint32_t zoneSize = koffsetof(IOMachPort, object) + 0x8; // object is the last field in IOMachPort
			uint64_t readOffset = zoneSize - gPrimitives.krwMinSafeReadSize;

			uint8_t buf[gPrimitives.krwMinSafeReadSize];
			kreadbuf(surfaceSendRight + readOffset, &buf[0], gPrimitives.krwMinSafeReadSize);
			surfaceSendRight = UNSIGN_PTR(*(uint64_t *)(&buf[gPrimitives.krwMinSafeReadSize - 0x8]));
		} else {
			surfaceSendRight = kread_ptr(surfaceSendRight + koffsetof(IOMachPort, object));
		}
	}
	return surfaceSendRight;
}

static mach_port_t IOSurface_map_getSurfacePort(uint64_t magic, uint32_t cacheMode)
{
	IOSurfaceRef surfaceRef = NULL;
	if (cacheMode != 0) {
		surfaceRef = IOSurfaceCreate((__bridge CFDictionaryRef)@{
			(__bridge NSString *)kIOSurfaceWidth : @120,
			(__bridge NSString *)kIOSurfaceHeight : @120,
			(__bridge NSString *)kIOSurfaceBytesPerElement : @4,
			(__bridge NSString *)kIOSurfaceCacheMode : @(cacheMode),
		});
	} else {
		surfaceRef = IOSurfaceCreate((__bridge CFDictionaryRef)@{
			(__bridge NSString *)kIOSurfaceWidth : @120,
			(__bridge NSString *)kIOSurfaceHeight : @120,
			(__bridge NSString *)kIOSurfaceBytesPerElement : @4,
		});
	}

	mach_port_t port = IOSurfaceCreateMachPort(surfaceRef);
	*((uint64_t *)IOSurfaceGetBaseAddress(surfaceRef)) = magic;
	IOSurfaceDecrementUseCount(surfaceRef);
	CFRelease(surfaceRef);
	return port;
}

static mach_port_t IOSurface_map_getSurfacePortNoPremap(uint64_t magic, uint32_t cacheMode)
{
	IOSurfaceRef surfaceRef = IOSurfaceCreate((__bridge CFDictionaryRef)@{
		(__bridge NSString *)kIOSurfaceWidth : @120,
		(__bridge NSString *)kIOSurfaceHeight : @120,
		(__bridge NSString *)kIOSurfaceBytesPerElement : @4,
	});
	mach_port_t port = IOSurfaceCreateMachPort(surfaceRef);
	IOSurfaceDecrementUseCount(surfaceRef);
	CFRelease(surfaceRef);
	return port;
}

static mach_port_t IOSurface_map_getSurfacePortWithRanges(uint64_t magic, uint32_t cacheMode)
{
	void *userPage = NULL;
	vm_allocate(mach_task_self(), (vm_address_t *)&userPage, 0x4000, VM_FLAGS_ANYWHERE);
	uint64_t addrRanges[2] = {(uint64_t)userPage, 0x4000};
	NSData *rangesData = [NSData dataWithBytes:addrRanges length:sizeof(addrRanges)];
	IOSurfaceRef surfaceRef = IOSurfaceCreate((__bridge CFDictionaryRef)@{
		(__bridge NSString *)kIOSurfaceWidth : @120,
		(__bridge NSString *)kIOSurfaceHeight : @120,
		(__bridge NSString *)kIOSurfaceBytesPerElement : @4,
		@"IOSurfaceAllocSize" : @0x4000,
		@"IOSurfaceAddressRanges" : rangesData,
	});
	mach_port_t port = IOSurfaceCreateMachPort(surfaceRef);
	*((uint64_t *)IOSurfaceGetBaseAddress(surfaceRef)) = magic;
	IOSurfaceDecrementUseCount(surfaceRef);
	CFRelease(surfaceRef);
	return port;
}

struct IOSurface_toCleanup {
	uint64_t descriptor;
	uint64_t origRanges;
	uint64_t *fakeRangesUA;
};

struct IOSurface_toCleanup *cleanups = NULL;
unsigned cleanupsCount = 0;

static bool iosurf_is_kaddr(uint64_t va)
{
	return (va & 0xffff000000000000ULL) == 0xffff000000000000ULL;
}

static int iosurf_debug_count = 0;

static void iosurf_log(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);

	static NSString *logPath = nil;
	if (!logPath) {
		NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
		if (docs) logPath = [docs stringByAppendingPathComponent:@"iosurf.log"];
	}
	if (logPath) {
		FILE *f = fopen(logPath.fileSystemRepresentation, "a");
		if (f) {
			va_start(ap, fmt);
			vfprintf(f, fmt, ap);
			va_end(ap);
			fflush(f);
			fsync(fileno(f));
			fclose(f);
		}
	}
}

static int iosurf_write64(uint64_t addr, uint64_t val, const char *tag)
{
	int rc = kwrite64(addr, val);
	usleep(2000);
	uint64_t back = kread64(addr);
	iosurf_log("[IOSURF] W %s addr=0x%llx val=0x%llx rc=%d back=0x%llx\n",
		tag, addr, val, rc, back);
	return rc;
}

static int iosurf_write32(uint64_t addr, uint32_t val, const char *tag)
{
	int rc = kwrite32(addr, val);
	usleep(2000);
	uint32_t back = kread32(addr);
	iosurf_log("[IOSURF] W %s addr=0x%llx val=0x%x rc=%d back=0x%x\n",
		tag, addr, val, rc, back);
	return rc;
}

static int iosurf_write8(uint64_t addr, uint8_t val, const char *tag)
{
	int rc = kwrite8(addr, val);
	usleep(2000);
	uint8_t back = kread8(addr);
	iosurf_log("[IOSURF] W %s addr=0x%llx val=0x%x rc=%d back=0x%x\n",
		tag, addr, val, rc, back);
	return rc;
}

static void iosurf_dump_state(const char *tag, uint64_t pa, uint64_t size, uint64_t surface, uint64_t desc, uint64_t ranges)
{
	iosurf_log("[IOSURF] %s pa=0x%llx size=0x%llx minSafe=%u surface=0x%llx desc=0x%llx ranges=0x%llx\n",
		tag, pa, size, gPrimitives.krwMinSafeReadSize, surface, desc, ranges);
	if (iosurf_is_kaddr(desc)) {
		iosurf_log("[IOSURF]   desc +18=0x%llx +20=0x%x +28=0x%llx +50=0x%llx +60=0x%llx +68=0x%x +70=0x%llx +88=0x%x +90=0x%llx\n",
			kread64(desc + 0x18), kread32(desc + 0x20), kread64(desc + 0x28), kread64(desc + 0x50),
			kread64(desc + 0x60), kread32(desc + 0x68), kread64(desc + 0x70), kread8(desc + 0x88), kread64(desc + 0x90));
		uint64_t rawVtable = kread64(desc);
		uint64_t vtable = 0xfffffff000000000ULL | (rawVtable & 0xFFFFFFFFULL);
		uint64_t mapMethod = kread64(vtable + 0x100);
		uint64_t mapMethodClean = 0xfffffff000000000ULL | (mapMethod & 0xFFFFFFFFULL);
		iosurf_log("[IOSURF]   desc vtable raw=0x%llx clean=0x%llx map=0x%llx mapClean=0x%llx slide=0x%llx\n",
			rawVtable, vtable, mapMethod, mapMethodClean, kconstant(slide));
	}
	if (iosurf_is_kaddr(ranges)) {
		iosurf_log("[IOSURF]   ranges[0..3]=0x%llx 0x%llx 0x%llx 0x%llx\n",
			kread64(ranges), kread64(ranges + 8), kread64(ranges + 16), kread64(ranges + 24));
	}
	uint64_t surfRanges = IOSurface_get_ranges(surface);
	uint64_t surfRangeCount = IOSurface_get_rangeCount(surface);
	iosurf_log("[IOSURF]   surfRanges=0x%llx count=%llu [0]=0x%llx [1]=0x%llx\n",
		surfRanges, surfRangeCount, iosurf_is_kaddr(surfRanges) ? kread64(surfRanges) : 0,
		iosurf_is_kaddr(surfRanges) ? kread64(surfRanges + 8) : 0);
	if (iosurf_is_kaddr(surface)) {
		iosurf_log("[IOSURF]   surface +150=0x%llx +170=0x%llx +178=0x%llx\n",
			kread64(surface + 0x150), kread64(surface + 0x170), kread64(surface + 0x178));
	}
	if (iosurf_is_kaddr(desc)) {
		uint64_t obj18 = kread64(desc + 0x18);
		uint64_t obj28 = kread64(desc + 0x28);
		uint64_t obj70 = kread64(desc + 0x70);
		uint64_t objs[5] = {obj18, obj28, obj70,
			iosurf_is_kaddr(obj18) ? kread64(obj18 + 0x18) : 0,
			iosurf_is_kaddr(obj28) ? kread64(obj28 + 0x18) : 0};
		const char *names[5] = {"desc+18", "desc+28", "desc+70", "desc18->18", "desc28->18"};
		for (int i = 0; i < 5; i++) {
			uint64_t obj = objs[i];
			if (!iosurf_is_kaddr(obj)) continue;
			uint64_t rawVt = kread64(obj);
			uint64_t vt = 0xfffffff000000000ULL | (rawVt & 0xFFFFFFFFULL);
			iosurf_log("[IOSURF]   %s=0x%llx vt=0x%llx raw=0x%llx\n", names[i], obj, vt, rawVt);
			iosurf_log("[IOSURF]     +00=0x%llx +08=0x%llx +10=0x%llx +18=0x%llx +20=0x%llx +28=0x%llx +30=0x%llx +38=0x%llx +40=0x%llx +48=0x%llx\n",
				kread64(obj), kread64(obj + 8), kread64(obj + 0x10), kread64(obj + 0x18),
				kread64(obj + 0x20), kread64(obj + 0x28), kread64(obj + 0x30), kread64(obj + 0x38),
				kread64(obj + 0x40), kread64(obj + 0x48));
		}
	}
}

static uint64_t iosurf_safe_read64(void *addr, bool *ok)
{
	uint64_t value = 0;
	vm_size_t outSize = 0;
	kern_return_t kr = vm_read_overwrite(mach_task_self(),
		(vm_address_t)addr, sizeof(value), (vm_address_t)&value, &outSize);
	if (ok) *ok = (kr == KERN_SUCCESS && outSize == sizeof(value));
	return value;
}

int IOSurface_map_withCacheMode(uint64_t pa, uint64_t size, void **uaddr, uint32_t cacheMode)
{
	void *lastMapped = NULL;
	for (int strategy = 0; strategy < 6; strategy++) {
		uint64_t magic = 0x4D4150494E470000ULL | (uint64_t)(strategy + 1);
		BOOL noPremap = (strategy == 4 || strategy == 5);
		mach_port_t surfaceMachPort = noPremap ?
			IOSurface_map_getSurfacePortNoPremap(magic, cacheMode) :
			IOSurface_map_getSurfacePort(magic, cacheMode);
		uint64_t surfaceSendRight = IOSurface_port_getSendRight(surfaceMachPort);
		uint64_t surface = IOSurfaceSendRight_get_surface(surfaceSendRight);
		uint64_t desc = IOSurface_get_memoryDescriptor(surface);
		uint64_t ranges = IOMemoryDescriptor_get_ranges(desc);
		BOOL minimal = (strategy == 0 || strategy == 2 || strategy == 4);
		BOOL clearCache = (strategy == 2 || strategy == 3);
		BOOL log = iosurf_debug_count < 96;
		if (log) {
			iosurf_debug_count++;
			iosurf_dump_state("begin", pa, size, surface, desc, ranges);
			if (pa == 0x206050000) {
				uint64_t pva = phystokv(pa);
				iosurf_log("[IOSURF]   phystokv(pa)=0x%llx val=0x%llx\n", pva,
					iosurf_is_kaddr(pva) ? kread64(pva) : 0);
			}
		}

		uint64_t kallocRanges = 0;
		if (strategy == 6) {
			uint64_t kr = 0;
			if (gPrimitives.kalloc_global && gPrimitives.kalloc_global(&kr, 0x10) == 0) {
				kwrite64(kr, pa);
				kwrite64(kr + 8, size);
				kallocRanges = kr;
				IOMemoryDescriptor_set_ranges(desc, kr);
			}
			if (log) iosurf_log("[IOSURF] s%d kalloc=0x%llx\n", strategy, kr);
		} else if (strategy == 0) {
			// Original libjailbreak route: hand the descriptor a fake ranges
			// array in our address space translated to a kernel VA.
			uint64_t *fakeRanges = malloc(2 * sizeof(uint64_t));
			fakeRanges[0] = pa;
			fakeRanges[1] = size;
			uint64_t fakeRangesKVA = phystokv(vtophys(ttep_self(), (uint64_t)fakeRanges));
			IOMemoryDescriptor_set_ranges(desc, fakeRangesKVA);
			cleanups = realloc(cleanups, ++cleanupsCount * sizeof(struct IOSurface_toCleanup));
			cleanups[cleanupsCount - 1].descriptor = desc;
			cleanups[cleanupsCount - 1].origRanges = ranges;
			cleanups[cleanupsCount - 1].fakeRangesUA = fakeRanges;
			if (log) iosurf_log("[IOSURF] s%d fakeRanges=0x%llx kva=0x%llx\n", strategy, (uint64_t)fakeRanges, fakeRangesKVA);
		} else {
			// Patch the descriptor's ranges array in place.
			if (iosurf_is_kaddr(ranges)) {
				iosurf_write64(ranges, pa, "ranges.pa");
				iosurf_write64(ranges + 8, size, "ranges.size");
			}
			if (log) iosurf_log("[IOSURF] s%d inplace ranges=0x%llx\n", strategy, ranges);
		}

		iosurf_write64(desc + 0x50, size, "desc.size");
		if (!minimal) {
			iosurf_write64(desc + 0x70, 0, "desc.70");
			iosurf_write64(desc + 0x18, 0, "desc.18");
			iosurf_write64(desc + 0x90, 0, "desc.90");
			iosurf_write8(desc + 0x88, 1, "desc.wired");
			uint32_t flags = IOMemoryDescriptor_get_flags(desc);
			iosurf_write32(desc + 0x20, (flags & ~0x410) | 0x20, "desc.flags");
			iosurf_write64(desc + 0x28, 0, "desc.memref");
		}
		if (clearCache) {
			iosurf_write64(surface + 0x150, 0, "surf.150");
			iosurf_write64(surface + 0x170, 0, "surf.170");
		}

		if (log) {
			iosurf_log("[IOSURF] after patch desc+18=0x%llx desc+50=0x%llx desc+60=0x%llx desc+28=0x%llx desc+70=0x%llx desc+90=0x%llx surf+150=0x%llx\n",
				kread64(desc + 0x18), kread64(desc + 0x50), kread64(desc + 0x60), kread64(desc + 0x28),
				kread64(desc + 0x70), kread64(desc + 0x90), kread64(surface + 0x150));
			if (iosurf_is_kaddr(ranges)) {
				iosurf_log("[IOSURF] ranges now 0x%llx 0x%llx\n", kread64(ranges), kread64(ranges + 8));
			}
			if (kallocRanges) {
				iosurf_log("[IOSURF] kalloc now 0x%llx 0x%llx\n", kread64(kallocRanges), kread64(kallocRanges + 8));
			}
		}

		IOSurfaceRef mappedSurfaceRef = IOSurfaceLookupFromMachPort(surfaceMachPort);
		void *mapped = mappedSurfaceRef ? IOSurfaceGetBaseAddress(mappedSurfaceRef) : NULL;
		bool readOK = false;
		uint64_t first = mapped ? iosurf_safe_read64(mapped, &readOK) : 0;
		BOOL strategyOK = NO;
		if (mapped && readOK) {
			if (!noPremap) {
				strategyOK = (first != magic);
			} else if (pa == 0x206050000) {
				strategyOK = (first != 0);
			} else {
				uint64_t kva = phystokv(pa);
				if (kva) {
					strategyOK = (first == kread64(kva));
				} else {
					strategyOK = (first != 0);
				}
			}
		}
		if (log) {
			iosurf_log("[IOSURF] s%d mapped=%p readOK=%d first=0x%llx magic=0x%llx ok=%d\n",
				strategy, mapped, readOK, first, magic, strategyOK);
		}
		lastMapped = mapped;
		if (strategyOK) {
			iosurf_log("[IOSURF] SUCCESS strategy=%d pa=0x%llx size=0x%llx first=0x%llx\n", strategy, pa, size, first);
			*uaddr = mapped;
			return 0;
		}
		// Leak failed attempts: releasing a surface whose descriptor we patched
		// makes iOS 27 free our fake ranges pointer and panic.
	}

	iosurf_log("[IOSURF] ALL STRATEGIES FAILED pa=0x%llx size=0x%llx\n", pa, size);
	*uaddr = lastMapped;
	return 0;
}

int IOSurface_map(uint64_t pa, uint64_t size, void **uaddr) {
	return IOSurface_map_withCacheMode(pa, size, uaddr, 0);
}

void IOSurface_map_cleanup(void)
{
	if (cleanupsCount == 0) return;

	for (unsigned i = 0; i < cleanupsCount; i++) {
		uint64_t desc = cleanups[i].descriptor;
		uint64_t origRanges = cleanups[i].origRanges;
		uint64_t *fakeRangesUA = cleanups[i].fakeRangesUA;

		IOMemoryDescriptor_set_ranges(desc, origRanges);
		free(fakeRangesUA);
	}

	free(cleanups);
	cleanups = NULL;
	cleanupsCount = 0;
}

static CFNumberRef CFNUM64(uint64_t value) {
    return CFNumberCreate(NULL, kCFNumberSInt64Type, (void *)&value);
}

static mach_port_t IOSurface_kalloc_getSurfacePort_16up(uint64_t size) {
	uint64_t rangesAlignedSize = ((size + 0xf) & ~0xf);

	static vm_size_t dummyPageSize = 0x4000;
	static vm_address_t dummyPage = 0;
	if (dummyPage == 0) {
		vm_allocate(mach_task_self(), &dummyPage, dummyPageSize, VM_FLAGS_ANYWHERE);
	}

	uint64_t *userspaceRanges = malloc(rangesAlignedSize);
	for (int i = 0; i < (rangesAlignedSize / sizeof(uint64_t)); i += 2) {
		userspaceRanges[i] = dummyPage;
		userspaceRanges[i+1] = dummyPageSize;
	}

    CFDataRef userspaceRangesData = CFDataCreate(kCFAllocatorDefault, (const UInt8 *)userspaceRanges, rangesAlignedSize);
    free(userspaceRanges);

    CFMutableDictionaryRef dict = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
	CFNumberRef dummyPageSizeNum = CFNUM64(dummyPageSize);
    CFDictionarySetValue(dict, CFSTR("IOSurfaceAllocSize"),     (const void *)dummyPageSizeNum);
    CFDictionarySetValue(dict, CFSTR("IOSurfaceAddressRanges"), (const void *)userspaceRangesData);

    IOSurfaceRef surfaceRef = IOSurfaceCreate(dict);
    mach_port_t port = IOSurfaceCreateMachPort(surfaceRef);
    IOSurfaceDecrementUseCount(surfaceRef);

	CFRelease(userspaceRangesData);
	CFRelease(dummyPageSizeNum);
	CFRelease(dict);

    return port;
}

uint64_t IOSurface_kalloc_16up(uint64_t size, bool leak)
{
	if (size > 0x10000) return -1; // 0x10000 is max

	while (true) {
		mach_port_t surfaceMachPort = IOSurface_kalloc_getSurfacePort_16up(size);

		uint64_t surfaceSendRight = IOSurface_port_getSendRight(surfaceMachPort);
		uint64_t surface = IOSurfaceSendRight_get_surface(surfaceSendRight);
		uint64_t va = IOSurface_get_ranges(surface);
		uint64_t vaSize = IOSurface_get_rangeCount(surface) * 0x10;

		if (vaSize < size) {
			mach_port_deallocate(mach_task_self(), surfaceMachPort);
			continue;
		}

		if (leak) {
			IOSurface_set_ranges(surface, 0);
			IOSurface_set_rangeCount(surface, 0);
		}

		return va;
	}

	return 0;
}

static mach_port_t IOSurface_kalloc_getSurfacePort_15(uint64_t size)
{
	uint64_t allocSize = 0x10;
	uint64_t *addressRangesBuf = (uint64_t *)malloc(size);
	memset(addressRangesBuf, 0, size);
	addressRangesBuf[0] = (uint64_t)malloc(allocSize);
	addressRangesBuf[1] = allocSize;
	NSData *addressRanges = [NSData dataWithBytes:addressRangesBuf length:size];
	free(addressRangesBuf);

	IOSurfaceRef surfaceRef = IOSurfaceCreate((__bridge CFDictionaryRef)@{
		@"IOSurfaceAllocSize" : @(allocSize),
		@"IOSurfaceAddressRanges" : addressRanges,
	});
	mach_port_t port = IOSurfaceCreateMachPort(surfaceRef);
	IOSurfaceDecrementUseCount(surfaceRef);
	return port;
}

uint64_t IOSurface_kalloc_15(uint64_t size, bool leak)
{
	while (true) {
		uint64_t allocSize = max(size, 0x10000);
		mach_port_t surfaceMachPort = IOSurface_kalloc_getSurfacePort_15(allocSize);

		uint64_t surfaceSendRight = task_get_ipc_port_kobject(task_self(), surfaceMachPort);
		uint64_t surface = IOSurfaceSendRight_get_surface(surfaceSendRight);
		uint64_t va = IOSurface_get_ranges(surface);

		if (kvtophys(va + allocSize) != 0) {
			mach_port_deallocate(mach_task_self(), surfaceMachPort);
			continue;
		}

		if (va == 0) continue;

		if (leak) {
			IOSurface_set_ranges(surface, 0);
			IOSurface_set_rangeCount(surface, 0);
		}

		return va + (allocSize - size);
	}

	return 0;
}

int IOSurface_kalloc_global(uint64_t *addr, uint64_t size)
{
	uint64_t alloc = 0;
	if (@available(iOS 16.0, *)) {
		alloc = IOSurface_kalloc_16up(size, true);
	}
	else {
		alloc = IOSurface_kalloc_15(size, true);
	}

	if (alloc != 0) {
		*addr = alloc;
		return 0;
	}
	return -1;
}

int IOSurface_kalloc_local(uint64_t *addr, uint64_t size)
{
	uint64_t alloc = 0;
	if (@available(iOS 16.0, *)) {
		alloc = IOSurface_kalloc_16up(size, false);
	}
	else {
		alloc = IOSurface_kalloc_15(size, false);
	}
	if (alloc != 0) {
		*addr = alloc;
		return 0;
	}
	return -1;
}

void libjailbreak_IOSurface_primitives_init(void)
{
	IOSurfaceRef surfaceRef = IOSurfaceCreate((__bridge CFDictionaryRef)@{
		(__bridge NSString *)kIOSurfaceWidth : @120,
		(__bridge NSString *)kIOSurfaceHeight : @120,
		(__bridge NSString *)kIOSurfaceBytesPerElement : @4,
	});
	if (!surfaceRef) {
		char execPath[PATH_MAX];
		uint32_t execPathSize = PATH_MAX;
		_NSGetExecutablePath(execPath, &execPathSize);
		printf("Failed to initialize IOSurface primitives, add \"IOSurfaceRootUserClient\" to the \"com.apple.security.exception.iokit-user-client-class\" dictionary of the entitlements from \"%s\" to fix this. Due to this, the kalloc, kmap and kcall primitives will not work.\n", execPath);
		return;
	}
	CFRelease(surfaceRef);

	gPrimitives.kmap = IOSurface_map;
	gPrimitives.kalloc_global = IOSurface_kalloc_global;
	gPrimitives.kalloc_local  = IOSurface_kalloc_local;
}