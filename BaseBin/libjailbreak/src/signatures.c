#include <stdlib.h>
#include <unistd.h>
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <choma/MachO.h>
#include <choma/Fat.h>
#include <choma/MemoryStream.h>
#include <choma/FileStream.h>
#include <choma/CSBlob.h>
#include <choma/CodeDirectory.h>
#include <choma/Util.h>
#include <choma/Host.h>
#include <mach-o/dyld.h>
#include <libkern/OSByteOrder.h>
#include "trustcache.h"
#include "util.h"
#include "kernel.h"
#include "primitives.h"
#include "codesign.h"

bool macho_is_mappable(MachO *macho)
{
	// Determine if there is any case in which the macho could be mapped

	static cpu_type_t hostCpuType;
	static cpu_subtype_t hostCpuSubtype;
	static dispatch_once_t onceToken = 0;
	dispatch_once(&onceToken, ^{
		host_get_cpu_information(&hostCpuType, &hostCpuSubtype);
	});

	bool hostIsArm64e = (hostCpuType == CPU_TYPE_ARM64) && ((hostCpuSubtype & ~0xff000000) == CPU_SUBTYPE_ARM64E);

	struct mach_header *header = macho_get_mach_header(macho);

	cpu_type_t cputype = header->cputype;
	cpu_subtype_t cpusubtype = header->cpusubtype;
	bool isLibrary = (header->filetype == MH_EXECUTE);

	if (cputype != CPU_TYPE_ARM64) return false;

	if (hostIsArm64e) {
		if (cpusubtype == (CPU_SUBTYPE_ARM64E | CPU_SUBTYPE_ARM64E_ABI_V2)) {
			// New arm64e ABI always mappable on arm64e
			return true;
		}
		else if (cpusubtype == CPU_SUBTYPE_ARM64E && isLibrary) {
			// Old arm64e ABI only mappable for libraries on arm64e iOS 14.6+
			return true;
		}
	}

	// Anything arm64 is always mappable on all dvices
	if ((cpusubtype == CPU_SUBTYPE_ARM64_V8) || (cpusubtype == CPU_SUBTYPE_ARM64_ALL)) return true;

	return false;
}

bool csd_superblob_is_adhoc_signed(CS_DecodedSuperBlob *superblob)
{
	CS_DecodedBlob *wrapperBlob = csd_superblob_find_blob(superblob, CSSLOT_SIGNATURESLOT, NULL);
	if (wrapperBlob) {
		if (csd_blob_get_size(wrapperBlob) > 8) {
			return false;
		}
	}
	return true;
}

bool code_signature_calculate_adhoc_cdhash(CS_SuperBlob *superblob, cdhash_t cdhashOut)
{
	bool isAdhocSigned = false;

	CS_DecodedSuperBlob *decodedSuperblob = csd_superblob_decode(superblob);
	if (decodedSuperblob) {
		if (csd_superblob_is_adhoc_signed(decodedSuperblob)) {
			if (csd_superblob_calculate_best_cdhash(decodedSuperblob, cdhashOut, NULL) == 0) {
				isAdhocSigned = true;
			}
		}
		csd_superblob_free(decodedSuperblob);
	}

	return isAdhocSigned;
}

bool macho_parse_code_signature(MachO *macho, cdhash_t cdhashOut)
{
	bool parsed = false;

	CS_SuperBlob *superblob = macho_read_code_signature(macho);
	if (superblob) {
		// Collect the cdhash for every signed slice, not only ad-hoc ones:
		// dev/CMS-signed binaries under the jailbreak root (e.g. the patched
		// Sileo executable) are not in any trustcache either, and need their
		// cdhash added before they can be exec'd on SPTM/TXM devices.
		CS_DecodedSuperBlob *decodedSuperblob = csd_superblob_decode(superblob);
		if (decodedSuperblob) {
			if (csd_superblob_calculate_best_cdhash(decodedSuperblob, cdhashOut, NULL) == 0) {
				parsed = true;
			}
			csd_superblob_free(decodedSuperblob);
		}
		free(superblob);
	}

	return parsed;
}

void fat_collect_untrusted_cdhashes(Fat *fat, cdhash_t **cdhashesOut, uint32_t *cdhashCountOut)
{
	__block cdhash_t *cdhashes = NULL;
	__block uint32_t cdhashCount = 0;
	fat_enumerate_slices(fat, ^(MachO *macho, bool *stop) {
		if (macho_is_mappable(macho)) {
			cdhash_t cdhash;
			if (macho_parse_code_signature(macho, cdhash)) {
				if (!is_cdhash_trustcached(cdhash)) {
					cdhashCount++;
					cdhashes = realloc(cdhashes, cdhashCount * sizeof(cdhash_t));
					memcpy(cdhashes[cdhashCount-1], cdhash, sizeof(cdhash));
				}
			}
		}
	});

	*cdhashesOut = cdhashes;
	*cdhashCountOut = cdhashCount;
}

void file_collect_untrusted_cdhashes(int fd, cdhash_t **cdhashesOut, uint32_t *cdhashCountOut)
{
	MemoryStream *s = file_stream_init_from_file_descriptor(fd, 0, FILE_STREAM_SIZE_AUTO, 0);
	if (!s) return;

	Fat *fat = fat_init_from_memory_stream(s);
	if (!fat) {
		memory_stream_free(s);
		return;
	}

	fat_collect_untrusted_cdhashes(fat, cdhashesOut, cdhashCountOut);

	fat_free(fat);
}

void file_collect_untrusted_cdhashes_by_path(const char *path, cdhash_t **cdhashesOut, uint32_t *cdhashCountOut)
{
	int fd = open(path, O_RDONLY);
	if (fd < 0) return;
	file_collect_untrusted_cdhashes(fd, cdhashesOut, cdhashCountOut);
	close(fd);
}

void fat_collect_signatures(Fat *fat, struct siginfo **sigInfosOut, uint32_t *sigInfoCountOut)
{
	__block struct siginfo *sigInfos = NULL;
	__block uint32_t sigInfoCount = 0;
	fat_enumerate_slices(fat, ^(MachO *macho, bool *stop) {
		if (macho_is_mappable(macho)) {
			CS_SuperBlob *superblob = macho_read_code_signature(macho);
			if (superblob) {
				sigInfoCount++;
				sigInfos = realloc(sigInfos, sigInfoCount * sizeof(struct siginfo));
				struct siginfo *curSigInfo = &sigInfos[sigInfoCount-1];

				curSigInfo->source = SIGNATURE_SOURCE_ALLOCATION;
				curSigInfo->signature.fs_file_start = macho->archDescriptor.offset;
				curSigInfo->signature.fs_blob_start = superblob;
				curSigInfo->signature.fs_blob_size = OSSwapBigToHostInt32(superblob->length);
			}
		}
	});

	if (sigInfosOut) *sigInfosOut = sigInfos;
	if (sigInfoCountOut) *sigInfoCountOut = sigInfoCount;
}

void file_collect_signatures(int fd, struct siginfo **sigInfosOut, uint32_t *sigInfoCountOut)
{
	MemoryStream *s = file_stream_init_from_file_descriptor(fd, 0, FILE_STREAM_SIZE_AUTO, 0);
	if (!s) return;

	Fat *fat = fat_init_from_memory_stream(s);
	if (!fat) {
		memory_stream_free(s);
		return;
	}

	fat_collect_signatures(fat, sigInfosOut, sigInfoCountOut);

	fat_free(fat);
}


CS_SuperBlob *siginfo_resolve_superblob(struct siginfo *siginfo, int pid, int fd)
{
	if (!siginfo) return NULL;
	if (siginfo->signature.fs_blob_size == 0) return NULL;

	size_t superblobSize = siginfo->signature.fs_blob_size;
	CS_SuperBlob *superblob = malloc(superblobSize);
	if (!superblob) return NULL;

	bool success = false;

	switch (siginfo->source) {
		case SIGNATURE_SOURCE_ALLOCATION: {
			memcpy(superblob, siginfo->signature.fs_blob_start, superblobSize);
			success = true;
			break;
		}
		case SIGNATURE_SOURCE_FILE: {
			uintptr_t superblobStart = siginfo->signature.fs_file_start + (uintptr_t)siginfo->signature.fs_blob_start;
			uintptr_t superblobEnd   = superblobStart + superblobSize;
			struct stat st = {};

        	if (fstat(fd, &st) != 0) break;
			if (superblobEnd > st.st_size) break;
			if (lseek(fd, superblobStart, SEEK_SET) != superblobStart) break;
			if (read(fd, superblob, superblobSize) != superblobSize) break;

			success = true;
			break;
		}
		case SIGNATURE_SOURCE_PROC: {
			uint64_t proc = proc_find(pid);

			if (!proc) break;
			if (proc_vreadbuf(proc, siginfo->signature.fs_blob_start, superblob, superblobSize) != 0) break;

			success = true;
			break;
		}
	}

	if (!success) {
		free(superblob);
		superblob = NULL;
	}

	return superblob;
}

int trust_signatures(int pid, int fd, struct siginfo *sigInfos, uint32_t sigInfoCount)
{
	if (sigInfoCount == 0) return 0;

    cdhash_t *cdhashes = malloc(sizeof(cdhash_t) * sigInfoCount);
	if (!cdhashes) return -2;
    uint32_t cdhashesCount = 0;

	struct siginfo **sigInfosToAttach = malloc(sizeof(struct siginfo *) * sigInfoCount);
	if (!sigInfosToAttach) return -2;
	uint32_t sigInfosToAttachCount = 0;

	for (uint32_t i = 0; i < sigInfoCount; i++) {
		struct siginfo *curSigInfo = &sigInfos[i];
		CS_SuperBlob *superblob = siginfo_resolve_superblob(curSigInfo, pid, fd);
		if (superblob) {
			CS_DecodedSuperBlob *decodedSuperblob = csd_superblob_decode(superblob);
			free(superblob);

			if (decodedSuperblob) {
				if (csd_superblob_is_adhoc_signed(decodedSuperblob)) {
					CS_DecodedBlob *bestCDBlob = csd_superblob_find_best_code_directory(decodedSuperblob);
					if (bestCDBlob) {
						if (ksymbol(SPTMArgs)) {
							uint32_t flags = csd_code_directory_get_flags(bestCDBlob);
							bool hasTeamId = false;
							char *teamId = csd_code_directory_copy_team_id(bestCDBlob, NULL);
							if (teamId) {
								free(teamId);
								hasTeamId = true;
							}

							if (!!(flags & CS_ADHOC) == hasTeamId) {
								// According to TXM, either CS_ADHOC or TeamID is fine
								// Both or neither are not
								// Neither: We give it CS_ADHOC
								// Both: We strip CS_ADHOC

								if (curSigInfo->source == SIGNATURE_SOURCE_ALLOCATION) {
									if (hasTeamId) {
										// Has both TeamID and CS_ADHOC, strip CS_ADHOC
										csd_code_directory_set_flags(bestCDBlob, flags & ~CS_ADHOC);
									}
									else {
										// Has neither TeamID or CS_ADHOC, add CS_ADHOC
										csd_code_directory_set_flags(bestCDBlob, flags | CS_ADHOC);
									}

									free(curSigInfo->signature.fs_blob_start);
									superblob = csd_superblob_encode(decodedSuperblob);
									curSigInfo->signature.fs_blob_start = superblob;
									curSigInfo->signature.fs_blob_size = OSSwapBigToHostInt32(superblob->length);

									sigInfosToAttach[sigInfosToAttachCount++] = curSigInfo;
								}
								else {
									// If the signature does not reside inside our own address space, there is nothing we can do
									// Such a signature should have been caught by dyldhook so in reality this code path will probably never fire
									csd_superblob_free(decodedSuperblob);
									free(cdhashes);
									free(sigInfosToAttach);
									return -1;
								}
							}
						}

						cdhash_t cdhash;
						csd_code_directory_calculate_hash(bestCDBlob, &cdhash);
						if (!is_cdhash_trustcached(cdhash)) {
							memcpy(&cdhashes[cdhashesCount++], &cdhash, sizeof(cdhash_t));
						}
					}
				}
				csd_superblob_free(decodedSuperblob);
			}
		}
	}

	if (cdhashesCount > 0) {
		jb_trustcache_add_cdhashes(cdhashes, cdhashesCount);
	}

	int r = 0;
	if (sigInfosToAttachCount > 0) {
		// For every signature we have modified, we need to attach them to fd now
		for (uint32_t i = 0; i < sigInfosToAttachCount; i++) {
			struct siginfo *curSigInfo = sigInfosToAttach[i];
			int fd_r = fd_attach_signature(fd, &curSigInfo->signature);
			if (fd_r != 0) r = fd_r;
		}
	}
	
	free(sigInfosToAttach);
	free(cdhashes);
	return r;
}

static int cs_read_exact_at(int fd, void *buf, size_t size, off_t offset)
{
	uint8_t *cursor = (uint8_t *)buf;
	size_t done = 0;
	while (done < size) {
		ssize_t r = pread(fd, cursor + done, size - done, offset + done);
		if (r <= 0) return -1;
		done += (size_t)r;
	}
	return 0;
}

static uint32_t cs_rd_be32(const void *ptr)
{
	const uint8_t *b = (const uint8_t *)ptr;
	return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | (uint32_t)b[3];
}

static uint64_t cs_rd_be64(const void *ptr)
{
	const uint8_t *b = (const uint8_t *)ptr;
	return ((uint64_t)cs_rd_be32(b) << 32) | cs_rd_be32(b + 4);
}

static uint32_t cs_rd_le32(const void *ptr)
{
	const uint8_t *b = (const uint8_t *)ptr;
	return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}

static int cs_write_be32_at(int fd, uint32_t value, off_t offset)
{
	uint8_t b[4] = {
		(uint8_t)(value >> 24),
		(uint8_t)(value >> 16),
		(uint8_t)(value >> 8),
		(uint8_t)value,
	};
	return pwrite(fd, b, 4, offset) == 4 ? 0 : -1;
}

#define CS_FIX_SLICE_ERROR   -1
#define CS_FIX_SLICE_NOCHANGE 0
#define CS_FIX_SLICE_FIXED    1

static int cs_fix_slice(int fd, off_t sliceOffset, uint64_t sliceSize)
{
	uint8_t header[32];
	if (sliceSize < 32 || cs_read_exact_at(fd, header, sizeof(header), sliceOffset) != 0) return CS_FIX_SLICE_ERROR;
	if (cs_rd_le32(header) != 0xfeedfacf) return CS_FIX_SLICE_NOCHANGE; // MH_MAGIC_64
	uint32_t filetype = cs_rd_le32(header + 12);
	if (filetype != 2 && filetype != 6) return CS_FIX_SLICE_NOCHANGE; // MH_EXECUTE or MH_DYLIB

	uint32_t ncmds = cs_rd_le32(header + 16);
	uint32_t sizeofcmds = cs_rd_le32(header + 20);
	if (sizeofcmds > 0x100000 || (uint64_t)sizeofcmds + 32 > sliceSize) return CS_FIX_SLICE_ERROR;

	uint8_t *loadCommands = malloc(sizeofcmds ? sizeofcmds : 1);
	if (!loadCommands) return CS_FIX_SLICE_ERROR;
	if (cs_read_exact_at(fd, loadCommands, sizeofcmds, sliceOffset + 32) != 0) {
		free(loadCommands);
		return CS_FIX_SLICE_ERROR;
	}

	uint32_t codeSigDataOff = 0;
	uint32_t codeSigDataSize = 0;
	uint32_t commandOffset = 0;
	for (uint32_t i = 0; i < ncmds; i++) {
		if (commandOffset > sizeofcmds || sizeofcmds - commandOffset < 8) {
			free(loadCommands);
			return CS_FIX_SLICE_ERROR;
		}
		uint32_t cmd = cs_rd_le32(loadCommands + commandOffset);
		uint32_t cmdsize = cs_rd_le32(loadCommands + commandOffset + 4);
		if (cmdsize < 8 || cmdsize > sizeofcmds - commandOffset) {
			free(loadCommands);
			return CS_FIX_SLICE_ERROR;
		}
		if (cmd == 0x1d && cmdsize >= 16) { // LC_CODE_SIGNATURE
			codeSigDataOff = cs_rd_le32(loadCommands + commandOffset + 8);
			codeSigDataSize = cs_rd_le32(loadCommands + commandOffset + 12);
		}
		commandOffset += cmdsize;
	}
	free(loadCommands);

	if (codeSigDataOff == 0) return CS_FIX_SLICE_NOCHANGE;
	if ((uint64_t)codeSigDataOff > sliceSize ||
		(uint64_t)codeSigDataSize > sliceSize - codeSigDataOff ||
		codeSigDataSize < 0xC || codeSigDataSize > 0x4000000) {
		return CS_FIX_SLICE_ERROR;
	}

	uint8_t *signature = malloc(codeSigDataSize);
	if (!signature) return CS_FIX_SLICE_ERROR;
	if (cs_read_exact_at(fd, signature, codeSigDataSize, sliceOffset + codeSigDataOff) != 0) {
		free(signature);
		return CS_FIX_SLICE_ERROR;
	}

	int result = CS_FIX_SLICE_NOCHANGE;
	if (cs_rd_be32(signature) == 0xfade0cc0) { // CSMAGIC_EMBEDDED_SIGNATURE
		uint32_t length = cs_rd_be32(signature + 4);
		uint32_t count = cs_rd_be32(signature + 8);
		if (length > codeSigDataSize || (uint64_t)8 * count + 12 > length) {
			free(signature);
			return CS_FIX_SLICE_ERROR;
		}

		for (uint32_t i = 0; i < count; i++) {
			uint32_t slotType = cs_rd_be32(signature + 12 + 8 * i);
			uint32_t slotOffset = cs_rd_be32(signature + 16 + 8 * i);
			if (slotType == 0x10000) { // CSSLOT_SIGNATURESLOT
				if (slotOffset > length || length - slotOffset < 8) {
					free(signature);
					return CS_FIX_SLICE_ERROR;
				}
				// NOTE: do not skip CMS-signed binaries here. zsign re-signs
				// bundled Mach-Os with a CMS blob but leaves both the TeamID
				// and CS_ADHOC unset; TXM still requires CS_ADHOC unless a
				// TeamID is present (checked per CodeDirectory below).
			}
			else if (slotType == 0 || (slotType >= 0x1000 && slotType <= 0x1004)) {
				if (slotOffset > length || length - slotOffset < 0x34) {
					free(signature);
					return CS_FIX_SLICE_ERROR;
				}
				if (cs_rd_be32(signature + slotOffset) == 0xfade0c02 &&
					cs_rd_be32(signature + slotOffset + 8) >= 0x20200 &&
					cs_rd_be32(signature + slotOffset + 48) != 0) {
					free(signature);
					return result;
				}
			}
		}

		for (uint32_t i = 0; i < count; i++) {
			uint32_t slotType = cs_rd_be32(signature + 12 + 8 * i);
			uint32_t slotOffset = cs_rd_be32(signature + 16 + 8 * i);
			if ((slotType == 0 || (slotType >= 0x1000 && slotType <= 0x1004)) &&
				cs_rd_be32(signature + slotOffset) == 0xfade0c02) {
				uint32_t flags = cs_rd_be32(signature + slotOffset + 12);
				if ((flags & CS_ADHOC) == 0) {
					flags |= CS_ADHOC;
					if (cs_write_be32_at(fd, flags, sliceOffset + (off_t)codeSigDataOff + slotOffset + 12) != 0) {
						result = CS_FIX_SLICE_ERROR;
						break;
					}
					result = CS_FIX_SLICE_FIXED;
				}
			}
		}
	}

	free(signature);
	return result;
}

int csadhoc_fix_executable(const char *path)
{
	for (int pass = 0; pass < 2; pass++) {
		int fd = open(path, pass == 0 ? O_RDONLY : O_RDWR);
		if (fd < 0) return -1;

		struct stat st;
		if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 32) {
			close(fd);
			return pass == 0 ? 0 : -1;
		}

		uint8_t magicBytes[8];
		if (cs_read_exact_at(fd, magicBytes, sizeof(magicBytes), 0) != 0) {
			close(fd);
			return -1;
		}

		uint32_t magic = cs_rd_be32(magicBytes);
		int result = CS_FIX_SLICE_NOCHANGE;
		if (magic == 0xcafebabe || magic == 0xcafebabf) {
			uint32_t fatCount = cs_rd_be32(magicBytes + 4);
			if (fatCount > 16) {
				close(fd);
				return -1;
			}
			size_t entrySize = magic == 0xcafebabe ? 20 : 32;
			uint8_t entry[32];
			for (uint32_t i = 0; i < fatCount; i++) {
				if (cs_read_exact_at(fd, entry, entrySize, 8 + (off_t)i * entrySize) != 0) {
					result = CS_FIX_SLICE_ERROR;
					break;
				}
				uint64_t sliceOffset = magic == 0xcafebabe ? cs_rd_be32(entry + 8) : cs_rd_be64(entry + 8);
				uint64_t sliceSize = magic == 0xcafebabe ? cs_rd_be32(entry + 12) : cs_rd_be64(entry + 16);
				if (sliceOffset > (uint64_t)st.st_size || sliceSize > (uint64_t)st.st_size - sliceOffset) {
					result = CS_FIX_SLICE_ERROR;
					break;
				}
				int r = cs_fix_slice(fd, (off_t)sliceOffset, sliceSize);
				if (r < 0) result = CS_FIX_SLICE_ERROR;
				else if (r > 0) result = CS_FIX_SLICE_FIXED;
			}
		}
		else {
			result = cs_fix_slice(fd, 0, (uint64_t)st.st_size);
		}

		if (pass == 1 && result == CS_FIX_SLICE_FIXED) {
			fsync(fd);
		}
		close(fd);

		if (pass == 0 && result == CS_FIX_SLICE_NOCHANGE) return 0;
		if (pass == 1) return result;
	}
	return -1;
}
