/*
 * This file is part of Darling.
 *
 * Copyright (C) 2026 Lubos Dolezel
 *
 * Darling is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Darling is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Darling.  If not, see <http://www.gnu.org/licenses/>.
 */

#include <mach-o/utils.h>
#include <mach-o/loader.h>
#include <mach-o/fat.h>
#include <crt_externs.h>
#include <errno.h>
#include <fcntl.h>
#include <libkern/OSByteOrder.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

struct arch_name {
	const char* name;
	cpu_type_t type;
	cpu_subtype_t subtype;
};

// Each name maps to the first entry with that name; the remaining entries
// are extra subtypes that have the same name.
static const struct arch_name arch_names[] = {
	{ "x86_64",   CPU_TYPE_X86_64,   CPU_SUBTYPE_X86_64_ALL },
	{ "x86_64h",  CPU_TYPE_X86_64,   CPU_SUBTYPE_X86_64_H },
	{ "i386",     CPU_TYPE_I386,     CPU_SUBTYPE_I386_ALL },
	{ "arm64",    CPU_TYPE_ARM64,    CPU_SUBTYPE_ARM64_ALL },
	{ "arm64",    CPU_TYPE_ARM64,    CPU_SUBTYPE_ARM64_V8 },
	{ "arm64e",   CPU_TYPE_ARM64,    CPU_SUBTYPE_ARM64E | CPU_SUBTYPE_PTRAUTH_ABI },
	{ "arm64_32", CPU_TYPE_ARM64_32, CPU_SUBTYPE_ARM64_32_V8 },
	{ "arm64_32", CPU_TYPE_ARM64_32, CPU_SUBTYPE_ARM64_32_ALL },
	{ "armv4t",   CPU_TYPE_ARM,      CPU_SUBTYPE_ARM_V4T },
	{ "armv6",    CPU_TYPE_ARM,      CPU_SUBTYPE_ARM_V6 },
	{ "armv7",    CPU_TYPE_ARM,      CPU_SUBTYPE_ARM_V7 },
	{ "armv7s",   CPU_TYPE_ARM,      CPU_SUBTYPE_ARM_V7S },
	{ "armv7k",   CPU_TYPE_ARM,      CPU_SUBTYPE_ARM_V7K },
	{ "armv6m",   CPU_TYPE_ARM,      CPU_SUBTYPE_ARM_V6M },
	{ "armv7m",   CPU_TYPE_ARM,      CPU_SUBTYPE_ARM_V7M },
	{ "armv7em",  CPU_TYPE_ARM,      CPU_SUBTYPE_ARM_V7EM },
	{ "ppc",      CPU_TYPE_POWERPC,  CPU_SUBTYPE_POWERPC_ALL },
};

#define ARCH_COUNT (sizeof(arch_names) / sizeof(arch_names[0]))

bool macho_cpu_type_for_arch_name(const char* archName, cpu_type_t* type, cpu_subtype_t* subtype)
{
	for (size_t i = 0; i < ARCH_COUNT; i++) {
		if (strcmp(archName, arch_names[i].name) == 0) {
			*type = arch_names[i].type;
			*subtype = arch_names[i].subtype;
			return true;
		}
	}
	return false;
}

const char* macho_arch_name_for_cpu_type(cpu_type_t type, cpu_subtype_t subtype)
{
	cpu_subtype_t masked = subtype & ~CPU_SUBTYPE_MASK;

	if (type == CPU_TYPE_ARM64) {
		// The capability bits of an arm64 subtype describe the pointer
		// authentication ABI, which only arm64e has.
		if (masked == CPU_SUBTYPE_ARM64E)
			return "arm64e";
		if ((subtype & CPU_SUBTYPE_MASK) != 0)
			return NULL;
	}

	for (size_t i = 0; i < ARCH_COUNT; i++) {
		if (arch_names[i].type == type && (arch_names[i].subtype & ~CPU_SUBTYPE_MASK) == masked)
			return arch_names[i].name;
	}
	return NULL;
}

const char* macho_arch_name_for_mach_header(const struct mach_header* mh)
{
	if (mh == NULL)
		mh = (const struct mach_header*) _NSGetMachExecuteHeader();
	if (mh->magic != MH_MAGIC && mh->magic != MH_MAGIC_64)
		return NULL;
	return macho_arch_name_for_cpu_type(mh->cputype, mh->cpusubtype);
}

// Checks that a thin Mach-O image of the given size starts with a header whose
// load commands fit. Returns 0, EFTYPE or EBADMACHO.
static int check_slice(const uint8_t* p, uint64_t size)
{
	const struct mach_header* mh = (const struct mach_header*) p;
	size_t header_size;

	if (size < sizeof(struct mach_header))
		return EFTYPE;
	if (mh->magic == MH_MAGIC_64)
		header_size = sizeof(struct mach_header_64);
	else if (mh->magic == MH_MAGIC)
		header_size = sizeof(struct mach_header);
	else
		return EFTYPE;
	if (size < header_size || mh->sizeofcmds > size - header_size)
		return EBADMACHO;
	return 0;
}

static bool is_macho(const uint8_t* p, uint64_t size)
{
	uint32_t magic;

	if (size < sizeof(magic))
		return false;
	memcpy(&magic, p, sizeof(magic));
	return magic == MH_MAGIC || magic == MH_MAGIC_64;
}

static int for_each_slice_in_map(const uint8_t* base, uint64_t size,
	void (^callback)(const struct mach_header* slice, uint64_t offset, size_t size, bool* stop))
{
	uint32_t magic;
	bool stop = false;

	if (size < sizeof(magic))
		return EFTYPE;
	memcpy(&magic, base, sizeof(magic));

	if (magic == FAT_CIGAM || magic == FAT_CIGAM_64) {
		bool is64 = magic == FAT_CIGAM_64;
		size_t entry_size = is64 ? sizeof(struct fat_arch_64) : sizeof(struct fat_arch);
		uint32_t count = OSSwapBigToHostInt32(((const struct fat_header*) base)->nfat_arch);

		if (count > (size - sizeof(struct fat_header)) / entry_size)
			return EBADMACHO;

		// Validate every slice before calling back, so that a malformed file
		// reports EBADMACHO without having handed out any slice.
		for (int pass = 0; pass < 2 && !stop; pass++) {
			for (uint32_t i = 0; i < count && !stop; i++) {
				const uint8_t* entry = base + sizeof(struct fat_header) + i * entry_size;
				uint64_t offset, slice_size;

				if (is64) {
					const struct fat_arch_64* a = (const struct fat_arch_64*) entry;
					offset = OSSwapBigToHostInt64(a->offset);
					slice_size = OSSwapBigToHostInt64(a->size);
				} else {
					const struct fat_arch* a = (const struct fat_arch*) entry;
					offset = OSSwapBigToHostInt32(a->offset);
					slice_size = OSSwapBigToHostInt32(a->size);
				}
				if (offset > size || slice_size > size - offset)
					return EBADMACHO;
				// Slices of a universal static library are archives, not Mach-O images.
				if (is_macho(base + offset, slice_size) && check_slice(base + offset, slice_size) != 0)
					return EBADMACHO;
				if (pass == 1 && callback != NULL)
					callback((const struct mach_header*) (base + offset), offset, (size_t) slice_size, &stop);
			}
		}
		return 0;
	}

	int err = check_slice(base, size);
	if (err != 0)
		return err;
	if (callback != NULL)
		callback((const struct mach_header*) base, 0, (size_t) size, &stop);
	return 0;
}

static int map_fd(int fd, const uint8_t** base, uint64_t* size)
{
	struct stat st;

	if (fstat(fd, &st) != 0)
		return errno;
	if (!S_ISREG(st.st_mode) || st.st_size <= 0)
		return EFTYPE;
	void* p = mmap(NULL, (size_t) st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (p == MAP_FAILED)
		return errno;
	*base = p;
	*size = (uint64_t) st.st_size;
	return 0;
}

int macho_for_each_slice_in_fd(int fd,
	void (^callback)(const struct mach_header* slice, uint64_t offset, size_t size, bool* stop))
{
	const uint8_t* base;
	uint64_t size;
	int err = map_fd(fd, &base, &size);

	if (err != 0)
		return err;
	err = for_each_slice_in_map(base, size, callback);
	munmap((void*) base, (size_t) size);
	return err;
}

int macho_for_each_slice(const char* path,
	void (^callback)(const struct mach_header* slice, uint64_t offset, size_t size, bool* stop))
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		return errno;
	int err = macho_for_each_slice_in_fd(fd, callback);
	close(fd);
	return err;
}

// The platform the image was built for, or 0 if it does not say.
static uint32_t slice_platform(const struct mach_header* mh)
{
	const uint8_t* cmd = (const uint8_t*) mh +
		(mh->magic == MH_MAGIC_64 ? sizeof(struct mach_header_64) : sizeof(struct mach_header));
	const uint8_t* end = cmd + mh->sizeofcmds;

	for (uint32_t i = 0; i < mh->ncmds && cmd + sizeof(struct load_command) <= end; i++) {
		const struct load_command* lc = (const struct load_command*) cmd;

		if (lc->cmdsize < sizeof(struct load_command) || lc->cmdsize > (size_t) (end - cmd))
			break;
		if (lc->cmd == LC_BUILD_VERSION && lc->cmdsize >= sizeof(struct build_version_command))
			return ((const struct build_version_command*) lc)->platform;
		if (lc->cmd == LC_VERSION_MIN_MACOSX)
			return PLATFORM_MACOS;
		cmd += lc->cmdsize;
	}
	return 0;
}

// How much this process would want to load the slice: 0 when it cannot be
// loaded, higher is better.
static int slice_rank(const struct mach_header* mh)
{
	cpu_subtype_t sub = mh->cpusubtype & ~CPU_SUBTYPE_MASK;
	uint32_t platform = slice_platform(mh);

	if (platform != 0 && platform != PLATFORM_MACOS && platform != PLATFORM_MACCATALYST)
		return 0;

#if defined(__arm64__) || defined(__aarch64__)
	if (mh->cputype != CPU_TYPE_ARM64)
		return 0;
	if (sub == CPU_SUBTYPE_ARM64E)
		return 3;
	if (sub == CPU_SUBTYPE_ARM64_ALL || sub == CPU_SUBTYPE_ARM64_V8)
		return 2;
	return 0;
#elif defined(__x86_64__) || defined(__i386__)
	const struct mach_header* self = (const struct mach_header*) _NSGetMachExecuteHeader();

	// A main executable is what the kernel would pick, which prefers 64-bit;
	// anything else has to match the architecture of this process.
	if (mh->filetype == MH_EXECUTE || self->cputype == CPU_TYPE_X86_64) {
		if (mh->cputype == CPU_TYPE_X86_64 && sub == CPU_SUBTYPE_X86_64_ALL)
			return 3;
		if (mh->cputype == CPU_TYPE_X86_64 && sub == CPU_SUBTYPE_X86_64_H)
			return 2;
	}
	if ((mh->filetype == MH_EXECUTE || self->cputype == CPU_TYPE_I386) && mh->cputype == CPU_TYPE_I386)
		return 1;
	return 0;
#else
	return 0;
#endif
}

static int best_slice_in_map(const uint8_t* base, uint64_t size,
	void (^bestSlice)(const struct mach_header* slice, uint64_t offset, size_t size))
{
	__block const struct mach_header* best = NULL;
	__block uint64_t best_offset = 0;
	__block size_t best_size = 0;
	__block int best_rank = 0;

	int err = for_each_slice_in_map(base, size, ^(const struct mach_header* slice, uint64_t offset, size_t slice_size, bool* stop) {
		int rank = is_macho((const uint8_t*) slice, slice_size) ? slice_rank(slice) : 0;
		if (rank > best_rank) {
			best = slice;
			best_offset = offset;
			best_size = slice_size;
			best_rank = rank;
		}
	});
	if (err != 0)
		return err;
	if (best == NULL)
		return EBADARCH;
	if (bestSlice != NULL)
		bestSlice(best, best_offset, best_size);
	return 0;
}

int macho_best_slice_in_fd(int fd,
	void (^bestSlice)(const struct mach_header* slice, uint64_t offset, size_t size))
{
	const uint8_t* base;
	uint64_t size;
	int err = map_fd(fd, &base, &size);

	if (err != 0)
		return err;
	err = best_slice_in_map(base, size, bestSlice);
	munmap((void*) base, (size_t) size);
	return err;
}

int macho_best_slice(const char* path,
	void (^bestSlice)(const struct mach_header* slice, uint64_t offset, size_t size))
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		return errno;
	int err = macho_best_slice_in_fd(fd, bestSlice);
	close(fd);
	return err;
}
