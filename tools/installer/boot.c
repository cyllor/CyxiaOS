// AArch64 EL1 handoff. No resident UEFI services.
#include "efi.h"
#ifdef FUSION_NATIVE
#include "fusion/native.h"
#ifdef FUSION_COSMIC
#include "fusion/cosmic.h"
#endif
#endif

static Status fail(System *sys, Status status) {
#ifdef FUSION_NATIVE
    SAY("Press a key to return to firmware.\r\n");
    size_t index;
    sys->boot->wait(1,&sys->in->event,&index);
#else
    (void)sys;
#endif
    return status;
}

static uint64_t map[8192];

__attribute__((noreturn)) static void enter(uint64_t entry, uint64_t base) {
    // The UEFI application is identity mapped. Clean copied bytes to PoC
    // before disabling caches. No stack or firmware access after SCTLR changes.
    uint64_t ctr;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    size_t line = 4UL << ((ctr >> 16) & 15);
    for (uint64_t p = base; p < base + KERNEL_PAGES * 4096ULL; p += line)
        __asm__ volatile("dc cvac, %0" :: "r"(p) : "memory");
#ifdef FUSION_COSMIC
    for (uint64_t p=base+0x41ff0000; p<base+0x42000000+BROWSER_BYTES; p+=line)
        __asm__ volatile("dc cvac, %0" :: "r"(p) : "memory");
#endif
    __asm__ volatile(
        "msr daifset, #15\n"
        "dsb sy\n"
        "ic iallu\n"
        "dsb sy\n"
        "isb\n"
        "mrs x9, sctlr_el1\n"
        "bic x9, x9, #1\n"
        "bic x9, x9, #4\n"
        "bic x9, x9, #4096\n"
        "msr sctlr_el1, x9\n"
        "isb\n"
        "tlbi vmalle1\n"
        "dsb sy\n"
        "isb\n"
        "br %0" :: "r"(entry) : "x9", "memory");
    __builtin_unreachable();
}

Status efi_main(void *image, System *sys) {
    Services *boot = sys->boot;
    uint64_t el, entry = 0x40200000;
    __asm__ volatile("mrs %0, CurrentEL" : "=r"(el));
    if (el != 4 || !valid_payload(boot)) {
        SAY("CyxiaOS: expected EL1 and an intact kernel.\r\n");
        return fail(sys, EFI_ERROR(3));
    }
#ifdef FUSION_NATIVE
    if (!acpi((const Extended *)sys)) {
        SAY("CyxiaOS: expected Fusion ACPI, one CPU, GICv3 and virtual timer.\r\n");
        return fail(sys, EFI_ERROR(3));
    }
    if (!display_ok(boot)) {
        SAY("CyxiaOS: expected Fusion 1024x768 BGRX framebuffer.\r\n");
        return fail(sys, EFI_ERROR(3));
    }
#ifdef FUSION_COSMIC
    uint64_t base = 0x180000000ULL;
    entry = base + 0x200000;
    const size_t pages = 524288;
#else
    entry = 0x90200000;
    uint64_t base = 0x90000000;
    const size_t pages = 65536;
#endif
    boot->watchdog(0,0,0,NULL);
#else
    uint64_t base = entry;
    const size_t pages = KERNEL_PAGES;
#endif
    // AllocateAddress, EfiLoaderData. Covers all PT_LOAD memory including BSS.
    if (boot->allocate_pages(2, 2, pages, &base)) {
        SAY("CyxiaOS: kernel load range unavailable.\r\n");
        return fail(sys, EFI_ERROR(9));
    }
#if defined(FUSION_COSMIC) && defined(FUSION_CHROMIUM_INTERNET)
    // Dedicated non-overlapping private banks for four renderers.
    uint64_t renderer_base = 0x158000000ULL;
    if (boot->allocate_pages(2, 2, 4 * 40960, &renderer_base)) {
        SAY("CyxiaOS: renderer memory unavailable.\r\n");
        return fail(sys, EFI_ERROR(9));
    }
#endif
    boot->set((void *)base, KERNEL_PAGES * 4096ULL, 0);
    boot->copy((void *)base, payload, sizeof(payload));
#ifdef FUSION_COSMIC
#ifdef FUSION_CHROMIUM_INTERNET
    *(uint64_t *)(base + 0xe010) = renderer_base;
#endif
    if (!cosmic_load(image,sys,base)) {
        SAY("CyxiaOS: offline desktop boot files unavailable or invalid.\r\n");
        return fail(sys,EFI_ERROR(7));
    }
#endif
    SAY("CyxiaOS: starting local kernel\r\n");
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        size_t bytes = sizeof(map), key, stride;
        uint32_t version;
        if (boot->memory_map(&bytes, map, &key, &stride, &version))
            break;
        Status result = boot->exit_boot(image, key);
        if (!result)
            enter(entry, base);
        if (result != EFI_ERROR(2))
            break;
    }
    // A partially shut down firmware cannot safely resume console/boot I/O.
    for (;;) __asm__ volatile("wfe");
}
