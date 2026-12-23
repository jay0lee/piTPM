/* SPDX-License-Identifier: BSD-3-Clause */
#include <assert.h>
#include <inttypes.h>
#include <stdint.h>

#include <platform_def.h>
#include <arch_helpers.h>
#include <common/bl_common.h>
#include <drivers/arm/gicv2.h>
#include <lib/mmio.h>
#include <lib/xlat_tables/xlat_mmu_helpers.h>
#include <lib/xlat_tables/xlat_tables_defs.h>
#include <lib/xlat_tables/xlat_tables_v2.h>
#include <plat/common/platform.h>

#include <rpi_shared.h>
#include <rpi5_private.h>

extern uint32_t stub_magic;
extern uint32_t dtb_ptr32;
extern uint32_t kernel_entry32;

extern void rpi_ftpm_el3_early_wdog(void);
extern uintptr_t rpi_ftpm_el3_cold_init(void *dtb, uintptr_t kernel_pa);

static const gicv2_driver_data_t rpi5_gic_data = {
	.gicd_base = RPI5_GIC_GICD_BASE,
	.gicc_base = RPI5_GIC_GICC_BASE,
};

static entry_point_info_t bl32_image_ep_info;
static entry_point_info_t bl33_image_ep_info;

entry_point_info_t *bl31_plat_get_next_image_ep_info(uint32_t type)
{
	entry_point_info_t *next_image_info;

	assert(sec_state_is_valid(type) != 0);
	next_image_info = (type == NON_SECURE) ? &bl33_image_ep_info : &bl32_image_ep_info;
	return next_image_info->pc ? next_image_info : NULL;
}

uintptr_t plat_get_ns_image_entrypoint(void)
{
	if (stub_magic == 0)
		return kernel_entry32;
	return 0x200000;
}

static uintptr_t rpi5_get_dtb_address(void)
{
	if (stub_magic == 0)
		return dtb_ptr32;
	return 0;
}

static void ldelay(register_t delay)
{
	__asm__ volatile (
		"1:\tcbz %0, 2f\n\t"
		"sub %0, %0, #1\n\t"
		"b 1b\n"
		"2:"
		: "=&r" (delay) : "0" (delay)
	);
}

CASSERT(RPI5_ARM_TIMER64 >= PLAT_RPI3_TM_ENTRYPOINT +
	PLAT_RPI3_TRUSTED_MAILBOX_SIZE, assert_arm_timer64_overlaps_tm);

void rpi5_timer_init(void)
{
	uint64_t t = mmio_read_64(RPI5_ARM_TIMER64);

	mmio_write_32(RPI4_LOCAL_CONTROL_BASE_ADDRESS, 0);
	mmio_write_32(RPI4_LOCAL_CONTROL_PRESCALER, 0x80000000);
	mmio_write_32(RPI5_LOCAL_TIMER_LS, (uint32_t)t);
	mmio_write_32(RPI5_LOCAL_TIMER_MS, (uint32_t)(t >> 32));
}

void rpi5_timer_save(void)
{
	uint32_t ls = mmio_read_32(RPI5_LOCAL_TIMER_LS);
	uint32_t ms = mmio_read_32(RPI5_LOCAL_TIMER_MS);

	mmio_write_64(RPI5_ARM_TIMER64, ((uint64_t)ms << 32) | ls);
}

void bl31_early_platform_setup2(u_register_t arg0, u_register_t arg1,
				u_register_t arg2, u_register_t arg3)
{
	(void)arg0; (void)arg1; (void)arg2; (void)arg3;

	rpi_ftpm_el3_early_wdog();

	rpi5_timer_init();
	ldelay(100000);
	rpi5_console_init();

	bl33_image_ep_info.pc   = plat_get_ns_image_entrypoint();
	bl33_image_ep_info.spsr = rpi5_get_spsr_for_bl33_entry();
	SET_SECURITY_STATE(bl33_image_ep_info.h.attr, NON_SECURE);

	bl33_image_ep_info.args.arg0 = rpi5_get_dtb_address();
	bl33_image_ep_info.args.arg1 = 0ULL;
	bl33_image_ep_info.args.arg2 = 0ULL;
	bl33_image_ep_info.args.arg3 = 0ULL;
}

void bl31_plat_arch_setup(void)
{
	/* Page 0: armstub8 header + PSCI mailbox + S3 timer */
	mmap_add_region(0x00000000ULL, 0x00000000ULL, 0x00001000ULL,
			MT_NON_CACHEABLE | MT_RW | MT_SECURE);
	/* Shared CRB (0xD0000) + NVSync (0xE0000) */
	mmap_add_region(0x000D0000ULL, 0x000D0000ULL, 0x00020000ULL,
			MT_NON_CACHEABLE | MT_RW | MT_NS);
	/* Shared TCG2 Event Log (0xF0000) */
	mmap_add_region(0x000F0000ULL, 0x000F0000ULL, 0x00010000ULL,
			MT_MEMORY | MT_RW | MT_NS);
	/* Non-Secure lower DRAM [1 MB .. 1008 MB) for measured boot & DTB fixup */
	mmap_add_region(0x00100000ULL, 0x00100000ULL, 0x3EF00000ULL,
			MT_MEMORY | MT_RW | MT_NS);

	/* Map entire Secure region [0x1000 .. 0xD0000) covering PROGBITS, boot_cfg, NV A/B & NOBITS */
	rpi5_setup_page_tables(BL31_BASE, 0x000D0000ULL - BL31_BASE,
			       BL_CODE_BASE, BL_CODE_END,
			       BL_RO_DATA_BASE, BL_RO_DATA_END);

	enable_mmu_el3(0);
}

void rpi5_gic_init(void)
{
	gicv2_distif_init();
	gicv2_pcpu_distif_init();
	gicv2_cpuif_enable();
}

void bl31_platform_setup(void)
{
	gicv2_driver_init(&rpi5_gic_data);
	rpi5_gic_init();
	bl33_image_ep_info.args.arg0 =
		rpi_ftpm_el3_cold_init((void *)rpi5_get_dtb_address(),
				       plat_get_ns_image_entrypoint());
}
