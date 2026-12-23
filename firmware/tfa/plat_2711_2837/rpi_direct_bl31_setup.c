/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Unified Direct-Boot BL31 Setup for BCM2711 (Pi 4, GIC-400) and
 * BCM2837 (Pi 3 / Zero 2 W, GIC-less).
 */

#include <assert.h>
#include <inttypes.h>
#include <stdint.h>

#include <platform_def.h>

#include <arch_helpers.h>
#include <common/bl_common.h>
#ifdef RPI_HAVE_GIC
#include <drivers/arm/gicv2.h>
#endif
#include <lib/mmio.h>
#include <lib/xlat_tables/xlat_mmu_helpers.h>
#include <lib/xlat_tables/xlat_tables_defs.h>
#include <lib/xlat_tables/xlat_tables_v2.h>
#include <plat/common/platform.h>

#include <rpi_shared.h>

extern uint32_t stub_magic;
extern uint32_t dtb_ptr32;
extern uint32_t kernel_entry32;

extern void rpi_ftpm_el3_early_wdog(void);
extern uintptr_t rpi_ftpm_el3_cold_init(void *dtb, uintptr_t kernel_pa);

#ifdef RPI_HAVE_GIC
static const gicv2_driver_data_t rpi4_gic_data = {
	.gicd_base = RPI4_GIC_GICD_BASE,
	.gicc_base = RPI4_GIC_GICC_BASE,
};
#endif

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

uintptr_t rpi4_get_dtb_address(void)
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

void bl31_early_platform_setup2(u_register_t arg0, u_register_t arg1,
				u_register_t arg2, u_register_t arg3)
{
	(void)arg0; (void)arg1; (void)arg2; (void)arg3;

	rpi_ftpm_el3_early_wdog();

#ifdef RPI_HAVE_GIC
	mmio_write_32(RPI4_LOCAL_CONTROL_BASE_ADDRESS, 0);
	mmio_write_32(RPI4_LOCAL_CONTROL_PRESCALER, 0x80000000);
#else
	mmio_write_32(RPI3_INTC_BASE_ADDRESS + RPI3_INTC_CONTROL_OFFSET, 0);
	mmio_write_32(RPI3_INTC_BASE_ADDRESS + RPI3_INTC_PRESCALER_OFFSET, 0x80000000);
#endif

	ldelay(100000);
	rpi3_console_init();

	bl33_image_ep_info.pc   = plat_get_ns_image_entrypoint();
	bl33_image_ep_info.spsr = rpi3_get_spsr_for_bl33_entry();
	SET_SECURITY_STATE(bl33_image_ep_info.h.attr, NON_SECURE);

	bl33_image_ep_info.args.arg0 = rpi4_get_dtb_address();
	bl33_image_ep_info.args.arg1 = 0ULL;
	bl33_image_ep_info.args.arg2 = 0ULL;
	bl33_image_ep_info.args.arg3 = 0ULL;
}

void bl31_plat_arch_setup(void)
{
	/* Page 0: armstub8 header + PSCI hold-pen */
	mmap_add_region(0x00000000ULL, 0x00000000ULL, 0x00001000ULL,
			MT_NON_CACHEABLE | MT_RW | MT_SECURE);
	/* Shared CRB (0xD0000) + NVSync (0xE0000) */
	mmap_add_region(0x000D0000ULL, 0x000D0000ULL, 0x00020000ULL,
			MT_NON_CACHEABLE | MT_RW | MT_NS);
	/* Shared TCG2 Event Log (0xF0000) */
	mmap_add_region(0x000F0000ULL, 0x000F0000ULL, 0x00010000ULL,
			MT_MEMORY | MT_RW | MT_NS);
	/* Non-Secure lower DRAM [1 MB .. 1008 MB) (below 0x3F000000 BCM2837 MMIO) */
	mmap_add_region(0x00100000ULL, 0x00100000ULL, 0x3EF00000ULL,
			MT_MEMORY | MT_RW | MT_NS);

	/* Map Secure region [0x1000 .. 0xD0000) covering PROGBITS, boot_cfg, NV A/B & NOBITS */
	rpi3_setup_page_tables(BL31_BASE, 0x000D0000ULL - BL31_BASE,
			       BL_CODE_BASE, BL_CODE_END,
			       BL_RO_DATA_BASE, BL_RO_DATA_END
#if USE_COHERENT_MEM
			       , BL_COHERENT_RAM_BASE, BL_COHERENT_RAM_END
#endif
			      );

	enable_mmu_el3(0);
}

#ifndef RPI_HAVE_GIC
bool plat_ic_has_interrupt_type(unsigned int type)
{
	(void)type;
	return false;
}
#endif

void bl31_platform_setup(void)
{
#ifdef RPI_HAVE_GIC
	gicv2_driver_init(&rpi4_gic_data);
	gicv2_distif_init();
	gicv2_pcpu_distif_init();
	gicv2_cpuif_enable();
#endif
	bl33_image_ep_info.args.arg0 =
		rpi_ftpm_el3_cold_init((void *)rpi4_get_dtb_address(),
				       plat_get_ns_image_entrypoint());
}
