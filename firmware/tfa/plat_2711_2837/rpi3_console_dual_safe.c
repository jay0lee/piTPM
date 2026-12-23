/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Safe UART registration for BCM2711 (Pi 4) & BCM2837 (Pi 3 / Zero 2 W):
 * Only register an EL3 boot console if GPIO 14 is explicitly muxed to
 * ALT5 (Mini-UART) or ALT0 (PL011 header UART). When serial is disabled
 * in config.txt, return 1 without touching PL011 so onboard Bluetooth HCI
 * (GPIO 32/33) is never disturbed and rpi3_console_init() never panics.
 */

#include <drivers/arm/pl011.h>
#include <drivers/console.h>
#include <drivers/rpi3/gpio/rpi3_gpio.h>
#include <drivers/ti/uart/uart_16550.h>
#include <platform_def.h>

#include <rpi_shared.h>

int rpi3_register_used_uart(console_t *console)
{
	int sel;

	rpi3_gpio_init();
	sel = rpi3_gpio_get_select(14);

	if (sel == RPI3_GPIO_FUNC_ALT5) {
		return console_16550_register(PLAT_RPI_MINI_UART_BASE,
					      0,
					      PLAT_RPI_UART_BAUDRATE,
					      console);
	}
	if (sel == RPI3_GPIO_FUNC_ALT0) {
		return console_pl011_register(PLAT_RPI_PL011_UART_BASE,
					      PLAT_RPI_PL011_UART_CLOCK,
					      PLAT_RPI_UART_BAUDRATE,
					      console);
	}
	/* Serial disabled on GPIO 14/15 -> keep console silent & return non-zero success */
	return 1;
}
