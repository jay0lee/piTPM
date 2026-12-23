# SPDX-License-Identifier: BSD-3-Clause
all: debs

sources:
	./scripts/fetch-sources.sh

test: sources
	./tests/run_unit_tests.sh

firmware: sources
	./firmware/ftpm-el3/build_ftpm_el3.sh
	./firmware/tfa/build_tfa_all.sh

userspace:
	$(MAKE) -C userspace all

kmod:
	$(MAKE) -C kernel/rpi-ftpm-dkms all

debs:
	./scripts/build-pi.sh

clean:
	$(MAKE) -C userspace clean
	$(MAKE) -C kernel/rpi-ftpm-dkms clean || true
	rm -rf build dist debian/.debhelper debian/pitpm debian/rpi-ftpm debian/rpi-ftpm-dkms debian/files debian/*.substvars debian/*.debhelper*

.PHONY: all sources test firmware userspace kmod debs clean
