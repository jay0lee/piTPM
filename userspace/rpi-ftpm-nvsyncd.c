/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * rpi-ftpm-nvsyncd.c - Event-driven Encrypted A/B NV Persistence Daemon
 *
 * Monitors /dev/rpi-ftpm-nv via poll() and commits EL3-sealed 20 KB AES-CTR +
 * HMAC-SHA256 TPM NV slots to both:
 *   1. /var/lib/rpi-ftpm/nv-<soc>-slot-{a,b}.bin (atomic rename mirror)
 *   2. /boot/firmware/armstub8-<soc>-ftpm.bin at fixed offset 0x50000 (Slot A)
 *      or 0x55000 (Slot B) using 2-phase payload-then-header fdatasync()
 *      without altering file length or FAT32 cluster chains.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../include/rpi_ftpm_abi.h"

#define NV_DEV_PATH     "/dev/rpi-ftpm-nv"
#define MIRROR_DIR      "/var/lib/rpi-ftpm"
#define BOOT_FW_DIR     "/boot/firmware"

static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig)
{
	(void)sig;
	g_stop = 1;
}

static const char *soc_stub_filename(uint32_t soc_id)
{
	switch (soc_id) {
	case RPI_FTPM_SOC_BCM2712: return "armstub8-2712-ftpm.bin";
	case RPI_FTPM_SOC_BCM2711: return "armstub8-2711-ftpm.bin";
	case RPI_FTPM_SOC_BCM2837: return "armstub8-2837-ftpm.bin";
	default:                   return NULL;
	}
}

static int pwrite_all(int fd, const void *buf, size_t len, off_t off)
{
	const uint8_t *p = (const uint8_t *)buf;

	while (len > 0) {
		ssize_t w = pwrite(fd, p, len, off);

		if (w < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		p   += (size_t)w;
		off += (off_t)w;
		len -= (size_t)w;
	}
	return 0;
}

static int pread_all(int fd, void *buf, size_t len, off_t off)
{
	uint8_t *p = (uint8_t *)buf;

	while (len > 0) {
		ssize_t r = pread(fd, p, len, off);

		if (r < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (r == 0)
			return -1;
		p   += (size_t)r;
		off += (off_t)r;
		len -= (size_t)r;
	}
	return 0;
}

static int write_mirror_slot(uint32_t soc_id, uint32_t slot_idx,
			     const uint8_t slot_data[RPI_FTPM_NV_SLOT_SIZE])
{
	char final_path[256];
	char tmp_path[288];
	int fd;

	if (mkdir(MIRROR_DIR, 0700) < 0 && errno != EEXIST) {
		perror("mkdir " MIRROR_DIR);
		return -1;
	}
	(void)chmod(MIRROR_DIR, 0700);

	snprintf(final_path, sizeof(final_path), "%s/nv-%04x-slot-%c.bin",
		 MIRROR_DIR, soc_id, (slot_idx == 0U) ? 'a' : 'b');
	snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%d", final_path, (int)getpid());

	fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (fd < 0) {
		perror("open mirror tmp");
		return -1;
	}
	if (pwrite_all(fd, slot_data, RPI_FTPM_NV_SLOT_SIZE, 0) < 0 ||
	    fdatasync(fd) < 0) {
		perror("write mirror tmp");
		close(fd);
		unlink(tmp_path);
		return -1;
	}
	close(fd);

	if (rename(tmp_path, final_path) < 0) {
		perror("rename mirror");
		unlink(tmp_path);
		return -1;
	}
	return 0;
}

static int write_boot_armstub_slot(uint32_t soc_id, uint32_t slot_idx,
				   const uint8_t slot_data[RPI_FTPM_NV_SLOT_SIZE])
{
	const char *fname = soc_stub_filename(soc_id);
	char path[256];
	struct stat st;
	off_t slot_off;
	int fd;

	if (!fname) {
		fprintf(stderr, "nvsyncd: unknown soc_id 0x%x\n", soc_id);
		return -1;
	}
	snprintf(path, sizeof(path), "%s/%s", BOOT_FW_DIR, fname);

	fd = open(path, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "nvsyncd: cannot open %s: %s\n", path, strerror(errno));
		return -1;
	}
	if (fstat(fd, &st) < 0 || (uint64_t)st.st_size != RPI_FTPM_ARMSTUB_TOTAL_SIZE) {
		fprintf(stderr, "nvsyncd: unexpected size on %s (%lld != %u)\n",
			path, (long long)st.st_size, RPI_FTPM_ARMSTUB_TOTAL_SIZE);
		close(fd);
		return -1;
	}

	slot_off = (slot_idx == 0U) ? (off_t)RPI_FTPM_SLOT_A_FILE_OFFSET
				    : (off_t)RPI_FTPM_SLOT_B_FILE_OFFSET;

	/*
	 * Two-phase commit in-place:
	 *   1. Write 16 KB encrypted payload (+4096..+20479) and fdatasync()
	 *   2. Commit 4 KB HMAC-authenticated header (+0..+4095) and fdatasync()
	 */
	if (pwrite_all(fd, slot_data + RPI_FTPM_NV_HDR_SIZE,
		       RPI_FTPM_NV_RAW_SIZE, slot_off + RPI_FTPM_NV_HDR_SIZE) < 0 ||
	    fdatasync(fd) < 0 ||
	    pwrite_all(fd, slot_data, RPI_FTPM_NV_HDR_SIZE, slot_off) < 0 ||
	    fdatasync(fd) < 0) {
		perror("nvsyncd: pwrite/fdatasync armstub slot");
		close(fd);
		return -1;
	}

	close(fd);
	return 0;
}

static int sync_pending_once(int dev_fd)
{
	struct rpi_ftpm_nvsync_shm shm;
	const struct rpi_ftpm_nv_slot_hdr *hdr;
	uint64_t ack_seq;
	int lock_fd;
	int rc = -1;

	if (mkdir(MIRROR_DIR, 0700) < 0 && errno != EEXIST) {
		perror("mkdir " MIRROR_DIR);
		return -1;
	}
	lock_fd = open(MIRROR_DIR "/.nvsync.lock", O_RDWR | O_CREAT | O_CLOEXEC, 0600);
	if (lock_fd < 0) {
		perror("open " MIRROR_DIR "/.nvsync.lock");
		return -1;
	}
	while (flock(lock_fd, LOCK_EX) < 0) {
		if (errno == EINTR)
			continue;
		perror("flock");
		close(lock_fd);
		return -1;
	}

	if (pread_all(dev_fd, &shm, sizeof(shm), 0) < 0) {
		perror("nvsyncd: pread /dev/rpi-ftpm-nv");
		goto out;
	}
	if (shm.magic != RPI_FTPM_NVSYNC_MAGIC) {
		fprintf(stderr, "nvsyncd: invalid NVSYNC magic 0x%llx\n",
			(unsigned long long)shm.magic);
		goto out;
	}
	if (shm.staged_seq <= shm.synced_seq || shm.staged_seq == 0ULL) {
		rc = 0;
		goto out;
	}

	hdr = (const struct rpi_ftpm_nv_slot_hdr *)shm.slot_data;
	if (hdr->magic != RPI_FTPM_SLOT_MAGIC || hdr->seq != shm.staged_seq) {
		fprintf(stderr, "nvsyncd: staged slot header mismatch\n");
		goto out;
	}

	if (write_mirror_slot(shm.soc_id, shm.target_slot, shm.slot_data) < 0) {
		goto out;
	}
	if (write_boot_armstub_slot(shm.soc_id, shm.target_slot, shm.slot_data) < 0) {
		goto out;
	}

	ack_seq = shm.staged_seq;
	if (ioctl(dev_fd, RPI_FTPM_IOC_ACK_NV, &ack_seq) < 0) {
		perror("nvsyncd: ioctl(ACK_NV)");
		goto out;
	}

	fprintf(stdout, "rpi-ftpm-nvsyncd: persisted seq=%llu to Slot %c (SoC=0x%04x)\n",
		(unsigned long long)ack_seq,
		(shm.target_slot == 0U) ? 'A' : 'B',
		shm.soc_id);
	fflush(stdout);
	rc = 0;

out:
	(void)flock(lock_fd, LOCK_UN);
	close(lock_fd);
	return rc;
}

static void send_orderly_tpm_shutdown(void)
{
	/* TPM2_Shutdown(TPM_SU_CLEAR = 0x0000) */
	static const uint8_t cmd[12] = {
		0x80, 0x01, 0x00, 0x00, 0x00, 0x0C,
		0x00, 0x00, 0x01, 0x45, 0x00, 0x00
	};
	uint8_t rsp[64];
	int tfd = open("/dev/tpmrm0", O_RDWR | O_CLOEXEC);

	if (tfd < 0)
		tfd = open("/dev/tpm0", O_RDWR | O_CLOEXEC);
	if (tfd < 0)
		return;

	if (write(tfd, cmd, sizeof(cmd)) == (ssize_t)sizeof(cmd)) {
		(void)read(tfd, rsp, sizeof(rsp));
	}
	close(tfd);
}

int main(int argc, char **argv)
{
	int once_mode     = (argc > 1 && strcmp(argv[1], "--once") == 0);
	int shutdown_mode = (argc > 1 && strcmp(argv[1], "--shutdown") == 0);
	int dev_fd;

	dev_fd = open(NV_DEV_PATH, O_RDWR | O_CLOEXEC);
	if (dev_fd < 0) {
		if (errno == ENOENT || errno == ENODEV) {
			return 0;
		}
		perror("open " NV_DEV_PATH);
		return 1;
	}

	if (once_mode || shutdown_mode) {
		int rc;

		if (shutdown_mode)
			send_orderly_tpm_shutdown();
		rc = sync_pending_once(dev_fd);
		close(dev_fd);
		return (rc == 0) ? 0 : 1;
	}

	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_sig;
	sigaction(SIGINT,  &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);

	/* Flush any cold-boot manufactured NV immediately on startup */
	(void)sync_pending_once(dev_fd);

	while (!g_stop) {
		struct pollfd pfd = {
			.fd     = dev_fd,
			.events = POLLIN | POLLRDNORM,
		};
		int prc = poll(&pfd, 1, 5000);

		if (prc < 0) {
			if (errno == EINTR)
				continue;
			perror("poll");
			break;
		}
		if (prc > 0 && (pfd.revents & (POLLIN | POLLRDNORM))) {
			(void)sync_pending_once(dev_fd);
		}
	}

	/* Final flush before daemon exit / system shutdown */
	(void)sync_pending_once(dev_fd);
	close(dev_fd);
	return 0;
}
