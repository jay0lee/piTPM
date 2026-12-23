/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * rpi-ftpm-ctl.c - Administration & Fail-Safe Tryboot CLI for rpi-ftpm
 *
 * Commands:
 *   status                    Show EL3 fTPM state, key bindings, NV sync & boot status
 *   sync                      Force-stage EL3 NV and flush immediately to disk
 *   stage-tryboot             Configure /boot/firmware/tryboot.txt (leaves config.txt untouched!)
 *                             and arm EL3 16s boot watchdog in armstub headers
 *   commit-boot [--keep-wdog] Activate multi-board [pi5]/[pi4]/[pi3]/[pi02] block in config.txt
 *   uncommit-boot             Remove rpi-ftpm block from config.txt
 *   factory-reset --yes       Wipe & re-manufacture TPM 2.0 seeds and flush to disk
 *   lock-reset                Block factory-reset in EL3 until next reboot
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../include/rpi_ftpm_abi.h"

#define NV_DEV_PATH     "/dev/rpi-ftpm-nv"
#define CONFIG_TXT      "/boot/firmware/config.txt"
#define TRYBOOT_TXT     "/boot/firmware/tryboot.txt"
#define MARKER_BEGIN    "# --- BEGIN rpi-ftpm ---"
#define MARKER_END      "# --- END rpi-ftpm ---"

static const char *MANAGED_BLOCK =
	"# --- BEGIN rpi-ftpm ---\n"
	"[pi5]\n"
	"armstub=armstub8-2712-ftpm.bin\n"
	"[pi4]\n"
	"enable_gic=1\n"
	"armstub=armstub8-2711-ftpm.bin\n"
	"[pi3]\n"
	"arm_64bit=1\n"
	"armstub=armstub8-2837-ftpm.bin\n"
	"[pi02]\n"
	"arm_64bit=1\n"
	"armstub=armstub8-2837-ftpm.bin\n"
	"[all]\n"
	"# --- END rpi-ftpm ---\n";

static int set_armstub_wdog_flag(const char *path, int enable)
{
	struct rpi_ftpm_boot_cfg cfg;
	int fd = open(path, O_RDWR | O_CLOEXEC);

	if (fd < 0) {
		if (errno == ENOENT)
			return 0;
		perror(path);
		return -1;
	}
	if (pread(fd, &cfg, sizeof(cfg), RPI_FTPM_BOOT_CFG_OFFSET) != (ssize_t)sizeof(cfg)) {
		close(fd);
		return -1;
	}
	if (cfg.magic != RPI_FTPM_BOOT_CFG_MAGIC) {
		close(fd);
		return -1;
	}
	if (enable)
		cfg.flags |= RPI_FTPM_BOOT_FLAG_ARM_WDOG;
	else
		cfg.flags &= ~RPI_FTPM_BOOT_FLAG_ARM_WDOG;

	if (pwrite(fd, &cfg, sizeof(cfg), RPI_FTPM_BOOT_CFG_OFFSET) != (ssize_t)sizeof(cfg) ||
	    fdatasync(fd) < 0) {
		perror("pwrite boot_cfg");
		close(fd);
		return -1;
	}
	close(fd);
	return 0;
}

static void update_all_stubs_wdog(int enable)
{
	static const char *stubs[] = {
		"/boot/firmware/armstub8-2712-ftpm.bin",
		"/boot/firmware/armstub8-2711-ftpm.bin",
		"/boot/firmware/armstub8-2837-ftpm.bin",
	};
	for (size_t i = 0; i < 3; i++) {
		(void)set_armstub_wdog_flag(stubs[i], enable);
	}
}

static char *read_text_file(const char *path, size_t *out_len)
{
	FILE *f = fopen(path, "rb");
	long sz;
	char *buf;

	if (!f)
		return NULL;
	if (fseek(f, 0, SEEK_END) != 0 || (sz = ftell(f)) < 0 || fseek(f, 0, SEEK_SET) != 0) {
		fclose(f);
		return NULL;
	}
	buf = calloc(1, (size_t)sz + 2U);
	if (!buf) {
		fclose(f);
		return NULL;
	}
	if (sz > 0 && fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
		free(buf);
		fclose(f);
		return NULL;
	}
	fclose(f);
	if (out_len)
		*out_len = (size_t)sz;
	return buf;
}

static char *strip_managed_block(const char *src)
{
	const char *b = strstr(src, MARKER_BEGIN);
	char *out = calloc(1, strlen(src) + 2U);

	if (!out)
		return NULL;
	if (!b) {
		strcpy(out, src);
		return out;
	}
	const char *e = strstr(b, MARKER_END);
	size_t prefix_len = (size_t)(b - src);

	memcpy(out, src, prefix_len);
	if (e) {
		e += strlen(MARKER_END);
		if (*e == '\r') e++;
		if (*e == '\n') e++;
		strcat(out, e);
	}
	return out;
}

static int atomic_write_text(const char *path, const char *content, mode_t mode)
{
	char tmp[280];
	int fd;
	size_t len = strlen(content);

	snprintf(tmp, sizeof(tmp), "%s.tmp-ftpm", path);
	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
	if (fd < 0) {
		perror(tmp);
		return -1;
	}
	if (len > 0 && write(fd, content, len) != (ssize_t)len) {
		perror("write");
		close(fd);
		unlink(tmp);
		return -1;
	}
	if (fdatasync(fd) < 0) {
		perror("fdatasync");
		close(fd);
		unlink(tmp);
		return -1;
	}
	close(fd);
	if (rename(tmp, path) < 0) {
		perror("rename");
		unlink(tmp);
		return -1;
	}
	return 0;
}

static int run_nvsyncd_once(void)
{
	pid_t pid = fork();

	if (pid < 0)
		return -1;
	if (pid == 0) {
		execl("/usr/sbin/rpi-ftpm-nvsyncd", "rpi-ftpm-nvsyncd", "--once", NULL);
		execl("./rpi-ftpm-nvsyncd", "rpi-ftpm-nvsyncd", "--once", NULL);
		_exit(127);
	}
	int status = 0;

	if (waitpid(pid, &status, 0) < 0)
		return -1;
	return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static int cmd_status(void)
{
	int fd = open(NV_DEV_PATH, O_RDONLY | O_CLOEXEC);
	char *cfg = read_text_file(CONFIG_TXT, NULL);
	int committed = (cfg && strstr(cfg, MARKER_BEGIN) != NULL);
	int has_tryboot = (access(TRYBOOT_TXT, F_OK) == 0);

	free(cfg);

	printf("=== rpi-ftpm Boot Configuration ===\n");
	printf("  config.txt committed : %s\n", committed ? "YES" : "NO");
	printf("  tryboot.txt staged   : %s\n", has_tryboot ? "YES" : "NO");
	printf("  /dev/tpm0            : %s\n", (access("/dev/tpm0", F_OK) == 0) ? "PRESENT" : "absent");
	printf("  /dev/tpmrm0          : %s\n", (access("/dev/tpmrm0", F_OK) == 0) ? "PRESENT" : "absent");

	if (fd < 0) {
		printf("  EL3 TrustZone fTPM   : INACTIVE (boot with tryboot or commit-boot first)\n");
		return 0;
	}

	struct rpi_ftpm_status_ioc st;
	if (ioctl(fd, RPI_FTPM_IOC_GET_STATUS, &st) < 0) {
		perror("ioctl(GET_STATUS)");
		close(fd);
		return 1;
	}
	close(fd);

	printf("=== EL3 TrustZone fTPM Runtime Status ===\n");
	printf("  EL3 ABI Version      : 0x%08x\n", st.abi_version);
	printf("  Active SoC           : BCM%04x\n", st.soc_id);
	printf("  NV Staged Sequence   : %llu (Target Slot %c)\n",
	       (unsigned long long)st.staged_seq, (st.target_slot == 0U) ? 'A' : 'B');
	printf("  NV Synced Sequence   : %llu (%s)\n",
	       (unsigned long long)st.synced_seq,
	       (st.staged_seq == st.synced_seq) ? "CLEAN" : "PENDING SYNC");
	printf("  Security Flags       : 0x%02x [", st.flags);
	if (st.flags & RPI_FTPM_FLAG_SERIAL_BOUND)   printf(" SERIAL_BOUND");
	if (st.flags & RPI_FTPM_FLAG_SEED_BOUND)     printf(" SEED_BOUND");
	if (st.flags & RPI_FTPM_FLAG_OTP_HMAC_BOUND) printf(" OTP_HMAC_BOUND");
	if (st.flags & RPI_FTPM_FLAG_NV_RESTORED)    printf(" NV_RESTORED");
	if (st.flags & RPI_FTPM_FLAG_MEASURED_BOOT)  printf(" MEASURED_BOOT");
	if (st.flags & RPI_FTPM_FLAG_RESET_LOCKED)   printf(" RESET_LOCKED");
	if (st.flags & RPI_FTPM_FLAG_BOOT_WDOG_ARMED)printf(" BOOT_WDOG_ARMED");
	printf(" ]\n");
	return 0;
}

static int cmd_stage_tryboot(void)
{
	char *orig = read_text_file(CONFIG_TXT, NULL);

	if (!orig) {
		perror(CONFIG_TXT);
		return 1;
	}
	char *clean = strip_managed_block(orig);
	free(orig);
	if (!clean)
		return 1;

	size_t nlen = strlen(clean) + strlen(MANAGED_BLOCK) + 8U;
	char *out = calloc(1, nlen);
	if (!out) {
		free(clean);
		return 1;
	}
	strcpy(out, clean);
	if (strlen(out) > 0 && out[strlen(out) - 1] != '\n')
		strcat(out, "\n");
	strcat(out, "\n");
	strcat(out, MANAGED_BLOCK);
	free(clean);

	update_all_stubs_wdog(1);
	if (atomic_write_text(TRYBOOT_TXT, out, 0600) < 0) {
		free(out);
		return 1;
	}
	free(out);
	printf("[ok] Staged %s with 16s EL3 hardware watchdog armed (%s untouched).\n",
	       TRYBOOT_TXT, CONFIG_TXT);
	printf("     Run: sudo reboot '0 tryboot'\n");
	return 0;
}

static int cmd_commit_boot(int keep_wdog)
{
	char *orig = read_text_file(CONFIG_TXT, NULL);

	if (!orig) {
		perror(CONFIG_TXT);
		return 1;
	}
	if (access(CONFIG_TXT ".bak-rpi-ftpm", F_OK) != 0) {
		(void)atomic_write_text(CONFIG_TXT ".bak-rpi-ftpm", orig, 0600);
	}
	char *clean = strip_managed_block(orig);
	free(orig);
	if (!clean)
		return 1;

	size_t nlen = strlen(clean) + strlen(MANAGED_BLOCK) + 8U;
	char *out = calloc(1, nlen);
	if (!out) {
		free(clean);
		return 1;
	}
	strcpy(out, clean);
	if (strlen(out) > 0 && out[strlen(out) - 1] != '\n')
		strcat(out, "\n");
	strcat(out, "\n");
	strcat(out, MANAGED_BLOCK);
	free(clean);

	update_all_stubs_wdog(keep_wdog ? 1 : 0);
	if (atomic_write_text(CONFIG_TXT, out, 0600) < 0) {
		free(out);
		return 1;
	}
	free(out);
	(void)unlink(TRYBOOT_TXT);
	printf("[ok] Committed rpi-ftpm multi-board block to %s.\n", CONFIG_TXT);
	return 0;
}

static int cmd_uncommit_boot(void)
{
	char *orig = read_text_file(CONFIG_TXT, NULL);

	if (!orig) {
		perror(CONFIG_TXT);
		return 1;
	}
	char *clean = strip_managed_block(orig);
	free(orig);
	if (!clean)
		return 1;
	if (atomic_write_text(CONFIG_TXT, clean, 0600) < 0) {
		free(clean);
		return 1;
	}
	free(clean);
	(void)unlink(TRYBOOT_TXT);
	printf("[ok] Removed rpi-ftpm block from %s.\n", CONFIG_TXT);
	return 0;
}

int main(int argc, char **argv)
{
	const char *cmd = (argc > 1) ? argv[1] : "status";

	if (strcmp(cmd, "status") == 0) {
		return cmd_status();
	}
	if (strcmp(cmd, "stage-tryboot") == 0) {
		return cmd_stage_tryboot();
	}
	if (strcmp(cmd, "commit-boot") == 0) {
		int keep_wdog = (argc > 2 && strcmp(argv[2], "--keep-wdog") == 0);
		return cmd_commit_boot(keep_wdog);
	}
	if (strcmp(cmd, "uncommit-boot") == 0) {
		return cmd_uncommit_boot();
	}
	if (strcmp(cmd, "sync") == 0) {
		int fd = open(NV_DEV_PATH, O_RDWR | O_CLOEXEC);
		struct rpi_ftpm_status_ioc st;

		if (fd < 0) {
			perror(NV_DEV_PATH);
			return 1;
		}
		if (ioctl(fd, RPI_FTPM_IOC_FORCE_STAGE, &st) < 0) {
			perror("FORCE_STAGE");
			close(fd);
			return 1;
		}
		close(fd);
		return (run_nvsyncd_once() == 0) ? 0 : 1;
	}
	if (strcmp(cmd, "factory-reset") == 0) {
		if (argc < 3 || strcmp(argv[2], "--yes") != 0) {
			fprintf(stderr, "Usage: rpi-ftpm-ctl factory-reset --yes\n");
			return 1;
		}
		int fd = open(NV_DEV_PATH, O_RDWR | O_CLOEXEC);

		if (fd < 0) {
			perror(NV_DEV_PATH);
			return 1;
		}
		if (ioctl(fd, RPI_FTPM_IOC_FACTORY_RESET) < 0) {
			perror("FACTORY_RESET");
			close(fd);
			return 1;
		}
		close(fd);
		return (run_nvsyncd_once() == 0) ? 0 : 1;
	}
	if (strcmp(cmd, "lock-reset") == 0) {
		int fd = open(NV_DEV_PATH, O_RDWR | O_CLOEXEC);

		if (fd < 0) {
			perror(NV_DEV_PATH);
			return 1;
		}
		if (ioctl(fd, RPI_FTPM_IOC_LOCK_RESET) < 0) {
			perror("LOCK_RESET");
			close(fd);
			return 1;
		}
		close(fd);
		printf("[ok] EL3 factory-reset locked until next reboot.\n");
		return 0;
	}

	fprintf(stderr,
		"Usage: rpi-ftpm-ctl {status|sync|stage-tryboot|commit-boot|uncommit-boot|factory-reset --yes|lock-reset}\n");
	return 1;
}
