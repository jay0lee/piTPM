// SPDX-License-Identifier: GPL-2.0-only
/*
 * rpi_ftpm_main.c - Linux Kernel Driver for Raspberry Pi ARM TrustZone fTPM 2.0
 *
 * Binds to DeviceTree node "raspberrypi,ftpm-crb" injected by EL3 BL31, drives
 * the PTP 2.0 Command Response Buffer over ARM SMCCC, attaches the pre-OS TCG2
 * Crypto Agile Event Log via stock tpm.ko ("memory-region"), and exposes
 * /dev/rpi-ftpm-nv (0600 root:root) for event-driven encrypted A/B NV sync.
 */

#include <linux/arm-smccc.h>
#include <linux/capability.h>
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/fs.h>
#include <linux/io.h>
#include <linux/ioport.h>
#include <linux/kernel.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/of.h>
#include <linux/of_address.h>
#include <linux/platform_device.h>
#include <linux/poll.h>
#include <linux/random.h>
#include <linux/slab.h>
#include <linux/tpm.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/wait.h>

#include "rpi_ftpm_abi.h"

#define DRV_NAME                "rpi-ftpm"
#define CRB_DRV_STS_COMPLETE    BIT(0)

#ifndef TPM_OPS_AUTO_STARTUP
#define TPM_OPS_AUTO_STARTUP    BIT(0)
#endif

/* Exported by drivers/char/tpm/tpm.ko (EXPORT_SYMBOL_GPL in Module.symvers) */
extern struct tpm_chip *tpm_chip_alloc(struct device *pdev,
				       const struct tpm_class_ops *ops);
extern int tpm_chip_register(struct tpm_chip *chip);
extern void tpm_chip_unregister(struct tpm_chip *chip);

struct rpi_ftpm_priv {
	struct device               *dev;
	struct tpm_chip             *chip;
	u8 __iomem                  *crb_base;
	struct rpi_ftpm_nvsync_shm  *nvsync_shm;
	u32                          smc_func_id;
	u32                          soc_id;
	u32                          abi_version;
	u32                          boot_flags;
	struct mutex                 smc_lock;
	wait_queue_head_t            nv_wq;
	struct miscdevice            nv_misc;
	bool                         nv_misc_registered;
};

static struct rpi_ftpm_priv *g_ftpm_priv;

static int rpi_ftpm_smc_tpm_start(struct rpi_ftpm_priv *priv)
{
	struct arm_smccc_res res;

	/* Ensure all Normal Non-Cacheable writes to CRB are visible to EL3 */
	dsb(sy);
	arm_smccc_smc(priv->smc_func_id,
		      (unsigned long)get_random_u64(),
		      (unsigned long)get_random_u64(),
		      0, 0, 0, 0, 0, &res);
	dsb(sy);

	if (res.a0 != 0) {
		dev_err(priv->dev, "EL3 TPM2_START SMC failed: 0x%lx\n", res.a0);
		return -EIO;
	}
	if (res.a1 != 0) {
		wake_up_interruptible(&priv->nv_wq);
	}
	return 0;
}

static u8 rpi_ftpm_status(struct tpm_chip *chip)
{
	struct rpi_ftpm_priv *priv = dev_get_drvdata(&chip->dev);
	u32 start_val = ioread32(priv->crb_base + RPI_CRB_CTRL_START);

	return (start_val & 0x1U) ? 0 : CRB_DRV_STS_COMPLETE;
}

static bool rpi_ftpm_req_canceled(struct tpm_chip *chip, u8 status)
{
	struct rpi_ftpm_priv *priv = dev_get_drvdata(&chip->dev);
	u32 cancel_val = ioread32(priv->crb_base + RPI_CRB_CTRL_CANCEL);

	(void)status;
	return (cancel_val & 0x1U) != 0U;
}

static void rpi_ftpm_cancel(struct tpm_chip *chip)
{
	struct rpi_ftpm_priv *priv = dev_get_drvdata(&chip->dev);

	iowrite32(1U, priv->crb_base + RPI_CRB_CTRL_CANCEL);
	dsb(sy);
}

static int rpi_ftpm_cmd_ready(struct tpm_chip *chip)
{
	struct rpi_ftpm_priv *priv = dev_get_drvdata(&chip->dev);
	int rc;

	mutex_lock(&priv->smc_lock);
	iowrite32(0x1U, priv->crb_base + RPI_CRB_CTRL_REQ);
	rc = rpi_ftpm_smc_tpm_start(priv);
	mutex_unlock(&priv->smc_lock);
	return rc;
}

static int rpi_ftpm_go_idle(struct tpm_chip *chip)
{
	struct rpi_ftpm_priv *priv = dev_get_drvdata(&chip->dev);
	int rc;

	mutex_lock(&priv->smc_lock);
	iowrite32(0x2U, priv->crb_base + RPI_CRB_CTRL_REQ);
	rc = rpi_ftpm_smc_tpm_start(priv);
	mutex_unlock(&priv->smc_lock);
	return rc;
}

static int rpi_ftpm_request_locality(struct tpm_chip *chip, int loc)
{
	struct rpi_ftpm_priv *priv = dev_get_drvdata(&chip->dev);
	u32 sts;
	int rc;

	mutex_lock(&priv->smc_lock);
	iowrite32(0x1U, priv->crb_base + RPI_CRB_LOC_CTRL);
	rc = rpi_ftpm_smc_tpm_start(priv);
	sts = ioread32(priv->crb_base + RPI_CRB_LOC_STS);
	mutex_unlock(&priv->smc_lock);

	if (rc)
		return rc;
	return (sts & 0x1U) ? loc : -EIO;
}

static int rpi_ftpm_relinquish_locality(struct tpm_chip *chip, int loc)
{
	struct rpi_ftpm_priv *priv = dev_get_drvdata(&chip->dev);
	int rc;

	(void)loc;
	mutex_lock(&priv->smc_lock);
	iowrite32(0x2U, priv->crb_base + RPI_CRB_LOC_CTRL);
	rc = rpi_ftpm_smc_tpm_start(priv);
	mutex_unlock(&priv->smc_lock);
	return rc;
}

static int rpi_ftpm_do_send(struct tpm_chip *chip, u8 *buf, size_t cmd_len)
{
	struct rpi_ftpm_priv *priv = dev_get_drvdata(&chip->dev);
	u8 __iomem *data_buf = priv->crb_base + RPI_CRB_DATA_BUFFER_OFF;
	int rc;

	if (cmd_len < TPM_HEADER_SIZE || cmd_len > RPI_CRB_DATA_BUFFER_SIZE)
		return -E2BIG;

	mutex_lock(&priv->smc_lock);
	iowrite32(0U,   priv->crb_base + RPI_CRB_CTRL_CANCEL);
	iowrite32(0x1U, priv->crb_base + RPI_CRB_CTRL_REQ);
	memcpy_toio(data_buf, buf, cmd_len);
	wmb();
	iowrite32(0x1U, priv->crb_base + RPI_CRB_CTRL_START);

	rc = rpi_ftpm_smc_tpm_start(priv);
	if (!rc) {
		u32 ctrl_sts = ioread32(priv->crb_base + RPI_CRB_CTRL_STS);

		if (ctrl_sts & 0x1U)
			rc = -EIO;
	}
	mutex_unlock(&priv->smc_lock);
	return rc;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 14, 0)
static int rpi_ftpm_send(struct tpm_chip *chip, u8 *buf, size_t bufsiz, size_t cmd_len)
{
	(void)bufsiz;
	return rpi_ftpm_do_send(chip, buf, cmd_len);
}
#else
static int rpi_ftpm_send(struct tpm_chip *chip, u8 *buf, size_t len)
{
	return rpi_ftpm_do_send(chip, buf, len);
}
#endif

static int rpi_ftpm_recv(struct tpm_chip *chip, u8 *buf, size_t count)
{
	struct rpi_ftpm_priv *priv = dev_get_drvdata(&chip->dev);
	const u8 __iomem *data_buf = priv->crb_base + RPI_CRB_DATA_BUFFER_OFF;
	u32 expected;

	if (count < TPM_HEADER_SIZE)
		return -EIO;

	mutex_lock(&priv->smc_lock);
	if (ioread32(priv->crb_base + RPI_CRB_CTRL_STS) & 0x1U) {
		mutex_unlock(&priv->smc_lock);
		return -EIO;
	}

	/*
	 * Read the first 8-byte quadword so the subsequent payload read starts
	 * at 8-byte-aligned offset +8 (avoids unaligned ldp/stp on MEMREMAP_WC,
	 * matching upstream Linux drivers/char/tpm/tpm_crb.c).
	 */
	memcpy_fromio(buf, data_buf, 8);
	expected = be32_to_cpup((const __be32 *)&buf[2]);
	if (expected < TPM_HEADER_SIZE || expected > count ||
	    expected > RPI_CRB_DATA_BUFFER_SIZE) {
		mutex_unlock(&priv->smc_lock);
		return -EIO;
	}

	memcpy_fromio(&buf[8], data_buf + 8, expected - 8);
	mutex_unlock(&priv->smc_lock);

	return (int)expected;
}

static const struct tpm_class_ops rpi_ftpm_ops = {
	.flags               = TPM_OPS_AUTO_STARTUP,
	.status              = rpi_ftpm_status,
	.recv                = rpi_ftpm_recv,
	.send                = rpi_ftpm_send,
	.cancel              = rpi_ftpm_cancel,
	.req_canceled        = rpi_ftpm_req_canceled,
	.go_idle             = rpi_ftpm_go_idle,
	.cmd_ready           = rpi_ftpm_cmd_ready,
	.request_locality    = rpi_ftpm_request_locality,
	.relinquish_locality = rpi_ftpm_relinquish_locality,
	.req_complete_mask   = CRB_DRV_STS_COMPLETE,
	.req_complete_val    = CRB_DRV_STS_COMPLETE,
};

/*
 * /dev/rpi-ftpm-nv character device (0600 root:root) for encrypted NV slot sync
 */
static bool nvsync_has_pending(struct rpi_ftpm_priv *priv)
{
	u64 staged, synced;

	if (!priv || !priv->nvsync_shm)
		return false;
	staged = READ_ONCE(priv->nvsync_shm->staged_seq);
	synced = READ_ONCE(priv->nvsync_shm->synced_seq);
	return staged > synced;
}

static __poll_t rpi_ftpm_nv_poll(struct file *filp, poll_table *wait)
{
	struct rpi_ftpm_priv *priv = g_ftpm_priv;

	if (!priv)
		return EPOLLERR;
	poll_wait(filp, &priv->nv_wq, wait);
	if (nvsync_has_pending(priv))
		return EPOLLIN | EPOLLRDNORM;
	return 0;
}

static ssize_t rpi_ftpm_nv_read(struct file *filp, char __user *ubuf,
				size_t count, loff_t *ppos)
{
	struct rpi_ftpm_priv *priv = g_ftpm_priv;
	size_t shm_sz = sizeof(struct rpi_ftpm_nvsync_shm);
	void *kbuf;
	ssize_t ret;

	(void)filp;
	if (!priv || !priv->nvsync_shm)
		return -ENODEV;
	if (*ppos >= shm_sz)
		return 0;
	if (count > shm_sz - *ppos)
		count = shm_sz - *ppos;

	kbuf = kmalloc(shm_sz, GFP_KERNEL);
	if (!kbuf)
		return -ENOMEM;

	mutex_lock(&priv->smc_lock);
	dsb(sy);
	memcpy_fromio(kbuf, (const void __iomem *)priv->nvsync_shm, shm_sz);
	mutex_unlock(&priv->smc_lock);

	if (copy_to_user(ubuf, (const u8 *)kbuf + *ppos, count)) {
		ret = -EFAULT;
	} else {
		*ppos += count;
		ret = (ssize_t)count;
	}
	kfree_sensitive(kbuf);
	return ret;
}

static void fill_status_locked(struct rpi_ftpm_priv *priv,
			       struct rpi_ftpm_status_ioc *st)
{
	struct arm_smccc_res info_res, sync_res;

	arm_smccc_smc(RPI_FTPM_SMC32_GET_INFO, 0, 0, 0, 0, 0, 0, 0, &info_res);
	arm_smccc_smc(RPI_FTPM_SMC32_NV_SYNC, RPI_FTPM_NVSYNC_OP_STATUS,
		      0, 0, 0, 0, 0, 0, &sync_res);

	st->abi_version = (u32)(info_res.a1 & 0xFFFF0000U);
	st->soc_id      = (u32)(info_res.a1 & 0x0000FFFFU);
	st->flags       = (u32)info_res.a3;
	st->staged_seq  = (u64)sync_res.a1;
	st->synced_seq  = (u64)sync_res.a2;
	st->target_slot = (u32)sync_res.a3;
}

static long rpi_ftpm_nv_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	struct rpi_ftpm_priv *priv = g_ftpm_priv;
	struct rpi_ftpm_status_ioc st;
	struct arm_smccc_res res;
	u64 ack_seq;

	(void)filp;
	if (!priv)
		return -ENODEV;
	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;

	switch (cmd) {
	case RPI_FTPM_IOC_GET_STATUS:
		mutex_lock(&priv->smc_lock);
		fill_status_locked(priv, &st);
		mutex_unlock(&priv->smc_lock);
		if (copy_to_user((void __user *)arg, &st, sizeof(st)))
			return -EFAULT;
		return 0;

	case RPI_FTPM_IOC_ACK_NV:
		if (copy_from_user(&ack_seq, (const void __user *)arg, sizeof(ack_seq)))
			return -EFAULT;
		mutex_lock(&priv->smc_lock);
		arm_smccc_smc(RPI_FTPM_SMC32_NV_SYNC, RPI_FTPM_NVSYNC_OP_ACK,
			      (unsigned long)ack_seq, 0, 0, 0, 0, 0, &res);
		mutex_unlock(&priv->smc_lock);
		return (res.a0 == 0) ? 0 : -EIO;

	case RPI_FTPM_IOC_FORCE_STAGE:
		mutex_lock(&priv->smc_lock);
		arm_smccc_smc(RPI_FTPM_SMC32_NV_SYNC, RPI_FTPM_NVSYNC_OP_FORCE_STAGE,
			      0, 0, 0, 0, 0, 0, &res);
		fill_status_locked(priv, &st);
		mutex_unlock(&priv->smc_lock);
		if (res.a0 != 0)
			return -EIO;
		wake_up_interruptible(&priv->nv_wq);
		if (copy_to_user((void __user *)arg, &st, sizeof(st)))
			return -EFAULT;
		return 0;

	case RPI_FTPM_IOC_FACTORY_RESET:
		mutex_lock(&priv->smc_lock);
		arm_smccc_smc(RPI_FTPM_SMC32_ADMIN, RPI_FTPM_ADMIN_OP_FACTORY_RESET,
			      RPI_FTPM_ADMIN_MAGIC, 0, 0, 0, 0, 0, &res);
		mutex_unlock(&priv->smc_lock);
		if (res.a0 != 0)
			return -EPERM;
		wake_up_interruptible(&priv->nv_wq);
		return 0;

	case RPI_FTPM_IOC_LOCK_RESET:
		mutex_lock(&priv->smc_lock);
		arm_smccc_smc(RPI_FTPM_SMC32_ADMIN, RPI_FTPM_ADMIN_OP_LOCK_RESET,
			      RPI_FTPM_ADMIN_MAGIC, 0, 0, 0, 0, 0, &res);
		mutex_unlock(&priv->smc_lock);
		return (res.a0 == 0) ? 0 : -EIO;

	default:
		return -ENOTTY;
	}
}

static const struct file_operations rpi_ftpm_nv_fops = {
	.owner          = THIS_MODULE,
	.read           = rpi_ftpm_nv_read,
	.poll           = rpi_ftpm_nv_poll,
	.unlocked_ioctl = rpi_ftpm_nv_ioctl,
	.compat_ioctl   = compat_ptr_ioctl,
	.llseek         = default_llseek,
};

static int rpi_ftpm_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct rpi_ftpm_priv *priv;
	struct resource *res_crb, *res_nv;
	struct arm_smccc_res smc_res;
	u32 intf_id;
	int rc;

	priv = devm_kzalloc(dev, sizeof(*priv), GFP_KERNEL);
	if (!priv)
		return -ENOMEM;

	priv->dev = dev;
	mutex_init(&priv->smc_lock);
	init_waitqueue_head(&priv->nv_wq);
	platform_set_drvdata(pdev, priv);

	if (of_property_read_u32(dev->of_node, "smc-func-id", &priv->smc_func_id))
		priv->smc_func_id = RPI_FTPM_SMC32_TPM2_START;

	/* Verify EL3 fTPM runtime service is alive */
	arm_smccc_smc(RPI_FTPM_SMC32_GET_INFO, 0, 0, 0, 0, 0, 0, 0, &smc_res);
	if (smc_res.a0 != 0) {
		dev_err(dev, "EL3 TrustZone fTPM service not responding (a0=0x%lx)\n",
			smc_res.a0);
		return -ENODEV;
	}
	priv->abi_version = (u32)(smc_res.a1 & 0xFFFF0000U);
	priv->soc_id      = (u32)(smc_res.a1 & 0x0000FFFFU);
	priv->boot_flags  = (u32)smc_res.a3;

	res_crb = platform_get_resource_byname(pdev, IORESOURCE_MEM, "crb");
	if (!res_crb)
		res_crb = platform_get_resource(pdev, IORESOURCE_MEM, 0);
	if (!res_crb || resource_size(res_crb) < 0x1000)
		return -EINVAL;

	res_nv = platform_get_resource_byname(pdev, IORESOURCE_MEM, "nvsync");
	if (!res_nv)
		res_nv = platform_get_resource(pdev, IORESOURCE_MEM, 1);
	if (!res_nv || resource_size(res_nv) < sizeof(struct rpi_ftpm_nvsync_shm))
		return -EINVAL;

	/* Claim EL3 Secure RAM & shared regions exclusively in iomem_resource */
	(void)__devm_request_region(dev, &iomem_resource,
				    RPI_FTPM_ATF_SECURE_BASE,
				    RPI_FTPM_ATF_SECURE_SIZE,
				    "rpi-ftpm-el3-secure");
	(void)__devm_request_region(dev, &iomem_resource,
				    res_crb->start, resource_size(res_crb),
				    "rpi-ftpm-crb");
	(void)__devm_request_region(dev, &iomem_resource,
				    res_nv->start, resource_size(res_nv),
				    "rpi-ftpm-nvsync");

	/* Map Normal Non-Cacheable (MEMREMAP_WC) matching TF-A MT_NON_CACHEABLE */
	priv->crb_base = (u8 __iomem *)devm_memremap(dev, res_crb->start,
						     resource_size(res_crb), MEMREMAP_WC);
	if (IS_ERR((void __force *)priv->crb_base))
		return PTR_ERR((void __force *)priv->crb_base);

	priv->nvsync_shm = devm_memremap(dev, res_nv->start,
					 resource_size(res_nv), MEMREMAP_WC);
	if (IS_ERR(priv->nvsync_shm))
		return PTR_ERR(priv->nvsync_shm);

	intf_id = ioread32(priv->crb_base + RPI_CRB_INTF_ID);
	if ((intf_id & 0xFU) != 0x1U) {
		dev_err(dev, "Unexpected CRB INTF_ID: 0x%08x\n", intf_id);
		return -ENODEV;
	}

	priv->chip = tpm_chip_alloc(dev, &rpi_ftpm_ops);
	if (IS_ERR(priv->chip))
		return PTR_ERR(priv->chip);

	dev_set_drvdata(&priv->chip->dev, priv);
	priv->chip->flags |= TPM_CHIP_FLAG_TPM2;
	if (of_property_read_bool(dev->of_node, "powered-while-suspended"))
		priv->chip->flags |= TPM_CHIP_FLAG_ALWAYS_POWERED;

	/* Register /dev/rpi-ftpm-nv before tpm_chip_register so NV dirty events are caught */
	g_ftpm_priv          = priv;
	priv->nv_misc.minor  = MISC_DYNAMIC_MINOR;
	priv->nv_misc.name   = "rpi-ftpm-nv";
	priv->nv_misc.fops   = &rpi_ftpm_nv_fops;
	priv->nv_misc.mode   = 0600;
	rc = misc_register(&priv->nv_misc);
	if (rc) {
		dev_warn(dev, "Failed to register /dev/rpi-ftpm-nv (%d)\n", rc);
	} else {
		priv->nv_misc_registered = true;
	}

	rc = tpm_chip_register(priv->chip);
	if (rc) {
		if (priv->nv_misc_registered)
			misc_deregister(&priv->nv_misc);
		g_ftpm_priv = NULL;
		put_device(&priv->chip->dev);
		return rc;
	}

	dev_info(dev,
		 "Raspberry Pi TrustZone fTPM 2.0 online (SoC=0x%04x, flags=0x%x, seq=%llu)\n",
		 priv->soc_id, priv->boot_flags,
		 (unsigned long long)READ_ONCE(priv->nvsync_shm->staged_seq));
	return 0;
}

static void rpi_ftpm_remove_common(struct platform_device *pdev)
{
	struct rpi_ftpm_priv *priv = platform_get_drvdata(pdev);

	if (!priv)
		return;
	tpm_chip_unregister(priv->chip);
	if (priv->nv_misc_registered) {
		misc_deregister(&priv->nv_misc);
		priv->nv_misc_registered = false;
	}
	g_ftpm_priv = NULL;
	put_device(&priv->chip->dev);
}

static void rpi_ftpm_shutdown(struct platform_device *pdev)
{
	struct rpi_ftpm_priv *priv = platform_get_drvdata(pdev);
	/* Send TPM2_Shutdown(TPM_SU_CLEAR) so orderly clock/DA state is sealed */
	static const u8 shutdown_clear[12] = {
		0x80, 0x01, 0x00, 0x00, 0x00, 0x0C,
		0x00, 0x00, 0x01, 0x45, 0x00, 0x00
	};

	if (!priv)
		return;
	(void)rpi_ftpm_do_send(priv->chip, (u8 *)shutdown_clear, sizeof(shutdown_clear));
}

static SIMPLE_DEV_PM_OPS(rpi_ftpm_pm_ops, tpm_pm_suspend, tpm_pm_resume);

static const struct of_device_id rpi_ftpm_of_match[] = {
	{ .compatible = "raspberrypi,ftpm-crb" },
	{ .compatible = "raspberrypi,bcm2712-ftpm-crb" },
	{ }
};
MODULE_DEVICE_TABLE(of, rpi_ftpm_of_match);

static struct platform_driver rpi_ftpm_driver = {
	.probe    = rpi_ftpm_probe,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 11, 0)
	.remove   = rpi_ftpm_remove_common,
#else
	.remove_new = rpi_ftpm_remove_common,
#endif
	.shutdown = rpi_ftpm_shutdown,
	.driver   = {
		.name           = DRV_NAME,
		.of_match_table = rpi_ftpm_of_match,
		.pm             = &rpi_ftpm_pm_ops,
	},
};

module_platform_driver(rpi_ftpm_driver);

MODULE_AUTHOR("pi5tpm Contributors");
MODULE_DESCRIPTION("Raspberry Pi ARM TrustZone EL3 Firmware TPM 2.0 CRB Driver");
MODULE_LICENSE("GPL");
