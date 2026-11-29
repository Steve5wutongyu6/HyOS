#!/bin/bash
# initramfs 组装：/init(=hyinit) /supervisor(=hyinit) /system.manifest(.sig) + SELinux 策略
set -euxo pipefail
REPO=/mnt/vmiss/hyos-build
B=$REPO/build
R=$B/initrd-root
MANIFEST_DIR=${MANIFEST_DIR:-$B/manifests}
INITRD_OUT=${INITRD_OUT:-$B/initrd.img}
rm -rf $R
mkdir -p $R/bin $R/proc $R/sys $R/dev $R/apps $R/run $R/etc/selinux $R/etc/hysteria
cp $B/hyinit $R/init
cp $B/hyinit $R/supervisor
[ -f $B/usermgr ] && cp $B/usermgr $R/usermgr && chmod 755 $R/usermgr
# IMA 证书：内核 ima_init 按固定路径读取（CONFIG_IMA_X509_PATH）
mkdir -p $R/etc/keys
cp $IMA_CERT_DER $R/etc/keys/x509_ima.der
chmod 755 $R/init $R/supervisor
# 完整性守卫：usermgr / IMA 证书缺失 = 上游构建不完整，宁可失败不可出坏镜像
[ -s $R/usermgr ] || { echo 'ERROR: usermgr 缺失（先跑 build-userland.sh + gen-hykeys.mjs）'; exit 1; }
[ -s $R/etc/keys/x509_ima.der ] || { echo 'ERROR: IMA 证书缺失（IMA_CERT_DER 未设置）'; exit 1; }
cp $MANIFEST_DIR/system.manifest $R/system.manifest
cp $MANIFEST_DIR/system.manifest.sig $R/system.manifest.sig
# SELinux 单块策略（缺失时先按需构建）
if [ ! -s $B/selinux/policy ]; then bash $REPO/selinux/build-policy.sh >/dev/null; fi
cp $B/selinux/policy $R/etc/selinux/policy
cd $R
find . | cpio -o -H newc --quiet | gzip -1 > $INITRD_OUT
ls -la $INITRD_OUT
echo INITRD_OK