#!/bin/bash
# 镜像组装 + E1 引导（VM 内运行）
set -o pipefail
REPO=/mnt/vmiss/hyos-build
B=$REPO/build
cd $REPO || exit 1
# 9p/virtiofs 缓存:宿主/前序步骤刚写入的密钥与产物可能陈旧（AGENTS §10.1）
sync; echo 3 | sudo tee /proc/sys/vm/drop_caches > /dev/null
echo "=== ima keygen ==="
# IMA 密钥对：构建环境级（fixture，gitignore 覆盖 *.pem），私钥不出构建机；
# 证书 DER 同时喂给内核 builtin keyring，须在内核构建前生成
IMA_DIR=$REPO/tests/fixtures/ima
mkdir -p $IMA_DIR
[ -s $IMA_DIR/ima-priv.pem ] || $B/mkdisk ima-keygen --priv $IMA_DIR/ima-priv.pem --cert $IMA_DIR/ima-cert.pem --cert-der $IMA_DIR/ima-cert.der || { echo ABORT_IMAKEY; exit 1; }
export IMA_CERT_DER=$IMA_DIR/ima-cert.der
echo IMA_KEY_OK
echo "=== manifest ==="
$B/mkdisk manifest --core $B/core/core.img --keys tests/fixtures/dev-keys.json --out-dir $B/manifests \
  --supervisor $B/hyinit --usermgr $B/usermgr --ima-priv $IMA_DIR/ima-priv.pem --ima-cert $IMA_DIR/ima-cert.pem \
  --test-mode --hb-ms 2000 --rt-min-ms 3000 --rt-max-ms 8000 --srv 10.0.2.2:80 > /tmp/mkman.log 2>&1 || { echo ABORT_MANIFEST; tail -5 /tmp/mkman.log; exit 1; }
grep -c "^ima_" $B/manifests/system.manifest
echo MANIFEST_OK
echo "=== initrd ==="
bash scripts/build-initrd.sh > /tmp/initrd2.log 2>&1 || { echo ABORT_INITRD; tail -6 /tmp/initrd2.log; exit 1; }
echo INITRD_OK
echo "=== disk ==="
$B/mkdisk disk --core $B/core/core.img --vmlinuz $B/vmlinuz --initrd $B/initrd.img \
  --hello $B/hello --keys tests/fixtures/dev-keys.json --grubtree $HOME/hyos-build-grub/grub-2.12 \
  --work $B/work-e1 --out $B/deploy-e1.img --cfg tests/grub-test.cfg \
  --ima-priv $IMA_DIR/ima-priv.pem --ima-cert $IMA_DIR/ima-cert.pem > /tmp/mkdisk2.log 2>&1 || { echo ABORT_DISK; tail -6 /tmp/mkdisk2.log; exit 1; }
echo DISK_OK
ls -la $B/deploy-e1.img
