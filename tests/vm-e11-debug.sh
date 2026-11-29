#!/bin/bash
# E11 手动复现:重建镜像(rt-tamper 清单)→ rearm → 引导 → 输出证据
set -o pipefail
REPO=/mnt/vmiss/hyos-build
B=$REPO/build
cd $REPO || exit 1
sync; echo 3 | sudo tee /proc/sys/vm/drop_caches > /dev/null
bash scripts/build-userland.sh > /tmp/ule.log 2>&1 || { echo UL_FAIL; tail -5 /tmp/ule.log; exit 1; }
echo UL_OK
IMA_DIR=$REPO/tests/fixtures/ima
export IMA_CERT_DER=$IMA_DIR/ima-cert.der
MANI=$B/manifests-e11
$B/mkdisk manifest --core $B/core/core.img --keys tests/fixtures/dev-keys.json --out-dir $MANI \
  --supervisor $B/hyinit --usermgr $B/usermgr --ima-priv $IMA_DIR/ima-priv.pem --ima-cert $IMA_DIR/ima-cert.pem \
  --test-mode --hb-ms 4000 --rt-min-ms 1000 --rt-max-ms 2000 --srv 10.0.2.2:80 --rt-tamper-test > /tmp/mke11.log 2>&1 || { echo MANIFEST_FAIL; exit 1; }
echo MANIFEST_OK
MANIFEST_DIR=$MANI INITRD_OUT=$B/initrd-e11.img bash scripts/build-initrd.sh > /tmp/ir-e11.log 2>&1 || { echo INITRD_FAIL; exit 1; }
echo INITRD_OK
$B/mkdisk disk --core $B/core/core.img --vmlinuz $B/vmlinuz --initrd $B/initrd-e11.img \
  --hello $B/hello --keys tests/fixtures/dev-keys.json --grubtree $HOME/hyos-build-grub/grub-2.12 \
  --work $B/work-e11 --out $B/deploy-e11.img --cfg tests/grub-test.cfg \
  --ima-priv $IMA_DIR/ima-priv.pem --ima-cert $IMA_DIR/ima-cert.pem > /tmp/md-e11.log 2>&1 || { echo DISK_FAIL; exit 1; }
echo DISK_OK
sudo pkill -9 -x qemu-system-x86_64 2>/dev/null
sleep 1
curl -sf http://127.0.0.1:8787/v1/health >/dev/null 2>&1 || {
  cd server && setsid nohup npx wrangler dev --local --port 8787 > /tmp/wr2.log 2>&1 < /dev/null & cd ..
  for i in $(seq 1 60); do sleep 1; curl -sf http://127.0.0.1:8787/v1/health >/dev/null 2>&1 && break; done
}
sudo pkill -f "socat TCP4-LISTEN:80" 2>/dev/null || true
sudo setsid nohup socat TCP4-LISTEN:80,fork,reuseaddr TCP4:127.0.0.1:8787 >/dev/null 2>&1 &
sleep 1
FX=tests/fixtures/dev-keys.json
OWNER=$(node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")).owner_token)' $FX)
DID=$(node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")).did)' $FX)
curl -s -X POST http://127.0.0.1:8787/v1/rearm -H "authorization: Bearer $OWNER" -H "content-type: application/json" --data-raw "{\"did\":\"$DID\"}" | head -c 60
echo
rm -f /tmp/e11.log
timeout 120 qemu-system-x86_64 -machine pc -m 1024 -display none -serial file:/tmp/e11.log \
  -drive file=$B/deploy-e11.img,format=raw,if=ide \
  -netdev user,id=n0 -device e1000,netdev=n0 -no-reboot >/dev/null 2>&1
echo QEXIT=$?
grep -aE "RTVERIFY FILES|RTVERIFY|RT_TAMPER|TAMPER|integrity|APP_OK|DESTROY|USERMGR|BPFTABLE" /tmp/e11.log | head -24
