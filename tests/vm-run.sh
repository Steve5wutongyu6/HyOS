#!/bin/bash
# 健壮引导：清进程 → 等锁释放 → 重建镜像 → rearm → 引导 → 输出结果
set -o pipefail
REPO=/mnt/vmiss/hyos-build
B=$REPO/build
cd $REPO || exit 1
sudo pkill -9 -f qemu-system-x86_64 2>/dev/null
for i in $(seq 1 20); do
  pgrep -f qemu-system-x86_64 >/dev/null || break
  sleep 1
done
sleep 2
bash tests/vm-build-image.sh > /tmp/mki_final.log 2>&1 || { echo IMG_FAIL; tail -5 /tmp/mki_final.log; exit 1; }
echo IMG_OK
FX=tests/fixtures/dev-keys.json
OWNER=$(node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")).owner_token)' $FX)
DID=$(node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")).did)' $FX)
curl -s -X POST http://127.0.0.1:8787/v1/rearm -H "authorization: Bearer $OWNER" -H "content-type: application/json" --data-raw "{\"did\":\"$DID\"}" | head -c 80
echo
rm -f /tmp/e1.log
timeout 200 qemu-system-x86_64 -machine pc -m 1024 -display none -serial file:/tmp/e1.log \
  -drive file=$B/deploy-e1.img,format=raw,if=ide \
  -netdev user,id=n0 -device e1000,netdev=n0 -no-reboot >/dev/null 2>&1
echo "QEXIT=$?"
grep -aE "BPFTABLE|USERMGR|MGR|RTVERIFY|APP_OK|ADVANCE|E2E SUCCESS|DESTROY" /tmp/e1.log | head -20
