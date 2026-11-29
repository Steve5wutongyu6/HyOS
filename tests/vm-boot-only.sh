#!/bin/bash
# 仅 rearm + 引导（镜像已就绪）
set -o pipefail
REPO=/mnt/vmiss/hyos-build
B=$REPO/build
cd $REPO || exit 1
# 服务端健康检查（VM 重启后 wrangler 不在）
curl -sf http://127.0.0.1:8787/v1/health >/dev/null 2>&1 || {
  cd server && setsid nohup npx wrangler dev --local --port 8787 > /tmp/wr.log 2>&1 < /dev/null & cd ..
  for i in $(seq 1 60); do sleep 1; curl -sf http://127.0.0.1:8787/v1/health >/dev/null 2>&1 && break; done
}
curl -sf http://127.0.0.1:8787/v1/health >/dev/null || { echo SRV_DOWN; exit 1; }
echo SRV_OK
# GRUB/验证器走 10.0.2.2:80 → socat 转发到 8787
sudo pkill -f "socat TCP4-LISTEN:80" 2>/dev/null || true
sudo setsid nohup socat TCP4-LISTEN:80,fork,reuseaddr TCP4:127.0.0.1:8787 >/dev/null 2>&1 &
sleep 1
FX=tests/fixtures/dev-keys.json
OWNER=$(node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")).owner_token)' $FX)
DID=$(node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")).did)' $FX)
curl -s -X POST http://127.0.0.1:8787/v1/rearm -H "authorization: Bearer $OWNER" -H "content-type: application/json" --data-raw "{\"did\":\"$DID\"}" | head -c 80
echo
rm -f /tmp/e1.log
timeout 200 qemu-system-x86_64 -machine pc -m 2048 -display none -serial file:/tmp/e1.log \
  -drive file=$B/deploy-e1.img,format=raw,if=ide \
  -netdev user,id=n0 -device e1000,netdev=n0 -no-reboot >/dev/null 2>&1
echo "QEXIT=$?"
grep -aE "BPFTABLE|USERMGR|MGR|RTVERIFY|APP_OK|ADVANCE|E2E SUCCESS|DESTROY|integrity|APP_FILE|SPAWN" /tmp/e1.log | head -24
