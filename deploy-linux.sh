#!/usr/bin/env bash
# 声澜卡密后端 · Linux 一键部署（4G 内存足够）
# 用法：把整个 server 目录传上去，cd 进去，执行 bash deploy-linux.sh
set -e
cd "$(dirname "$0")"

PORT="${PORT:-8788}"
PWD_ADMIN="${ADMIN_PWD:-52049577889911}"

echo "==> 1/4 检查 Node"
if ! command -v node >/dev/null 2>&1; then
  echo "    没装 Node，开始安装"
  if command -v apt-get >/dev/null 2>&1; then
    curl -fsSL https://deb.nodesource.com/setup_20.x | bash - >/dev/null 2>&1 || true
    apt-get install -y nodejs >/dev/null 2>&1 || apt-get install -y nodejs
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y nodejs
  elif command -v yum >/dev/null 2>&1; then
    yum install -y nodejs
  else
    echo "    请先手动安装 Node 18+，然后重跑本脚本"; exit 1
  fi
fi
node -v

echo "==> 2/4 准备目录"
mkdir -p data
chmod 600 data 2>/dev/null || true

echo "==> 3/4 注册系统服务"
cat > /etc/systemd/system/keyport.service <<UNIT
[Unit]
Description=Keyport license server
After=network.target

[Service]
Type=simple
WorkingDirectory=$(pwd)
ExecStart=$(command -v node) $(pwd)/keyport-server.min.js
Environment=PORT=$PORT
Environment=ADMIN_PWD=$PWD_ADMIN
Environment=ORIGIN=*
Restart=always
RestartSec=3
User=root

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable keyport >/dev/null 2>&1 || true
systemctl restart keyport

echo "==> 4/4 自检"
sleep 1.5
curl -s "http://127.0.0.1:$PORT/health" || echo "（自检没通，看 journalctl -u keyport -n 50）"
PUB=$(curl -s --max-time 5 https://api.ipify.org || curl -s --max-time 5 https://ifconfig.me || echo "查不到")
echo
echo "公网 IP: $PUB"
if command -v firewall-cmd >/dev/null 2>&1; then firewall-cmd --add-port=$PORT/tcp --permanent >/dev/null 2>&1 && firewall-cmd --reload >/dev/null 2>&1 && echo "已放行防火墙端口 $PORT"; fi
if command -v ufw >/dev/null 2>&1; then ufw allow $PORT/tcp >/dev/null 2>&1 && echo "已放行 ufw 端口 $PORT"; fi

echo
echo "部署完成"
echo "  后端地址   http://$PUB:$PORT"
echo "  管理后台   http://$PUB:$PORT/admin/"
echo "  用户验证   http://$PUB:$PORT/verify.html"
echo "  数据文件   $(pwd)/data/license.json （记得备份）"
echo
echo "想上 https，装个 Caddy 最省事："
echo "  apt install -y caddy"
echo "  然后在 /etc/caddy/Caddyfile 写："
echo "    你的域名 {"
echo "        reverse_proxy 127.0.0.1:$PORT"
echo "    }"
echo "  再 systemctl reload caddy，证书自动申请"
