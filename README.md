# 声澜 · 卡密后端

LICENSE：仅供本项目使用。

## 在 Linux 云服务器上部署

```bash
apt-get update && apt-get install -y git
git clone https://github.com/你的用户名/keyport-server.git /opt/keyport
cd /opt/keyport
bash deploy-linux.sh
```

默认端口 8788，管理后台 `/admin/`，密码 `52049577889911`。

部署完记得在云厂商控制台的**安全组**里放行 TCP 8788。

自检：浏览器打开 `http://你的公网IP:8788/health`，看到 `{"ok":true}` 就通了。

## 更新

```bash
cd /opt/keyport && git pull && systemctl restart keyport
```

## 数据

卡密库在 `data/license.json`，已被 .gitignore 排除，不会提交到仓库。
请定期备份到别处。
