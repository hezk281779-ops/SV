@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo 声澜卡密后端 - Windows 启动
where node >nul 2>nul
if errorlevel 1 (
  echo 没装 Node.js，请先到 https://nodejs.org 下载 LTS 版安装，然后重新双击本文件
  pause
  exit /b
)
set PORT=8788
set ADMIN_PWD=52049577889911
set ORIGIN=*
echo 管理后台: http://127.0.0.1:%PORT%/admin/
echo 关闭这个黑窗口就等于关闭服务
node keyport-server.js
pause
