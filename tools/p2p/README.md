# TXW82x 公网 P2P 视频验证

适用于此仓库的 `v2.7.0.7` 默认 720P 摄像头工程（`CUSTOMER_ID=3`）。摄像头与观看端从同一个 UDP 套接字向自建公网服务登记、获取对方的公网映射并互相发包，随后通过 DTLS 1.2 直接发送 640×360 H.264 辅码流。服务端只交换地址，视频不会经过服务端。

此实现面向一台摄像头和一个观看端，使用 IPv4 UDP。需要两端网络允许 UDP 打洞。依赖目标地址分配不同公网端口的 NAT、限制 UDP 的运营商网络等场景可能直连失败，当前没有中继。信令和观看均无需购买第三方云服务，但需要一台可访问的公网 IPv4 主机和一个 UDP 端口。观看端为命令行程序，浏览器和录风者 App 无法直接连接。

## 1. 生成配对文件

在工程根目录用 Python 3.8+ 运行。将 `SERVER_IPV4` 换成自建主机的公网 IPv4 地址，按提示输入现场 2.4 GHz WPA2 Wi-Fi 的名称和密码。

```sh
python3 tools/p2p/pair.py SERVER_IPV4
```

脚本生成三份文件：

- `project/app/p2p_local.h` 存放 Wi-Fi 配置和此设备的随机配对密钥，仅用于构建这台板子的固件。
- `server.p2p-key` 仅供公网会合服务验证登记请求。
- `viewer.p2p-key` 供观看端使用，包含视频加密所需的预共享密钥。

通过受保护的渠道传递所需的文件。不要提交配对文件或公开刷入了私有 Wi-Fi 配置和密钥的固件。需要更换 Wi-Fi 或配对密钥时，移动旧文件后重新生成并烧录。

## 2. 启动公网会合服务

把 `server.py` 和 `server.p2p-key` 放到自建主机，开放入站 **UDP 45800** 并运行：

```sh
python3 server.py server.p2p-key
```

如果需要使用其他端口，在生成配对文件、启动服务、启动观看端时都指定同一个端口。摄像头一侧通常无需路由器端口转发。

## 3. 构建并烧录摄像头

1. 使用 Windows 玄铁 CDK 打开 `project/txw82xApp.cdkproj`，保持 `CUSTOMER_ID=3`。
2. 在 `project/project_config.h` 的 720P 分支将 `TXW_DIRECT_P2P` 设为 `1`，使用 `FLASH` 配置构建并烧录。
3. 串口确认设备已接入 Wi-Fi 且 DHCP 获取 IP。设备每秒向会合服务登记，等待观看端。固件会在运行时将设备切到 STA 模式。此时系统配置（`syscfg`）暂停写入，原有热点设置仍保存在 Flash。关闭该宏并重新烧录，保留配置区即可恢复原有模式。
4. 如需单独确认编码正常，让电脑和摄像头连接同一路由器，用 VLC 拉取 `rtsp://摄像头IP:554/h264?1`。

## 4. 在不同网络观看

在 Debian/Ubuntu 的观看端安装 `build-essential`、`libmbedtls-dev` 和 `ffmpeg` 后构建：

```sh
make -C tools/p2p
```

让电脑连接手机蜂窝热点，确保和摄像头处于不同网络。运行：

```sh
tools/p2p/viewer SERVER_IPV4 45800 viewer.p2p-key |
  ffplay -fflags nobuffer -flags low_delay -framerate 25 -f h264 -i -
```

串口和观看端都出现 `P2P: DTLS connected` 后会开始传输。若日志一直没有 `peer found`，检查服务器 UDP 端口和两个配对文件是否来自同一次生成。若找到对端后仍无法建立 DTLS，校验配对信息，并换一条外网排查 NAT 限制。退出播放器后，摄像头检测到断线会清理会话并重新登记。

## 验证范围

主机侧使用模拟摄像头通过带端口过滤的 UDP NAT 模型验证了会合、打洞、DTLS、重复连接和 H.264 解码。错误 DTLS 密钥无法接收视频。使用 CDK 工程的宏和头文件对固件改动做了 GCC/Newlib 语法检查。仍需使用玄铁 CDK 构建烧录并在实际家庭宽带与蜂窝网络之间验收。
