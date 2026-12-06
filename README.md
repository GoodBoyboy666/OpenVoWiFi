# OpenVoWiFi — 免 Root Android 独立 VoWiFi 客户端

纯 Kotlin + Jetpack Compose (Material 3) 实现、**零 NDK 编译、不占用 Android `VpnService`（不与现有 VPN/代理冲突）、不接管系统电话**的独立 VoWiFi 客户端。

适用于搭配支持 OMAPI USIM 访问的可移动 eUICC / 实体 eSIM 卡（支持自定义 ARA-M 或社区签名白名单）的 Android 9+ 设备。

## 主要特性
* **纯用户态 ePDG IKEv2 隧道**：通过 Android OMAPI 读取 `EF_IMSI` / `EF_AD` / `EF_SMSP` 与可选 ISIM，驱动卡内硬件完成 **EAP-AKA (RFC 4187)** / **EAP-AKA' (RFC 5448)** 鉴权，支持 DH Group 2/14/15/16/19/20、AES-CBC / AES-GCM、RFC 7383 分片重组与 SQN 自动同步。
* **纯用户态 ESP / IP / UDP / TCP / 内层 SIP IPsec 栈**：直接复用 UDP 4500 Socket，不占用系统 VPN；自动适配 IPv4/IPv6、SIP over TCP/UDP 与 RFC 3329 `ipsec-3gpp` 内层传输模式 IPsec；内置 IKEv2 DPD、NAT-T 与 TCP CRLF 保活。
* **完整 SMS over IMS 收发**：支持中英文及超长短信自动拼接/拆分（UDH `0x00`/`0x08`）、本地 SQLite 会话持久化、运营商 `RP-ACK`/`RP-ERROR` 送达状态追踪、系统通知弹窗与一键复制验证码。
* **应用内 VoWiFi 语音通话**：支持主动拨号、来电响铃接听/拒接、早期媒体彩铃（`183` + `100rel/PRACK`）、静音、免提切换与 **RFC 4733 DTMF** 按键；直接调用 Android 原生 `MediaCodec` 实现 **AMR-WB 16kHz (HD)** 与 **AMR-NB 8kHz**（兼容 RFC 4867 `octet-align=1/0`），并内置 G.711 PCMU/PCMA 兜底。
* **前台服务后台保活**：适配 Android 14/15 `remoteMessaging|microphone` 前台服务类型，切后台与锁屏持续在线。

## 代码结构
```text
com.furwolf.openvowifi
├── ui/       MainActivity.kt              # ComponentActivity 与状态桥接
│             theme/OpenVoWiFiTheme.kt     # Material 3 动态取色与深色模式主题
│             screens/OpenVoWiFiApp.kt     # 主框架、顶部状态栏与底部导航
│             screens/SmsScreens.kt        # 收件箱与气泡聊天界面
│             screens/DialerScreen.kt      # 圆形拨号盘界面
│             screens/CallOverlayScreen.kt # 微信式全屏语音通话界面
│             screens/ConfigScreen.kt      # 分组卡片配置与诊断页
│             screens/LogScreen.kt         # 暗黑终端彩色日志页
├── service/  VoWiFiForegroundService.kt   # 前台保活服务、系统通知与长短信重组
├── sim/      OmapiUsimClient.kt           # OMAPI USIM/ISIM 读卡与硬件 AKA 鉴权
│             SimProbeEngine.kt            # SIM / OMAPI 兼容性诊断工具
├── ike/      EapAkaCrypto.kt              # RFC 4187 EAP-AKA & RFC 5448 EAP-AKA'
│             IkeCrypto.kt                 # IKEv2 DH / PRF / AES-CBC / AES-GCM
│             IkeV2EpdgClient.kt           # ePDG IKEv2 握手状态机
├── tunnel/   EspTunnel.kt                 # 用户态 ESP + IPv4/IPv6 + UDP/TCP + 内层 SIP IPsec
├── ims/      ImsSipClient.kt              # IMS SIP 注册、短信与语音呼叫状态机
│             Sms3gppCodec.kt              # 3GPP RP-DATA / SMS-DELIVER / SMS-SUBMIT / UDH
├── media/    SdpCodec.kt                  # IMS 语音 SDP 协商
│             RtpAudioEngine.kt            # MediaCodec AMR-WB/NB + RFC 4867 + G.711 + DTMF
├── data/     SmsRepository.kt             # SQLite 本地短信库与配置持久化
└── util/     HexUtils.kt                  # 十六进制与 APDU 状态字转换工具
```

## 编译与签名说明
1. 使用 Android Studio 打开工程目录即可直接同步编译（无外部依赖）。
2. **关于 OMAPI 权限（重要）**：
   * Android OMAPI 会依据 SIM/eUICC 卡内的 **ARA-M** 访问规则校验应用签名证书 SHA-1。
   * 请使用你的 eUICC 卡片 ARA-M 所放行的签名证书打包（例如使用支持自定义 ARA-M 的卡片并写入本应用签名 SHA-1，或在卡片支持的情况下使用对应社区签名证书）。
   * 应用内置「配置 → SIM / OMAPI 诊断」工具，可查看当前应用的 SHA-1 指纹并检测卡片是否放行了 USIM AKA 鉴权通道。

## 使用说明
1. 在「配置」页可留空使用自动推导的 ePDG / APN / NAI，也可针对特定运营商手动覆盖；
2. 点击右上角 **「上线 VoWiFi」**，待状态指示灯变绿后即可收发短信与拨打/接听语音电话；
3. 长时间锁屏挂机建议在系统电池管理中允许本应用后台运行。

## FAQ

* Q: 为什么我的设备无法拨打电话或收发短信？
  A: 请确认你的设备系统版本 >= Android 9，且卡片支持 OMAPI USIM / ISIM 访问，并且应用签名证书已被卡片 ARA-M 放行。
* Q: 为什么我的设备无法注册 VoWiFi？
  A: 请确认你的运营商支持 VoWiFi 服务，并且你已在运营商侧开通了 Wi-Fi Calling 功能。部分运营商可能需要在 SIM 卡中写入特定的配置文件才能启用 VoWiFi。
* Q: 为什么我的设备无法接听来电？
  A: 请确认你的设备已正确注册 VoWiFi，并且在来电时保持应用在前台或允许后台运行。部分设备可能需要在系统设置中允许应用显示悬浮窗或通知权限。
* Q: 为什么我的设备在后台运行时无法保持 VoWiFi 连接？
  A: 请确认你的设备已允许本应用在后台运行，并且在系统电池管理中设置了「无限制」或「允许后台活动」。部分设备可能需要在系统设置中允许应用使用后台定位权限。

## 鸣谢

感谢 [Linux DO](https://linux.do) 社区以及各位佬友的支持

## 免责声明
本项目仅用于通信协议学习、技术研究与个人合法合规的运营商服务接入，请遵守当地法律法规及运营商服务条款。禁止用于任何违法用途，包括但不限于诈骗、骚扰、侵犯隐私等行为。使用本项目所产生的任何法律责任与风险由使用者自行承担。
