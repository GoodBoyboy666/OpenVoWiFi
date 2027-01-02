# OpenVoWiFi — 免 Root Android 独立 VoWiFi 客户端

Kotlin + Jetpack Compose (Material 3) + Hilt + Room 实现的免 Root 独立 VoWiFi 客户端。

适用于搭配支持 OMAPI USIM 访问的可移动 eUICC / 实体 eSIM 卡（支持自定义 ARA-M 或社区签名白名单）的 Android 9+ 设备。

## 主要特性
* **纯用户态 ePDG IKEv2 隧道**：通过 Android OMAPI 驱动卡内硬件完成 **EAP-AKA** / **EAP-AKA'** 鉴权，支持 DH Group 2/14/15/16/19/20、AES-CBC / AES-GCM、RFC 7383 分片重组与 SQN 自动同步。
* **纯用户态 ESP / IP / UDP / TCP / 内层 SIP IPsec 栈**：复用 UDP 4500 Socket，无需占用系统 VPN；自动适配 IPv4/IPv6、SIP over TCP/UDP 与 RFC 3329 `ipsec-3gpp` 内层传输模式 IPsec；内置 IKEv2 DPD、NAT-T 与 TCP CRLF 保活。
* **完整 SMS over IMS 收发**：支持中英文及超长短信自动拼接/拆分、Room ORM 响应式本地会话持久化。
* **应用内 VoWiFi 语音通话**：支持主动拨号、通话记录持久化、来电响铃接听/拒接、早期媒体彩铃、静音、免提切换；使用 Android 原生 `MediaCodec` 实现 **AMR-WB 16kHz (HD)** 与 **AMR-NB 8kHz**（兼容 RFC 4867 `octet-align=1/0`），并内置 G.711 PCMU/PCMA。
* **加密备份与恢复**：支持按需导出/导入短信、通话记录与 VoWiFi 配置，使用 **Argon2id** 密钥派生 + **AES-256-GCM** 认证加密 + GZIP 压缩，导入支持合并去重 / 覆盖模式。
* **前台服务后台保活**：适配 Android 14/15 前台服务类型，切后台与锁屏时将持续在线。
* **低耦合分层架构**：基于 **Dagger Hilt** 与 **Jetpack Room** 构建响应式状态流架构，兼顾 R8 全量裁剪与 JVM 单元测试友好性。

## 代码结构
```text
com.furwolf.openvowifi
├── OpenVoWiFiApplication.kt                     # @HiltAndroidApp 应用入口
├── di/       CoreModule.kt                      # CoroutineDispatcher / SharedPreferences / 加密依赖
│             DatabaseModule.kt                  # Room 数据库、DAO、事务执行器与旧库迁移绑定
│             RepositoryModule.kt                # Repository / ServiceController / 诊断工厂绑定
│             Qualifiers.kt                      # @IoDispatcher / @DefaultDispatcher / @MainDispatcher
├── ui/       MainActivity.kt                    # @AndroidEntryPoint 平台胶水（权限 / SAF / Intent）
│             MainViewModel.kt                   # @HiltViewModel 响应式 UI 状态编排与备份状态机
│             theme/OpenVoWiFiTheme.kt           # Material 3 动态取色与深色模式主题
│             screens/OpenVoWiFiApp.kt           # 主框架、顶部状态栏与底部导航
│             screens/DatabaseUpgradeScreen.kt   # 旧版 SQLite -> Room 显式升级引导页
│             screens/SmsScreens.kt              # 收件箱与气泡聊天界面
│             screens/DialerScreen.kt            # 圆形拨号盘与通话记录界面
│             screens/CallOverlayScreen.kt       # 微信式全屏语音通话界面
│             screens/ConfigScreen.kt            # 分组卡片配置、备份与诊断页
│             screens/BackupDialogs.kt           # 加密导出、密码解密与导入预览弹窗
│             screens/LogScreen.kt               # 暗黑终端彩色日志页
├── service/  VoWiFiForegroundService.kt         # @AndroidEntryPoint 前台保活服务、通知与长短信重组
│             VoWiFiSessionStateHolder.kt        # 运行时状态流与日志环形缓冲仓库
│             VoWiFiServiceController.kt         # UI -> Service 命令抽象与运行桥接
├── data/     SmsRepository.kt                   # 短信仓库接口与 RoomSmsRepository 实现
│             CallLogRepository.kt               # 通话记录仓库接口与 RoomCallLogRepository 实现
│             ConfigRepository.kt                # VoWiFi 配置仓库接口与 SharedPreferences 实现
│             PeerNormalizer.kt                  # 号码与发件人规范化工具
│             local/OpenVoWiFiDatabase.kt        # Room 统一数据库（v1，WAL 模式，导出 Schema）
│             local/entity/                      # SmsMessageDbEntity / CallLogDbEntity 表实体
│             local/dao/                         # SmsDao / CallLogDao 响应式查询与写入接口
│             local/DatabaseTransactionRunner.kt # 跨表原子事务抽象与 Room 实现
│             local/LegacyDatabaseSource.kt      # 旧版 vowifi_sms.db / vowifi_calls.db 只读数据源
│             local/DatabaseMigrationCoordinator.kt # 显式数据库升级门禁与事务校验协调器
│             backup/DataBackupManager.kt        # 加密备份导出与跨表事务恢复编排
│             backup/BackupCrypto.kt             # Argon2id + AES-256-GCM + GZIP 封包加解密
│             backup/BackupJsonCodec.kt          # 零反射 RFC 8259 JSON 编解码器
│             backup/BackupModels.kt             # 备份载荷与异常模型
├── sim/      OmapiUsimClient.kt                 # OMAPI USIM/ISIM 读卡与硬件 AKA 鉴权
│             SimProbeEngine.kt                  # SIM / OMAPI 兼容性诊断工具
│             SimFactories.kt                    # USIM / IKEv2 客户端注入工厂
│             SimDiagnosticsInteractor.kt        # 读卡、ePDG、SIM 探测与 ENVELOPE 诊断编排
├── ike/      EapAkaCrypto.kt                    # RFC 4187 EAP-AKA & RFC 5448 EAP-AKA'
│             IkeCrypto.kt                       # IKEv2 DH / PRF / AES-CBC / AES-GCM
│             IkeV2EpdgClient.kt                 # ePDG IKEv2 握手状态机
├── tunnel/   EspTunnel.kt                       # 用户态 ESP + IPv4/IPv6 + UDP/TCP + 内层 SIP IPsec
│             InnerIpFragmentReassembler.kt      # 内层 IP 分片重组器
├── ims/      ImsSipClient.kt                    # IMS SIP 注册、短信与语音呼叫状态机
│             Sms3gppCodec.kt                    # 3GPP RP-DATA / SMS-DELIVER / SMS-SUBMIT / UDH
│             MccCountryMap.kt                   # MCC 国家/地区映射与 PANI 头辅助
├── media/    SdpCodec.kt                        # IMS 语音 SDP 协商
│             RtpAudioEngine.kt                  # MediaCodec AMR-WB/NB + RFC 4867 + G.711 + DTMF
└── util/     HexUtils.kt                        # 十六进制与 APDU 状态字转换工具
```

## 签名说明
**OMAPI 权限（重要）**：
   * Android OMAPI 会依据 SIM/eUICC 卡内的 **ARA-M** 访问规则校验应用签名证书 SHA-1。
   * 如果你的 eUICC 卡片支持自定义 ARA-M，则请将本APK签名的SHA-1（`F4493AE7BE9412C65E354BCD1B89DDB0EF1F2219`）添加进卡片的ARA-M访问规则。
   * 如果不支持自定义 ARA-M，则请使用你的 eUICC 卡片 ARA-M 所放行的签名证书签名APK。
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
