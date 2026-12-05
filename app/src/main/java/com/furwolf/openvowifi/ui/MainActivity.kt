package com.furwolf.openvowifi.ui

import com.furwolf.openvowifi.data.SmsRepository
import com.furwolf.openvowifi.data.VoWiFiConfig
import com.furwolf.openvowifi.ike.IkeV2EpdgClient
import com.furwolf.openvowifi.ims.ImsSipClient
import com.furwolf.openvowifi.ims.Sms3gppCodec
import com.furwolf.openvowifi.service.VoWiFiForegroundService
import com.furwolf.openvowifi.sim.OmapiUsimClient
import com.furwolf.openvowifi.sim.SimProbeEngine

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class MainActivity : Activity(), VoWiFiForegroundService.Listener {

    private lateinit var repo: SmsRepository
    private val uiHandler = Handler(Looper.getMainLooper())

    // 顶部状态条 & 通话中收起横幅
    private lateinit var statusDot: TextView
    private lateinit var statusLabel: TextView
    private lateinit var toggleOnlineBtn: Button
    private lateinit var miniCallBanner: TextView

    // 四 Tab 按钮与页面容器
    private lateinit var tabSmsBtn: Button
    private lateinit var tabDialBtn: Button
    private lateinit var tabConfigBtn: Button
    private lateinit var tabLogBtn: Button
    private lateinit var pageSms: FrameLayout
    private lateinit var pageDial: ScrollView
    private lateinit var pageConfig: ScrollView
    private lateinit var pageLog: LinearLayout

    // 短信 Tab
    private lateinit var inboxView: LinearLayout
    private lateinit var inboxListContainer: LinearLayout
    private lateinit var chatView: LinearLayout
    private lateinit var chatPeerTitle: TextView
    private lateinit var chatScrollView: ScrollView
    private lateinit var chatMsgContainer: LinearLayout
    private lateinit var chatInput: EditText
    private lateinit var chatSendBtn: Button

    // 电话拨号盘 Tab
    private lateinit var dialInput: EditText
    private lateinit var micPermBanner: LinearLayout

    // 微信式全屏通话浮层
    private lateinit var callOverlay: LinearLayout
    private lateinit var callPeerTv: TextView
    private lateinit var callStateTv: TextView
    private lateinit var callCodecTv: TextView
    private lateinit var callControlRow: LinearLayout
    private lateinit var callMuteBtn: Button
    private lateinit var callDtmfToggleBtn: Button
    private lateinit var callSpeakerBtn: Button
    private lateinit var callDtmfPad: LinearLayout
    private lateinit var callDtmfEchoTv: TextView
    private lateinit var callAnswerBtn: Button
    private lateinit var callHangupBtn: Button
    private var callOverlayMinimized = false

    // 配置 Tab
    private lateinit var notifPermBanner: LinearLayout
    private lateinit var cardInfoText: TextView
    private lateinit var epdgInput: EditText
    private lateinit var apnInput: EditText
    private lateinit var naiInput: EditText
    private lateinit var smscInput: EditText

    // 日志 Tab
    private lateinit var logScrollView: ScrollView
    private lateinit var logTextView: TextView

    private var currentTab = 0 // 0=短信, 1=电话, 2=配置, 3=日志
    private var activeChatPeer: String? = null
    private var pendingDialNumber: String? = null
    private var pendingAnswerCall: Boolean = false

    private val timeFmtToday = SimpleDateFormat("HH:mm", Locale.getDefault())
    private val timeFmtOther = SimpleDateFormat("MM-dd HH:mm", Locale.getDefault())
    private val dateKeyFmt = SimpleDateFormat("yyyyMMdd", Locale.getDefault())

    private val callTimerRunnable = object : Runnable {
        override fun run() {
            val call = VoWiFiForegroundService.currentCall
            if (call != null && call.state == ImsSipClient.CallState.ACTIVE && call.startedAtMs > 0) {
                val sec = maxOf(0L, (System.currentTimeMillis() - call.startedAtMs) / 1000L)
                val mm = sec / 60
                val ss = sec % 60
                val dur = String.format(Locale.US, "%02d:%02d", mm, ss)
                callStateTv.text = "通话中  $dur"
                miniCallBanner.text = "📞 正在与 ${call.peerDisplay} 通话 ($dur) · 点击返回"
                uiHandler.postDelayed(this, 1000L)
            }
        }
    }

    companion object {
        private const val REQ_POST_NOTIF = 2001
        private const val REQ_RECORD_AUDIO = 2002
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        repo = SmsRepository(this)

        val outerFrame = FrameLayout(this).apply {
            fitsSystemWindows = true
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
        }

        val mainColumn = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#F6F8FA"))
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
        }

        mainColumn.addView(buildTopStatusBar())
        miniCallBanner = TextView(this).apply {
            text = "📞 正在通话中 · 点击返回通话界面"
            textSize = 13f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.WHITE)
            gravity = Gravity.CENTER
            setBackgroundColor(Color.parseColor("#1A7F37"))
            setPadding(dp(12), dp(8), dp(12), dp(8))
            visibility = View.GONE
            setOnClickListener {
                callOverlayMinimized = false
                refreshCallOverlay(VoWiFiForegroundService.currentCall)
            }
        }
        mainColumn.addView(miniCallBanner)
        mainColumn.addView(buildTabBar())

        val contentHost = FrameLayout(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
        }

        pageSms = buildSmsPage()
        pageDial = buildDialPage()
        pageConfig = buildConfigPage()
        pageLog = buildLogPage()

        contentHost.addView(pageSms)
        contentHost.addView(pageDial)
        contentHost.addView(pageConfig)
        contentHost.addView(pageLog)
        mainColumn.addView(contentHost)

        callOverlay = buildCallOverlay()

        outerFrame.addView(mainColumn)
        outerFrame.addView(callOverlay)
        setContentView(outerFrame)

        loadConfigIntoInputs()
        selectTab(0)
        handleIncomingIntent(intent)
        syncAllUiFromService()

        requestNotificationPermissionIfNeeded(silent = true)

        if (VoWiFiForegroundService.currentState == VoWiFiForegroundService.ConnState.OFFLINE) {
            runReadProfile(switchToLog = false)
        }
    }

    override fun onNewIntent(intent: Intent?) {
        super.onNewIntent(intent)
        if (intent != null) {
            setIntent(intent)
            handleIncomingIntent(intent)
        }
    }

    override fun onStart() {
        super.onStart()
        VoWiFiForegroundService.addListener(this)
        syncAllUiFromService()
        refreshPermissionBanners()
    }

    override fun onStop() {
        super.onStop()
        VoWiFiForegroundService.removeListener(this)
        uiHandler.removeCallbacks(callTimerRunnable)
    }

    @Suppress("DEPRECATION")
    override fun onBackPressed() {
        if (callOverlay.visibility == View.VISIBLE) {
            callOverlayMinimized = true
            refreshCallOverlay(VoWiFiForegroundService.currentCall)
        } else if (currentTab == 0 && activeChatPeer != null) {
            closeChatView()
        } else {
            super.onBackPressed()
        }
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        refreshPermissionBanners()
        if (requestCode == REQ_RECORD_AUDIO) {
            val granted = grantResults.isNotEmpty() && grantResults[0] == PackageManager.PERMISSION_GRANTED
            if (granted) {
                val dialNum = pendingDialNumber
                pendingDialNumber = null
                if (!dialNum.isNullOrBlank()) {
                    executePlaceCall(dialNum)
                } else if (pendingAnswerCall) {
                    pendingAnswerCall = false
                    VoWiFiForegroundService.instance?.answerCall()
                }
            } else {
                pendingDialNumber = null
                pendingAnswerCall = false
                Toast.makeText(this, "未授予麦克风权限，无法进行语音通话", Toast.LENGTH_LONG).show()
            }
        }
    }

    // =========================================================================
    // VoWiFiForegroundService.Listener 回调
    // =========================================================================

    override fun onStateChanged(state: VoWiFiForegroundService.ConnState, statusText: String, phoneLabel: String) {
        runOnUiThread { applyConnectionState(state, statusText) }
    }

    override fun onLogAppended(line: String) {
        runOnUiThread { refreshLogView() }
    }

    override fun onSmsDataChanged() {
        runOnUiThread {
            refreshTabBadges()
            if (activeChatPeer != null) {
                repo.markConversationRead(activeChatPeer!!)
                VoWiFiForegroundService.instance?.refreshForegroundNotification()
                refreshChatMessages()
            } else {
                refreshInboxList()
            }
            val learned = VoWiFiForegroundService.currentLearnedSmsc
            if (!learned.isNullOrBlank() && smscInput.text.isBlank()) {
                smscInput.hint = "已自动获取: $learned"
            }
        }
    }

    override fun onCallStateChanged(call: ImsSipClient.ActiveCallInfo?) {
        runOnUiThread {
            if (call != null && call.state == ImsSipClient.CallState.INCOMING_RINGING) {
                callOverlayMinimized = false
            }
            if (call == null) {
                callOverlayMinimized = false
            }
            refreshCallOverlay(call)
        }
    }

    override fun onCallEnded(reason: String) {
        runOnUiThread {
            callOverlayMinimized = false
            refreshCallOverlay(null)
            Toast.makeText(this, "通话结束：$reason", Toast.LENGTH_SHORT).show()
        }
    }

    // =========================================================================
    // 顶部栏与四 Tab
    // =========================================================================

    private fun buildTopStatusBar(): View {
        val bar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(Color.WHITE)
            setPadding(dp(14), dp(10), dp(14), dp(10))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }

        statusDot = TextView(this).apply {
            text = "●"
            textSize = 14f
            setTextColor(Color.parseColor("#8C959F"))
            setPadding(0, 0, dp(8), 0)
        }

        statusLabel = TextView(this).apply {
            text = "未上线"
            textSize = 13.5f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#1F2328"))
            ellipsize = TextUtils.TruncateAt.END
            maxLines = 1
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }

        toggleOnlineBtn = Button(this).apply {
            text = "上线 VoWiFi"
            textSize = 12.5f
            setTextColor(Color.WHITE)
            background = makeRoundRect("#0969DA", dp(8))
            setPadding(dp(12), dp(6), dp(12), dp(6))
            minHeight = 0
            minimumHeight = dp(34)
            setOnClickListener { onToggleOnlineClicked() }
        }

        bar.addView(statusDot)
        bar.addView(statusLabel)
        bar.addView(toggleOnlineBtn)
        return bar
    }

    private fun buildTabBar(): View {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setBackgroundColor(Color.parseColor("#EAECEF"))
            setPadding(dp(6), dp(5), dp(6), dp(5))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }

        fun makeTab(label: String, idx: Int): Button = Button(this).apply {
            text = label
            textSize = 12.5f
            minHeight = 0
            minimumHeight = dp(34)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginStart = dp(3)
                marginEnd = dp(3)
            }
            setOnClickListener { selectTab(idx) }
        }

        tabSmsBtn = makeTab("短信", 0)
        tabDialBtn = makeTab("电话", 1)
        tabConfigBtn = makeTab("配置", 2)
        tabLogBtn = makeTab("日志", 3)

        row.addView(tabSmsBtn)
        row.addView(tabDialBtn)
        row.addView(tabConfigBtn)
        row.addView(tabLogBtn)
        return row
    }

    // =========================================================================
    // Tab 0：短信（收件箱 + 气泡聊天）
    // =========================================================================

    private fun buildSmsPage(): FrameLayout {
        val frame = FrameLayout(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
        }

        inboxView = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
        }

        val inboxHeader = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(16), dp(10), dp(16), dp(8))
        }
        val inboxTitle = TextView(this).apply {
            text = "收件箱"
            textSize = 16f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#1F2328"))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val newMsgBtn = Button(this).apply {
            text = "+ 新建短信"
            textSize = 12.5f
            setTextColor(Color.WHITE)
            background = makeRoundRect("#1F883D", dp(8))
            setPadding(dp(12), dp(6), dp(12), dp(6))
            minHeight = 0
            minimumHeight = dp(32)
            setOnClickListener { showNewMessageDialog() }
        }
        inboxHeader.addView(inboxTitle)
        inboxHeader.addView(newMsgBtn)

        val inboxScroll = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
        }
        inboxListContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), dp(4), dp(12), dp(16))
        }
        inboxScroll.addView(inboxListContainer)
        inboxView.addView(inboxHeader)
        inboxView.addView(inboxScroll)

        chatView = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
        }

        val chatHeader = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(Color.WHITE)
            setPadding(dp(10), dp(8), dp(10), dp(8))
        }
        val backBtn = Button(this).apply {
            text = "← 返回"
            textSize = 12.5f
            background = makeRoundRect("#EAECEF", dp(6))
            setTextColor(Color.parseColor("#1F2328"))
            setPadding(dp(10), dp(4), dp(10), dp(4))
            minHeight = 0
            minimumHeight = dp(32)
            setOnClickListener { closeChatView() }
        }
        chatPeerTitle = TextView(this).apply {
            textSize = 15f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#1F2328"))
            gravity = Gravity.CENTER
            setPadding(dp(8), 0, dp(8), 0)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            setOnClickListener { activeChatPeer?.let { copyText("号码", it) } }
        }
        val callPeerBtn = Button(this).apply {
            text = "📞"
            textSize = 14f
            background = makeRoundRect("#DAFBE1", dp(6))
            setPadding(dp(10), dp(4), dp(10), dp(4))
            minHeight = 0
            minimumHeight = dp(32)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { marginEnd = dp(6) }
            setOnClickListener {
                activeChatPeer?.let { startCallWithPermissionCheck(it) }
            }
        }
        val delChatBtn = Button(this).apply {
            text = "删除"
            textSize = 12f
            background = makeRoundRect("#FFEBE9", dp(6))
            setTextColor(Color.parseColor("#CF222E"))
            setPadding(dp(10), dp(4), dp(10), dp(4))
            minHeight = 0
            minimumHeight = dp(32)
            setOnClickListener { activeChatPeer?.let { confirmDeleteConversation(it) } }
        }
        chatHeader.addView(backBtn)
        chatHeader.addView(chatPeerTitle)
        chatHeader.addView(callPeerBtn)
        chatHeader.addView(delChatBtn)

        chatScrollView = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
        }
        chatMsgContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), dp(10), dp(12), dp(10))
        }
        chatScrollView.addView(chatMsgContainer)

        val composer = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(Color.WHITE)
            setPadding(dp(10), dp(8), dp(10), dp(8))
        }
        chatInput = EditText(this).apply {
            hint = "输入短信（支持中英文与长短信）"
            textSize = 14f
            maxLines = 4
            background = makeRoundRect("#F0F2F5", dp(18))
            setPadding(dp(14), dp(8), dp(14), dp(8))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(8)
            }
        }
        chatSendBtn = Button(this).apply {
            text = "发送"
            textSize = 13.5f
            setTextColor(Color.WHITE)
            background = makeRoundRect("#0969DA", dp(18))
            setPadding(dp(16), dp(8), dp(16), dp(8))
            minHeight = 0
            minimumHeight = dp(38)
            setOnClickListener { onSendChatSms() }
        }
        composer.addView(chatInput)
        composer.addView(chatSendBtn)

        chatView.addView(chatHeader)
        chatView.addView(chatScrollView)
        chatView.addView(composer)

        frame.addView(inboxView)
        frame.addView(chatView)
        return frame
    }

    // =========================================================================
    // Tab 1：微信式应用内电话拨号盘
    // =========================================================================

    private fun buildDialPage(): ScrollView {
        val scroll = ScrollView(this).apply {
            visibility = View.GONE
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
        }
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(dp(18), dp(14), dp(18), dp(24))
        }

        micPermBanner = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = makeRoundRect("#FFF8C5", dp(10))
            setPadding(dp(12), dp(8), dp(12), dp(8))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(12) }
            visibility = View.GONE
        }
        val micTip = TextView(this).apply {
            text = "语音通话需要麦克风权限"
            textSize = 12.5f
            setTextColor(Color.parseColor("#6E5400"))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val micBtn = Button(this).apply {
            text = "授权麦克风"
            textSize = 12f
            setTextColor(Color.WHITE)
            background = makeRoundRect("#BF8700", dp(6))
            minHeight = 0
            minimumHeight = dp(30)
            setPadding(dp(10), dp(4), dp(10), dp(4))
            setOnClickListener { requestPermissions(arrayOf(Manifest.permission.RECORD_AUDIO), REQ_RECORD_AUDIO) }
        }
        micPermBanner.addView(micTip)
        micPermBanner.addView(micBtn)
        box.addView(micPermBanner)

        // 号码显示框 + 退格
        val displayRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = makeRoundRect("#FFFFFF", dp(12))
            setPadding(dp(12), dp(8), dp(10), dp(8))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(14) }
        }
        dialInput = EditText(this).apply {
            hint = "输入号码（长按 0 输入 +）"
            textSize = 20f
            setTypeface(null, Typeface.BOLD)
            gravity = Gravity.CENTER
            background = null
            setSingleLine(true)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val bkspBtn = Button(this).apply {
            text = "⌫"
            textSize = 18f
            background = makeRoundRect("#F0F2F5", dp(8))
            setTextColor(Color.parseColor("#24292F"))
            minHeight = 0
            minimumHeight = dp(40)
            setPadding(dp(12), dp(4), dp(12), dp(4))
            setOnClickListener {
                val t = dialInput.text.toString()
                if (t.isNotEmpty()) {
                    dialInput.setText(t.dropLast(1))
                    dialInput.setSelection(dialInput.text.length)
                }
            }
            setOnLongClickListener {
                dialInput.setText("")
                true
            }
        }
        displayRow.addView(dialInput)
        displayRow.addView(bkspBtn)
        box.addView(displayRow)

        // 3x4 拨号按键
        val rows = listOf(
            listOf("1" to "", "2" to "ABC", "3" to "DEF"),
            listOf("4" to "GHI", "5" to "JKL", "6" to "MNO"),
            listOf("7" to "PQRS", "8" to "TUV", "9" to "WXYZ"),
            listOf("*" to "", "0" to "+", "#" to "")
        )
        for (r in rows) {
            val rowLayout = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = dp(10) }
            }
            for ((digit, sub) in r) {
                val keyBtn = Button(this).apply {
                    text = if (sub.isEmpty()) digit else "$digit\n$sub"
                    textSize = 18f
                    setTextColor(Color.parseColor("#1F2328"))
                    background = makeRoundRect("#FFFFFF", dp(12))
                    layoutParams = LinearLayout.LayoutParams(0, dp(62), 1f).apply {
                        marginStart = dp(5)
                        marginEnd = dp(5)
                    }
                    setOnClickListener {
                        dialInput.append(digit)
                    }
                    if (digit == "0") {
                        setOnLongClickListener {
                            dialInput.append("+")
                            true
                        }
                    }
                }
                rowLayout.addView(keyBtn)
            }
            box.addView(rowLayout)
        }

        // 发起通话按钮
        val callBtn = Button(this).apply {
            text = "📞  发起 VoWiFi 语音通话"
            textSize = 16f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.WHITE)
            background = makeRoundRect("#1A7F37", dp(26))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(52)
            ).apply { topMargin = dp(8) }
            setOnClickListener {
                val num = dialInput.text.toString().trim()
                if (num.isEmpty()) {
                    Toast.makeText(this@MainActivity, "请先输入目标号码", Toast.LENGTH_SHORT).show()
                } else {
                    startCallWithPermissionCheck(num)
                }
            }
        }
        box.addView(callBtn)

        val note = TextView(this).apply {
            text = "提示：支持拨打国际/英国本地号码与接听来电（独立应用内通话，不接管系统电话；自动协商 AMR-WB 高清语音 / AMR-NB / G.711）。"
            textSize = 12f
            gravity = Gravity.CENTER
            setTextColor(Color.parseColor("#6E7781"))
            setPadding(dp(8), dp(14), dp(8), 0)
        }
        box.addView(note)

        scroll.addView(box)
        return scroll
    }

    // =========================================================================
    // 微信式全屏语音通话浮层
    // =========================================================================

    private fun buildCallOverlay(): LinearLayout {
        val overlay = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#141923"))
            setPadding(dp(22), dp(24), dp(22), dp(32))
            visibility = View.GONE
            isClickable = true
            isFocusable = true
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
        }

        // 顶部收起按钮
        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.END
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }
        val minBtn = Button(this).apply {
            text = "收起 ▾"
            textSize = 12.5f
            setTextColor(Color.parseColor("#D0D7DE"))
            background = makeRoundRect("#252D3B", dp(14))
            minHeight = 0
            minimumHeight = dp(32)
            setPadding(dp(12), dp(4), dp(12), dp(4))
            setOnClickListener {
                callOverlayMinimized = true
                refreshCallOverlay(VoWiFiForegroundService.currentCall)
            }
        }
        topBar.addView(minBtn)
        overlay.addView(topBar)

        // 中部主叫信息
        val infoBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(0, dp(32), 0, dp(20))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
        }
        val avatar = TextView(this).apply {
            text = "📞"
            textSize = 36f
            gravity = Gravity.CENTER
            background = makeRoundRect("#252D3B", dp(40))
            layoutParams = LinearLayout.LayoutParams(dp(80), dp(80)).apply { bottomMargin = dp(18) }
        }
        callPeerTv = TextView(this).apply {
            text = ""
            textSize = 26f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.WHITE)
            gravity = Gravity.CENTER
        }
        callStateTv = TextView(this).apply {
            text = "正在呼叫..."
            textSize = 15.5f
            setTextColor(Color.parseColor("#9BA4B5"))
            gravity = Gravity.CENTER
            setPadding(0, dp(8), 0, dp(6))
        }
        callCodecTv = TextView(this).apply {
            text = ""
            textSize = 12f
            setTextColor(Color.parseColor("#58A6FF"))
            gravity = Gravity.CENTER
        }
        infoBox.addView(avatar)
        infoBox.addView(callPeerTv)
        infoBox.addView(callStateTv)
        infoBox.addView(callCodecTv)

        // 可折叠 DTMF 按键区（用于拨打客服/银行分机）
        callDtmfPad = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            visibility = View.GONE
            setPadding(dp(12), dp(12), dp(12), dp(4))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }
        callDtmfEchoTv = TextView(this).apply {
            text = ""
            textSize = 16f
            setTextColor(Color.parseColor("#7EE787"))
            gravity = Gravity.CENTER
            setPadding(0, 0, 0, dp(6))
        }
        callDtmfPad.addView(callDtmfEchoTv)
        val dtmfRows = listOf(listOf('1', '2', '3'), listOf('4', '5', '6'), listOf('7', '8', '9'), listOf('*', '0', '#'))
        for (dr in dtmfRows) {
            val r = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = dp(6) }
            }
            for (ch in dr) {
                val b = Button(this).apply {
                    text = ch.toString()
                    textSize = 16f
                    setTextColor(Color.WHITE)
                    background = makeRoundRect("#252D3B", dp(10))
                    layoutParams = LinearLayout.LayoutParams(0, dp(44), 1f).apply {
                        marginStart = dp(4)
                        marginEnd = dp(4)
                    }
                    setOnClickListener {
                        VoWiFiForegroundService.instance?.sendDtmf(ch)
                        callDtmfEchoTv.append(ch.toString())
                    }
                }
                r.addView(b)
            }
            callDtmfPad.addView(r)
        }
        infoBox.addView(callDtmfPad)
        overlay.addView(infoBox)

        // 通话中控制行：静音 / 按键 / 免提
        callControlRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(24) }
        }
        fun makeCtrlBtn(label: String): Button = Button(this).apply {
            text = label
            textSize = 13f
            setTextColor(Color.WHITE)
            background = makeRoundRect("#252D3B", dp(14))
            layoutParams = LinearLayout.LayoutParams(0, dp(48), 1f).apply {
                marginStart = dp(6)
                marginEnd = dp(6)
            }
        }
        callMuteBtn = makeCtrlBtn("静音").apply {
            setOnClickListener {
                val muted = VoWiFiForegroundService.instance?.toggleMute() ?: false
                text = if (muted) "已静音" else "静音"
                background = makeRoundRect(if (muted) "#FFFFFF" else "#252D3B", dp(14))
                setTextColor(if (muted) Color.parseColor("#141923") else Color.WHITE)
            }
        }
        callDtmfToggleBtn = makeCtrlBtn("按键").apply {
            setOnClickListener {
                val show = callDtmfPad.visibility != View.VISIBLE
                callDtmfPad.visibility = if (show) View.VISIBLE else View.GONE
                background = makeRoundRect(if (show) "#FFFFFF" else "#252D3B", dp(14))
                setTextColor(if (show) Color.parseColor("#141923") else Color.WHITE)
            }
        }
        callSpeakerBtn = makeCtrlBtn("免提").apply {
            setOnClickListener {
                val spk = VoWiFiForegroundService.instance?.toggleSpeaker() ?: false
                text = if (spk) "免提开" else "免提"
                background = makeRoundRect(if (spk) "#FFFFFF" else "#252D3B", dp(14))
                setTextColor(if (spk) Color.parseColor("#141923") else Color.WHITE)
            }
        }
        callControlRow.addView(callMuteBtn)
        callControlRow.addView(callDtmfToggleBtn)
        callControlRow.addView(callSpeakerBtn)
        overlay.addView(callControlRow)

        // 底部接听/挂断按钮行
        val actionRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }
        callAnswerBtn = Button(this).apply {
            text = "接听"
            textSize = 16f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.WHITE)
            background = makeRoundRect("#1A7F37", dp(28))
            layoutParams = LinearLayout.LayoutParams(0, dp(56), 1f).apply { marginEnd = dp(12) }
            setOnClickListener { answerCallWithPermissionCheck() }
        }
        callHangupBtn = Button(this).apply {
            text = "挂断"
            textSize = 16f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.WHITE)
            background = makeRoundRect("#CF222E", dp(28))
            layoutParams = LinearLayout.LayoutParams(0, dp(56), 1f)
            setOnClickListener { VoWiFiForegroundService.instance?.hangupCall() }
        }
        actionRow.addView(callAnswerBtn)
        actionRow.addView(callHangupBtn)
        overlay.addView(actionRow)

        return overlay
    }

    private fun refreshCallOverlay(call: ImsSipClient.ActiveCallInfo?) {
        uiHandler.removeCallbacks(callTimerRunnable)
        if (call == null || call.state == ImsSipClient.CallState.IDLE) {
            callOverlay.visibility = View.GONE
            miniCallBanner.visibility = View.GONE
            callDtmfPad.visibility = View.GONE
            callDtmfEchoTv.text = ""
            return
        }

        if (callOverlayMinimized) {
            callOverlay.visibility = View.GONE
            miniCallBanner.visibility = View.VISIBLE
            miniCallBanner.text = "📞 正在与 ${call.peerDisplay} 通话/响铃 · 点击返回"
            if (call.state == ImsSipClient.CallState.ACTIVE) {
                uiHandler.post(callTimerRunnable)
            }
            return
        }

        miniCallBanner.visibility = View.GONE
        callOverlay.visibility = View.VISIBLE
        callPeerTv.text = call.peerDisplay
        callCodecTv.text = if (call.codecName.isNotBlank()) "编码：${call.codecName}" else ""

        // 同步静音/免提按钮外观
        val svc = VoWiFiForegroundService.instance
        val muted = svc?.isMuted() == true
        callMuteBtn.text = if (muted) "已静音" else "静音"
        callMuteBtn.background = makeRoundRect(if (muted) "#FFFFFF" else "#252D3B", dp(14))
        callMuteBtn.setTextColor(if (muted) Color.parseColor("#141923") else Color.WHITE)

        val spk = svc?.isSpeakerOn() == true
        callSpeakerBtn.text = if (spk) "免提开" else "免提"
        callSpeakerBtn.background = makeRoundRect(if (spk) "#FFFFFF" else "#252D3B", dp(14))
        callSpeakerBtn.setTextColor(if (spk) Color.parseColor("#141923") else Color.WHITE)

        when (call.state) {
            ImsSipClient.CallState.INCOMING_RINGING -> {
                callStateTv.text = "VoWiFi 语音来电..."
                callControlRow.visibility = View.INVISIBLE
                callAnswerBtn.visibility = View.VISIBLE
                callHangupBtn.text = "拒接"
            }
            ImsSipClient.CallState.OUTGOING_DIALING -> {
                callStateTv.text = "正在呼叫..."
                callControlRow.visibility = View.VISIBLE
                callAnswerBtn.visibility = View.GONE
                callHangupBtn.text = "取消"
            }
            ImsSipClient.CallState.OUTGOING_RINGING -> {
                callStateTv.text = "对方响铃中..."
                callControlRow.visibility = View.VISIBLE
                callAnswerBtn.visibility = View.GONE
                callHangupBtn.text = "挂断"
            }
            ImsSipClient.CallState.ACTIVE -> {
                callControlRow.visibility = View.VISIBLE
                callAnswerBtn.visibility = View.GONE
                callHangupBtn.text = "挂断"
                uiHandler.post(callTimerRunnable)
            }
            else -> {}
        }
    }

    private fun startCallWithPermissionCheck(destNumber: String) {
        if (VoWiFiForegroundService.currentState != VoWiFiForegroundService.ConnState.ONLINE) {
            Toast.makeText(this, "请先点击右上角「上线 VoWiFi」", Toast.LENGTH_SHORT).show()
            return
        }
        if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
            pendingDialNumber = destNumber
            requestPermissions(arrayOf(Manifest.permission.RECORD_AUDIO), REQ_RECORD_AUDIO)
            return
        }
        executePlaceCall(destNumber)
    }

    private fun executePlaceCall(destNumber: String) {
        callOverlayMinimized = false
        VoWiFiForegroundService.instance?.placeCall(destNumber)
    }

    private fun answerCallWithPermissionCheck() {
        if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
            pendingAnswerCall = true
            requestPermissions(arrayOf(Manifest.permission.RECORD_AUDIO), REQ_RECORD_AUDIO)
            return
        }
        VoWiFiForegroundService.instance?.answerCall()
    }

    // =========================================================================
    // Tab 2：配置页 & Tab 3：日志页
    // =========================================================================

    private fun buildConfigPage(): ScrollView {
        val scroll = ScrollView(this).apply {
            visibility = View.GONE
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
        }
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(14), dp(12), dp(14), dp(24))
        }

        notifPermBanner = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = makeRoundRect("#FFF8C5", dp(10))
            setPadding(dp(12), dp(10), dp(12), dp(10))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(12) }
            visibility = View.GONE
        }
        val notifTip = TextView(this).apply {
            text = "未开启通知权限，后台新短信与来电将无法弹窗提醒"
            textSize = 12.5f
            setTextColor(Color.parseColor("#6E5400"))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val grantNotifBtn = Button(this).apply {
            text = "开启通知"
            textSize = 12f
            setTextColor(Color.WHITE)
            background = makeRoundRect("#BF8700", dp(6))
            minHeight = 0
            minimumHeight = dp(30)
            setPadding(dp(10), dp(4), dp(10), dp(4))
            setOnClickListener { requestNotificationPermissionIfNeeded(silent = false) }
        }
        notifPermBanner.addView(notifTip)
        notifPermBanner.addView(grantNotifBtn)
        box.addView(notifPermBanner)

        val card1 = makeSectionCard("当前激活 SIM / eSIM Profile")
        cardInfoText = TextView(this).apply {
            text = "点击下方「读取当前卡」查看 MCC/MNC、IMSI 与自动推导的 ePDG"
            textSize = 12.5f
            typeface = Typeface.MONOSPACE
            setTextColor(Color.parseColor("#24292F"))
            setPadding(0, dp(4), 0, dp(8))
        }
        val readBtn = Button(this).apply {
            text = "读取当前卡"
            textSize = 13f
            background = makeRoundRect("#EAECEF", dp(8))
            setTextColor(Color.parseColor("#1F2328"))
            minHeight = 0
            minimumHeight = dp(36)
            setOnClickListener { runReadProfile(switchToLog = false) }
        }
        card1.addView(cardInfoText)
        card1.addView(readBtn)
        box.addView(card1)

        val card2 = makeSectionCard("ePDG 与短信参数（留空自动推导）")
        epdgInput = makeLabeledEdit(card2, "ePDG 域名 / IP", "留空按当前卡 MCC/MNC 自动推导")
        apnInput = makeLabeledEdit(card2, "APN (IDr)", "默认 ims")
        naiInput = makeLabeledEdit(card2, "NAI 覆盖（可选）", "留空自动生成")
        smscInput = makeLabeledEdit(card2, "SMSC 短信中心号码", "留空用卡内 EF_SMSP 或收信自动学习")

        val saveCfgBtn = Button(this).apply {
            text = "保存配置"
            textSize = 13f
            setTextColor(Color.WHITE)
            background = makeRoundRect("#0969DA", dp(8))
            minHeight = 0
            minimumHeight = dp(36)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(8) }
            setOnClickListener {
                saveInputsToConfig()
                Toast.makeText(this@MainActivity, "配置已保存", Toast.LENGTH_SHORT).show()
            }
        }
        card2.addView(saveCfgBtn)
        box.addView(card2)

        val card3 = makeSectionCard("高级诊断与保活说明")
        val tipText = TextView(this).apply {
            text = "• 纯用户态 ESP 隧道，不占手机 VPN，不接管系统电话。\n• 建议在系统耗电管理中允许本应用后台运行，以便锁屏接收来电与短信。"
            textSize = 12f
            setTextColor(Color.parseColor("#57606A"))
            setPadding(0, dp(2), 0, dp(10))
        }
        val diagRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val stage1Btn = Button(this).apply {
            text = "测试 ePDG 连通性"
            textSize = 12.5f
            background = makeRoundRect("#EAECEF", dp(8))
            setTextColor(Color.parseColor("#1F2328"))
            minHeight = 0
            minimumHeight = dp(36)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(6)
            }
            setOnClickListener { runStage1Only() }
        }
        val probeBtn = Button(this).apply {
            text = "SIM / OMAPI 诊断"
            textSize = 12.5f
            background = makeRoundRect("#EAECEF", dp(8))
            setTextColor(Color.parseColor("#1F2328"))
            minHeight = 0
            minimumHeight = dp(36)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginStart = dp(6)
            }
            setOnClickListener { runFullProbe() }
        }
        diagRow.addView(stage1Btn)
        diagRow.addView(probeBtn)
        card3.addView(tipText)
        card3.addView(diagRow)
        box.addView(card3)

        scroll.addView(box)
        return scroll
    }

    private fun buildLogPage(): LinearLayout {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            setPadding(dp(10), dp(8), dp(10), dp(10))
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
        }

        val btnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(8) }
        }
        val clearBtn = Button(this).apply {
            text = "清空日志"
            textSize = 12.5f
            background = makeRoundRect("#EAECEF", dp(8))
            setTextColor(Color.parseColor("#1F2328"))
            minHeight = 0
            minimumHeight = dp(34)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(6)
            }
            setOnClickListener {
                VoWiFiForegroundService.clearLogs()
                refreshLogView()
            }
        }
        val copyBtn = Button(this).apply {
            text = "复制全部日志"
            textSize = 12.5f
            setTextColor(Color.WHITE)
            background = makeRoundRect("#0969DA", dp(8))
            minHeight = 0
            minimumHeight = dp(34)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginStart = dp(6)
            }
            setOnClickListener { copyText("调试日志", VoWiFiForegroundService.getLogSnapshot()) }
        }
        btnRow.addView(clearBtn)
        btnRow.addView(copyBtn)

        logScrollView = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
            background = makeRoundRect("#111418", dp(8))
            setPadding(dp(12), dp(12), dp(12), dp(12))
        }
        logTextView = TextView(this).apply {
            typeface = Typeface.MONOSPACE
            textSize = 11f
            setTextColor(Color.parseColor("#E6EDF3"))
            setTextIsSelectable(true)
        }
        logScrollView.addView(logTextView)

        box.addView(btnRow)
        box.addView(logScrollView)
        return box
    }

    // =========================================================================
    // 路由与状态刷新
    // =========================================================================

    private fun handleIncomingIntent(intent: Intent) {
        if (intent.getBooleanExtra(VoWiFiForegroundService.EXTRA_OPEN_CALL, false)) {
            intent.removeExtra(VoWiFiForegroundService.EXTRA_OPEN_CALL)
            callOverlayMinimized = false
            refreshCallOverlay(VoWiFiForegroundService.currentCall)
            return
        }
        val openPeer = intent.getStringExtra(VoWiFiForegroundService.EXTRA_OPEN_PEER)
        if (!openPeer.isNullOrBlank()) {
            intent.removeExtra(VoWiFiForegroundService.EXTRA_OPEN_PEER)
            selectTab(0)
            openChatView(openPeer)
        }
    }

    private fun selectTab(idx: Int) {
        currentTab = idx
        pageSms.visibility = if (idx == 0) View.VISIBLE else View.GONE
        pageDial.visibility = if (idx == 1) View.VISIBLE else View.GONE
        pageConfig.visibility = if (idx == 2) View.VISIBLE else View.GONE
        pageLog.visibility = if (idx == 3) View.VISIBLE else View.GONE

        val tabs = listOf(tabSmsBtn, tabDialBtn, tabConfigBtn, tabLogBtn)
        tabs.forEachIndexed { i, btn ->
            if (i == idx) {
                btn.background = makeRoundRect("#FFFFFF", dp(8))
                btn.setTextColor(Color.parseColor("#0969DA"))
                btn.setTypeface(null, Typeface.BOLD)
            } else {
                btn.background = makeRoundRect("#00000000", dp(8))
                btn.setTextColor(Color.parseColor("#57606A"))
                btn.setTypeface(null, Typeface.NORMAL)
            }
        }

        if (idx == 0) {
            if (activeChatPeer != null) refreshChatMessages() else refreshInboxList()
        } else if (idx == 3) {
            refreshLogView()
        }
    }

    private fun syncAllUiFromService() {
        applyConnectionState(VoWiFiForegroundService.currentState, VoWiFiForegroundService.currentStatusText)
        refreshTabBadges()
        refreshCallOverlay(VoWiFiForegroundService.currentCall)
        if (activeChatPeer != null) refreshChatMessages() else refreshInboxList()
        refreshLogView()
    }

    private fun applyConnectionState(state: VoWiFiForegroundService.ConnState, statusText: String) {
        statusLabel.text = statusText
        when (state) {
            VoWiFiForegroundService.ConnState.ONLINE -> {
                statusDot.setTextColor(Color.parseColor("#1A7F37"))
                toggleOnlineBtn.text = "断开"
                toggleOnlineBtn.background = makeRoundRect("#CF222E", dp(8))
                toggleOnlineBtn.isEnabled = true
            }
            VoWiFiForegroundService.ConnState.CONNECTING -> {
                statusDot.setTextColor(Color.parseColor("#BF8700"))
                toggleOnlineBtn.text = "连接中..."
                toggleOnlineBtn.background = makeRoundRect("#8C959F", dp(8))
                toggleOnlineBtn.isEnabled = false
            }
            VoWiFiForegroundService.ConnState.OFFLINE -> {
                statusDot.setTextColor(Color.parseColor("#8C959F"))
                toggleOnlineBtn.text = "上线 VoWiFi"
                toggleOnlineBtn.background = makeRoundRect("#0969DA", dp(8))
                toggleOnlineBtn.isEnabled = true
            }
        }
    }

    private fun onToggleOnlineClicked() {
        when (VoWiFiForegroundService.currentState) {
            VoWiFiForegroundService.ConnState.OFFLINE -> {
                saveInputsToConfig()
                VoWiFiForegroundService.startOnline(this)
            }
            VoWiFiForegroundService.ConnState.ONLINE -> {
                VoWiFiForegroundService.stopOnline(this)
            }
            VoWiFiForegroundService.ConnState.CONNECTING -> {}
        }
    }

    private fun refreshTabBadges() {
        val unread = repo.getTotalUnreadCount()
        tabSmsBtn.text = if (unread > 0) "短信($unread)" else "短信"
    }

    private fun refreshInboxList() {
        inboxListContainer.removeAllViews()
        val convs = repo.getConversations()
        if (convs.isEmpty()) {
            val empty = TextView(this).apply {
                text = "暂无本地短信记录\n\n点击右上角「上线 VoWiFi」即可在后台持续收发短信与接打电话。"
                textSize = 13.5f
                gravity = Gravity.CENTER
                setTextColor(Color.parseColor("#6E7781"))
                setPadding(dp(24), dp(60), dp(24), dp(24))
            }
            inboxListContainer.addView(empty)
            return
        }

        for (c in convs) {
            val card = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                background = makeRoundRect("#FFFFFF", dp(10))
                setPadding(dp(14), dp(12), dp(14), dp(12))
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = dp(8) }
                setOnClickListener { openChatView(c.peer) }
                setOnLongClickListener {
                    confirmDeleteConversation(c.peer)
                    true
                }
            }

            val topRow = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            val peerTv = TextView(this).apply {
                text = c.peer
                textSize = 15f
                setTypeface(null, Typeface.BOLD)
                setTextColor(Color.parseColor("#1F2328"))
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            val timeTv = TextView(this).apply {
                text = formatTime(c.lastTimestampMs)
                textSize = 11.5f
                setTextColor(Color.parseColor("#6E7781"))
            }
            topRow.addView(peerTv)
            topRow.addView(timeTv)

            val bottomRow = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(0, dp(5), 0, 0)
            }
            val previewTv = TextView(this).apply {
                text = (if (c.lastIsOutgoing) "我: " else "") + c.lastBody.replace("\n", " ")
                textSize = 13f
                setTextColor(Color.parseColor("#57606A"))
                maxLines = 2
                ellipsize = TextUtils.TruncateAt.END
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            bottomRow.addView(previewTv)

            if (c.unreadCount > 0) {
                val badge = TextView(this).apply {
                    text = if (c.unreadCount > 99) "99+" else c.unreadCount.toString()
                    textSize = 11f
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(Color.WHITE)
                    gravity = Gravity.CENTER
                    background = makeRoundRect("#CF222E", dp(10))
                    setPadding(dp(7), dp(2), dp(7), dp(2))
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { marginStart = dp(8) }
                }
                bottomRow.addView(badge)
            }

            card.addView(topRow)
            card.addView(bottomRow)
            inboxListContainer.addView(card)
        }
    }

    private fun openChatView(peer: String) {
        val normalized = SmsRepository.normalizePeer(peer)
        activeChatPeer = normalized
        repo.markConversationRead(normalized)
        VoWiFiForegroundService.instance?.refreshForegroundNotification()
        refreshTabBadges()

        chatPeerTitle.text = normalized
        inboxView.visibility = View.GONE
        chatView.visibility = View.VISIBLE
        refreshChatMessages()
    }

    private fun closeChatView() {
        activeChatPeer = null
        chatView.visibility = View.GONE
        inboxView.visibility = View.VISIBLE
        refreshInboxList()
    }

    private fun refreshChatMessages() {
        val peer = activeChatPeer ?: return
        chatMsgContainer.removeAllViews()
        val messages = repo.getMessages(peer)

        if (messages.isEmpty()) {
            val hint = TextView(this).apply {
                text = "与 $peer 还没有短信记录，在下方输入内容即可发送。"
                textSize = 13f
                gravity = Gravity.CENTER
                setTextColor(Color.parseColor("#6E7781"))
                setPadding(dp(20), dp(40), dp(20), dp(20))
            }
            chatMsgContainer.addView(hint)
            return
        }

        for (m in messages) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                gravity = if (m.isOutgoing) Gravity.END else Gravity.START
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = dp(10) }
            }

            val bubble = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                background = makeRoundRect(if (m.isOutgoing) "#0969DA" else "#FFFFFF", dp(14))
                setPadding(dp(12), dp(8), dp(12), dp(8))
                setOnClickListener { copyText("短信正文", m.body) }
            }

            val bodyTv = TextView(this).apply {
                text = m.body
                textSize = 14.5f
                setTextColor(if (m.isOutgoing) Color.WHITE else Color.parseColor("#1F2328"))
                maxWidth = (resources.displayMetrics.widthPixels * 0.76).toInt()
            }
            bubble.addView(bodyTv)

            if (!m.isOutgoing) {
                val otp = Sms3gppCodec.extractOtpCode(m.body)
                if (!otp.isNullOrBlank()) {
                    val otpBtn = Button(this).apply {
                        text = "复制验证码 $otp"
                        textSize = 12f
                        setTextColor(Color.parseColor("#1A7F37"))
                        background = makeRoundRect("#DAFBE1", dp(8))
                        minHeight = 0
                        minimumHeight = dp(28)
                        setPadding(dp(10), dp(4), dp(10), dp(4))
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                        ).apply { topMargin = dp(6) }
                        setOnClickListener { copyText("验证码", otp) }
                    }
                    bubble.addView(otpBtn)
                }
            }

            val metaText = buildString {
                append(formatTime(m.timestampMs))
                if (m.isOutgoing) {
                    append("  ")
                    append(
                        when (m.status) {
                            SmsRepository.STATUS_SENDING -> "发送中..."
                            SmsRepository.STATUS_ACCEPTED -> "已提交"
                            SmsRepository.STATUS_DELIVERED -> "已送达 ✓"
                            SmsRepository.STATUS_FAILED -> "发送失败 ✗"
                            else -> m.status
                        }
                    )
                }
            }
            val metaTv = TextView(this).apply {
                text = metaText
                textSize = 10.5f
                setTextColor(
                    if (m.isOutgoing && m.status == SmsRepository.STATUS_FAILED) Color.parseColor("#CF222E")
                    else Color.parseColor("#6E7781")
                )
                setPadding(dp(4), dp(3), dp(4), 0)
            }

            row.addView(bubble)
            row.addView(metaTv)
            chatMsgContainer.addView(row)
        }

        chatScrollView.post { chatScrollView.fullScroll(ScrollView.FOCUS_DOWN) }
    }

    private fun onSendChatSms() {
        val peer = activeChatPeer ?: return
        val text = chatInput.text.toString()
        if (text.isBlank()) return

        val svc = VoWiFiForegroundService.instance
        if (svc == null || VoWiFiForegroundService.currentState != VoWiFiForegroundService.ConnState.ONLINE) {
            Toast.makeText(this, "请先点击右上角「上线 VoWiFi」", Toast.LENGTH_SHORT).show()
            return
        }

        saveInputsToConfig()
        chatInput.setText("")
        svc.sendSmsAsync(peer, text, smscInput.text.toString().trim())
    }

    private fun showNewMessageDialog() {
        val input = EditText(this).apply {
            hint = "输入收件人号码（如 +44... / +86...）"
            setSingleLine(true)
        }
        AlertDialog.Builder(this)
            .setTitle("新建短信")
            .setView(input)
            .setPositiveButton("确定") { _, _ ->
                val num = input.text.toString().trim()
                if (num.isNotEmpty()) openChatView(num)
            }
            .setNegativeButton("取消", null)
            .show()
    }

    private fun confirmDeleteConversation(peer: String) {
        AlertDialog.Builder(this)
            .setTitle("删除会话")
            .setMessage("确定删除与 $peer 的所有本地短信记录吗？")
            .setPositiveButton("删除") { _, _ ->
                repo.deleteConversation(peer)
                if (activeChatPeer == peer) closeChatView() else refreshInboxList()
                refreshTabBadges()
                VoWiFiForegroundService.instance?.refreshForegroundNotification()
            }
            .setNegativeButton("取消", null)
            .show()
    }

    private fun loadConfigIntoInputs() {
        val cfg = repo.loadConfig()
        epdgInput.setText(cfg.epdgOverride)
        apnInput.setText(cfg.apn)
        naiInput.setText(cfg.naiOverride)
        smscInput.setText(cfg.smscOverride)
    }

    private fun saveInputsToConfig() {
        repo.saveConfig(
            VoWiFiConfig(
                epdgOverride = epdgInput.text.toString(),
                apn = apnInput.text.toString(),
                naiOverride = naiInput.text.toString(),
                smscOverride = smscInput.text.toString()
            )
        )
    }

    private fun runReadProfile(switchToLog: Boolean) {
        if (VoWiFiForegroundService.currentState != VoWiFiForegroundService.ConnState.OFFLINE) {
            Toast.makeText(this, "服务在线中，请先断开再单独读卡", Toast.LENGTH_SHORT).show()
            return
        }
        if (switchToLog) selectTab(3)
        runOnUiThread { cardInfoText.text = "正在通过 OMAPI 读取当前激活 Profile..." }

        Thread {
            try {
                OmapiUsimClient(applicationContext).use { usim ->
                    if (!usim.connect(log = VoWiFiForegroundService::appendGlobalLog)) {
                        runOnUiThread { cardInfoText.text = "❌ OMAPI 连接失败（请确认应用签名已获卡片 ARA-M 授权）" }
                        return@Thread
                    }
                    val profile = usim.readProfileInfo(VoWiFiForegroundService::appendGlobalLog)
                    if (profile == null) {
                        runOnUiThread { cardInfoText.text = "❌ 读取 EF_IMSI 失败" }
                        return@Thread
                    }
                    val masked = if (profile.imsi.length > 8) "${profile.imsi.take(6)}******${profile.imsi.takeLast(3)}" else profile.imsi
                    val summary = buildString {
                        append("Reader     : ${profile.readerName}\n")
                        append("MCC / MNC  : ${profile.mcc}-${profile.mnc} (MNC3=${profile.mnc3})\n")
                        append("IMSI       : $masked\n")
                        append("默认 ePDG  : ${profile.defaultEpdgFqdn}\n")
                        append("IMS Domain : ${profile.imsDomain} (ISIM=${profile.hasIsim})\n")
                        append("卡内 SMSC  : ${profile.smscNumber ?: "(未读到，收信时自动学习)"}")
                    }
                    runOnUiThread {
                        cardInfoText.text = summary
                        if (epdgInput.text.isBlank()) epdgInput.hint = "默认: ${profile.defaultEpdgFqdn}"
                        if (!profile.smscNumber.isNullOrBlank() && smscInput.text.isBlank()) {
                            smscInput.hint = "卡内: ${profile.smscNumber}"
                        }
                    }
                }
            } catch (e: Throwable) {
                runOnUiThread { cardInfoText.text = "读卡异常: ${e.message}" }
            }
        }.start()
    }

    private fun runStage1Only() {
        if (VoWiFiForegroundService.currentState != VoWiFiForegroundService.ConnState.OFFLINE) {
            Toast.makeText(this, "请先断开在线服务再测试 ePDG", Toast.LENGTH_SHORT).show()
            return
        }
        saveInputsToConfig()
        val cfg = repo.loadConfig()
        VoWiFiForegroundService.clearLogs()
        selectTab(3)
        Thread {
            try {
                OmapiUsimClient(applicationContext).use { usim ->
                    if (!usim.connect(log = VoWiFiForegroundService::appendGlobalLog)) return@Thread
                    val profile = usim.readProfileInfo(VoWiFiForegroundService::appendGlobalLog) ?: return@Thread
                    IkeV2EpdgClient().connectAndAcquireImsConfig(
                        usimClient = usim,
                        profile = profile,
                        epdgHostOverride = cfg.epdgOverride,
                        apn = cfg.apn,
                        naiOverride = cfg.naiOverride,
                        keepAlive = false,
                        log = VoWiFiForegroundService::appendGlobalLog
                    )
                }
            } catch (e: Throwable) {
                VoWiFiForegroundService.appendGlobalLog("[异常] ${e.javaClass.name}: ${e.message}")
            }
        }.start()
    }

    private fun runFullProbe() {
        if (VoWiFiForegroundService.currentState != VoWiFiForegroundService.ConnState.OFFLINE) {
            Toast.makeText(this, "请先断开在线服务再执行诊断", Toast.LENGTH_SHORT).show()
            return
        }
        VoWiFiForegroundService.clearLogs()
        selectTab(3)
        Thread {
            try {
                SimProbeEngine(applicationContext).runAllProbes(VoWiFiForegroundService::appendGlobalLog)
            } catch (e: Throwable) {
                VoWiFiForegroundService.appendGlobalLog("[异常] ${e.javaClass.name}: ${e.message}")
            }
        }.start()
    }

    private fun refreshLogView() {
        logTextView.text = VoWiFiForegroundService.getLogSnapshot()
        if (currentTab == 3) {
            logScrollView.post { logScrollView.fullScroll(ScrollView.FOCUS_DOWN) }
        }
    }

    private fun refreshPermissionBanners() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val notifOk = checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
            notifPermBanner.visibility = if (notifOk) View.GONE else View.VISIBLE
        } else {
            notifPermBanner.visibility = View.GONE
        }
        val micOk = checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED
        micPermBanner.visibility = if (micOk) View.GONE else View.VISIBLE
    }

    private fun requestNotificationPermissionIfNeeded(silent: Boolean) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQ_POST_NOTIF)
            } else if (!silent) {
                Toast.makeText(this, "已开启通知权限", Toast.LENGTH_SHORT).show()
            }
        }
    }

    private fun makeSectionCard(title: String): LinearLayout {
        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = makeRoundRect("#FFFFFF", dp(12))
            setPadding(dp(14), dp(12), dp(14), dp(14))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(12) }
        }
        val titleTv = TextView(this).apply {
            text = title
            textSize = 14.5f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#1F2328"))
            setPadding(0, 0, 0, dp(6))
        }
        card.addView(titleTv)
        return card
    }

    private fun makeLabeledEdit(parent: LinearLayout, label: String, hintText: String): EditText {
        val lbl = TextView(this).apply {
            text = label
            textSize = 12f
            setTextColor(Color.parseColor("#57606A"))
            setPadding(0, dp(6), 0, dp(2))
        }
        val edit = EditText(this).apply {
            hint = hintText
            textSize = 13.5f
            setSingleLine(true)
            background = makeRoundRect("#F6F8FA", dp(8))
            setPadding(dp(10), dp(8), dp(10), dp(8))
        }
        parent.addView(lbl)
        parent.addView(edit)
        return edit
    }

    private fun makeRoundRect(colorHex: String, radiusPx: Int): GradientDrawable =
        GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = radiusPx.toFloat()
            setColor(Color.parseColor(colorHex))
        }

    private fun formatTime(tsMs: Long): String {
        val d = Date(tsMs)
        return if (dateKeyFmt.format(d) == dateKeyFmt.format(Date())) {
            timeFmtToday.format(d)
        } else {
            timeFmtOther.format(d)
        }
    }

    private fun copyText(label: String, text: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        Toast.makeText(this, "已复制$label", Toast.LENGTH_SHORT).show()
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()
}
