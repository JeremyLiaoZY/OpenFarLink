package link.openfar.android

import android.graphics.Bitmap
import android.graphics.Canvas
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import java.io.File
import java.util.Locale
import link.openfar.android.ui.App
import link.openfar.android.ui.Host
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** 在电脑上运行界面，不含 Rust 部分。各页的截图保存在 build/screens。 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "zh-rCN-w411dp-h891dp-xhdpi", application = android.app.Application::class)
class AppTest {
    @get:Rule
    val rule = createAndroidComposeRule<androidx.activity.ComponentActivity>()

    private val host = FakeHost()

    @Before
    fun load() = Texts.load(rule.activity)

    private fun show(running: Boolean = true, invite: String? = null) {
        rule.setContent { App(host, running, null, false, invite) {} }
        rule.waitForIdle()
    }

    private fun shot(name: String) {
        rule.waitForIdle()
        rule.runOnUiThread {
            val view = rule.activity.window.decorView
            val bitmap = Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888)
            view.draw(Canvas(bitmap))
            val file = File("build/screens/$name.png")
            file.parentFile!!.mkdirs()
            file.outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
        }
    }

    @Test
    fun home() {
        show()
        rule.onNodeWithText("已连接 2 台设备").assertExists()
        shot("home")
        rule.onNodeWithText("办公室电脑").performClick()
        rule.onNodeWithText("直连 192.168.1.20:41641").assertExists()
        shot("device")
        rule.onNodeWithText("10.60.56.1").performClick()
        assertEquals(listOf("10.60.56.1"), host.copied)
        rule.onNodeWithContentDescription("返回").performClick()
        rule.onNodeWithText("家里").performClick()
        shot("network")
        rule.onNodeWithText("退出网络").performClick()
        assertTrue("确认前不应退出", host.sent.none { it.startsWith("leave") })
    }

    @Test
    fun off() {
        show(running = false)
        shot("off")
        rule.onNodeWithContentDescription("连接开关").performClick()
        assertTrue(host.on)
    }

    @Test
    fun joinByCode() {
        show()
        rule.onNodeWithContentDescription("加入网络").performClick()
        rule.waitUntil { rule.onAllNodes(hasText("测试手机")).fetchSemanticsNodes().isNotEmpty() }
        shot("join")
        val button = rule.onNode(hasText("加入网络") and androidx.compose.ui.test.hasClickAction())
        button.assertIsNotEnabled()
        val input = rule.onNode(hasSetTextAction() and hasText("邀请链接或配对短码"))
        input.performTextReplacement("1234 567")
        button.assertIsNotEnabled()
        input.performTextReplacement("1234 567 890")
        button.assertIsEnabled().performScrollTo().performClick()
        rule.waitForIdle()
        assertTrue(host.sent.contains("pair-join {code=1234 567 890}"))
    }

    /** 网页中的链接不能擅自让手机加入网络。 */
    @Test
    fun linkNeedsConfirmation() {
        show(invite = "openfarlink://join#abc")
        rule.onNodeWithText("openfarlink://join#abc").assertExists()
        assertTrue(host.sent.none { it.startsWith("join") })
    }

    @Test
    fun settings() {
        show()
        rule.onNodeWithContentDescription("设置").performClick()
        rule.waitUntil { rule.onAllNodes(hasText("使用公共节点")).fetchSemanticsNodes().isNotEmpty() }
        shot("settings")
        rule.onNodeWithText("使用公共节点").performScrollTo().performClick()
        rule.waitForIdle()
        assertTrue(host.sent.contains("set {key=use-public-nodes, value=off}"))
        rule.onNodeWithText("无法直连时的转发").performClick()
        rule.onNodeWithText("不使用转发").performClick()
        rule.waitForIdle()
        assertTrue(host.sent.contains("set {key=relay-mode, value=none}"))
        rule.onNodeWithText("开源许可").performScrollTo().performClick()
        shot("licenses")
    }

    @Test
    fun pending() {
        host.status = PENDING
        show()
        shot("pending")
        rule.onNodeWithText("取消申请").performClick()
        rule.waitForIdle()
        assertTrue(host.sent.contains("cancel-join {network=n2}"))
    }

    @Test
    @Config(qualifiers = "zh-rCN-w411dp-h891dp-night-xhdpi")
    fun dark() {
        show()
        shot("dark")
    }

    @Test
    @Config(qualifiers = "en-rUS-w360dp-h740dp-xhdpi")
    fun english() {
        Locale.setDefault(Locale.US)
        show()
        shot("english")
        rule.onNodeWithContentDescription("Settings").performClick()
        rule.waitUntil { rule.onAllNodes(hasText("Use public nodes")).fetchSemanticsNodes().isNotEmpty() }
        shot("english-settings")
        assertEquals(
            "Network “home” uses 10.0.0.0/24, which overlaps another network, so its devices can only be reached by IPv6 address",
            Texts.backend("网络“home”的网段 10.0.0.0/24 与另一个网络重叠，只能使用 IPv6 地址访问"),
        )
    }

    /** 证书过期的设备没有地址，未生效的网段不能访问，都不显示。 */
    @Test
    fun hidesUnusable() {
        val active = "\"inactive_subnets\":[],\"standing\":\"member\""
        val text = STATUS.replaceFirst(active, active.replace("member", "expired"))
            .replace("\"inactive_subnets\":[]", "\"inactive_subnets\":[\"192.168.50.0/24\"]")
        val members = parseStatus(org.json.JSONObject(text)).networks.single().members
        assertEquals(3, members.size)
        assertEquals(emptyList<String>(), members.flatMap { it.subnets })
    }

    /** 界面中的文字都应有英文。 */
    @Test
    fun translated() {
        val call = Regex("""\bt\(\s*"((?:[^"\\]|\\.)*)"""")
        val constants = Regex("""(?:to |HOW_TO_JOIN = )"((?:[^"\\]|\\.)*\p{IsHan}(?:[^"\\]|\\.)*)"""")
        val texts = File("src/main/java").walk().filter { it.extension == "kt" }.flatMap { file ->
            val source = file.readText()
            (call.findAll(source) + constants.findAll(source)).map { it.groupValues[1].replace("\\n", "\n") }
        }.toSet()
        assertTrue(texts.size > 80)
        assertEquals(emptyList<String>(), texts.filterNot(Texts::hasEnglish))
    }

    @Before
    fun chinese() = Locale.setDefault(Locale.SIMPLIFIED_CHINESE)
}

private class FakeHost : Host {
    val sent = mutableListOf<String>()
    val copied = mutableListOf<String>()
    var on = false
    var status = STATUS

    override val version = "0.2.0"
    override fun turnOn() {
        on = true
    }

    override fun turnOff() = Unit
    override suspend fun request(cmd: String, vararg args: Pair<String, Any?>): JSONObject {
        if (cmd != "status" && cmd != "settings") sent += "$cmd ${args.toMap()}"
        return JSONObject(
            when (cmd) {
                "status" -> status
                "settings" -> """{"result":"settings","settings":{
                    "device_name":"测试手机","use_public_nodes":true,"relay_mode":"any"}}"""
                else -> """{"result":"done"}"""
            },
        )
    }

    override fun scan() = Unit
    override fun copy(text: String) {
        copied += text
    }

    override fun batteryExempt() = false
    override fun askBattery() = Unit
    override fun openAppInfo() = Unit
    override fun openVpnSettings() = Unit
    override fun openWebsite() = Unit
    override fun shareLog() = Unit
}

private fun device(
    id: Int,
    name: String,
    route: String = "null",
    rtt: String = "null",
    reason: String = "null",
    subnets: String = "",
) = """{"id":"d$id","name":"$name","fingerprint":"ABCD-EFGH-IJKL-000$id","ipv4":"10.60.56.$id",
    "ipv6":"fd5e:9c1a:77b2:4d10:a1b2:c3d4:e5f6:$id","subnets":[$subnets],
    "inactive_subnets":[],"standing":"member","me":${id == 9},"admin":${id == 1},
    "route":$route,"rtt_ms":$rtt,"reason":null,"reason_code":$reason}"""

private val STATUS = """{"result":"status","name":"测试手机","fingerprint":"ABCD-EFGH-IJKL-0009","joins":[],
    "pairing":null,"notices":[],"networks":[{"id":"n1","name":"家里","range":"10.60.56.0/24","standing":"member",
    "members":[
    ${device(9, "测试手机")},
    ${device(3, "旧笔记本", reason = "\"PEER_NOT_FOUND\"")},
    ${device(1, "办公室电脑", """{"kind":"direct","detail":"192.168.1.20:41641"}""", "3.42", subnets = "\"192.168.50.0/24\"")},
    ${device(2, "家庭服务器", """{"kind":"node","detail":"533725d7"}""", "86.1")}
    ]}]}"""

private val PENDING = """{"result":"status","name":"测试手机","fingerprint":"ABCD-EFGH-IJKL-0009","networks":[],
    "joins":[{"network":"n2","name":"公司","error":null},{"network":"n3","name":"旧网络","error":"管理员拒绝了申请"}],
    "pairing":{"state":"waiting","detail":""},"notices":[]}"""
