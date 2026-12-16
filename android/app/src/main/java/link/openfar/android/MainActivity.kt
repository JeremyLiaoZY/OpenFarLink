package link.openfar.android

import android.Manifest
import android.annotation.SuppressLint
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.withContext
import link.openfar.android.ui.App
import link.openfar.android.ui.Host
import org.json.JSONObject

class MainActivity : ComponentActivity(), Host {
    companion object {
        const val ACTION_TURN_ON = "link.openfar.android.TURN_ON"
    }

    /** 由链接或扫码得到的邀请，等待用户在加入页确认。 */
    private val invite = MutableStateFlow<String?>(null)

    private val authorize = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == RESULT_OK) OflVpnService.start(this)
    }
    private val notifications = registerForActivityResult(ActivityResultContracts.RequestPermission()) { connect() }
    private val scanner = registerForActivityResult(ScanContract()) { result ->
        val text = result.contents ?: return@registerForActivityResult
        if (isInvite(text)) invite.value = text else toast(t("这不是 OpenFarLink 的邀请二维码"))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Texts.load(this)
        // 各页顶部均为深色
        enableEdgeToEdge(statusBarStyle = SystemBarStyle.dark(Color.TRANSPARENT))
        if (savedInstanceState == null) {
            handle(intent)
            // 升级或被系统结束后恢复上次的选择
            if (OflVpnService.wanted(this) && !OflVpnService.running.value && VpnService.prepare(this) == null) {
                OflVpnService.start(this)
            }
        }
        setContent {
            val running by OflVpnService.running.collectAsState()
            val error by OflVpnService.error.collectAsState()
            val lockdown by OflVpnService.lockdown.collectAsState()
            val link by invite.collectAsState()
            App(this, running, error, lockdown, link) { invite.value = null }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handle(intent)
    }

    private fun handle(intent: Intent) {
        when (intent.action) {
            // 其他应用也能发来此请求，因此只用于尚未授权时：授权须由用户确认
            ACTION_TURN_ON -> if (VpnService.prepare(this) != null) turnOn()
            Intent.ACTION_VIEW -> intent.dataString?.takeIf(::isInvite)?.let { invite.value = it }
        }
    }

    override val version: String get() = packageManager.getPackageInfo(packageName, 0).versionName.orEmpty()

    override fun turnOn() {
        if (Build.VERSION.SDK_INT >= 33) notifications.launch(Manifest.permission.POST_NOTIFICATIONS) else connect()
    }

    override fun turnOff() = OflVpnService.stop(this)

    private fun connect() {
        val intent = VpnService.prepare(this)
        if (intent == null) OflVpnService.start(this) else authorize.launch(intent)
    }

    override suspend fun request(cmd: String, vararg args: Pair<String, Any?>): JSONObject =
        withContext(Dispatchers.IO) { Core.request(cmd, *args) }

    override fun scan() = scanner.launch(
        ScanOptions()
            .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
            .setPrompt(t("对准其他设备上显示的邀请二维码"))
            .setBeepEnabled(false),
    )

    override fun copy(text: String) {
        getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("OpenFarLink", text))
        // Android 13 起系统自己会提示
        if (Build.VERSION.SDK_INT < 33) toast(t("已复制"))
    }

    override fun batteryExempt() =
        getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(packageName)

    /** 受电池优化限制时，锁屏一段时间后系统会切断网络。 */
    @SuppressLint("BatteryLife")
    override fun askBattery() = open(Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, packageUri()))

    override fun openAppInfo() = open(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, packageUri()))

    override fun openVpnSettings() = open(Intent(Settings.ACTION_VPN_SETTINGS))

    override fun openWebsite() = open(Intent(Intent.ACTION_VIEW, Uri.parse("https://github.com/ksamwang/OpenFarLink")))

    override fun shareLog() {
        val file = File(OflVpnService.stateDir(this), "ofl.log")
        // 经 Intent 传递的内容不能过大
        val text = if (file.exists()) file.readText().takeLast(100_000) else return toast(t("还没有日志"))
        val send = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, text)
        open(Intent.createChooser(send, t("导出日志")))
    }

    private fun packageUri() = Uri.parse("package:$packageName")

    private fun open(intent: Intent) {
        try {
            startActivity(intent)
        } catch (_: ActivityNotFoundException) {
            toast(t("系统没有提供这个页面"))
        }
    }

    private fun toast(text: String) = Toast.makeText(this, text, Toast.LENGTH_LONG).show()
}
