package link.openfar.android

import android.Manifest
import android.annotation.SuppressLint
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

/** 验证版界面，只用于确认核心能在手机上工作。 */
class MainActivity : ComponentActivity() {
    private val authorize = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == RESULT_OK) OflVpnService.start(this)
    }
    private val notifications = registerForActivityResult(ActivityResultContracts.RequestPermission()) { connect() }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent { MaterialTheme { Surface(Modifier.fillMaxSize()) { Screen() } } }
    }

    private fun turnOn() {
        if (Build.VERSION.SDK_INT >= 33) notifications.launch(Manifest.permission.POST_NOTIFICATIONS) else connect()
    }

    private fun connect() {
        val intent = VpnService.prepare(this)
        if (intent == null) OflVpnService.start(this) else authorize.launch(intent)
    }

    private fun batteryExempt() =
        getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(packageName)

    /** 受电池优化限制时，锁屏一段时间后系统会切断网络。 */
    @SuppressLint("BatteryLife")
    private fun askBattery() {
        val uri = Uri.parse("package:$packageName")
        startActivity(Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, uri))
    }

    private fun shareLog() {
        val file = File(OflVpnService.stateDir(this), "ofl.log")
        val text = if (file.exists()) file.readText().takeLast(100_000) else "没有日志"
        val send = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, text)
        startActivity(Intent.createChooser(send, "导出日志"))
    }

    @Composable
    private fun Screen() {
        val running by OflVpnService.running.collectAsState()
        val error by OflVpnService.error.collectAsState()
        var status by remember { mutableStateOf<JSONObject?>(null) }
        var exempt by remember { mutableStateOf(batteryExempt()) }
        var input by remember { mutableStateOf("") }
        var message by remember { mutableStateOf("") }
        val scope = rememberCoroutineScope()

        LaunchedEffect(running) {
            while (true) {
                exempt = batteryExempt()
                status = if (running) {
                    withContext(Dispatchers.IO) { Core.request("status") }.takeIf { it.optString("result") == "status" }
                } else {
                    null
                }
                delay(1000)
            }
        }

        fun send(cmd: String, vararg args: Pair<String, Any?>) {
            scope.launch {
                val r = withContext(Dispatchers.IO) { Core.request(cmd, *args) }
                message = when (r.optString("result")) {
                    "error" -> r.optString("message")
                    "joined" -> if (r.optBoolean("waiting")) "等待管理员批准，本机指纹 ${r.optString("fingerprint")}" else "已加入"
                    else -> "已提交"
                }
                if (r.optString("result") != "error") input = ""
            }
        }

        Column(
            Modifier.safeDrawingPadding().verticalScroll(rememberScrollState()).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(Modifier.fillMaxWidth(), Arrangement.SpaceBetween, Alignment.CenterVertically) {
                Text("OpenFarLink 验证版", style = MaterialTheme.typography.titleLarge)
                Switch(running, { on -> if (on) turnOn() else OflVpnService.stop(this@MainActivity) })
            }
            error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            if (!exempt) {
                Text("要在锁屏后保持连接，需要允许后台运行。一加手机还要在“应用信息 → 耗电管理”中允许后台活动和自启动。")
                Button(::askBattery) { Text("允许后台运行") }
            }
            if (running) {
                OutlinedTextField(input, { input = it }, Modifier.fillMaxWidth(), label = { Text("邀请链接或 10 位配对短码") })
                Button(
                    {
                        val text = input.trim()
                        if (text.startsWith("openfarlink:")) send("join", "link" to text) else send("pair-join", "code" to text)
                    },
                    enabled = input.isNotBlank(),
                ) { Text("加入网络") }
                if (message.isNotEmpty()) Text(message)
            }
            status?.let { s ->
                SelectionContainer { Status(s) }
                for (n in s.getJSONArray("networks").objects()) {
                    TextButton({ send("leave", "network" to n.getString("id")) }) { Text("退出网络 ${n.getString("name")}") }
                }
            }
            TextButton(::shareLog) { Text("导出日志（含 IP 地址）") }
        }
    }

    @Composable
    private fun Status(s: JSONObject) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("本机 ${s.getString("name")}，指纹 ${s.getString("fingerprint")}")
            s.getJSONArray("notices").let { for (i in 0 until it.length()) Text(it.getString(i)) }
            for (j in s.getJSONArray("joins").objects()) {
                Text("正在加入 ${j.getString("name")}：${j.text("error") ?: "等待批准"}")
            }
            s.optJSONObject("pairing")?.let { Text("配对：${it.getString("state")} ${it.getString("detail")}") }
            for (n in s.getJSONArray("networks").objects()) {
                HorizontalDivider()
                Text("${n.getString("name")}（${n.getString("range")}，${n.getString("standing")}）", style = MaterialTheme.typography.titleMedium)
                for (m in n.getJSONArray("members").objects()) {
                    val path = when {
                        m.getBoolean("me") -> "本机"
                        else -> m.text("path") ?: "未连接 ${m.text("reason") ?: ""}"
                    }
                    val rtt = if (m.isNull("rtt_ms")) "" else "，%.0f 毫秒".format(m.getDouble("rtt_ms"))
                    Text("${m.getString("name")}\n${m.text("ipv4") ?: ""}  ${m.getString("ipv6")}\n$path$rtt")
                }
            }
        }
    }
}

private fun JSONArray.objects() = (0 until length()).map { getJSONObject(it) }

private fun JSONObject.text(key: String): String? = if (isNull(key)) null else getString(key)
