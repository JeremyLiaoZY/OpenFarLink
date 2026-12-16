package link.openfar.android

import androidx.annotation.Keep
import org.json.JSONObject

/**
 * Rust 部分的接口，见 crates/ofl-android/src/bridge.rs。
 *
 * 所有函数都可能阻塞，不能在主线程调用。
 */
object Core {
    init {
        System.loadLibrary("ofl_android")
    }

    /** 在 Rust 的线程中调用，不能在其中直接调用其他函数。 */
    @Keep
    fun interface Listener {
        fun onTunChanged()
    }

    /** 返回失败原因，成功时为 null。重复启动无效果。 */
    fun start(dir: String, name: String, listener: Listener): String? =
        nativeStart(dir, name, listener).ifEmpty { null }

    fun stop() = nativeStop()

    fun request(cmd: String, vararg args: Pair<String, Any?>): JSONObject {
        val request = JSONObject().put("cmd", cmd)
        for ((key, value) in args) request.put(key, value)
        return JSONObject(nativeRequest(request.toString()))
    }

    /** 虚拟网卡应有的配置，未启动时为空字符串。 */
    fun tunConfig(): String = nativeTunConfig()

    /** [fd] 的所有权随调用移交，-1 表示没有虚拟网卡。返回失败原因。 */
    fun setTun(fd: Int): String? = nativeSetTun(fd).ifEmpty { null }

    fun networkChanged() = nativeNetworkChanged()

    @JvmStatic private external fun nativeStart(dir: String, name: String, listener: Listener): String
    @JvmStatic private external fun nativeStop()
    @JvmStatic private external fun nativeRequest(request: String): String
    @JvmStatic private external fun nativeTunConfig(): String
    @JvmStatic private external fun nativeSetTun(fd: Int): String
    @JvmStatic private external fun nativeNetworkChanged()
}
