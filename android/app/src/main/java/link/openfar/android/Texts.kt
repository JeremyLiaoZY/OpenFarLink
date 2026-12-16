package link.openfar.android

import android.content.Context
import java.util.Locale
import org.json.JSONArray

/**
 * 界面文字。中文原文即是键，英文在两个文件中查找：一份与桌面端共用（gui/ui/i18n.js），
 * 一份只用于安卓（assets/i18n-android.js）。缺少译文时显示原文。
 */
object Texts {
    private class Pattern(val regex: Regex, val order: List<Int>, val english: String, val weight: Int)

    private var english = emptyMap<String, String>()
    private var patterns = emptyList<Pattern>()

    private val entry = Regex("""^\s*("(?:[^"\\]|\\.)*"): ("(?:[^"\\]|\\.)*"),$""")
    private val slot = Regex("""\{(\d+)\}""")

    /** 可重复调用。 */
    @Synchronized
    fun load(context: Context) {
        if (english.isNotEmpty()) return
        val map = HashMap<String, String>()
        for (file in listOf("i18n.js", "i18n-android.js")) {
            context.assets.open(file).bufferedReader().useLines { lines ->
                for (line in lines) {
                    val (key, value) = entry.find(line)?.destructured ?: continue
                    val pair = JSONArray("[$key,$value]")
                    map[pair.getString(0)] = pair.getString(1)
                }
            }
        }
        // 固定文字较多的优先，避免被宽泛的模板匹配
        patterns = map.filterKeys(slot::containsMatchIn).map { (key, value) ->
            val parts = key.split(slot)
            Pattern(
                Regex(parts.joinToString("([\\s\\S]*?)") { Regex.escape(it) }),
                slot.findAll(key).map { it.groupValues[1].toInt() }.toList(),
                value,
                parts.sumOf(String::length),
            )
        }.sortedByDescending { it.weight }
        english = map
    }

    private val chinese get() = Locale.getDefault().language == "zh"

    fun hasEnglish(text: String) = text in english

    fun of(text: String, vararg args: Any?): String =
        fill(if (chinese) text else english[text] ?: text) { args.getOrNull(it)?.toString() }

    /** 翻译 Rust 部分返回的文字，其中的参数也逐层翻译。与桌面端 app.js 的 translateBackend 相同。 */
    fun backend(text: String, depth: Int = 0): String {
        if (chinese) return text
        english[text]?.let { return it }
        if (depth > 4) return text
        for (p in patterns) {
            val values = p.regex.matchEntire(text)?.groupValues?.drop(1) ?: continue
            val args = p.order.zip(values).toMap()
            return fill(p.english) { i -> args[i]?.let { backend(it, depth + 1) } }
        }
        val cut = text.indexOf(": ")
        if (cut <= 0) return text
        return backend(text.substring(0, cut), depth + 1) + ": " + backend(text.substring(cut + 2), depth + 1)
    }

    private fun fill(text: String, arg: (Int) -> String?) =
        slot.replace(text) { m -> arg(m.groupValues[1].toInt()) ?: m.value }
}

fun t(text: String, vararg args: Any?): String = Texts.of(text, *args)
