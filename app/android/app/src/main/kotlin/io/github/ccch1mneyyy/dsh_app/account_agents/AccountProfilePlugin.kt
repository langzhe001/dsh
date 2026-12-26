package io.github.ccch1mneyyy.dsh_app.account_agents

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Bitmap
import android.net.http.SslError
import android.os.Message
import android.view.View
import android.webkit.CookieManager
import android.webkit.SslErrorHandler
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import android.widget.TextView
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.webkit.ProfileStore
import androidx.webkit.WebViewCompat
import androidx.webkit.WebViewFeature
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import io.flutter.plugin.common.StandardMessageCodec
import io.flutter.plugin.platform.PlatformView
import io.flutter.plugin.platform.PlatformViewFactory
import java.net.URI
import java.net.URL
import java.net.URLEncoder
import javax.net.ssl.HttpsURLConnection
import kotlin.concurrent.thread
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * ProfileStore 桥+登录面(期1b 接线):原生 PlatformView WebView
 * 经 WebViewCompat.setProfile 绑定每账号独占 profile,弹窗同
 * profile,导航 https 白名单,不支持
 * MULTI_PROFILE 的设备 fail-closed 整功能关闭(D-9),禁止共享
 * 默认 profile 兜底。
 *
 * 绑定 profile->accountId+channel+域白名单(域由 Dart 描述符单源
 * 下发,原生不硬编码第二份)。无绑定既有 profile 收养一律拒绝。
 * cookie 无原始返回:captureCookies 原生 Keystore AES-GCM 加密
 * 落盘,只回 last-4 掩码。删除须账号绑定核实。
 */
class AccountProfilePlugin : FlutterPlugin, MethodChannel.MethodCallHandler {
    private lateinit var methods: MethodChannel
    private lateinit var appContext: Context

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        appContext = binding.applicationContext
        methods = MethodChannel(binding.binaryMessenger, CHANNEL).also { it.setMethodCallHandler(this) }
        binding.platformViewRegistry.registerViewFactory(
            LOGIN_VIEW_TYPE,
            object : PlatformViewFactory(StandardMessageCodec.INSTANCE) {
                override fun create(context: Context, viewId: Int, args: Any?): PlatformView =
                    AccountLoginView(context, args as? Map<*, *>)
            },
        )
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        methods.setMethodCallHandler(null)
    }

    private fun bindings() = appContext.getSharedPreferences("account_profile_bindings", Context.MODE_PRIVATE)
    private fun cookieVault() = appContext.getSharedPreferences("account_cookie_vault", Context.MODE_PRIVATE)

    private data class Binding(val accountId: String, val channel: String, val domains: List<String>)

    private fun encodeBinding(b: Binding) =
        listOf(b.accountId, b.channel, b.domains.joinToString(",")).joinToString("\u0000")

    private fun decodeBinding(raw: String?): Binding? {
        if (raw == null) return null
        val parts = raw.split("\u0000")
        if (parts.size != 3 || parts[0].isEmpty() || parts[1].isEmpty()) return null
        return Binding(parts[0], parts[1], parts[2].split(",").filter { it.isNotEmpty() })
    }

    private fun isPrivateHost(host: String): Boolean {
        val h = host.lowercase().removeSuffix(".")
        if (h == "localhost" || h.endsWith(".localhost") || h.endsWith(".local") ||
            h.endsWith(".internal") || h.endsWith(".lan") || h.endsWith(".home") ||
            h.endsWith(".corp") || h.endsWith(".invalid") || h.endsWith(".test") ||
            h.endsWith(".home.arpa") || h.endsWith(".onion") || h.endsWith(".alt") || h.contains("xn--")
        ) return true
        val labels = h.split(".")
        // 数字/八进制/十六进制标签全组=IP 伪装(含 127.1、0177.0.0.1)
        if (labels.all { it.matches(Regex("^(0x[0-9a-f]+|\\d+)$")) }) return true
        if (h.contains(":")) return true
        return false
    }

    private val idPattern = Regex("^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
    private fun validId(id: String?) =
        id != null && idPattern.matches(id) && !id.contains("..") && !id.endsWith(".") &&
            !id.contains("/") && !id.contains("\\")

    private val domainPattern = Regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")

    private val supported: Boolean
        get() = WebViewFeature.isFeatureSupported(WebViewFeature.MULTI_PROFILE)

    private fun cookieKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(COOKIE_KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(
            KeyGenParameterSpec.Builder(
                COOKIE_KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return gen.generateKey()
    }

    /** 加密落盘,返回掩码;原始 cookie 不出原生。 */
    private fun storeCookieEncrypted(profileId: String, cookie: String): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, cookieKey())
        val ct = cipher.doFinal(cookie.toByteArray(Charsets.UTF_8))
        val stored = Base64.encodeToString(cipher.iv, Base64.NO_WRAP) + ":" +
            Base64.encodeToString(ct, Base64.NO_WRAP)
        if (!cookieVault().edit().putString(profileId, stored).commit() ||
            cookieVault().getString(profileId, null) != stored
        ) {
            throw IllegalStateException("COOKIE_PERSIST_FAILED")
        }
        return if (cookie.length <= 4) "****" else "****" + cookie.takeLast(4)
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "isSupported" -> result.success(supported)
            "harkRequest" -> harkRequest(call, result)
            "cueSend" -> cueSend(call, result)
            "xiaodouSend" -> xiaodouSend(call, result)
            "xiaodouRecent" -> xiaodouRecent(call, result)
            "createProfile", "deleteProfile", "listProfiles", "existsProfile", "captureCookies" -> {
                if (!supported && call.method in setOf("createProfile", "captureCookies")) {
                    result.error("MULTI_PROFILE_UNSUPPORTED", "device webview lacks multi-profile", null)
                    return
                }
                if (!supported) {
                    // 不支持设备无本地 profile 可建:exists/delete/list 只看绑定/cookie 残留,
                    // 无残留即 absent/删除成功,不堵元数据清理。
                    val name = call.argument<String>("profileId") ?: return result.error("BAD_ARG", null, null)
                    val accountId = call.argument<String>("accountId") ?: return result.error("BAD_ARG", null, null)
                    if (!validId(name) || !validId(accountId)) {
                        return result.error("BAD_ARG", null, null)
                    }
                    val bound = decodeBinding(bindings().getString(name, null))
                    val cookie = cookieVault().getString(name, null)
                    when (call.method) {
                        "listProfiles" -> result.success(emptyList<String>())
                        "existsProfile" -> result.success(
                            if (bound == null && cookie == null) "absent" else "unboundOrMismatch",
                        )
                        "deleteProfile" -> {
                            if (bound != null && bound.accountId != accountId) {
                                result.error("PROFILE_BINDING_MISMATCH", bound.channel, null)
                            } else {
                                val ok = bindings().edit().remove(name).commit() &&
                                    cookieVault().edit().remove(name).commit() &&
                                    bindings().getString(name, null) == null &&
                                    cookieVault().getString(name, null) == null
                                result.success(ok)
                            }
                        }
                    }
                    return
                }
                try {
                    val store = ProfileStore.getInstance()
                    when (call.method) {
                        "createProfile" -> {
                            val name = call.argument<String>("profileId") ?: return result.error("BAD_ARG", null, null)
                            val accountId = call.argument<String>("accountId") ?: return result.error("BAD_ARG", null, null)
                            val channel = call.argument<String>("channel") ?: return result.error("BAD_ARG", null, null)
                            @Suppress("UNCHECKED_CAST")
                            val domains = (call.argument<List<String>>("domains") ?: emptyList())
                                .map { it.lowercase().trim() }.distinct().sorted()
                            val channels = setOf("muse", "hark", "cue", "xiaodou", "dot", "custom", "instinct", "grok")
                            // 渠道↔域精确主机绑定:muse+evil.com 之类伪造拒绝,
                            // custom 仅用户声明的单一公开主机。
                            val expectedDomains = mapOf(
                                "muse" to setOf("muse.ai"),
                                "hark" to setOf("app.hark.com"),
                                "cue" to setOf("cue.im"),
                                "xiaodou" to setOf("www.doubao.com"),
                                "dot" to setOf("chatgpt.com"),
                                "instinct" to setOf("app.instinct.com"),
                                "grok" to setOf("x.com"),
                            )
                            if (channel !in channels || !validId(name) || !validId(accountId) ||
                                domains.isEmpty() || domains.size > 8 ||
                                domains.any { !domainPattern.matches(it) || isPrivateHost(it) } ||
                                (channel != "custom" && domains.toSet() != expectedDomains[channel]) ||
                                (channel == "custom" && domains.size != 1)
                            ) {
                                return result.error("CHANNEL_BLOCKED", channel, null)
                            }
                            val want = Binding(accountId, channel, domains)
                            val bound = decodeBinding(bindings().getString(name, null))
                            if (bound != null) {
                                if (bound != want) return result.error("PROFILE_BINDING_MISMATCH", bound.channel, null)
                                if (store.getProfile(name) == null) store.getOrCreateProfile(name)
                                return result.success(true)
                            }
                            // 收养拒绝:profile 已存在但无绑定,可能是他人残留 cookie。
                            if (store.getProfile(name) != null) {
                                return result.error("PROFILE_ADOPTION_REJECTED", name, null)
                            }
                            store.getOrCreateProfile(name)
                            if (!bindings().edit().putString(name, encodeBinding(want)).commit() ||
                                decodeBinding(bindings().getString(name, null)) != want ||
                                store.getProfile(name) == null
                            ) {
                                store.deleteProfile(name)
                                bindings().edit().remove(name).commit()
                                return result.error("BINDING_PERSIST_FAILED", null, null)
                            }
                            result.success(true)
                        }
                        "deleteProfile" -> {
                            val name = call.argument<String>("profileId") ?: return result.error("BAD_ARG", null, null)
                            val accountId = call.argument<String>("accountId") ?: return result.error("BAD_ARG", null, null)
                            if (!validId(name) || !validId(accountId)) return result.error("BAD_ARG", null, null)
                            val bound = decodeBinding(bindings().getString(name, null))
                            // 删除门控:有绑定须账号一致;无绑定且 profile 存在拒绝盲删。
                            if (bound == null && store.getProfile(name) != null) {
                                return result.error("PROFILE_UNBOUND_DELETE_REJECTED", name, null)
                            }
                            if (bound != null && bound.accountId != accountId) {
                                return result.error("PROFILE_BINDING_MISMATCH", bound.channel, null)
                            }
                            val deleted = store.deleteProfile(name)
                            if (deleted || store.getProfile(name) == null) {
                                // profile 已不存在时 cookie/binding 残留一并清(上方已核账号绑定)。
                                val bindingCleared = bindings().edit().remove(name).commit() &&
                                    bindings().getString(name, null) == null
                                val cookieCleared = cookieVault().edit().remove(name).commit() &&
                                    cookieVault().getString(name, null) == null
                                if (!bindingCleared || !cookieCleared) {
                                    return result.error("DELETE_COMMIT_VERIFY_FAILED", name, null)
                                }
                                result.success(true)
                            } else {
                                result.success(false)
                            }
                        }
                        "listProfiles", "existsProfile" -> {
                            val name = call.argument<String>("profileId") ?: return result.error("BAD_ARG", null, null)
                            val accountId = call.argument<String>("accountId") ?: return result.error("BAD_ARG", null, null)
                            val channel = call.argument<String>("channel") ?: return result.error("BAD_ARG", null, null)
                            if (!validId(name) || !validId(accountId)) return result.error("BAD_ARG", null, null)
                            val bound = decodeBinding(bindings().getString(name, null))
                            val profile = store.getProfile(name)
                            val ok = bound != null && bound.accountId == accountId && bound.channel == channel &&
                                profile != null
                            if (call.method == "listProfiles") {
                                result.success(if (ok) listOf(name) else emptyList<String>())
                            } else {
                                // 三态:bound/absent/unboundOrMismatch,后者不得当已清。
                                val cookieResidual = cookieVault().getString(name, null) != null
                                result.success(
                                    when {
                                        ok && !cookieResidual -> "bound"
                                        ok -> "bound"
                                        profile == null && bound == null && !cookieResidual -> "absent"
                                        else -> "unboundOrMismatch"
                                    },
                                )
                            }
                        }
                        "captureCookies" -> {
                            val name = call.argument<String>("profileId") ?: return result.error("BAD_ARG", null, null)
                            val url = call.argument<String>("url") ?: return result.error("BAD_ARG", null, null)
                            val channel = call.argument<String>("channel") ?: return result.error("BAD_ARG", null, null)
                            val accountId = call.argument<String>("accountId") ?: return result.error("BAD_ARG", null, null)
                            if (!validId(name) || !validId(accountId)) return result.error("BAD_ARG", null, null)
                            if (channel !in setOf("muse", "hark", "cue", "xiaodou")) return result.error("CHANNEL_BLOCKED", channel, null)
                            val bound = decodeBinding(bindings().getString(name, null))
                            if (bound == null || bound.accountId != accountId || bound.channel != channel) {
                                return result.error("PROFILE_BINDING_MISMATCH", channel, null)
                            }
                            val uri = try { URI(url) } catch (e: Exception) { return result.error("BAD_URL", null, null) }
                            val host = uri.host?.lowercase() ?: return result.error("BAD_URL", null, null)
                            if (uri.scheme != "https" || uri.userInfo != null || isPrivateHost(host) || (uri.port != -1 && uri.port != 443) || bound.domains.none { host == it }) {
                                return result.error("COOKIE_DOMAIN_MISMATCH", host, null)
                            }
                            val profile = store.getProfile(name)
                                ?: return result.error("PROFILE_MISSING", name, null)
                            val cookie = profile.cookieManager.getCookie(url)
                            if (cookie.isNullOrEmpty()) {
                                result.success(null)
                            } else {
                                result.success(storeCookieEncrypted(name, cookie))
                            }
                        }
                    }
                } catch (e: Exception) {
                    result.error("PROFILE_ERROR", e.message, null)
                }
            }
            else -> result.notImplemented()
        }
    }

    private fun decryptCookie(profileId: String): String? {
        val stored = cookieVault().getString(profileId, null) ?: return null
        val parts = stored.split(":", limit = 2)
        if (parts.size != 2) return null
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE, cookieKey(),
            GCMParameterSpec(128, Base64.decode(parts[0], Base64.NO_WRAP)),
        )
        return String(cipher.doFinal(Base64.decode(parts[1], Base64.NO_WRAP)), Charsets.UTF_8)
    }

    /**
     * Hark 协议请求:cookie 只在此解密注入请求头,永不回 Dart。
     * 只许 app.hark.com 白名单路径,绑定 account+channel=hark 核实,
     * 不跟随重定向,响应体封顶。代理未接线由 Dart 侧拒绝发送。
     */
    private fun harkRequest(call: MethodCall, result: MethodChannel.Result) {
        val profileId = call.argument<String>("profileId")
        val accountId = call.argument<String>("accountId")
        val method = call.argument<String>("method")
        val path = call.argument<String>("path")
        @Suppress("UNCHECKED_CAST")
        val query = call.argument<Map<String, String>>("query") ?: emptyMap()
        val body = call.argument<String>("body")
        val allowedPaths = setOf(
            "/api/auth/get-session", "/api/conversations/main",
            "/api/sync/poll", "/api/messages/send", "/api/billing/summary",
        )
        val bound = if (profileId == null) null else decodeBinding(bindings().getString(profileId, null))
        if (!validId(profileId) || !validId(accountId) || bound == null ||
            bound.accountId != accountId || bound.channel != "hark" ||
            bound.domains != listOf("app.hark.com") ||
            method !in setOf("GET", "POST") || path !in allowedPaths ||
            (body != null && body.length > 65536) || query.size > 16 ||
            query.any { (k, v) -> k.length > 64 || v.length > 512 }
        ) {
            result.error("HARK_REQUEST_REJECTED", path, null)
            return
        }
        val cookie = try { decryptCookie(profileId!!) } catch (e: Exception) { null }
        if (cookie.isNullOrEmpty()) {
            result.error("HARK_COOKIE_MISSING", null, null)
            return
        }
        thread {
            try {
                val qs = query.entries.joinToString("&") { (k, v) ->
                    URLEncoder.encode(k, "UTF-8") + "=" + URLEncoder.encode(v, "UTF-8")
                }
                val url = URL("https://app.hark.com" + path + if (qs.isEmpty()) "" else "?$qs")
                val conn = url.openConnection() as HttpsURLConnection
                conn.requestMethod = method
                conn.instanceFollowRedirects = false
                conn.connectTimeout = 15000
                conn.readTimeout = 35000
                conn.setRequestProperty("Cookie", cookie)
                conn.setRequestProperty("Origin", "https://app.hark.com")
                conn.setRequestProperty("Referer", "https://app.hark.com/")
                conn.setRequestProperty("Accept", "application/json")
                if (method == "POST") {
                    conn.doOutput = true
                    conn.setRequestProperty("Content-Type", "application/json")
                    conn.outputStream.use { it.write((body ?: "{}").toByteArray(Charsets.UTF_8)) }
                }
                val status = conn.responseCode
                val stream = if (status in 200..299) conn.inputStream else conn.errorStream
                val text = stream?.readBytes()?.take(2 * 1024 * 1024)
                    ?.toByteArray()?.toString(Charsets.UTF_8) ?: ""
                conn.disconnect()
                android.os.Handler(android.os.Looper.getMainLooper()).post {
                    result.success(mapOf("status" to status, "body" to text))
                }
            } catch (e: Exception) {
                android.os.Handler(android.os.Looper.getMainLooper()).post {
                    result.error("HARK_NETWORK", e.javaClass.simpleName, null)
                }
            }
        }
    }


    // ---- 小豆/豆包协议(对照原版 protocol_xiaodou.rs,借方法不抄代码) ----
    // cookie 只在此解密注入,永不回 Dart;只回 SSE 事件/会话消息。
    // 错误码带阶段:PRE_=提交前,POST_=已提交,XIAODOU_NEEDS_AUTH=登录失效。

    private fun xiaodouSessionPresent(cookie: String): Boolean {
        for (target in listOf("sessionid", "sid_tt", "sessionid_ss")) {
            for (part in cookie.split(";")) {
                val kv = part.trim().split("=", limit = 2)
                if (kv.size == 2 && kv[0].trim() == target && kv[1].trim().trim('"').isNotEmpty()) return true
            }
        }
        return false
    }

    private fun xiaodouPost(cookie: String, path: String, body: String, accept: String, readTimeoutMs: Int): Pair<Int, String> {
        val url = URL("https://api-normal.doubao.com$path")
        val conn = url.openConnection() as HttpsURLConnection
        conn.requestMethod = "POST"
        conn.instanceFollowRedirects = false
        conn.connectTimeout = 15000
        conn.readTimeout = readTimeoutMs
        conn.doOutput = true
        conn.setRequestProperty("Cookie", cookie)
        conn.setRequestProperty("Content-Type", "application/json")
        conn.setRequestProperty("Accept", accept)
        conn.setRequestProperty("User-Agent", XIAODOU_UA)
        conn.setRequestProperty("agw-js-conv", "str")
        conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
        val status = conn.responseCode
        val stream = if (status in 200..299) conn.inputStream else conn.errorStream
        val text = stream?.readBytes()?.take(4 * 1024 * 1024)?.toByteArray()?.toString(Charsets.UTF_8) ?: ""
        conn.disconnect()
        return status to text
    }

    /** recent_conv(cmd 3200):返回 (conversationId, sectionId, botId, messages)。 */
    private fun xiaodouPullRecent(cookie: String, limit: Int): org.json.JSONObject {
        val body = org.json.JSONObject()
            .put("cmd", 3200)
            .put("sequence_id", java.util.UUID.randomUUID().toString())
            .put("version", "1")
            .put("channel", 1)
            .put(
                "uplink_body",
                org.json.JSONObject().put(
                    "pull_recent_conv_chain_uplink_body",
                    org.json.JSONObject().put("limit", limit),
                ),
            )
        val (status, text) = xiaodouPost(
            cookie,
            "/im/chain/recent_conv?aid=$XIAODOU_AID&device_platform=android&version_code=$XIAODOU_VERSION_CODE",
            body.toString(), "application/json", 30000,
        )
        if (status == 401 || status == 403) throw IllegalStateException("XIAODOU_NEEDS_AUTH")
        val valObj = try { org.json.JSONObject(text) } catch (e: Exception) {
            throw IllegalStateException("PRE_XIAODOU_RECENT_PARSE")
        }
        val code = if (valObj.has("status_code")) valObj.optLong("status_code") else valObj.optLong("code")
        if (code == 710012001L || code == 710012002L) throw IllegalStateException("XIAODOU_NEEDS_AUTH")
        if (code != 0L) throw IllegalStateException("PRE_XIAODOU_RECENT_$code")
        val messages = valObj.optJSONObject("downlink_body")
            ?.optJSONObject("pull_recent_conv_chain_downlink_body")
            ?.optJSONArray("messages") ?: org.json.JSONArray()
        var convId = ""
        var sectionId = ""
        var botId = ""
        for (i in 0 until messages.length()) {
            val msg = messages.optJSONObject(i) ?: continue
            if (convId.isEmpty()) {
                val c = msg.optString("conversation_id").trim()
                if (c.isNotEmpty() && c != "0") convId = c
            }
            if (sectionId.isEmpty()) {
                val sec = msg.optString("section_id").trim()
                if (sec.isNotEmpty() && sec != "0") sectionId = sec
            }
            if (botId.isEmpty() && msg.optInt("user_type", -1) == 2) {
                val b = msg.optString("sender_id").trim()
                if (b.isNotEmpty() && b != "0") botId = b
            }
        }
        if (botId.isEmpty()) {
            botId = try {
                val (ls, lt) = xiaodouPost(cookie, "/alice/user/launch/core?aid=$XIAODOU_AID", "{}", "application/json", 15000)
                if (ls in 200..299) {
                    org.json.JSONObject(lt).optJSONObject("data")?.optString("assistant_bot_id")?.trim()
                        ?.takeIf { it.isNotEmpty() } ?: XIAODOU_DEFAULT_BOT_ID
                } else XIAODOU_DEFAULT_BOT_ID
            } catch (e: Exception) {
                XIAODOU_DEFAULT_BOT_ID
            }
        }
        return org.json.JSONObject()
            .put("conversationId", convId)
            .put("sectionId", sectionId)
            .put("botId", botId)
            .put("messages", messages)
    }

    private fun xiaodouBoundCookie(call: MethodCall): Pair<String, String>? {
        val profileId = call.argument<String>("profileId")
        val accountId = call.argument<String>("accountId")
        val bound = if (profileId == null) null else decodeBinding(bindings().getString(profileId, null))
        if (!validId(profileId) || !validId(accountId) || bound == null ||
            bound.accountId != accountId || bound.channel != "xiaodou" ||
            bound.domains != listOf("www.doubao.com")
        ) return null
        val cookie = try { decryptCookie(profileId!!) } catch (e: Exception) { null }
        if (cookie.isNullOrEmpty() || !xiaodouSessionPresent(cookie)) {
            throw IllegalStateException("XIAODOU_NEEDS_AUTH")
        }
        return profileId to cookie
    }

    private fun xiaodouRecent(call: MethodCall, result: MethodChannel.Result) {
        val limit = (call.argument<Number>("limit"))?.toInt() ?: 12
        val bound = try { xiaodouBoundCookie(call) } catch (e: Exception) {
            result.error("XIAODOU_NEEDS_AUTH", null, null); return
        }
        if (bound == null || limit !in 1..50) {
            result.error("PRE_XIAODOU_REQUEST_REJECTED", null, null); return
        }
        thread {
            try {
                val snap = xiaodouPullRecent(bound.second, limit)
                val messages = snap.getJSONArray("messages")
                val out = mutableListOf<Map<String, Any?>>()
                for (i in 0 until messages.length()) {
                    val m = messages.optJSONObject(i) ?: continue
                    out.add(jsonToMap(m))
                }
                android.os.Handler(android.os.Looper.getMainLooper()).post { result.success(out) }
            } catch (e: Exception) {
                val msg = e.message ?: e.javaClass.simpleName
                android.os.Handler(android.os.Looper.getMainLooper()).post {
                    result.error(if (msg.contains("XIAODOU_NEEDS_AUTH")) "XIAODOU_NEEDS_AUTH" else "PRE_XIAODOU_RECENT_FAILED", msg, null)
                }
            }
        }
    }

    private fun jsonToMap(obj: org.json.JSONObject): Map<String, Any?> {
        val map = mutableMapOf<String, Any?>()
        val keys = obj.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            map[k] = jsonToAny(obj.opt(k))
        }
        return map
    }

    private fun jsonToAny(v: Any?): Any? = when (v) {
        is org.json.JSONObject -> jsonToMap(v)
        is org.json.JSONArray -> List(v.length()) { jsonToAny(v.opt(it)) }
        org.json.JSONObject.NULL -> null
        else -> v
    }

    /**
     * 小豆协议一轮:recent_conv 选会话 -> completion SSE 全程原生。
     * 深度思考显式关(need_deep_think=0),附件未接。未真机联调,实验性。
     */
    private fun xiaodouSend(call: MethodCall, result: MethodChannel.Result) {
        val prompt = call.argument<String>("prompt")
        val clearContext = call.argument<Boolean>("clearContext") ?: false
        val bound = try { xiaodouBoundCookie(call) } catch (e: Exception) {
            result.error("XIAODOU_NEEDS_AUTH", null, null); return
        }
        if (bound == null || prompt.isNullOrEmpty() || prompt.length > 65536) {
            result.error("PRE_XIAODOU_REQUEST_REJECTED", null, null); return
        }
        val cookie = bound.second
        thread {
            var submitted = false
            try {
                val snap = xiaodouPullRecent(cookie, 10)
                val convId = snap.optString("conversationId")
                val sectionId = snap.optString("sectionId")
                val botId = snap.optString("botId").ifEmpty { XIAODOU_DEFAULT_BOT_ID }
                val nowMs = System.currentTimeMillis()
                val localMsgId = java.util.UUID.randomUUID().toString().uppercase()
                val blockId = java.util.UUID.randomUUID().toString()
                val clientMeta = org.json.JSONObject()
                    .put("local_conversation_id", "gateway_source_conversation:xiaodou_chat")
                    .put("bot_id", botId)
                if (convId.isNotEmpty()) clientMeta.put("conversation_id", convId)
                if (sectionId.isNotEmpty()) {
                    clientMeta.put("last_section_id", sectionId)
                    clientMeta.put("section_id", sectionId)
                }
                val option = org.json.JSONObject()
                    .put("send_message_scene", "keyboard")
                    .put("create_time_ms", nowMs)
                    .put("is_audio", false)
                    .put("answer_with_suggest", false)
                    .put("agent_mode", 1)
                    .put("tts_switch", false)
                    .put("need_deep_think", 0)
                    .put("click_clear_context", clearContext)
                    .put("from_suggest", false)
                    .put("is_regen", false)
                    .put("is_replace", false)
                    .put("disable_sse_cache", false)
                    .put("resend_for_regen", false)
                    .put("scene_type", 0)
                    .put("unique_key", localMsgId)
                    .put("need_create_conversation", convId.isEmpty())
                if (convId.isNotEmpty()) option.put("conversation_init_option", org.json.JSONObject())
                val textBlock = org.json.JSONObject()
                    .put("block_type", 10000)
                    .put("content", org.json.JSONObject().put("text_block", org.json.JSONObject().put("text", prompt)))
                    .put("block_id", blockId)
                    .put("parent_id", "")
                    .put("meta_info", org.json.JSONArray())
                    .put("append_fields", org.json.JSONArray())
                val body = org.json.JSONObject()
                    .put("client_meta", clientMeta)
                    .put(
                        "messages",
                        org.json.JSONArray().put(
                            org.json.JSONObject()
                                .put("local_message_id", localMsgId)
                                .put("content_block", org.json.JSONArray().put(textBlock))
                                .put("message_status", 0),
                        ),
                    )
                    .put("option", option)
                    .put("ext", org.json.JSONObject().put("client_report_scene", "gui"))
                val url = URL(
                    "https://api-normal.doubao.com/chat/completion?aid=$XIAODOU_AID" +
                        "&device_platform=android&version_code=$XIAODOU_VERSION_CODE",
                )
                val conn = url.openConnection() as HttpsURLConnection
                conn.requestMethod = "POST"
                conn.instanceFollowRedirects = false
                conn.connectTimeout = 15000
                conn.readTimeout = 120000
                conn.doOutput = true
                conn.setRequestProperty("Cookie", cookie)
                conn.setRequestProperty("Content-Type", "application/json")
                conn.setRequestProperty("Accept", "text/event-stream")
                conn.setRequestProperty("User-Agent", XIAODOU_UA)
                conn.setRequestProperty("agw-js-conv", "str")
                submitted = true
                conn.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
                val status = conn.responseCode
                if (status == 401 || status == 403) {
                    conn.disconnect()
                    throw IllegalStateException("XIAODOU_NEEDS_AUTH")
                }
                if (status >= 400) {
                    val err = conn.errorStream?.readBytes()?.take(4096)?.toByteArray()?.toString(Charsets.UTF_8) ?: ""
                    conn.disconnect()
                    if (err.contains("710012001")) throw IllegalStateException("XIAODOU_NEEDS_AUTH")
                    // 4xx 服务端明确拒绝=未提交;5xx 结果未知按已提交。
                    throw IllegalStateException(if (status < 500) "PRE_XIAODOU_HTTP_$status" else "POST_XIAODOU_HTTP_$status")
                }
                val events = mutableListOf<List<String>>()
                var totalBytes = 0
                var curEvent = ""
                val curData = mutableListOf<String>()
                fun flush() {
                    if (curData.isEmpty() && curEvent.isEmpty()) return
                    val data = curData.joinToString("\n")
                    events.add(listOf(curEvent, data))
                    totalBytes += data.length
                    curEvent = ""
                    curData.clear()
                }
                val deadline = System.currentTimeMillis() + 180000
                conn.inputStream.bufferedReader(Charsets.UTF_8).use { reader ->
                    while (System.currentTimeMillis() < deadline && totalBytes <= 8 * 1024 * 1024) {
                        val line = reader.readLine() ?: break
                        when {
                            line.isEmpty() -> {
                                flush()
                                if (events.lastOrNull()?.firstOrNull() == "SSE_REPLY_END") break
                            }
                            line.startsWith("event:") -> curEvent = line.removePrefix("event:").trim()
                            line.startsWith("data:") -> curData.add(line.removePrefix("data:").trimStart())
                        }
                    }
                }
                flush()
                conn.disconnect()
                android.os.Handler(android.os.Looper.getMainLooper()).post {
                    result.success(mapOf("conversationId" to convId, "events" to events))
                }
            } catch (e: Exception) {
                val msg = e.message ?: e.javaClass.simpleName
                val code = when {
                    msg.contains("XIAODOU_NEEDS_AUTH") -> "XIAODOU_NEEDS_AUTH"
                    msg.startsWith("PRE_") || msg.startsWith("POST_") -> msg
                    submitted -> "POST_XIAODOU_FAILED"
                    else -> "PRE_XIAODOU_FAILED"
                }
                android.os.Handler(android.os.Looper.getMainLooper()).post {
                    result.error(code, msg, null)
                }
            }
        }
    }

    private fun cueToken(cookie: String): String? {
        for (target in listOf("cue_session_id", "session_id")) {
            for (part in cookie.split(";")) {
                val kv = part.trim().split("=", limit = 2)
                if (kv.size == 2 && kv[0].trim().equals(target, ignoreCase = true)) {
                    val v = kv[1].trim().trim('"')
                    if (v.isNotEmpty()) {
                        return try {
                            java.net.URLDecoder.decode(v, "UTF-8")
                        } catch (e: Exception) {
                            v
                        }
                    }
                }
            }
        }
        return null
    }

    private fun cueRpc(cookie: String, token: String?, serviceMethod: String, body: String): Pair<Int, String> {
        val url = URL("https://api.manus.im/$serviceMethod")
        val conn = url.openConnection() as HttpsURLConnection
        conn.requestMethod = "POST"
        conn.instanceFollowRedirects = false
        conn.connectTimeout = 15000
        conn.readTimeout = 30000
        conn.doOutput = true
        conn.setRequestProperty("Cookie", cookie)
        if (!token.isNullOrEmpty()) conn.setRequestProperty("Authorization", "Bearer $token")
        conn.setRequestProperty("Origin", "https://cue.im")
        conn.setRequestProperty("Referer", "https://cue.im/")
        conn.setRequestProperty("Content-Type", "application/json")
        conn.setRequestProperty("Accept", "application/json")
        conn.setRequestProperty("User-Agent", CUE_UA)
        conn.setRequestProperty("connect-protocol-version", "1")
        conn.setRequestProperty("x-product-name", "manus-agents")
        conn.setRequestProperty("x-client-type", "web")
        conn.setRequestProperty("x-client-locale", "zh-CN")
        conn.setRequestProperty("x-client-id", java.util.UUID.randomUUID().toString())
        conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
        val status = conn.responseCode
        val stream = if (status in 200..299) conn.inputStream else conn.errorStream
        val text = stream?.readBytes()?.take(2 * 1024 * 1024)?.toByteArray()?.toString(Charsets.UTF_8) ?: ""
        conn.disconnect()
        return status to text
    }

    /** 最小 WS 客户端(SSLSocket 手写帧):只连 api.manus.im:443。 */
    private class CueWs(cookie: String, timezone: String) {
        private val socket: javax.net.ssl.SSLSocket
        private val input: java.io.BufferedInputStream
        private val output: java.io.OutputStream
        private val random = java.security.SecureRandom()

        init {
            val factory = javax.net.ssl.SSLSocketFactory.getDefault() as javax.net.ssl.SSLSocketFactory
            socket = factory.createSocket() as javax.net.ssl.SSLSocket
            socket.connect(java.net.InetSocketAddress("api.manus.im", 443), 15000)
            socket.soTimeout = 30000
            socket.startHandshake()
            input = java.io.BufferedInputStream(socket.inputStream)
            output = socket.outputStream
            val keyBytes = ByteArray(16).also { random.nextBytes(it) }
            val key = Base64.encodeToString(keyBytes, Base64.NO_WRAP)
            val tz = URLEncoder.encode(timezone, "UTF-8")
            val req = "GET /socket.io/?EIO=4&transport=websocket&locale=zh-CN&tz=$tz" +
                "&clientType=web&x-product-name=manus-agents&branch=&maxSessionSubscriptions=16" +
                "&sessionViewUpdates=1 HTTP/1.1\r\n" +
                "Host: api.manus.im\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
                "Sec-WebSocket-Key: $key\r\nSec-WebSocket-Version: 13\r\n" +
                "Cookie: $cookie\r\nOrigin: https://cue.im\r\nUser-Agent: $CUE_UA\r\n" +
                "x-client-id: ${java.util.UUID.randomUUID()}\r\n\r\n"
            output.write(req.toByteArray(Charsets.UTF_8))
            output.flush()
            val head = StringBuilder()
            val buf = ByteArray(1)
            while (!head.endsWith("\r\n\r\n") && head.length < 16384) {
                val n = input.read(buf)
                if (n < 0) break
                head.append(buf[0].toInt().toChar())
            }
            if (!head.contains(" 101")) {
                val status = Regex("HTTP/1\\.[01] (\\d+)").find(head)?.groupValues?.get(1) ?: "?"
                throw IllegalStateException("WS_HANDSHAKE_$status")
            }
        }

        fun setTimeoutMs(ms: Int) {
            socket.soTimeout = ms
        }

        fun sendText(text: String) {
            val payload = text.toByteArray(Charsets.UTF_8)
            val mask = ByteArray(4).also { random.nextBytes(it) }
            val head = java.io.ByteArrayOutputStream()
            head.write(0x81)
            when {
                payload.size < 126 -> head.write(0x80 or payload.size)
                payload.size <= 0xFFFF -> {
                    head.write(0x80 or 126)
                    head.write(payload.size shr 8)
                    head.write(payload.size and 0xFF)
                }
                else -> {
                    head.write(0x80 or 127)
                    for (i in 7 downTo 0) head.write((payload.size.toLong() shr (8 * i)).toInt() and 0xFF)
                }
            }
            head.write(mask)
            val masked = ByteArray(payload.size) { (payload[it].toInt() xor mask[it % 4].toInt()).toByte() }
            synchronized(output) {
                output.write(head.toByteArray())
                output.write(masked)
                output.flush()
            }
        }

        private fun sendPong(payload: ByteArray) {
            val mask = ByteArray(4).also { random.nextBytes(it) }
            val masked = ByteArray(payload.size) { (payload[it].toInt() xor mask[it % 4].toInt()).toByte() }
            synchronized(output) {
                output.write(0x8A)
                output.write(0x80 or payload.size)
                output.write(mask)
                output.write(masked)
                output.flush()
            }
        }

        /** 读一帧文本;ping 自动 pong,close/结束返回 null。 */
        fun readText(): String? {
            var assembled: StringBuilder? = null
            while (true) {
                val b0 = input.read()
                if (b0 < 0) return null
                val b1 = input.read()
                if (b1 < 0) return null
                val fin = b0 and 0x80 != 0
                val opcode = b0 and 0x0F
                var len = (b1 and 0x7F).toLong()
                if (len == 126L) {
                    len = ((input.read() shl 8) or input.read()).toLong()
                } else if (len == 127L) {
                    len = 0
                    repeat(8) { len = (len shl 8) or input.read().toLong() }
                }
                if (len < 0 || len > 8 * 1024 * 1024) throw IllegalStateException("WS_FRAME_TOO_LARGE")
                val masked = b1 and 0x80 != 0
                val mask = if (masked) ByteArray(4) { input.read().toByte() } else null
                val payload = ByteArray(len.toInt())
                var off = 0
                while (off < payload.size) {
                    val n = input.read(payload, off, payload.size - off)
                    if (n < 0) return null
                    off += n
                }
                if (mask != null) {
                    for (i in payload.indices) payload[i] = (payload[i].toInt() xor mask[i % 4].toInt()).toByte()
                }
                when (opcode) {
                    9 -> sendPong(payload)
                    8 -> return null
                    1, 0 -> {
                        val text = String(payload, Charsets.UTF_8)
                        if (fin && assembled == null) return text
                        if (assembled == null) assembled = StringBuilder()
                        assembled.append(text)
                        if (fin) return assembled.toString()
                    }
                    else -> continue
                }
            }
        }

        fun close() {
            try {
                socket.close()
            } catch (_: Exception) {
            }
        }
    }

    /**
     * Cue 协议一轮:RPC 选会话 + Socket.IO WS 全程原生,cookie/token
     * 只在此解密注入,永不回 Dart;只回 WS 文本帧。错误码带阶段:
     * PRE_=提交前(notSubmitted),POST_=已提交,CUE_NEEDS_AUTH=登录失效。
     * 代理未接线由 Dart 侧拒绝发送。未真机联调,实验性。
     */
    private fun cueSend(call: MethodCall, result: MethodChannel.Result) {
        val profileId = call.argument<String>("profileId")
        val accountId = call.argument<String>("accountId")
        val prompt = call.argument<String>("prompt")
        val msgId = call.argument<String>("msgId")
        val sentAtMs = (call.argument<Number>("sentAtMs"))?.toLong()
        val timezone = call.argument<String>("timezone") ?: "Asia/Shanghai"
        val bound = if (profileId == null) null else decodeBinding(bindings().getString(profileId, null))
        if (!validId(profileId) || !validId(accountId) || bound == null ||
            bound.accountId != accountId || bound.channel != "cue" ||
            bound.domains != listOf("cue.im") ||
            prompt.isNullOrEmpty() || prompt.length > 65536 ||
            msgId == null || !msgId.matches(Regex("^[A-Za-z0-9]{22}$")) ||
            sentAtMs == null || timezone.length > 64
        ) {
            result.error("PRE_CUE_REQUEST_REJECTED", null, null)
            return
        }
        val cookie = try { decryptCookie(profileId!!) } catch (e: Exception) { null }
        if (cookie.isNullOrEmpty()) {
            result.error("CUE_NEEDS_AUTH", "cookie missing", null)
            return
        }
        thread {
            var submitted = false
            var ws: CueWs? = null
            try {
                val token = cueToken(cookie)
                // 1) 选会话:ListAgentsV2 优先 isManus,无则 InitManusAgent。
                var sessionUid: String? = null
                val (listStatus, listBody) = cueRpc(
                    cookie, token, "agents.v1.AgentsService/ListAgentsV2",
                    """{"agentsOffset":0,"agentsLimit":100,"channelsOffset":0,"channelsLimit":1}""",
                )
                if (listStatus == 401 || listStatus == 403 ||
                    listBody.contains("\"unauthenticated\"") || listBody.contains("\"permission_denied\"")
                ) {
                    throw IllegalStateException("CUE_NEEDS_AUTH")
                }
                if (listStatus in 200..299) {
                    val agents = org.json.JSONObject(listBody).optJSONArray("agents")
                    var fallback: String? = null
                    if (agents != null) {
                        for (i in 0 until agents.length()) {
                            val a = agents.optJSONObject(i) ?: continue
                            val uid = a.optString("sessionUid").trim()
                            if (uid.isEmpty()) continue
                            if (a.optBoolean("isManus")) {
                                sessionUid = uid
                                break
                            }
                            if (fallback == null) fallback = uid
                        }
                    }
                    if (sessionUid == null) sessionUid = fallback
                }
                if (sessionUid.isNullOrEmpty()) {
                    val (initStatus, initBody) = cueRpc(
                        cookie, token, "agents.v1.AgentsService/InitManusAgent", "{}",
                    )
                    if (initStatus == 401 || initStatus == 403) throw IllegalStateException("CUE_NEEDS_AUTH")
                    if (initStatus in 200..299) {
                        sessionUid = org.json.JSONObject(initBody).optJSONObject("agent")
                            ?.optString("sessionUid")?.trim()
                    }
                }
                if (sessionUid.isNullOrEmpty()) throw IllegalStateException("PRE_CUE_NO_SESSION")
                // 2) WS:open -> CONNECT{token} -> join_session。
                ws = CueWs(cookie, timezone)
                val openDeadline = System.currentTimeMillis() + 10000
                while (true) {
                    if (System.currentTimeMillis() > openDeadline) throw IllegalStateException("PRE_CUE_WS_OPEN_TIMEOUT")
                    val t = ws.readText() ?: throw IllegalStateException("PRE_CUE_WS_CLOSED")
                    if (t == "2") ws.sendText("3") else if (t.startsWith("0")) break
                }
                ws.sendText(if (token.isNullOrEmpty()) "40" else "40" + org.json.JSONObject().put("token", token).toString())
                val ackDeadline = System.currentTimeMillis() + 10000
                while (true) {
                    if (System.currentTimeMillis() > ackDeadline) throw IllegalStateException("PRE_CUE_WS_ACK_TIMEOUT")
                    val t = ws.readText() ?: throw IllegalStateException("PRE_CUE_WS_CLOSED")
                    if (t == "2") {
                        ws.sendText("3")
                    } else if (t.startsWith("44")) {
                        throw IllegalStateException("CUE_NEEDS_AUTH")
                    } else if (t.startsWith("40")) {
                        break
                    }
                }
                val join = org.json.JSONArray()
                    .put("message")
                    .put(
                        org.json.JSONObject()
                            .put("id", cueId22())
                            .put("type", "join_session")
                            .put("sessionId", sessionUid)
                            .put("lastMessageId", "new_session")
                            .put("version", 2)
                            .put("timestamp", System.currentTimeMillis()),
                    )
                ws.sendText("42$join")
                // 3) user_message:写出即提交,此后失败一律 POST_。
                val userMsg = org.json.JSONArray()
                    .put("message")
                    .put(
                        org.json.JSONObject()
                            .put("id", msgId)
                            .put("type", "user_message")
                            .put("sessionId", sessionUid)
                            .put("timestamp", sentAtMs)
                            .put("agentVersion", "agent")
                            .put("messageType", "text")
                            .put("content", prompt),
                    )
                submitted = true
                ws.sendText("42$userMsg")
                // 4) 收帧:settled 标记后 800ms 宽限;90s 无活动或 600s 上限收尾。
                val frames = mutableListOf<String>()
                var totalBytes = 0
                val totalDeadline = System.currentTimeMillis() + 600000
                var lastActivity = System.currentTimeMillis()
                var settleAt: Long? = null
                ws.setTimeoutMs(5000)
                while (System.currentTimeMillis() < totalDeadline) {
                    val now = System.currentTimeMillis()
                    if (settleAt != null && now >= settleAt) break
                    if (now - lastActivity >= 90000) break
                    val t = try {
                        ws.readText()
                    } catch (e: java.net.SocketTimeoutException) {
                        continue
                    } ?: break
                    lastActivity = System.currentTimeMillis()
                    if (t == "2") {
                        ws.sendText("3")
                        continue
                    }
                    if (t.startsWith("42")) {
                        frames.add(t)
                        totalBytes += t.length
                        if (totalBytes > 8 * 1024 * 1024) break
                        if (settleAt == null && (t.contains("\"agentStatus\":\"stopped\"") ||
                                t.contains("\"agentStatus\": \"stopped\"") ||
                                t.contains("\"agentStatus\":\"error\"") ||
                                t.contains("\"agentStatus\": \"error\"") ||
                                t.contains("\"type\":\"agent_error\"") ||
                                t.contains("\"type\": \"agent_error\""))
                        ) {
                            settleAt = System.currentTimeMillis() + 800
                        }
                    }
                }
                ws.close()
                val uid = sessionUid
                android.os.Handler(android.os.Looper.getMainLooper()).post {
                    result.success(mapOf("sessionUid" to uid, "frames" to frames))
                }
            } catch (e: Exception) {
                ws?.close()
                val msg = e.message ?: e.javaClass.simpleName
                val code = when {
                    msg.contains("CUE_NEEDS_AUTH") -> "CUE_NEEDS_AUTH"
                    msg.startsWith("PRE_") -> msg
                    submitted -> "POST_CUE_FAILED"
                    else -> "PRE_CUE_FAILED"
                }
                android.os.Handler(android.os.Looper.getMainLooper()).post {
                    result.error(code, msg, null)
                }
            }
        }
    }

    private fun cueId22(): String {
        val alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
        val random = java.security.SecureRandom()
        return buildString { repeat(22) { append(alphabet[random.nextInt(alphabet.length)]) } }
    }

    companion object {
        const val CHANNEL = "dsh/account_profiles"
        const val LOGIN_VIEW_TYPE = "dsh/account_login_webview"
        private const val COOKIE_KEY_ALIAS = "account_agents_cookie_key_v1"
        private const val XIAODOU_AID = "1068172"
        private const val XIAODOU_VERSION_CODE = "16000040"
        private const val XIAODOU_DEFAULT_BOT_ID = "7234781073513644036"
        private const val XIAODOU_UA = "com.larus.doubaom/16000040 (Linux; U; Android 14; zh_CN)"
        private const val CUE_UA =
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    }
}

/**
 * 隔离登录面:创建参数 profileId/accountId/channel/loginUrl/allowedHosts。
 * fail-closed:不支持 MULTI_PROFILE、绑定不符、登录域不在白名单
 * 一律只显示拒绝文案、零加载,绝不回退默认 profile。
 * 弹窗(window.open)子 WebView 同 profile 同白名单;下载拒绝;
 * SSL 错误取消;导航仅 https 且主机为白名单精确或其子域。
 */
private class AccountLoginView(
    private val context: Context,
    args: Map<*, *>?,
) : PlatformView {
    private val container = FrameLayout(context)
    private var webView: WebView? = null
    private val children = mutableListOf<WebView>()

    init {
        val profileId = args?.get("profileId") as? String
        val accountId = args?.get("accountId") as? String
        val channel = args?.get("channel") as? String
        val loginUrl = args?.get("loginUrl") as? String
        @Suppress("UNCHECKED_CAST")
        val allowedHosts = (args?.get("allowedHosts") as? List<String>)
            ?.map { it.lowercase().trim() }?.filter { it.isNotEmpty() }?.distinct() ?: emptyList()
        val supported = WebViewFeature.isFeatureSupported(WebViewFeature.MULTI_PROFILE)
        val boundRaw = if (profileId == null) null else
            context.getSharedPreferences("account_profile_bindings", Context.MODE_PRIVATE)
                .getString(profileId, null)
        val parts = boundRaw?.split("\u0000")
        val bindingOk = parts != null && parts.size == 3 && parts[0] == accountId &&
            parts[1] == channel && channel != "gemini"
        // 认证域与 cookie 域分开:allowedHosts 须恰为本渠道认证域集合
        // (custom 恰为绑定域),Dart 传 evil.com 之类一律拒绝。
        val expectedAuthHosts = mapOf(
            "muse" to setOf("muse.ai"),
            "hark" to setOf("app.hark.com", "hark.com"),
            "cue" to setOf("cue.im", "manus.im", "api.manus.im"),
            "xiaodou" to setOf("www.doubao.com", "doubao.com"),
            "dot" to setOf("chatgpt.com", "auth.openai.com"),
            "instinct" to setOf("app.instinct.com"),
            "grok" to setOf("x.com", "twitter.com"),
        )
        val boundDomains = parts?.getOrNull(2)?.split(",")?.filter { it.isNotEmpty() }?.toSet() ?: emptySet()
        val authHostsOk = if (channel == "custom") {
            allowedHosts.toSet() == boundDomains && boundDomains.size == 1
        } else {
            allowedHosts.toSet() == expectedAuthHosts[channel]
        }
        val loginUri = try { URI(loginUrl ?: "") } catch (e: Exception) { null }
        val loginHost = loginUri?.host?.lowercase()
        val urlOk = loginUri != null && loginUri.scheme == "https" && loginUri.userInfo == null &&
            (loginUri.port == -1 || loginUri.port == 443) && loginHost != null &&
            allowedHosts.any { loginHost == it || loginHost.endsWith(".$it") }
        if (!supported || profileId == null || !bindingOk || !authHostsOk || !urlOk || allowedHosts.isEmpty()) {
            container.addView(TextView(context).apply {
                text = "隔离登录不可用:设备不支持多 profile、账号绑定不符或登录域不在白名单。已拒绝加载,不会使用共享 profile。"
                setPadding(48, 48, 48, 48)
            })
        } else {
            val wv = makeWebView(profileId!!, allowedHosts)
            webView = wv
            container.addView(wv, FrameLayout.LayoutParams(-1, -1))
            wv.loadUrl(loginUrl!!)
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun makeWebView(profileId: String, allowedHosts: List<String>): WebView {
        val wv = WebView(context)
        // 必须在任何加载前绑定 profile,否则落默认 profile 串号。
        WebViewCompat.setProfile(wv, profileId)
        wv.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            allowFileAccess = false
            allowContentAccess = false
            mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            setSupportMultipleWindows(true)
            javaScriptCanOpenWindowsAutomatically = false
            safeBrowsingEnabled = true
        }
        CookieManager.getInstance().setAcceptThirdPartyCookies(wv, true)
        wv.setDownloadListener { _, _, _, _, _ -> /* 下载一律拒绝 */ }
        wv.webViewClient = object : WebViewClient() {
            private fun allowed(url: String?): Boolean {
                val uri = try { URI(url ?: "") } catch (e: Exception) { return false }
                val host = uri.host?.lowercase() ?: return false
                return uri.scheme == "https" && uri.userInfo == null &&
                    (uri.port == -1 || uri.port == 443) &&
                    allowedHosts.any { host == it || host.endsWith(".$it") }
            }
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean =
                !allowed(request.url.toString())
            override fun onPageStarted(view: WebView, url: String, favicon: Bitmap?) {
                if (!allowed(url)) view.stopLoading()
            }
            override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {
                handler.cancel()
            }
        }
        wv.webChromeClient = object : WebChromeClient() {
            override fun onCreateWindow(
                view: WebView, isDialog: Boolean, isUserGesture: Boolean, resultMsg: Message,
            ): Boolean {
                if (!isUserGesture) return false
                // 弹窗同 profile:子 WebView 绑同一 profileId,同白名单。
                val child = makeWebView(profileId, allowedHosts)
                children.add(child)
                container.addView(child, FrameLayout.LayoutParams(-1, -1))
                val transport = resultMsg.obj as WebView.WebViewTransport
                transport.webView = child
                resultMsg.sendToTarget()
                return true
            }
            override fun onCloseWindow(window: WebView) {
                // 弹窗关闭返回主视图:移除子 WebView 并把焦点还给父页。
                container.removeView(window)
                children.remove(window)
                window.destroy()
                webView?.let { it.visibility = View.VISIBLE; it.requestFocus() }
            }
        }
        return wv
    }

    override fun getView(): View = container

    override fun dispose() {
        for (c in children) { container.removeView(c); c.destroy() }
        children.clear()
        webView?.let { container.removeView(it); it.destroy() }
        webView = null
    }
}
