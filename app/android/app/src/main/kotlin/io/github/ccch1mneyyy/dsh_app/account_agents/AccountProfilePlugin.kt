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

    companion object {
        const val CHANNEL = "dsh/account_profiles"
        const val LOGIN_VIEW_TYPE = "dsh/account_login_webview"
        private const val COOKIE_KEY_ALIAS = "account_agents_cookie_key_v1"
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
