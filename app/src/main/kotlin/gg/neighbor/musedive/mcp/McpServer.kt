// Copyright 2026 notef; HXZ fork additions
// SPDX-License-Identifier: Apache-2.0

package gg.neighbor.musedive.mcp

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Handler
import android.os.Looper
import gg.neighbor.musedive.core.command.PhoneDispatcher
import gg.neighbor.musedive.core.link.GadgetTools
import java.io.BufferedInputStream
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.concurrent.Executors
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * In-house transport replacing Muse gadget pairing: a minimal MCP Streamable HTTP server
 * (JSON-RPC over POST /mcp, JSON responses, no SSE) bound on [PORT] for Tailscale reach.
 * Bearer-token auth on every request. Tools map 1:1 onto the existing phone.* dispatcher,
 * so accessibility behaviour, owner pause/blocked-apps policy and the payment cutoff are
 * inherited unchanged. Extra tools: dive_shell (su), dive_clipboard_get/set.
 */
class McpServer(
    private val context: Context,
    private val dispatcher: PhoneDispatcher,
    private val token: () -> String,
) {
    @Volatile private var socket: ServerSocket? = null
    private val pool = Executors.newCachedThreadPool { r -> Thread(r, "mcp").apply { isDaemon = true } }

    val running: Boolean get() = socket?.isClosed == false

    fun start() {
        if (running) return
        val server = ServerSocket(PORT)
        socket = server
        pool.execute {
            while (!server.isClosed) {
                val client = runCatching { server.accept() }.getOrNull() ?: break
                pool.execute { runCatching { handle(client) } }
            }
        }
    }

    fun stop() {
        runCatching { socket?.close() }
        socket = null
    }

    private fun handle(client: Socket) {
        client.use { sock ->
            sock.soTimeout = 180_000
            val input = BufferedInputStream(sock.getInputStream())
            val head = readHead(input) ?: return
            val lines = head.split("\r\n")
            val requestLine = lines.firstOrNull().orEmpty()
            val headers = lines.drop(1).mapNotNull {
                val i = it.indexOf(':')
                if (i <= 0) null else it.substring(0, i).trim().lowercase() to it.substring(i + 1).trim()
            }.toMap()
            val length = headers["content-length"]?.toIntOrNull() ?: 0
            val body = if (length > 0) input.readNBytes(length) else ByteArray(0)
            val out = sock.getOutputStream()
            fun reply(code: Int, payload: String?) {
                val bytes = payload?.encodeToByteArray() ?: ByteArray(0)
                val status = when (code) { 200 -> "OK"; 202 -> "Accepted"; 401 -> "Unauthorized"; 404 -> "Not Found"; else -> "Error" }
                out.write("HTTP/1.1 $code $status\r\nContent-Type: application/json\r\nContent-Length: ${bytes.size}\r\nConnection: close\r\n\r\n".encodeToByteArray())
                out.write(bytes)
                out.flush()
            }
            if (!requestLine.startsWith("POST /mcp")) return reply(404, """{"error":"POST /mcp only"}""")
            val presented = headers["authorization"]?.removePrefix("Bearer ")?.trim() ?: headers["x-api-key"]
            if (presented == null || !MessageDigest.isEqual(presented.encodeToByteArray(), token().encodeToByteArray())) {
                return reply(401, """{"error":"unauthorized"}""")
            }
            val message = runCatching { Json.parseToJsonElement(body.decodeToString()).jsonObject }.getOrNull()
                ?: return reply(400, """{"error":"invalid json"}""")
            val method = message["method"]?.jsonPrimitive?.content.orEmpty()
            val id = message["id"]
            if (id == null) return reply(202, null) // notification
            val params = message["params"] as? JsonObject ?: JsonObject(emptyMap())
            val result: JsonElement = when (method) {
                "initialize" -> buildJsonObject {
                    put("protocolVersion", JsonPrimitive(params["protocolVersion"]?.jsonPrimitive?.content ?: "2025-06-18"))
                    put("capabilities", buildJsonObject { put("tools", buildJsonObject {}) })
                    put("serverInfo", buildJsonObject {
                        put("name", JsonPrimitive("musedive-hxz"))
                        put("version", JsonPrimitive("0.1.3-hxz1"))
                    })
                }
                "ping" -> JsonObject(emptyMap())
                "tools/list" -> buildJsonObject { put("tools", toolList()) }
                "tools/call" -> callTool(params)
                else -> return reply(200, errorBody(id, -32601, "method not found: $method"))
            }
            reply(200, buildJsonObject {
                put("jsonrpc", JsonPrimitive("2.0"))
                put("id", id)
                put("result", result)
            }.toString())
        }
    }

    private fun readHead(input: BufferedInputStream): String? {
        val buf = StringBuilder()
        var matched = 0
        while (buf.length < 65_536) {
            val b = input.read()
            if (b < 0) return null
            buf.append(b.toChar())
            matched = when {
                b == '\r'.code && (matched == 0 || matched == 2) -> matched + 1
                b == '\n'.code && (matched == 1 || matched == 3) -> matched + 1
                else -> 0
            }
            if (matched == 4) return buf.toString()
        }
        return null
    }

    private fun errorBody(id: JsonElement, code: Int, text: String): String = buildJsonObject {
        put("jsonrpc", JsonPrimitive("2.0"))
        put("id", id)
        put("error", buildJsonObject {
            put("code", JsonPrimitive(code))
            put("message", JsonPrimitive(text))
        })
    }.toString()

    /** phone.screen -> phone_screen (MCP tool names disallow dots in strict clients). */
    private fun toolName(command: String) = command.replace('.', '_')
    private fun commandName(tool: String) = GadgetTools.names.firstOrNull { toolName(it) == tool }

    private fun toolList(): JsonArray = buildJsonArray {
        for ((command, spec) in GadgetTools.commands) {
            if (command == "device.guide") continue
            val obj = spec.jsonObject
            add(buildJsonObject {
                put("name", JsonPrimitive(toolName(command)))
                put("description", obj["description"] ?: JsonPrimitive(command))
                put("inputSchema", schema(obj))
            })
        }
        add(extraTool("dive_shell", "Run a shell command as root (su -c) on the phone. Returns exit code and combined output (capped).",
            mapOf("command" to "string"), listOf("command")))
        add(extraTool("dive_clipboard_set", "Set the phone clipboard text.", mapOf("text" to "string"), listOf("text")))
        add(extraTool("dive_clipboard_get", "Read the phone clipboard text (Android may return empty while the app is backgrounded).",
            emptyMap(), emptyList()))
    }

    private fun schema(spec: JsonObject): JsonObject {
        val required = (spec["required"] as? JsonObject).orEmpty()
        val optional = (spec["optional"] as? JsonObject).orEmpty()
        return buildJsonObject {
            put("type", JsonPrimitive("object"))
            put("properties", buildJsonObject {
                for ((name, p) in required + optional) {
                    val po = p.jsonObject
                    put(name, buildJsonObject {
                        put("type", po["type"] ?: JsonPrimitive("string"))
                        po["description"]?.let { put("description", it) }
                    })
                }
            })
            if (required.isNotEmpty()) put("required", buildJsonArray { required.keys.forEach { add(JsonPrimitive(it)) } })
        }
    }

    private fun extraTool(name: String, description: String, props: Map<String, String>, required: List<String>): JsonObject =
        buildJsonObject {
            put("name", JsonPrimitive(name))
            put("description", JsonPrimitive(description))
            put("inputSchema", buildJsonObject {
                put("type", JsonPrimitive("object"))
                put("properties", buildJsonObject {
                    props.forEach { (k, v) -> put(k, buildJsonObject { put("type", JsonPrimitive(v)) }) }
                })
                if (required.isNotEmpty()) put("required", buildJsonArray { required.forEach { add(JsonPrimitive(it)) } })
            })
        }

    private fun callTool(params: JsonObject): JsonObject {
        val name = params["name"]?.jsonPrimitive?.content.orEmpty()
        val args = params["arguments"] as? JsonObject ?: JsonObject(emptyMap())
        val result: JsonObject = when (name) {
            "dive_shell" -> shell(args["command"]?.jsonPrimitive?.content.orEmpty())
            "dive_clipboard_set" -> clipboardSet(args["text"]?.jsonPrimitive?.content.orEmpty())
            "dive_clipboard_get" -> clipboardGet()
            else -> {
                val command = commandName(name)
                    ?: return toolError("unknown tool: $name")
                runBlocking { dispatcher.handle(command, args) }
            }
        }
        return contentOf(result)
    }

    /** Dispatcher result {ok,payload|error} -> MCP content; inline JPEG becomes an image block. */
    private fun contentOf(result: JsonObject): JsonObject {
        val ok = result["ok"]?.jsonPrimitive?.content == "true"
        val payload = result["payload"] as? JsonObject
        val image = payload?.get("data_base64")?.jsonPrimitive?.content
        val text = if (payload != null && image != null) {
            JsonObject(result + ("payload" to JsonObject(payload - "data_base64"))).toString()
        } else {
            result.toString()
        }
        return buildJsonObject {
            put("content", buildJsonArray {
                add(buildJsonObject {
                    put("type", JsonPrimitive("text"))
                    put("text", JsonPrimitive(text))
                })
                if (image != null) add(buildJsonObject {
                    put("type", JsonPrimitive("image"))
                    put("data", JsonPrimitive(image))
                    put("mimeType", JsonPrimitive("image/jpeg"))
                })
            })
            put("isError", JsonPrimitive(!ok))
        }
    }

    private fun toolError(text: String): JsonObject = buildJsonObject {
        put("content", buildJsonArray {
            add(buildJsonObject {
                put("type", JsonPrimitive("text"))
                put("text", JsonPrimitive(text))
            })
        })
        put("isError", JsonPrimitive(true))
    }

    private fun shell(command: String): JsonObject {
        if (command.isBlank()) return err("command required")
        return runCatching {
            val proc = ProcessBuilder("su", "-c", command).redirectErrorStream(true).start()
            val output = proc.inputStream.readBytes()
            val finished = proc.waitFor(60, java.util.concurrent.TimeUnit.SECONDS)
            if (!finished) proc.destroyForcibly()
            buildJsonObject {
                put("ok", JsonPrimitive(finished && proc.exitValue() == 0))
                put("payload", buildJsonObject {
                    put("exit_code", JsonPrimitive(if (finished) proc.exitValue() else -1))
                    put("output", JsonPrimitive(output.decodeToString().take(32_768)))
                })
            }
        }.getOrElse { err("shell failed: ${it.message}") }
    }

    private fun clipboardSet(text: String): JsonObject {
        val done = java.util.concurrent.CountDownLatch(1)
        Handler(Looper.getMainLooper()).post {
            runCatching {
                val cm = context.getSystemService(ClipboardManager::class.java)
                cm.setPrimaryClip(ClipData.newPlainText("musedive", text))
            }
            done.countDown()
        }
        done.await(5, java.util.concurrent.TimeUnit.SECONDS)
        return buildJsonObject {
            put("ok", JsonPrimitive(true))
            put("payload", buildJsonObject { put("set", JsonPrimitive(true)) })
        }
    }

    private fun clipboardGet(): JsonObject {
        var text = ""
        val done = java.util.concurrent.CountDownLatch(1)
        Handler(Looper.getMainLooper()).post {
            text = runCatching {
                val cm = context.getSystemService(ClipboardManager::class.java)
                cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty()
            }.getOrDefault("")
            done.countDown()
        }
        done.await(5, java.util.concurrent.TimeUnit.SECONDS)
        return buildJsonObject {
            put("ok", JsonPrimitive(true))
            put("payload", buildJsonObject { put("text", JsonPrimitive(text)) })
        }
    }

    private fun err(message: String): JsonObject = buildJsonObject {
        put("ok", JsonPrimitive(false))
        put("error", JsonPrimitive(message))
    }

    companion object {
        const val PORT = 8765
    }
}

private fun JsonObject?.orEmpty(): JsonObject = this ?: JsonObject(emptyMap())
