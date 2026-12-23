package com.ambry.nhcommander.domain

import com.ambry.nhcommander.model.HackKitFile
import com.ambry.nhcommander.model.HackKitTool
import org.json.JSONArray
import org.json.JSONObject
import java.util.Base64

/** Tools, starter files and one-tap commands bundled under src/main/resources/hackkit. */
object HackKitCatalog {
    const val ROOT = "/root/hackkit"
    const val RESULT_PREFIX = "HK_RESULT:"
    const val RESULT_OK = "HK_RESULT:OK"
    const val STATUS_COMMAND = "cd $ROOT 2>/dev/null && ls -d */.demo_ok 2>/dev/null || true"
    private val SCRIPTS = listOf("install.sh", "demo.sh")

    val tools: List<HackKitTool> by lazy {
        val array = JSONArray(resource("catalog.json"))
        List(array.length()) { parseTool(array.getJSONObject(it)) }
    }

    val categories: List<String> by lazy { tools.map { it.category }.distinct() }

    fun inCategory(category: String): List<HackKitTool> = tools.filter { it.category == category }

    fun installScript(tool: HackKitTool): String = resource("${tool.id}/install.sh")

    fun starterFiles(tool: HackKitTool): List<HackKitFile> =
        tool.fileNames.map { HackKitFile(it, resource("${tool.id}/$it")) }

    /** Copies the tool into the chroot and runs it. Edited starter files are kept as numbered backups. */
    fun buildRunCommand(tool: HackKitTool): String {
        val scripts = listOf(write("hk.sh", resource("hk.sh"), "mv")) +
            SCRIPTS.map { write("${tool.id}/$it", resource("${tool.id}/$it"), "mv") }
        val starters = starterFiles(tool).map { write("${tool.id}/${it.name}", it.content, "mv --backup=numbered") }
        return "mkdir -p $ROOT && cd $ROOT && " + (scripts + starters).joinToString(" && ") +
            " && HK_ID=${CommandSanitizer.shq(tool.id)} bash hk.sh || echo '${RESULT_PREFIX}FAIL'"
    }

    /** Names of tools whose demo has already passed on this phone. */
    fun parseStatus(lines: List<String>): Set<String> =
        lines.mapNotNull { line -> line.trim().takeIf { it.endsWith("/.demo_ok") }?.substringBefore('/') }.toSet()

    private fun write(path: String, content: String, move: String): String {
        val target = CommandSanitizer.shq(path)
        val fresh = CommandSanitizer.shq("$path.new")
        val encoded = Base64.getEncoder().encodeToString(content.toByteArray(Charsets.UTF_8))
        return "mkdir -p \"\$(dirname $target)\" && echo $encoded | base64 -d > $fresh && " +
            "{ if cmp -s $fresh $target; then rm $fresh; else $move $fresh $target; fi; }"
    }

    private fun parseTool(o: JSONObject): HackKitTool {
        val files = o.getJSONArray("files")
        return HackKitTool(
            id = o.getString("id"),
            name = o.getString("name"),
            category = o.getString("category"),
            url = o.getString("url"),
            summary = o.getString("summary"),
            task = o.getString("task"),
            shows = o.getString("shows"),
            next = o.getString("next"),
            runsOnPhone = o.getBoolean("runsOnPhone"),
            storageMb = o.getInt("storageMb"),
            fileNames = List(files.length()) { files.getString(it) },
        )
    }

    private fun resource(path: String): String =
        checkNotNull(HackKitCatalog::class.java.getResourceAsStream("/hackkit/$path")) { "Missing Hack Kit file: $path" }
            .bufferedReader(Charsets.UTF_8).use { it.readText() }
}
