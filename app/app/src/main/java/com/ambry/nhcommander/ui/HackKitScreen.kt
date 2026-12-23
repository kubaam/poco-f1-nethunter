package com.ambry.nhcommander.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.FilterChip
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.ScrollableTabRow
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ambry.nhcommander.domain.HackKitCatalog
import com.ambry.nhcommander.model.HackKitPhase
import com.ambry.nhcommander.model.HackKitRun
import com.ambry.nhcommander.model.HackKitState
import com.ambry.nhcommander.model.HackKitTool
import com.ambry.nhcommander.ui.theme.NhAmber
import com.ambry.nhcommander.ui.theme.NhBlue
import com.ambry.nhcommander.ui.theme.NhGreen
import com.ambry.nhcommander.ui.theme.NhRed

@Composable
internal fun HackKitTab(
    kit: HackKitState,
    busy: Boolean,
    preview: Boolean,
    onSelectCategory: (String) -> Unit,
    onSelectTool: (String) -> Unit,
    onRun: (List<HackKitTool>) -> Unit,
) {
    val tools = remember(kit.category) { HackKitCatalog.inCategory(kit.category) }
    val index = tools.indexOfFirst { it.id == kit.toolId }.coerceAtLeast(0)
    val tool = tools[index]

    // Downloads can take minutes; a sleeping phone would pause them.
    val view = LocalView.current
    DisposableEffect(kit.running) {
        view.keepScreenOn = kit.running
        onDispose { view.keepScreenOn = false }
    }

    Column(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(
            Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            HackKitCatalog.categories.forEach { category ->
                val inCategory = HackKitCatalog.inCategory(category)
                FilterChip(
                    selected = category == kit.category,
                    onClick = { onSelectCategory(category) },
                    label = { Text("$category ${inCategory.count { it.id in kit.passed }}/${inCategory.size}", fontSize = 12.sp) },
                    modifier = Modifier.testTag("kit_category_$category"),
                )
            }
        }
        ScrollableTabRow(selectedTabIndex = index, edgePadding = 0.dp) {
            tools.forEachIndexed { i, item ->
                Tab(
                    selected = i == index,
                    onClick = { onSelectTool(item.id) },
                    modifier = Modifier.testTag("kit_tab_${item.id}"),
                    text = { Text(if (item.id in kit.passed) "✓ ${item.name}" else item.name, fontSize = 13.sp, maxLines = 1) },
                )
            }
        }
        key(tool.id) {
            Column(
                Modifier.weight(1f).fillMaxWidth().verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                ToolCard(tool, kit.runs[tool.id], tool.id in kit.passed, busy, preview) { onRun(listOf(tool)) }
                StarterFilesCard(tool)
                HelpCard(tool)
                val left = tools.filter { it.id !in kit.passed }
                if (left.isNotEmpty()) {
                    OutlinedButton(
                        onClick = { onRun(left) },
                        enabled = !busy,
                        modifier = Modifier.fillMaxWidth().testTag("btn_kit_run_category"),
                    ) { Text("Set up all ${left.size} remaining in ${tool.category} (about ${left.sumOf { it.storageMb }} MB)") }
                }
            }
        }
    }
}

@Composable
private fun ToolCard(tool: HackKitTool, run: HackKitRun?, passed: Boolean, busy: Boolean, preview: Boolean, onRun: () -> Unit) {
    val cs = MaterialTheme.colorScheme
    ElevatedCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(Modifier.fillMaxWidth(), Arrangement.SpaceBetween, Alignment.CenterVertically) {
                Text(tool.name, fontWeight = FontWeight.Bold, fontSize = 18.sp, modifier = Modifier.weight(1f))
                StatusChip(if (tool.runsOnPhone) "Runs on this phone" else "Needs a server", if (tool.runsOnPhone) NhGreen else NhAmber)
            }
            Text(tool.summary, fontSize = 14.sp)
            Text("What you will see: ${tool.shows}", fontSize = 13.sp, color = cs.onSurfaceVariant)
            Button(onClick = onRun, enabled = !busy, modifier = Modifier.fillMaxWidth().testTag("btn_kit_run")) {
                Text(
                    when {
                        preview -> "Show what it would do"
                        passed -> "Run it again"
                        else -> "Do it for me"
                    },
                    fontWeight = FontWeight.Bold,
                )
            }
            if (!passed && !preview) {
                Text("Installs and tries it with practice data. Needs about ${tool.storageMb} MB of storage.", fontSize = 12.sp, color = cs.onSurfaceVariant)
            }
            if (run != null) RunResult(run)
            if (passed) Text("Your next step: ${tool.next}", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
        }
    }
}

@Composable
private fun RunResult(run: HackKitRun) {
    val (label, color) = when (run.phase) {
        HackKitPhase.WAITING -> "Waiting for its turn…" to NhBlue
        HackKitPhase.RUNNING -> "Working…" to NhBlue
        HackKitPhase.PASSED -> "It works" to NhGreen
        HackKitPhase.FAILED -> "Did not finish. Check the internet connection and tap again." to NhRed
        HackKitPhase.PREVIEW -> "Preview" to NhAmber
    }
    Text(label, color = color, fontWeight = FontWeight.Bold, fontSize = 14.sp, modifier = Modifier.testTag("kit_result"))
    if (run.phase == HackKitPhase.RUNNING) LinearProgressIndicator(Modifier.fillMaxWidth())
    if (run.lines.isNotEmpty()) CodeBox(run.lines.takeLast(40).joinToString("\n").trim())
}

@Composable
private fun StarterFilesCard(tool: HackKitTool) {
    if (tool.fileNames.isEmpty()) return
    val files = remember(tool.id) { HackKitCatalog.starterFiles(tool) }
    val clipboard = LocalClipboardManager.current
    var open by remember { mutableStateOf<String?>(null) }
    ElevatedCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("Ready-made files", fontWeight = FontWeight.Bold, fontSize = 15.sp)
            Text("In Kali: ${HackKitCatalog.ROOT}/${tool.id}", fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            files.forEach { file ->
                Row(Modifier.fillMaxWidth(), Arrangement.SpaceBetween, Alignment.CenterVertically) {
                    TextButton(onClick = { open = if (open == file.name) null else file.name }, modifier = Modifier.weight(1f, fill = false)) {
                        Text("${if (open == file.name) "▾" else "▸"} ${file.name}")
                    }
                    TextButton(onClick = { clipboard.setText(AnnotatedString(file.content)) }) { Text("Copy") }
                }
                if (open == file.name) CodeBox(file.content)
            }
        }
    }
}

@Composable
private fun HelpCard(tool: HackKitTool) {
    val clipboard = LocalClipboardManager.current
    val uriHandler = LocalUriHandler.current
    ElevatedCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Make it fit your project", fontWeight = FontWeight.Bold, fontSize = 15.sp)
            Text(tool.task, fontSize = 13.sp)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { clipboard.setText(AnnotatedString(tool.prompt)) }) { Text("Copy AI prompt") }
                OutlinedButton(onClick = { uriHandler.openUri(tool.url) }) { Text("Official page") }
            }
        }
    }
}

@Composable
private fun CodeBox(text: String) {
    val cs = MaterialTheme.colorScheme
    SelectionContainer {
        Text(
            text,
            fontFamily = FontFamily.Monospace,
            fontSize = 11.sp,
            color = cs.onSurfaceVariant,
            modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(8.dp)).background(cs.surfaceVariant).padding(8.dp),
        )
    }
}
