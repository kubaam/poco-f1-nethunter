package com.ambry.nhcommander.data

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import com.ambry.nhcommander.model.DiffStatus
import com.ambry.nhcommander.model.NormalizedAsset
import com.ambry.nhcommander.model.ScopeNote
import java.security.MessageDigest
import java.util.UUID

interface InventoryStore {
    fun upsertObservations(
        transport: String,
        observations: List<ObservedAssetInput>,
        authorizationNoteId: String?,
        nowUtc: String,
        markMissing: Boolean = true,
    ): Pair<List<NormalizedAsset>, Map<String, Int>>

    fun listAssets(diffFirstOnly: Boolean): List<NormalizedAsset>
    fun createScopeNote(operatorName: String, engagementLabel: String, authorizedTargets: String, nowUtc: String): ScopeNote
    fun listScopeNotes(): List<ScopeNote>
}

data class ObservedAssetInput(
    val identifier: String,
    val securityPosture: String,
    val stableFingerprintFields: String,
    val metadataSummary: String,
)

/**
 * Pure Kotlin deterministic diff-first inventory store for JVM unit tests and fallback mode.
 */
class InMemoryInventoryStore : InventoryStore {
    private val assets = linkedMapOf<String, Pair<NormalizedAsset, String>>() // assetId -> (asset, stableFp)
    private val scopes = mutableListOf<ScopeNote>()

    override fun upsertObservations(
        transport: String,
        observations: List<ObservedAssetInput>,
        authorizationNoteId: String?,
        nowUtc: String,
        markMissing: Boolean,
    ): Pair<List<NormalizedAsset>, Map<String, Int>> {
        val counts = mutableMapOf("new" to 0, "unchanged" to 0, "drifted" to 0, "missing" to 0)
        val seenIds = mutableSetOf<String>()
        val updated = mutableListOf<NormalizedAsset>()

        for (obs in observations) {
            val assetId = sha256Short("$transport:${obs.identifier.lowercase()}")
            seenIds += assetId
            val evidenceHash = sha256Hex("$transport|${obs.identifier}|${obs.securityPosture}|${obs.metadataSummary}")
            val fp = sha256Hex("${obs.securityPosture}|${obs.stableFingerprintFields}")
            val prev = assets[assetId]
            val (firstSeen, diffStatus) = if (prev == null) {
                nowUtc to DiffStatus.NEW
            } else {
                val prevAsset = prev.first
                val changed = prevAsset.diffStatus == DiffStatus.MISSING || prev.second != fp
                prevAsset.firstSeenUtc to (if (changed) DiffStatus.DRIFTED else DiffStatus.UNCHANGED)
            }
            counts[diffStatus.label] = (counts[diffStatus.label] ?: 0) + 1
            val asset = NormalizedAsset(
                assetId = assetId,
                authorizationNoteId = authorizationNoteId,
                transport = transport,
                identifier = obs.identifier,
                firstSeenUtc = firstSeen,
                lastSeenUtc = nowUtc,
                securityPosture = obs.securityPosture,
                diffStatus = diffStatus,
                evidenceSha256 = evidenceHash,
                metadataSummary = obs.metadataSummary,
            )
            assets[assetId] = asset to fp
            updated += asset
        }

        if (markMissing) {
            assets.keys.toList().forEach { id ->
                val pair = assets[id] ?: return@forEach
                if (pair.first.transport == transport && id !in seenIds && pair.first.diffStatus != DiffStatus.MISSING) {
                    assets[id] = pair.first.copy(diffStatus = DiffStatus.MISSING) to pair.second
                    counts["missing"] = (counts["missing"] ?: 0) + 1
                }
            }
        }
        return updated to counts
    }

    override fun listAssets(diffFirstOnly: Boolean): List<NormalizedAsset> {
        val all = assets.values.map { it.first }.reversed()
        return if (diffFirstOnly) {
            all.filter { it.diffStatus == DiffStatus.NEW || it.diffStatus == DiffStatus.DRIFTED }
        } else {
            all
        }
    }

    override fun createScopeNote(
        operatorName: String,
        engagementLabel: String,
        authorizedTargets: String,
        nowUtc: String,
    ): ScopeNote {
        val note = ScopeNote(
            noteId = "scope-${UUID.randomUUID().toString().take(8)}",
            operatorName = operatorName.trim(),
            engagementLabel = engagementLabel.trim(),
            authorizedTargets = authorizedTargets.trim(),
            createdUtc = nowUtc,
        )
        scopes.add(0, note)
        return note
    }

    override fun listScopeNotes(): List<ScopeNote> = scopes.toList()
}

/**
 * Android SQLite WAL repository providing persistent diff-first baseline tracking and scope notes.
 */
class StudioDatabaseHelper(context: Context) :
    SQLiteOpenHelper(context, "nhcommander_studio.db", null, 1),
    InventoryStore {

    init {
        setWriteAheadLoggingEnabled(true)
    }

    override fun onConfigure(db: SQLiteDatabase) {
        super.onConfigure(db)
        db.setForeignKeyConstraintsEnabled(true)
    }

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS scope_notes (
                note_id TEXT PRIMARY KEY,
                operator_name TEXT NOT NULL,
                engagement_label TEXT NOT NULL,
                authorized_targets TEXT NOT NULL,
                created_utc TEXT NOT NULL
            );
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS assets (
                asset_id TEXT PRIMARY KEY,
                authorization_note_id TEXT,
                transport TEXT NOT NULL,
                identifier TEXT NOT NULL,
                first_seen_utc TEXT NOT NULL,
                last_seen_utc TEXT NOT NULL,
                security_posture TEXT NOT NULL,
                diff_status TEXT NOT NULL,
                evidence_sha256 TEXT NOT NULL,
                metadata_summary TEXT NOT NULL,
                posture_fingerprint TEXT NOT NULL,
                FOREIGN KEY (authorization_note_id) REFERENCES scope_notes(note_id) ON DELETE SET NULL
            );
            """.trimIndent()
        )
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) = Unit

    @Synchronized
    override fun upsertObservations(
        transport: String,
        observations: List<ObservedAssetInput>,
        authorizationNoteId: String?,
        nowUtc: String,
        markMissing: Boolean,
    ): Pair<List<NormalizedAsset>, Map<String, Int>> {
        val db = writableDatabase
        val counts = mutableMapOf("new" to 0, "unchanged" to 0, "drifted" to 0, "missing" to 0)
        val seenIds = mutableSetOf<String>()
        val result = mutableListOf<NormalizedAsset>()

        db.beginTransaction()
        try {
            val prevMap = mutableMapOf<String, Triple<String, String, String>>() // id -> (firstSeen, diffStatus, fp)
            db.rawQuery(
                "SELECT asset_id, first_seen_utc, diff_status, posture_fingerprint FROM assets WHERE transport = ?",
                arrayOf(transport),
            ).use { c ->
                while (c.moveToNext()) {
                    prevMap[c.getString(0)] = Triple(c.getString(1), c.getString(2), c.getString(3))
                }
            }

            for (obs in observations) {
                val assetId = sha256Short("$transport:${obs.identifier.lowercase()}")
                seenIds += assetId
                val evidenceSha = sha256Hex("$transport|${obs.identifier}|${obs.securityPosture}|${obs.metadataSummary}")
                val fp = sha256Hex("${obs.securityPosture}|${obs.stableFingerprintFields}")
                val prev = prevMap[assetId]
                val (firstSeen, diffStatus) = if (prev == null) {
                    nowUtc to DiffStatus.NEW
                } else {
                    val changed = prev.second == DiffStatus.MISSING.label || prev.third != fp
                    prev.first to (if (changed) DiffStatus.DRIFTED else DiffStatus.UNCHANGED)
                }
                counts[diffStatus.label] = (counts[diffStatus.label] ?: 0) + 1

                val cv = ContentValues().apply {
                    put("asset_id", assetId)
                    if (authorizationNoteId != null) put("authorization_note_id", authorizationNoteId) else putNull("authorization_note_id")
                    put("transport", transport)
                    put("identifier", obs.identifier)
                    put("first_seen_utc", firstSeen)
                    put("last_seen_utc", nowUtc)
                    put("security_posture", obs.securityPosture)
                    put("diff_status", diffStatus.label)
                    put("evidence_sha256", evidenceSha)
                    put("metadata_summary", obs.metadataSummary)
                    put("posture_fingerprint", fp)
                }
                db.insertWithOnConflict("assets", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
                result += NormalizedAsset(
                    assetId = assetId,
                    authorizationNoteId = authorizationNoteId,
                    transport = transport,
                    identifier = obs.identifier,
                    firstSeenUtc = firstSeen,
                    lastSeenUtc = nowUtc,
                    securityPosture = obs.securityPosture,
                    diffStatus = diffStatus,
                    evidenceSha256 = evidenceSha,
                    metadataSummary = obs.metadataSummary,
                )
            }

            if (markMissing) {
                prevMap.forEach { (prevId, triple) ->
                    if (prevId !in seenIds && triple.second != DiffStatus.MISSING.label) {
                        val upd = ContentValues().apply { put("diff_status", DiffStatus.MISSING.label) }
                        db.update("assets", upd, "asset_id = ?", arrayOf(prevId))
                        counts["missing"] = (counts["missing"] ?: 0) + 1
                    }
                }
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
        return result to counts
    }

    @Synchronized
    override fun listAssets(diffFirstOnly: Boolean): List<NormalizedAsset> {
        val db = readableDatabase
        val sql = if (diffFirstOnly) {
            "SELECT asset_id, authorization_note_id, transport, identifier, first_seen_utc, last_seen_utc, security_posture, diff_status, evidence_sha256, metadata_summary FROM assets WHERE diff_status IN ('new', 'drifted') ORDER BY last_seen_utc DESC LIMIT 200"
        } else {
            "SELECT asset_id, authorization_note_id, transport, identifier, first_seen_utc, last_seen_utc, security_posture, diff_status, evidence_sha256, metadata_summary FROM assets ORDER BY last_seen_utc DESC LIMIT 200"
        }
        val out = mutableListOf<NormalizedAsset>()
        db.rawQuery(sql, null).use { c ->
            while (c.moveToNext()) {
                val ds = DiffStatus.entries.firstOrNull { it.label == c.getString(7) } ?: DiffStatus.NEW
                out += NormalizedAsset(
                    assetId = c.getString(0),
                    authorizationNoteId = if (c.isNull(1)) null else c.getString(1),
                    transport = c.getString(2),
                    identifier = c.getString(3),
                    firstSeenUtc = c.getString(4),
                    lastSeenUtc = c.getString(5),
                    securityPosture = c.getString(6),
                    diffStatus = ds,
                    evidenceSha256 = c.getString(8),
                    metadataSummary = c.getString(9),
                )
            }
        }
        return out
    }

    @Synchronized
    override fun createScopeNote(
        operatorName: String,
        engagementLabel: String,
        authorizedTargets: String,
        nowUtc: String,
    ): ScopeNote {
        val note = ScopeNote(
            noteId = "scope-${UUID.randomUUID().toString().take(8)}",
            operatorName = operatorName.trim(),
            engagementLabel = engagementLabel.trim(),
            authorizedTargets = authorizedTargets.trim(),
            createdUtc = nowUtc,
        )
        val cv = ContentValues().apply {
            put("note_id", note.noteId)
            put("operator_name", note.operatorName)
            put("engagement_label", note.engagementLabel)
            put("authorized_targets", note.authorizedTargets)
            put("created_utc", note.createdUtc)
        }
        writableDatabase.insertWithOnConflict("scope_notes", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
        return note
    }

    @Synchronized
    override fun listScopeNotes(): List<ScopeNote> {
        val out = mutableListOf<ScopeNote>()
        readableDatabase.rawQuery(
            "SELECT note_id, operator_name, engagement_label, authorized_targets, created_utc FROM scope_notes ORDER BY created_utc DESC LIMIT 30",
            null,
        ).use { c ->
            while (c.moveToNext()) {
                out += ScopeNote(
                    noteId = c.getString(0),
                    operatorName = c.getString(1),
                    engagementLabel = c.getString(2),
                    authorizedTargets = c.getString(3),
                    createdUtc = c.getString(4),
                )
            }
        }
        return out
    }
}

private fun sha256Hex(s: String): String =
    MessageDigest.getInstance("SHA-256").digest(s.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }

private fun sha256Short(s: String): String = sha256Hex(s).take(16)
