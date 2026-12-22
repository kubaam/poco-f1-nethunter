package com.ambry.nhcommander

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.compose.runtime.LaunchedEffect
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import com.ambry.nhcommander.data.StudioDatabaseHelper
import com.ambry.nhcommander.ui.WorkbenchApp
import com.ambry.nhcommander.ui.WorkbenchViewModel
import com.ambry.nhcommander.ui.theme.NHTheme
import com.topjohnwu.superuser.Shell

class MainActivity : ComponentActivity() {

    companion object {
        init {
            Shell.enableVerboseLogging = false
            Shell.setDefaultBuilder(
                Shell.Builder.create()
                    .setFlags(Shell.FLAG_MOUNT_MASTER)
                    .setTimeout(20),
            )
        }
    }

    private val viewModel: WorkbenchViewModel by viewModels {
        object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T {
                // Production instance backed by SQLite WAL storage and live LibsuExecutor
                val store = StudioDatabaseHelper(applicationContext)
                return WorkbenchViewModel(
                    inventoryStore = store,
                    initialDryRun = false,
                ) as T
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            NHTheme {
                LaunchedEffect(Unit) { viewModel.refreshAll() }
                WorkbenchApp(viewModel)
            }
        }
    }
}
