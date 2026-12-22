package com.ambry.nhcommander

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.LaunchedEffect
import androidx.lifecycle.viewmodel.compose.viewModel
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

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            NHTheme {
                val vm: WorkbenchViewModel = viewModel()
                LaunchedEffect(Unit) { vm.refreshAll() }
                WorkbenchApp(vm)
            }
        }
    }
}
