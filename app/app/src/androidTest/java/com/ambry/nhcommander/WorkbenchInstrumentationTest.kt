package com.ambry.nhcommander

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class WorkbenchInstrumentationTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    @Test
    fun workbenchNavigatesTabsAndCompletesPipelineFlow() {
        composeRule.onNodeWithTag("app_title").assertIsDisplayed()
        composeRule.onNodeWithTag("switch_dry_run").assertIsDisplayed()

        // Navigate to Checks and verify guided card metadata renders
        composeRule.onNodeWithTag("tab_checks").performClick()
        composeRule.onNodeWithTag("check_card_encryption_posture").assertIsDisplayed()

        // Trigger a dry-run preview safely
        composeRule.onNodeWithTag("btn_dryrun_encryption_posture").performClick()

        // Navigate to Pipeline and run the 5-stage normalization pipeline
        composeRule.onNodeWithTag("tab_pipeline").performClick()
        composeRule.onNodeWithTag("btn_run_pipeline_full").performScrollTo().performClick()

        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithTag("reports_header").fetchSemanticsNodes().isNotEmpty()
        }

        // Pipeline transitions to Reports tab with prioritized remediation queue
        composeRule.onNodeWithTag("reports_header").assertIsDisplayed()
        composeRule.onNodeWithTag("chip_export_sarif").assertIsDisplayed()

        // Verify Audit tab contains structured dry-run + pipeline entries
        composeRule.onNodeWithTag("tab_audit").performClick()
        composeRule.onNodeWithText("Live Structured Output", substring = true).assertIsDisplayed()
    }
}
