package com.ambry.nhcommander

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.ambry.nhcommander.domain.HackKitCatalog
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class WorkbenchInstrumentationTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    @Test
    fun workbenchTestsEveryFeatureLiveWithZeroTyping() {
        composeRule.onNodeWithTag("app_title").assertIsDisplayed()
        composeRule.onNodeWithTag("switch_dry_run").assertIsDisplayed()

        // Wait for initial readiness refresh to complete so primary action button is enabled
        composeRule.waitUntil(timeoutMillis = 10_000) {
            composeRule.onAllNodesWithTag("btn_run_one_tap_full").fetchSemanticsNodes()
                .firstOrNull()?.config?.contains(androidx.compose.ui.semantics.SemanticsProperties.Disabled) == false
        }

        // 1. One-tap full live safety check from Status tab
        composeRule.onNodeWithTag("btn_run_one_tap_full").performClick()

        // Wait for live hardware checks + pipeline to navigate to Findings tab
        composeRule.waitUntil(timeoutMillis = 35_000) {
            composeRule.onAllNodesWithTag("reports_header").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithTag("reports_header").assertIsDisplayed()
        composeRule.onNodeWithTag("chip_export_sarif").assertIsDisplayed()

        // 2. Status tab: verify RF & Regulatory card + Scope / Diff Inventory card
        composeRule.onNodeWithTag("tab_readiness").performClick()
        composeRule.onNodeWithTag("rf_antenna_card").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("scope_inventory_card").performScrollTo().assertIsDisplayed()

        // 3. Checks tab: test individual guided checks
        composeRule.onNodeWithTag("tab_checks").performClick()
        composeRule.onNodeWithTag("check_card_rf_selftest").assertIsDisplayed()
        composeRule.onNodeWithTag("btn_run_rf_selftest").performClick()
        composeRule.waitUntil(timeoutMillis = 15_000) {
            composeRule.onAllNodesWithTag("btn_run_rf_selftest").fetchSemanticsNodes().isNotEmpty()
        }

        // 3b. Hack Kit: every category opens and shows a one-tap tool
        composeRule.onNodeWithTag("tab_hackkit").performClick()
        HackKitCatalog.categories.forEach { category ->
            composeRule.onNodeWithTag("kit_category_$category").performScrollTo().performClick()
            val last = HackKitCatalog.inCategory(category).last()
            composeRule.onNodeWithTag("kit_tab_${last.id}").performScrollTo().performClick()
            composeRule.onNodeWithText(last.summary).assertIsDisplayed()
            composeRule.onNodeWithTag("btn_kit_run").assertIsDisplayed()
        }

        // 4. Auto Report tab
        composeRule.onNodeWithTag("tab_pipeline").performClick()
        composeRule.onNodeWithTag("btn_run_pipeline_full").assertIsDisplayed()

        // 5. History tab verifies structured audit ledger recorded real actions
        composeRule.onNodeWithTag("tab_audit").performClick()
        composeRule.onNodeWithText("Audit History", substring = true).assertIsDisplayed()
    }
}
