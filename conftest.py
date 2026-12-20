"""Fixtures shared by more than one test folder."""
import pytest
from playwright.sync_api import sync_playwright


@pytest.fixture(scope="session")
def chromium():
    """One headless Chromium for the whole run (attacks/ and tests_e2e/). Only one Playwright
    instance can be active in a process, so both folders use this one."""
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        yield browser
        browser.close()
