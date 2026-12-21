"""The web client is dark by default and can switch to light; the choice is remembered."""
import re

from .driver import login_with_password


def background(page) -> str:
    return page.evaluate("getComputedStyle(document.body).backgroundColor")


def test_dark_by_default_and_toggle_is_remembered(env):
    page, base = env.page, env.service.base_url
    page.goto(f"{base}/")
    assert page.get_attribute("html", "data-theme") == "dark"
    assert background(page) == "rgb(18, 18, 18)"
    assert page.inner_text("#theme-toggle") == "Light"

    page.click("#theme-toggle")
    assert page.get_attribute("html", "data-theme") == "light"
    assert background(page) == "rgb(250, 250, 250)"

    page.goto(f"{base}/register.html")           # another page, same choice
    assert page.get_attribute("html", "data-theme") == "light"
    assert re.fullmatch("Dark", page.inner_text("#theme-toggle"))
    page.click("#theme-toggle")
    assert page.get_attribute("html", "data-theme") == "dark"


def test_every_page_has_the_toggle(env):
    login_with_password(env)                      # the home page sends visitors who are not logged in away
    for path in ("/", "/register.html", "/recover.html", "/home.html"):
        env.page.goto(f"{env.service.base_url}{path}")
        assert env.page.locator("#theme-toggle").count() == 1, path
