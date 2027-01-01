"""Fixture tests: unittest-style, runnable under both pytest and unittest."""
import io
import os
import sys
import unittest
from urllib.parse import urlencode

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app as shop  # noqa: E402


def call(path, method="GET", data=None, query=None):
    body = urlencode(data or {}).encode()
    environ = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "QUERY_STRING": urlencode(query or {}),
        "CONTENT_LENGTH": str(len(body)),
        "wsgi.input": io.BytesIO(body),
    }
    captured = {}

    def start_response(status, headers):
        captured["status"] = status
        captured["headers"] = dict(headers)

    payload = b"".join(shop.application(environ, start_response)).decode("utf-8", "replace")
    return captured["status"], payload


class ShopTests(unittest.TestCase):
    def test_home_lists_products(self):
        status, body = call("/")
        self.assertTrue(status.startswith("200"))
        self.assertIn("Notebook", body)

    def test_search_finds_product(self):
        status, body = call("/search", query={"q": "Mug"})
        self.assertTrue(status.startswith("200"))
        self.assertIn("Mug", body)

    def test_item_404(self):
        status, _body = call("/item/9999")
        self.assertTrue(status.startswith("404"))

    def test_login_rejects_bad_password(self):
        status, _body = call("/login", method="POST",
                             data={"user": "demo", "pass": "wrong"})
        self.assertTrue(status.startswith("401"))


if __name__ == "__main__":
    unittest.main()
